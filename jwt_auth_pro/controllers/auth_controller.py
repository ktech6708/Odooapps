# -*- coding: utf-8 -*-
import json
import logging
import odoo
from odoo import http,registry
from odoo.http import request
from datetime import datetime, timedelta
from ..utils import jwt_helper
from .decorators import jwt_authenticated, _json_error
import json

_logger = logging.getLogger(__name__)


class JwtAuthController(http.Controller):


    @http.route('/api/auth/token', type='http', auth='none', csrf=False, methods=['POST'])
    def token(self, **kw):
        """OAuth2 client_credentials grant.

        Request (form-encoded or JSON body):
            grant_type=client_credentials
            client_id=...
            client_secret=...

        Response:
            { "access_token": "...", "token_type": "Bearer", "expires_in": 1800 }
        """
        params = kw
        if not params and request.httprequest.data:
            try:
                params = json.loads(request.httprequest.data)
            except ValueError:
                pass

        grant_type = params.get('grant_type')
        client_id = params.get('client_id')
        client_secret = params.get('client_secret')

        if grant_type != 'client_credentials':
            return _json_error(400, 'unsupported_grant_type')
        if not client_id or not client_secret:
            return _json_error(400, 'invalid_request', 'client_id and client_secret are required')

        client = request.env['api.client'].sudo().authenticate(client_id, client_secret)
        if not client:
            _logger.warning('jwt_auth_pro: failed token request for client_id=%s', client_id)
            return _json_error(401, 'invalid_client')

        if client.max_tokens_per_day:
            window_start = datetime.utcnow() - timedelta(hours=24)
            issued_count = request.env['jwt.token'].sudo().search_count([
                ('client_id', '=', client.client_id),
                ('issued_at', '>=', window_start),
            ])
            if issued_count >= client.max_tokens_per_day:
                _logger.warning(
                    'jwt_auth_pro: client_id=%s hit daily token limit (%s/%s) - '
                    'likely a caching bug on the caller side, not rotating tokens per-call',
                    client.client_id, issued_count, client.max_tokens_per_day,
                )
                return _json_error(
                    429, 'rate_limit_exceeded',
                    f'Daily token issuance limit ({client.max_tokens_per_day}) reached for this client.'
                )

        token, jti, expires_at = jwt_helper.generate_token(
            request.env,
            user_id=client.user_id.id,
            client_id=client.client_id,
            expiry_minutes=client.token_lifetime_minutes or 30,
        )

        # stamp source IP on the audit row for traceability
        request.env['jwt.token'].sudo().search(
            [('jti', '=', jti)], limit=1
        ).write({'source_ip': request.httprequest.remote_addr})

        body = {
            'access_token': token,
            'token_type': 'Bearer',
            'expires_in': (client.token_lifetime_minutes or 30) * 60,
        }
        return request.make_response(
            json.dumps(body), headers=[('Content-Type', 'application/json')]
        )

    @http.route('/api/auth/revoke', type='http', auth='none', csrf=False, methods=['POST'])
    @jwt_authenticated
    def revoke(self, **kw):
        """Revoke the CURRENT token (the one presented in Authorization header).
        A client can only revoke its own token, not arbitrary jti's, since the
        jti is pulled from the verified payload, not from user input.
        """
        token = request.httprequest.headers.get('Authorization', '').split(' ', 1)[1].strip()
        import jwt as pyjwt
        payload = pyjwt.decode(token, options={'verify_signature': False})
        jti = payload.get('jti')
        request.env['jwt.token'].sudo().revoke_by_jti(jti, reason='client requested revoke')
        return request.make_response(
            json.dumps({'revoked': True}), headers=[('Content-Type', 'application/json')]
        )

    @http.route('/api/hrms/ping', type='http', auth='none', csrf=False, methods=['GET'])
    @jwt_authenticated
    def ping(self, **kw):
        """Example protected endpoint - shows env is bound to the service user
        with zero session/cookie involvement. Use this as a template for your
        real HRMS endpoints (employee data, leave balances, etc).
        """
        user = request.env.user
        body = {
            'message': 'authenticated',
            'user': user.name,
            'login': user.login,
            'is_service_account': user.is_service_account,
        }
        return request.make_response(
            json.dumps(body), headers=[('Content-Type', 'application/json')]
        )
