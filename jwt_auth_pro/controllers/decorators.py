# -*- coding: utf-8 -*-
import functools
import ipaddress
import logging

import jwt as pyjwt
import werkzeug.wrappers
from odoo.http import request

from ..utils import jwt_helper

_logger = logging.getLogger(__name__)


def _json_error(status, error, description=None):
    body = {'error': error}
    if description:
        body['error_description'] = description
    return werkzeug.wrappers.Response(
        response=__import__('json').dumps(body),
        status=status,
        mimetype='application/json',
    )


def _extract_bearer_token(httprequest):
    auth_header = httprequest.headers.get('Authorization', '')
    if not auth_header.lower().startswith('bearer '):
        return None
    return auth_header.split(' ', 1)[1].strip()


def _ip_allowed(client_rec, remote_addr):
    if not client_rec.allowed_ip:
        return True
    allowed = [x.strip() for x in client_rec.allowed_ip.split(',') if x.strip()]
    try:
        addr = ipaddress.ip_address(remote_addr)
    except ValueError:
        return False
    for entry in allowed:
        try:
            if '/' in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def jwt_authenticated(func):
    """Decorator for Odoo controller methods.

    Use this on routes declared with auth='none'. It:
      1. Pulls the Bearer token from the Authorization header
      2. Verifies signature, expiry, and revocation status
      3. Resolves the token's user (a service account) and rebinds
         request.env to that user FOR THIS REQUEST ONLY - no cookie,
         no persistent session is created or touched.
      4. Optionally enforces a per-client IP allowlist.

    Example:
        class MyApi(http.Controller):
            @http.route('/api/hrms/employees', type='http', auth='none', csrf=False)
            @jwt_authenticated
            def get_employees(self, **kw):
                # request.env is now bound to the service user
                employees = request.env['hr.employee'].search_read([], ['name'])
                return request.make_response(json.dumps(employees), [('Content-Type', 'application/json')])
    """
    @functools.wraps(func)
    def wrapper(self, *args, **kwargs):
        token = _extract_bearer_token(request.httprequest)
        if not token:
            return _json_error(401, 'invalid_request', 'Missing Bearer token')

        try:
            payload = jwt_helper.decode_token(request.env, token)
        except pyjwt.ExpiredSignatureError:
            return _json_error(401, 'invalid_token', 'Token has expired')
        except pyjwt.InvalidTokenError as e:
            return _json_error(401, 'invalid_token', str(e))
        except ValueError as e:
            # raised for "unknown token" / "revoked" from jwt_helper
            return _json_error(401, 'invalid_token', str(e))

        client_id = payload.get('client_id')
        client_rec = request.env['api.client'].sudo().search(
            [('client_id', '=', client_id)], limit=1
        )
        if not client_rec or not client_rec.active:
            return _json_error(401, 'invalid_client', 'Client is inactive or unknown')

        remote_addr = request.httprequest.remote_addr
        if not _ip_allowed(client_rec, remote_addr):
            _logger.warning(
                'jwt_auth_pro: rejected request from disallowed IP %s for client %s',
                remote_addr, client_id,
            )
            return _json_error(403, 'access_denied', 'Source IP not permitted for this client')

        user_id = int(payload.get('sub'))
        user = request.env['res.users'].sudo().browse(user_id)
        if not user.exists() or not user.active or not user.is_service_account:
            return _json_error(401, 'invalid_token', 'Token subject is not a valid service account')

        # Rebind the environment to the service user for this request only.
        # No session cookie is issued or read - purely per-request identity.
        request.update_env(user=user.id)

        return func(self, *args, **kwargs)

    return wrapper
