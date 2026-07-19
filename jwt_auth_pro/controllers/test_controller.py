# -*- coding: utf-8 -*-
import json
from odoo import http
from odoo.http import request,Response

from .decorators import jwt_authenticated

import logging
_logger = logging.getLogger(__name__)


class JwtTestController(http.Controller):
    """Purely for validating the JWT flow end-to-end during setup/testing.
    Safe to remove once you've migrated your real HRMS endpoints - or leave
    it in as a lightweight health-check route for the integration.
    """

    @http.route('/api/test/public', type='http', auth='none', csrf=False, methods=['GET'])
    def public_probe(self, **kw):
        """No auth at all - confirms the module's routes are reachable."""
        return request.make_response(
            json.dumps({'ok': True, 'message': 'jwt_auth_pro is installed and reachable'}),
            headers=[('Content-Type', 'application/json')],
        )

    @http.route('/api/test/whoami', type='http', auth='public', csrf=False, methods=['GET'])
    @jwt_authenticated
    def whoami(self, **kw):
        """Requires a valid Bearer token. Confirms token verification AND
        that request.env got rebound to the correct service user."""
        user = request.env.user
        body = {
            'authenticated': True,
            'user_id': user.id,
            'user_name': user.name,
            'login': user.login,
            'is_service_account': user.is_service_account,
            'company': user.company_id.name,
        }
        return request.make_response(json.dumps(body), headers=[('Content-Type', 'application/json')])

    @http.route('/api/test/echo', type='http', auth='public', csrf=False, methods=['POST'])
    @jwt_authenticated
    def echo(self, **kw):
        """Requires a valid Bearer token. Echoes back whatever JSON body you
        send, plus the resolved user - useful for confirming POST + payload
        handling works end-to-end, not just GET."""
        try:
            payload = json.loads(request.httprequest.data or b'{}')
        except ValueError:
            payload = {'_raw': request.httprequest.data.decode('utf-8', 'ignore')}

        body = {
            'received': payload,
            'authenticated_as': request.env.user.login,
        }
        return request.make_response(json.dumps(body), headers=[('Content-Type', 'application/json')])

    @http.route(['/get_departments_with_jwt'], type="http", auth='public', csrf=False, methods=['GET'])
    @jwt_authenticated
    def get_departments(self, **kwargs):
        """
        API to fetch a list of all Department IDs and Names.
        """
        response_data, status = self._process_get_departments()
        return Response(
            json.dumps(response_data),
            status=status,
            content_type='application/json'
        )

    def _process_get_departments(self):
        try:
            departments = request.env['hr.department'].sudo().search_read(
                domain=[],
                fields=['id', 'name','company_id']
            )

            return {
                'status': 'success',
                'count': len(departments),
                'departments': departments
            }, 200

        except Exception as e:
            _logger.error("Error fetching departments: %s", str(e))
            return {
                'status': 'error',
                'message': 'Failed to retrieve department list.',
                'errors': [str(e)]
            }, 500
