# -*- coding: utf-8 -*-
{
    'name': 'JWT Auth Pro - Stateless API Authentication',
    'version': '16.0.1.0.0',
    'summary': 'RS256 JWT + OAuth2 client_credentials layer for stateless API auth (no Odoo sessions)',
    'sequence':-100,
    'description': """
        JWT Auth Pro
        ============
        Replaces session-cookie based auth for external API integrations with a
        stateless OAuth2 client_credentials + RS256 JWT flow.
        
        Features:
        ---------
        * api.client model: client_id / hashed client_secret, bound to a service user
        * Service (non-interactive) users: blocked from logging into the Odoo web UI
        * /api/auth/token endpoint implementing OAuth2 client_credentials grant
        * /api/auth/revoke endpoint to kill a specific token (jti) immediately
        * jwt.token model: full audit trail of every token issued, with revocation
        * @jwt_authenticated decorator: drop into ANY controller to authenticate via
          Bearer token instead of session/CSRF, resolving request.env to the correct
          user per-request with zero server-side session state.
        * RSA keypair auto-generated on install, stored in ir.config_parameter.
    """,
    'category': 'Extra Tools',
    'author': 'Ktech',
    'maintainer': 'Ktech',
    'depends': ['base', 'web'],
    'data': [
        'security/security.xml',
        'security/ir.model.access.csv',
        'data/ir_config_parameter_data.xml',
        'data/ir_cron_data.xml',
        'views/api_client_views.xml',
        'views/res_users_views.xml',
        'wizard/api_client_secret_wizard_views.xml',
    ],
    'external_dependencies': {
    	'python': ["PyJWT", 'cryptography']
    },
    'images':["static/description/banner.png"],
    'license': 'LGPL-3',
    'installable': True,
    'application': False,
    'auto_install': False,
}
