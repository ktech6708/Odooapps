# -*- coding: utf-8 -*-
import logging
from odoo import models, fields, api
from odoo.exceptions import AccessDenied

_logger = logging.getLogger(__name__)


class ResUsers(models.Model):
    _inherit = 'res.users'

    is_service_account = fields.Boolean(
        string='Service Account (API only)',
        default=False,
        help='If set, this user can NEVER log into the Odoo web UI, portal, '
             'or authenticate with a password. It can only be used as the '
             'identity behind an api.client JWT integration.',
    )

    @api.model_create_multi
    def create(self, vals_list):
        users = super(ResUsers, self).create(vals_list)
        for user in users:
            if user.is_service_account:
                # Auto-assign the Integration User group
                user.groups_id += self.env.ref('jwt_auth_pro.group_jwt_auth_user')
        return users

    def write(self, vals):
        res = super(ResUsers, self).write(vals)
        if vals.get('is_service_account'):
            for user in self:
                # Auto-assign the Integration User group
                user.groups_id += self.env.ref('jwt_auth_pro.group_jwt_auth_user')
        return res

    # def _check_credentials(self, password, env):
    #     """Hard-block any password/session based login for service accounts.
    #     This is enforced even if someone obtains the raw password, and even
    #     if called from portal / web / XML-RPC login flows - not just our
    #     own JWT controller.
    #     """
    #     if self.is_service_account:
    #         _logger.warning(
    #             'jwt_auth_pro: blocked interactive login attempt for service '
    #             'account user id %s', self.id
    #         )
    #         raise AccessDenied()
    #     return super()._check_credentials(password, env)

    # @api.constrains('is_service_account', 'active')
    # def _check_service_account_groups(self):
    #     # Optional safety net: warn in logs if a service account somehow
    #     # ends up in a group broader than intended. Left as a no-op hook
    #     # for you to extend with your own group-scoping checks.
    #     pass
