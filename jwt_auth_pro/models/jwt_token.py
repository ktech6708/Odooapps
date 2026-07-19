# -*- coding: utf-8 -*-
from odoo import models, fields, api


class JwtToken(models.Model):
    _name = 'jwt.token'
    _description = 'Issued JWT Audit Log'
    _order = 'issued_at desc'
    _rec_name = 'jti'

    jti = fields.Char(required=True, index=True, readonly=True)
    user_id = fields.Many2one('res.users', required=True, readonly=True, index=True)
    client_id = fields.Char(readonly=True, index=True)
    issued_at = fields.Datetime(required=True, readonly=True)
    expires_at = fields.Datetime(required=True, readonly=True)
    revoked = fields.Boolean(default=False, index=True)
    revoked_at = fields.Datetime(readonly=True)
    revoke_reason = fields.Char(readonly=True)
    source_ip = fields.Char(readonly=True)

    _sql_constraints = [
        ('jti_uniq', 'unique(jti)', 'jti must be unique.'),
    ]

    def action_revoke(self, reason='manual revoke'):
        for rec in self:
            rec.write({
                'revoked': True,
                'revoked_at': fields.Datetime.now(),
                'revoke_reason': reason,
            })

    @api.model
    def revoke_by_jti(self, jti, reason='manual revoke'):
        token = self.sudo().search([('jti', '=', jti)], limit=1)
        if token:
            token.action_revoke(reason=reason)
            return True
        return False

    @api.model
    def cron_purge_expired(self, older_than_days=30):
        """Optional scheduled action: delete audit rows for tokens that
        expired more than N days ago, to keep the table lean.
        """
        cutoff = fields.Datetime.subtract(fields.Datetime.now(), days=older_than_days)
        stale = self.sudo().search([('expires_at', '<', cutoff)])
        if stale:
            stale.unlink()
