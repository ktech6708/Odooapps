# -*- coding: utf-8 -*-
import uuid
import secrets
import logging
import math
from odoo import models, fields, api, exceptions, _
from werkzeug.security import generate_password_hash, check_password_hash

_logger = logging.getLogger(__name__)


class ApiClient(models.Model):
    _name = 'api.client'
    _description = 'OAuth2 API Client (client_credentials grant)'
    _rec_name = 'name'

    name = fields.Char(required=True, help='Human-readable label, e.g. "HRMS Vendor X - Prod"')
    client_id = fields.Char(
        required=True, readonly=True, copy=False,
        default=lambda self: str(uuid.uuid4()),
        index=True,
    )
    client_secret_hash = fields.Char(readonly=True, copy=False)
    secret_last4 = fields.Char(readonly=True, copy=False, help='Masked secret, for identification only')

    user_id = fields.Many2one(
        'res.users', required=True, string='Runs As',
        domain=[('is_service_account', '=', True)],
        help='The service account this client authenticates as. Must be a '
             'non-interactive service account, never a real employee login.',
    )
    active = fields.Boolean(default=True)
    expiry_date = fields.Date(help='Optional hard expiry date for this client credential')
    allowed_ip = fields.Char(help='Optional comma-separated CIDR/IP allowlist for this client')
    note = fields.Text()
    token_lifetime_minutes = fields.Integer(
        default=30,
        required=True,
        string="Token Lifetime (Minutes)"
    )
    max_tokens_per_day = fields.Integer(
        default=48,
        help="Max number of tokens this client can request in a rolling 24h window. "
             "0 = unlimited. A well-behaved integration should rarely approach this "
             "(it should cache and reuse tokens until near-expiry, not fetch per-request)."
    )
    state = fields.Selection([
        ('draft', 'Draft'),
        ('pending', 'Pending Approval'),
        ('approved', 'Approved'),
        ('rejected', 'Rejected')
    ], string='Status', default='draft', required=True, tracking=True)
    _sql_constraints = [
        ('client_id_uniq', 'unique(client_id)', 'client_id must be unique.'),
    ]


    def action_request_approval(self):
        for record in self:
            if not record.secret_last4:
                raise exceptions.ValidationError("Please Generate Secret Before Approval")
            record.state = 'pending'

    def action_reset_draft(self):
        for record in self:
            record.state = 'draft'

    def action_approve(self):
        if not self.env.user.has_group('jwt_auth_pro.group_jwt_auth_admin'):
            raise exceptions.AccessError("Only administrators can approve API Clients.")
        for record in self:
            record.state = 'approved'

    def action_reject(self):
        if not self.env.user.has_group('jwt_auth_pro.group_jwt_auth_admin'):
            raise exceptions.AccessError("Only administrators can reject API Clients.")
        for record in self:
            record.state = 'rejected'

    @api.onchange('token_lifetime_minutes')
    def _onchange_token_lifetime_minutes(self):
        """Automatically calculate max daily tokens based on token lifetime."""
        for record in self:
            if record.token_lifetime_minutes and record.token_lifetime_minutes > 0:
                # 24 hours * 60 minutes = 1440 minutes per day
                record.max_tokens_per_day = 1440 // record.token_lifetime_minutes
            else:
                record.max_tokens_per_day = 0  # 0 means unlimited

    def generate_secret(self):
        """Generate a brand new secret, store only its hash, and return the
        plaintext ONCE. The caller (a wizard/button) is responsible for
        displaying it to the admin exactly one time.
        """
        self.ensure_one()
        secret = secrets.token_urlsafe(32)
        self.write({
            'client_secret_hash': generate_password_hash(secret),
            'secret_last4': f'{"x" * max(0,len(secret) - 4)}{secret[-4:]}',
        })
        return secret

    def verify_secret(self, client_secret):
        self.ensure_one()
        if not self.client_secret_hash:
            return False
        if not self.active:
            return False
        if self.expiry_date and self.expiry_date < fields.Date.today():
            return False
        return check_password_hash(self.client_secret_hash, client_secret)

    @api.model
    def authenticate(self, client_id, client_secret):
        """Look up a client by client_id and verify the secret.
        Returns the api.client record, or False.
        """
        client = self.sudo().search([('client_id', '=', client_id)], limit=1)
        if not client or not client.verify_secret(client_secret):
            return False
        return client

    def action_regenerate_secret(self):
        """Button action: regenerate the secret and show it once in a wizard.

        IMPORTANT: we must NOT raise UserError here to "display" the secret.
        Raising any exception rolls back the current transaction - including
        the write() that just happened inside generate_secret() - so the
        client_secret_hash would silently revert and the vendor would be
        handed a secret that no longer matches what's stored. Returning an
        ir.actions.act_window instead lets the write commit normally while
        still showing a one-time modal.
        """
        self.ensure_one()
        secret = self.generate_secret()
        wizard = self.env['api.client.secret.wizard'].create({
            'client_id_display': self.client_id,
            'secret': secret,
        })
        return {
            'type': 'ir.actions.act_window',
            'name': _('New Client Secret'),
            'res_model': 'api.client.secret.wizard',
            'res_id': wizard.id,
            'view_mode': 'form',
            'target': 'new',
        }
