# -*- coding: utf-8 -*-
from odoo import models, fields


class ApiClientSecretWizard(models.TransientModel):
    _name = 'api.client.secret.wizard'
    _description = 'Show newly generated API client secret (one-time display)'

    client_id_display = fields.Char(readonly=True)
    secret = fields.Char(readonly=True)
