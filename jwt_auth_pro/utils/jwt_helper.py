# -*- coding: utf-8 -*-
import uuid
import logging
from datetime import datetime, timedelta

import jwt as pyjwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

_logger = logging.getLogger(__name__)

ALGORITHM = 'RS256'
ISSUER = 'odoo-jwt-auth-pro'

PRIVATE_KEY_PARAM = 'jwt_auth_pro.private_key'
PUBLIC_KEY_PARAM = 'jwt_auth_pro.public_key'


# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------
def ensure_keypair(env):
    """Generate an RSA keypair on first use and persist in ir.config_parameter.
    Safe to call repeatedly - only generates if missing.
    """
    icp = env['ir.config_parameter'].sudo()
    priv = icp.get_param(PRIVATE_KEY_PARAM)
    pub = icp.get_param(PUBLIC_KEY_PARAM)
    if priv and pub:
        return

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode('utf-8')
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode('utf-8')

    icp.set_param(PRIVATE_KEY_PARAM, private_pem)
    icp.set_param(PUBLIC_KEY_PARAM, public_pem)
    _logger.info('jwt_auth_pro: generated new RSA keypair')


def get_private_key(env):
    ensure_keypair(env)
    return env['ir.config_parameter'].sudo().get_param(PRIVATE_KEY_PARAM)


def get_public_key(env):
    ensure_keypair(env)
    return env['ir.config_parameter'].sudo().get_param(PUBLIC_KEY_PARAM)


# ---------------------------------------------------------------------------
# Token issuance / verification
# ---------------------------------------------------------------------------
def generate_token(env, user_id, client_id, expiry_minutes=30, extra_claims=None):
    """Create a signed RS256 JWT and log it in jwt.token for audit/revocation.
    Returns (token_string, jti, expires_at_datetime).
    """
    client_record = env['api.client'].sudo().search([('client_id', '=', client_id)], limit=1)
    if client_record and client_record.state != 'approved':
        raise ValueError('This API Client integration is pending approval or rejected.')
    
    now = datetime.utcnow()
    expires_at = now + timedelta(minutes=expiry_minutes)
    jti = str(uuid.uuid4())

    payload = {
        'iss': ISSUER,
        'sub': str(user_id),
        'client_id': client_id,
        'jti': jti,
        'iat': now,
        'exp': expires_at,
    }
    if extra_claims:
        payload.update(extra_claims)

    token = pyjwt.encode(payload, get_private_key(env), algorithm=ALGORITHM)
    if isinstance(token, bytes):  # PyJWT < 2.0 returns bytes
        token = token.decode('utf-8')

    # Audit trail - separate cursor-safe write via sudo, mirrors the
    # audit-logging-with-separate-cursor pattern used in sttl_hdfc_payment.
    env['jwt.token'].sudo().create({
        'jti': jti,
        'user_id': user_id,
        'client_id': client_id,
        'issued_at': now,
        'expires_at': expires_at,
        'revoked': False,
    })
    return token, jti, expires_at


def decode_token(env, token):
    """Verify signature + expiry + revocation status.
    Raises pyjwt exceptions on signature/expiry failure, or ValueError if revoked.
    Returns the decoded payload dict on success.
    """
    payload = pyjwt.decode(
        token,
        get_public_key(env),
        algorithms=[ALGORITHM],
        issuer=ISSUER,
    )

    jti = payload.get('jti')
    token_rec = env['jwt.token'].sudo().search([('jti', '=', jti)], limit=1)
    if not token_rec:
        raise ValueError('Unknown token (not found in audit log)')
    if token_rec.revoked:
        raise ValueError('Token has been revoked')

    return payload
