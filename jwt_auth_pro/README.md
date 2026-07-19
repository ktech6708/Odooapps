# JWT Auth Pro

Stateless OAuth2 `client_credentials` + RS256 JWT authentication layer for Odoo 16.
Lets external integrations (HRMS vendor APIs, Power Platform custom connectors, etc.)
call your Odoo APIs with a `client_id`/`client_secret` pair — with **zero web sessions,
zero cookies, and zero risk of them logging into the Odoo UI**.

## Requirements
```
pip install PyJWT cryptography
```
(You already have `cryptography` from your HDFC payment integration work — same package.)

## Install
1. Drop this folder into your addons path as `jwt_auth_pro`.
2. Update Apps list → install **JWT Auth Pro**.
3. On install, no RSA keys are created yet — they're generated lazily on the
   first token request per-database, so UAT and Prod each get their own keypair.

## Setup — one-time per integration
1. **Settings → Users & Companies → Users** → create a new user
   (e.g. `svc.hrms.vendor.x`), tick **Service Account (API only)**, assign the
   minimal group(s) needed, save.
2. **API Integrations → API Clients → New**:
   - Name it (e.g. "HRMS Vendor X - Prod")
   - Set **Runs As** to the service user from step 1
   - Set token lifetime (default 30 min) and optionally an IP allowlist
   - Save, then click **(Re)generate Secret** — copy the `client_secret` shown
     in the popup immediately. It is never shown again (only a hash is stored).
3. Hand the vendor: `client_id` + `client_secret` + your token URL. Nothing else.

## What the vendor calls

**Get a token:**
```
POST /api/auth/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=<id>&client_secret=<secret>
```
Response:
```json
{ "access_token": "eyJ...", "token_type": "Bearer", "expires_in": 1800 }
```

**Call a protected endpoint:**
```
GET /api/hrms/ping
Authorization: Bearer eyJ...
```

**Revoke their own current token:**
```
POST /api/auth/revoke
Authorization: Bearer eyJ...
```

## Adding your own protected endpoints
Just decorate any `auth='none'` controller method with `@jwt_authenticated` —
see `controllers/auth_controller.py::ping()` as a template. Inside the method,
`request.env` is already bound to the correct service user for that request only.

```python
from odoo.addons.jwt_auth_pro.controllers.decorators import jwt_authenticated

class HrmsApi(http.Controller):
    @http.route('/api/hrms/employees', type='http', auth='none', csrf=False)
    @jwt_authenticated
    def employees(self, **kw):
        data = request.env['hr.employee'].search_read([], ['name', 'work_email'])
        return request.make_response(json.dumps(data), [('Content-Type', 'application/json')])
```

## Notes / things to configure before production use
- `group_jwt_auth_admin` (API Integration Administrator) controls who can mint
  new client_id/client_secret pairs — assign sparingly.
- `res.users.is_service_account = True` blocks `_check_credentials()` at the
  ORM level, so even a leaked password can't be used to log in interactively.
- The RSA keypair lives in `ir.config_parameter` (`jwt_auth_pro.private_key` /
  `jwt_auth_pro.public_key`). Back these up if you need token verification to
  survive a database restore into a fresh environment, or rotate them and
  accept that all previously-issued tokens become unverifiable (by design).
- scheduled action calling `jwt.token.cron_purge_expired()` to  trim
  the audit table automatically.
- `allowed_ip` on `api.client` is optional but recommended if the vendor has
  a static egress IP.
