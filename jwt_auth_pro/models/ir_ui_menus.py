from odoo import models, api, tools


class IrUiMenu(models.Model):
    _inherit = 'ir.ui.menu'

    @api.model
    @tools.ormcache('frozenset(self.env.user.groups_id.ids)', 'debug')
    def _visible_menu_ids(self, debug=False):
        # 1. Get the standard visible menus for the user
        menu_ids = super(IrUiMenu, self)._visible_menu_ids(debug=debug)

        # 2. Check if the current user is a service account
        if self.env.user.is_service_account:
            # 3. Find the Integration root menu
            root_menu = self.env.ref('jwt_auth_pro.menu_jwt_auth_root', raise_if_not_found=False)

            if root_menu:
                # 4. Filter the allowed menus to ONLY include the root menu and its children
                allowed_menu_ids = self.with_context({'ir.ui.menu.full_list': True}).search([
                    ('id', 'child_of', root_menu.id)
                ]).ids
                menu_ids = menu_ids.intersection(set(allowed_menu_ids))
            else:
                # Fallback: if the menu isn't found, hide everything to be safe
                menu_ids = set()

        return menu_ids