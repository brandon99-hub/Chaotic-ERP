"""
Erase chaotic_g0 and chaotic_y from User records and remove the fields.

Under the previous design those two values were enough to compute the hash of
the user's password, so they must not be kept.
"""

import frappe


def execute():
    for field in ("chaotic_g0", "chaotic_y"):
        if frappe.db.has_column("User", field):
            frappe.db.sql(f"update `tabUser` set `{field}` = null")
        custom_field = frappe.db.get_value("Custom Field", {"dt": "User", "fieldname": field}, "name")
        if custom_field:
            frappe.delete_doc("Custom Field", custom_field, ignore_permissions=True, force=True)
