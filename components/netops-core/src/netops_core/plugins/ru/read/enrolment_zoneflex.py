"""ZoneFlex conditions of a device enrolment in the Helper.

The role keeps the order of the checks and calls these functions at the place of the condition, for every platform. Its
error classes arrive as parameters.
"""

from __future__ import annotations

PROFILE = "ruckus_zoneflex"


def zoneflex_catalogue_only(queries, roots, read_inventory, snmp_credential):
    """Limit a privileged ZoneFlex login to the fixed Helper catalogue."""
    return bool(queries) and not roots and not any(read_inventory.values()) and snmp_credential is None


def check_section(where, entry, kinds, platform, role, queries, roots, read_inventory, snmp_credential, *,
                  inventory_error, role_error):
    """The helper section of one inventory device."""
    if platform == PROFILE:
        if entry.platform != platform or entry.host_key is None:
            raise inventory_error("%s: ZoneFlex requires the matching device platform and enrolled SSH public key" % where)
        if kinds is not None and kinds.get(entry.credential) != "password":
            raise inventory_error("%s: ZoneFlex requires a vault password record" % where)
        if role == "admin-bounded" and not zoneflex_catalogue_only(queries, roots, read_inventory, snmp_credential):
            raise role_error("%s: ZoneFlex admin-bounded enrollment is limited to fixed reads" % where)


def check_context(auth, *, error):
    """The authentication context of one call (`TargetAuth`)."""
    if auth.ssh_platform == PROFILE:
        if auth.host_key is None or auth.credential_kind != "password":
            raise error("ZoneFlex requires the enrolled SSH public key and a vault password")
        if auth.account_role == "admin-bounded" and not zoneflex_catalogue_only(
                auth.enabled_queries, auth.sftp_roots, auth.read_inventory, auth.snmp_usm):
            raise error("ZoneFlex admin-bounded enrollment is limited to fixed reads")
