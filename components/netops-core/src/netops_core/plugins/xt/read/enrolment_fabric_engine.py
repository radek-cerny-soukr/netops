"""Fabric Engine conditions of a device enrolment in the Helper.

The role keeps the order of the checks and calls these functions at the place of the condition, for every platform. Its
error classes arrive as parameters.
"""

from __future__ import annotations

from .query_catalog import catalog_fabric_engine as catalog


def fabric_engine_privileged_access(queries, roots, read_inventory, snmp_credential):
    return (bool(queries) and set(queries) <= catalog.PRIVILEGED_QUERIES | {"version", "software"}
            and not roots and snmp_credential is None
            and (not set(queries) & catalog.SNAPSHOT_QUERIES or "read" in read_inventory.get("config_access", ()))
            and not any(value for name, value in read_inventory.items() if name != "config_access"))


def check_section(where, entry, platform, role, queries, roots, read_inventory, snmp_credential, *,
                  inventory_error, role_error):
    """The helper section of one inventory device."""
    if platform == "fabric_engine":
        if entry.host_key is None:
            raise inventory_error("%s: Fabric Engine requires the enrolled SSH host public key" % where)
        if role == "admin-bounded" and not fabric_engine_privileged_access(queries, roots, read_inventory, snmp_credential):
            raise role_error("%s: Fabric Engine admin-bounded enrollment is limited to fixed privileged reads" % where)
        if role == "read-only" and set(queries) & catalog.PRIVILEGED_QUERIES:
            raise role_error("%s: Fabric Engine privileged queries require an admin-bounded enrollment" % where)


def check_context(auth, *, error):
    """The authentication context of one call (`TargetAuth`)."""
    if auth.ssh_platform == "fabric_engine":
        if auth.host_key is None:
            raise error("Fabric Engine requires the enrolled SSH host public key")
        if auth.account_role == "admin-bounded" and not fabric_engine_privileged_access(
                auth.enabled_queries, auth.sftp_roots, auth.read_inventory, auth.snmp_usm):
            raise error("Fabric Engine admin-bounded enrollment is limited to fixed privileged reads")
        if auth.account_role == "read-only" and set(auth.enabled_queries) & catalog.PRIVILEGED_QUERIES:
            raise error("Fabric Engine privileged queries require an admin-bounded enrollment")
