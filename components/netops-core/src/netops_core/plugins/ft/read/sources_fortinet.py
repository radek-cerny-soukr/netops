"""The Fortinet part of the planned table reads: FortiLink, the software switches and the VDOM membership read.

The role keeps the shared order of the sources and hands over its `add`; `platform` is the catalogue name."""

from . import fortios_vdom
from .triage_plan import needs_fortios_scope  # noqa: F401  (the rule of the planned sources, asked by the role)

# The platforms whose identity query is part of a planned read, and the profile of the REST client reads.
IDENTITY_PLATFORMS = frozenset({"fortinet", "fortiadc"})
REST_PROFILE = "fortinet"
# The platforms whose lease table is read per enrolled interface.
LEASE_PLATFORMS = frozenset({"fortinet"})


def managed_sources(platform, table, serial, inventory, *, tables):
    """The sources of a table with its own FortiLink reader; None for any other read. `tables` is the role's module."""
    if platform == "fortinet" and serial is not None and table in tables.MANAGED_READERS:
        return tables.managed_sources(table, serial, inventory)
    return None


def add_local_mac(platform, table, serial, inventory, add):
    """Add the MAC tables of the enrolled software switches; False for any other read."""
    if platform != "fortinet" or table != "mac_entry" or serial is not None:
        return False
    for switch in inventory.get("switches", ()):
        add("bridge_mac_table", {"switch": switch}, optional_query=True)
    return True


def add_vlan_joins(platform, serial, add):
    if platform == "fortinet" and serial is not None:
        add("interface_vlan_ids")


def add_membership(platform, table, query, add):
    if (platform == "fortinet" and table in fortios_vdom.MEMBERSHIP_TABLES
            and query in fortios_vdom.MEMBERSHIP_READS):
        add(fortios_vdom.MEMBERSHIP_QUERY, required=False, optional_query=True)
