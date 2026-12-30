"""Route snapshots for Extreme Helper profiles."""

from netops_core.history_kinds import ROUTE_PATH_KINDS
from netops_core.platforms import MANIFEST

ROUTE_KINDS = {spec.helper: ROUTE_PATH_KINDS for spec in MANIFEST.values()
               if spec.helper and spec.vendor == "extreme"}

# The lease table does not print these fields. Other sources still have to measure them.
SOURCE_UNMEASURED = {
    ("exos", "dhcp_server"): frozenset({"vlan_id", "hostname", "expiry"}),
}
