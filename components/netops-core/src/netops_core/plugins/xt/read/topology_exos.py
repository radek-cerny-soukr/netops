"""The Extreme part of topology, snapshot history, DHCP lease reads and the Admin ledger (Switch Engine, EXOS).

The role keeps the shared order and asks these at fixed points; `platform` is the catalogue name. What a function needs
of the role is a parameter."""

import re

PLATFORMS = frozenset({"exos"})

# The VLAN summary enumerates names and tags, and a separate port_vlan read supplies membership.
VLAN_SUMMARY_PLATFORMS = PLATFORMS

# The operations of the Admin ledger that carry their own action and status.
_EXOS_OPERATIONS = {"exos-maintenance", "exos-restore"}
# The inventory category and the slot of the lease reads.
_EXOS_SCOPE = ("vlans", "vlan")
_EXOS_PORT = re.compile(r"[1-9][0-9]*(?::[1-9][0-9]*){0,2}")


def ledger_operation(event, kind, at, active, finished):
    """Add one operation event to the `active` and `finished` intervals; False for an event that is not readable."""
    action = event.get("action")
    status = event.get("status")
    if not action or status not in {"started", "confirmed", "restarting", "unknown", "refused", "incomplete"}:
        return False
    operation = (kind, action)
    if status == "started":
        active.setdefault(operation, at)
    else:
        finished.append((active.pop(operation, at), at, None))
    return True


def kind_unavailable(kind, platform):
    """The reason why a snapshot kind is refused before the table dispatcher is asked, or None."""
    if kind.name == "dhcp_binding" and platform in PLATFORMS:
        return "unsupported_platform"  # Compatibility kind for existing Cisco snapshots.
    return None


def command_cap(tool: str, platform: str) -> int | None:
    """Full live topology plans, including identity checks and Fabric Engine session commands."""
    if tool != "topology":
        return None
    if platform == "fabric_engine":
        return 28  # Four tables, each with its own seven-command session.
    return 27 if platform in PLATFORMS else None


def lease_scope(platform):
    """Use the VLAN selector without loading other families' lease declarations."""
    return _EXOS_SCOPE if platform in PLATFORMS else None


def optional_fields(kind, result):
    if kind == "vlan" and result["profile"] in VLAN_SUMMARY_PLATFORMS:
        return {"ports"}
    return set()


def ambiguous_port(platform, value, *, remote, protocol, ifname):
    """A bare number may be an ifIndex, even on EXOS unless the peer proves its meaning."""
    if value.isascii() and value.isdecimal() and platform not in PLATFORMS:
        return True
    return bool(_EXOS_PORT.fullmatch(value) and remote and protocol != "edp" and ":" not in value and not ifname)


def edp_steps(scope, *, ssh_step):
    if scope.platform not in PLATFORMS:
        return []
    query = "edp_ports" if "edp_ports" in scope.enabled_queries else "edp_neighbors"
    return [ssh_step("edp", scope.platform, query)]


def edp_remote_port(protocol, platform, remote_name, peer_ports):
    """The advertised remote port as the peer names it."""
    if (protocol == "edp" and platform in PLATFORMS
            and remote_name is not None and re.fullmatch(r"1:[1-9][0-9]*", remote_name)
            and remote_name not in peer_ports and all(name.isdecimal() for name in peer_ports)):
        # Standalone EXOS may advertise its implicit slot 1 over EDP.
        return remote_name.removeprefix("1:")
    return remote_name


def port_speed(value, platform):
    if platform in PLATFORMS and isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,6}", value):
        return int(value)  # The EXOS port summary reports actual speed in Mb/s.
    return None
