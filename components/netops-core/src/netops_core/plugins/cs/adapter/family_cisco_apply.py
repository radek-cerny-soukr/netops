"""Cisco in the apply, its dispatch and the preview; the shared order is in execute_apply and execute_preview."""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

# the part of the family in the refusal of an unknown clear
CLEAR_HELP = ("Cisco IOS/IOS XE port-counters, fdb, iparp and neighbor-discovery,"
              " NX-OS port-counters, mac-address-table, ip-arp and ipv6-neighbor,")


# apply ----------------------------------------------------------------------------------

def require_port_preview(runtime, device_name, request, expected_plan):
    from ..plan import cisco_port_settings

    if getattr(request, "table", None) in cisco_port_settings.TABLES and expected_plan is None:
        device = runtime.config.devices.get(device_name)
        if device is not None and device.platform in cisco_port_settings.PLATFORMS:
            raise Rejected(["a Cisco port or VLAN setting requires the approved preview's plan_sha256"],
                           reason_codes=["cisco_port_preview_required"])


def reject_user_update(platform, request):
    from ..plan import cisco_snmp_profile

    cisco_snmp_profile.reject_user_update(platform, request)


# _action --------------------------------------------------------------------------------

def exec_action(platform, request, action) -> bool:
    """True for a valid restore or upgrade request."""
    from ..plan import cisco_routing
    from . import cisco_maintenance, cisco_restore

    CISCO_EXEC_ACTIONS = current_host(Role.ADMIN).profiles.CISCO_EXEC_ACTIONS
    if request.op in CISCO_EXEC_ACTIONS or request.table in CISCO_EXEC_ACTIONS.values():
        if (action is not None or platform not in cisco_routing.PLATFORMS
                or CISCO_EXEC_ACTIONS.get(request.op) != request.table):
            raise Rejected(["the request does not match a Cisco maintenance action"],
                           reason_codes=["action_unsupported"])
        if request.op == cisco_restore.OP:
            cisco_restore.target(platform, request)
        else:
            cisco_maintenance.upgrade_request(platform, request)
        return True
    return False


def wireless_client(platform, request) -> bool:
    """True for a valid clear of a Catalyst 9800 client."""
    from ..plan import ios

    if request.table == ios.WIRELESS_CLIENT:
        if platform != "iosxe" or request.op != "clear":
            raise Rejected(["wireless-client accepts clear on Catalyst 9800 IOS XE"],
                           reason_codes=["action_unsupported"])
        target = ios.clear_target(request.table, request.key, request.changes)
        if request.endpoint_impact is None or ios.clear_mac_address(request.endpoint_impact) != target.key:
            raise Rejected(["endpoint_impact must explicitly name the client MAC"],
                           reason_codes=["endpoint_impact_required"])
        return True
    return False


def own_clear(device, request) -> bool:
    """True for a valid packet capture or BGP soft refresh."""
    from ..plan import cisco_bgp_profiles, cisco_capture_profiles, cisco_routing

    if request.table == cisco_capture_profiles.EPC:
        target = cisco_capture_profiles.capture_target(device.platform, request)
        if target.key not in device.isolated_diagnostic_ports:
            raise Rejected(["packet-capture requires a port designated as isolated in device inventory"],
                           reason_codes=["capture_scope"])
        return True
    if request.table == cisco_bgp_profiles.REFRESH and device.platform in cisco_routing.PLATFORMS:
        cisco_bgp_profiles.refresh_target(device.platform, request.key, request.changes)
        if request.endpoint_impact != request.key:
            raise cisco_routing.refuse("soft refresh requires endpoint_impact naming the peer",
                                       "endpoint_impact_required")
        return True
    return False


def clear_takes_impact(platform) -> bool:
    """A clear of the platform may name its endpoint_impact."""
    from ..plan import ios

    return platform in ios.PLATFORMS


def cycle_action(platform, request, action, owner) -> bool:
    """True for a valid IOS cycle."""
    from ..plan import ios

    if owner == action and platform in ios.PLATFORMS and action is not None:
        # the IOS cycles take the one change admin-state=disabled
        if request.op != "update" or request.changes != {"admin-state": "disabled"}:
            raise Rejected(["IOS cycles require update with admin-state=disabled"], reason_codes=["action_unsupported"])
        return True
    return False


# _apply ---------------------------------------------------------------------------------

def refuse_upgrade(request):
    from . import cisco_maintenance

    if request.op == cisco_maintenance.OP:
        raise Rejected(["Cisco upgrade supports preview only"], reason_codes=["cisco_upgrade_preview_only"])


def is_checkpoint(plan) -> bool:
    from . import cisco_restore

    return plan["op"] == cisco_restore.OP


def checkpoint_kind():
    from . import cisco_restore

    return cisco_restore.TABLE


def is_snmp_user(platform, plan) -> bool:
    from ..plan import cisco_port_settings, cisco_snmp_profile

    return plan["table"] == cisco_snmp_profile.USER and platform in cisco_port_settings.PLATFORMS


def journal_fields(platform, text, plan, *, irreversible) -> dict:
    """Whether the IOS configuration had an exec banner before the change."""
    from . import exec_ios

    if platform == "ios" and not irreversible:
        return {"exec_banner_before": exec_ios.has_exec_banner(text, plan["firmware"])}
    return {}


def saves_ios(adapter) -> bool:
    from . import exec_ios

    return adapter is exec_ios


def execute_user(runtime, adapter, access, record, plan, device):
    from ..plan import cisco_snmp_profile

    return cisco_snmp_profile.execute_user(runtime, adapter, access, record, plan, device)


# the answer of the preview --------------------------------------------------------------

def is_exec_action(op) -> bool:
    return op in current_host(Role.ADMIN).profiles.CISCO_EXEC_ACTIONS


def previews_only(op) -> bool:
    from . import cisco_maintenance

    return op == cisco_maintenance.OP


def shows_impact(plan) -> bool:
    from ..plan import ios

    return plan["table"] == ios.WIRELESS_CLIENT or is_exec_action(plan["op"])
