"""The Cisco part of the planned operations: the steps of a batch, the save, the clear and the action plans of IOS,
IOS XE and NX-OS.

engine_operations.py calls a step at a fixed point and only that module imports this one, on its first use."""

from __future__ import annotations

from netops_core import __version__, tested
from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.plan_state import PLAN_FORMAT

PLATFORMS: tuple[str, ...]
# A batch of these platforms changes each object in one step.
BATCH_ONE_STEP: tuple[str, ...]
# The fields of one step that the plan of the batch does not keep.
STEP_FIELDS: tuple[str, ...]


def __getattr__(name: str):
    if name == "eos_save":
        return current_host(Role.ADMIN).save
    if name == "PLATFORMS":
        global PLATFORMS
        import netops_core.plugins.cs.plan.cisco_routing as cisco_routing

        PLATFORMS = cisco_routing.PLATFORMS
        return PLATFORMS
    if name == "BATCH_ONE_STEP":
        global BATCH_ONE_STEP
        import netops_core.plugins.cs.plan.ios as ios

        BATCH_ONE_STEP = ios.PLATFORMS
        return BATCH_ONE_STEP
    if name == "STEP_FIELDS":
        global STEP_FIELDS
        import netops_core.plugins.cs.plan.cisco_edge_gateway as cisco_edge_gateway

        STEP_FIELDS = ("ios_batch_step", cisco_edge_gateway.NAT_VFR_FIELD)
        return STEP_FIELDS
    raise AttributeError(name)


def batch_text(platform, text, firmware):
    """The configuration text that the next step of a batch starts from."""
    from ..plan import ios

    if platform in ios.PLATFORMS:
        text = ios.batch_snapshot(text, firmware, platform=platform)
    return text


def check_batch_change(platform, change):
    from ..plan import cisco_routing

    if cisco_routing.registered(platform, change.table):
        raise cisco_routing.refuse("Cisco routing dependencies are applied and undone as separately approved changes")


def check_batch_scope(platform, change, protected):
    from ..plan import ios

    if platform in ios.PLATFORMS:
        ios.batch_scope(change, protected)


def mark_batch_step(platform, step):
    from ..plan import ios

    if platform in ios.PLATFORMS:
        step["ios_batch_step"] = True


def save_module(platform):
    """The module with the table, the command and the undo text of the save."""
    from ..plan import ios
    from . import ios_save

    return ios_save if platform in ios.PLATFORMS else current_host(Role.ADMIN).save


def save_digest(platform, snapshot_text, before):
    from ..plan import ios, nxos

    if platform in ios.PLATFORMS:
        snapshot_hash = before["running_sha256"]
    else:
        snapshot_hash = nxos.save_snapshot_digest(snapshot_text)
    return snapshot_hash


def saved(platform, before):
    """The predicted difference after the save."""
    from ..plan import ios
    from . import ios_save

    return ios_save.after(before) if platform in ios.PLATFORMS else current_host(Role.ADMIN).save.parse_diff("")


def build_cisco_action_plan(device, firmware, request, before, after, checks, commands, snapshot_hash, *, recovery=None):
    from . import cisco_restore

    support = {"status": tested.UNTESTED, "platform": current_host(Role.ADMIN).profiles.PLATFORM_NAMES[device.platform],
               "device_version": firmware, "model": None, "tested_versions": [], "message": None}
    if recovery:
        evidence = f"Console recovery to the verified pre-restore configuration: {recovery}"
    elif request.op == cisco_restore.OP:
        evidence = "Checkpoints require a separate approved operation for recovery."
    else:
        evidence = "The upgrade commands form a manual plan."
    plan = {
        "format": PLAN_FORMAT, "admin_version": __version__, "platform": device.platform, "firmware": firmware,
        "firmware_support": support, "table": request.table, "op": request.op, "key": request.key,
        "device": device.name, "request_id": request.request_id, "request_sha256": request.fingerprint(),
        "reason_characters": len(request.reason), "user_request_characters": len(request.user_request),
        "snapshot_sha256": snapshot_hash, "rest_sha256": snapshot_hash,
        "prechecks": checks, "commands": commands, "inverse": [recovery] if recovery else [],
        "predicted": {"before": before, "after": after},
        "ignored_attributes": [], "inverse_identity_changes": [], "safeguard_id": None,
        "rollback_evidence": evidence,
    }
    if request.endpoint_impact is not None:
        plan["endpoint_impact"] = request.endpoint_impact
    plan["plan_sha256"] = current_host(Role.ADMIN).engine.plan_digest(plan)
    return plan


def clear(device, snapshot_text, request, target, before, firmware):
    """The decision of a clear, or None for another platform: after, scope, commands, firmware, support, snapshot hash,
    checks and rollback."""
    from ..plan import (
        cisco_bgp_profiles, cisco_capture_profiles, cisco_management_auth, cisco_port_auth,
        cisco_routing, ios,
    )
    from . import nxos_clear

    if device.platform == "iosxe" and isinstance(target, cisco_capture_profiles.CaptureTarget):
        after = dict(before)
        commands = target.commands
        firmware = device.firmware
        snapshot_hash = ios.clear_snapshot_digest(snapshot_text)
        support = {"status": tested.UNTESTED, "platform": device.platform, "device_version": firmware,
                   "model": None, "tested_versions": [], "message": None}
        checks = ["Both accounts verified the capture point and local export name are unused"]
        scope = ["Capture only the selected ingress IPv4 transport flow on " + target.key]
        rollback = "Admin removes the temporary capture point and local PCAP. The device limits capture duration."
    elif device.platform in cisco_routing.PLATFORMS and request.table == cisco_bgp_profiles.REFRESH:
        after = dict(before)
        commands = [target.write]
        firmware = firmware or device.firmware
        snapshot_hash = cisco_bgp_profiles.config_digest(device.platform, snapshot_text)
        support = current_host(Role.ADMIN).engine.firmware_support(
            current_host(Role.ADMIN).engine.find_profile(device.platform, "bgp-neighbor", firmware), firmware,
            unmeasured_operation=True)
        checks = ["The check account identified the configured peer, session and route refresh capability"]
        scope = ["Send an inbound route refresh on the established IPv4 unicast session to " + target.key]
        rollback = "A BGP soft refresh has no Admin undo."
    elif device.platform == "nxos":
        after, scope = nxos_clear.prediction(request.table, target, before)
        commands = [target.write]
        snapshot_hash = nxos_clear.config_digest(snapshot_text)
        support = tested.support("nxos", firmware, nxos_clear.FIRMWARE, function="this clear operation")
        checks = ["target read with the check account"]
        rollback = "Cleared counters and cache entries cannot be restored by Admin."
    elif device.platform in ios.PLATFORMS:
        after, scope = _ios_clear_prediction(target, before)
        e09_clear = request.table in (cisco_port_auth.REAUTH, cisco_management_auth.CLEAR)
        if ((e09_clear and request.endpoint_impact != request.key)
                or (not e09_clear and device.platform == "iosxe" and ios.clear_active(target, before)
                    and request.endpoint_impact is None)):
            raise Rejected(["the clear requires endpoint_impact naming the request key"],
                           reason_codes=["endpoint_impact_required"])
        commands = [cisco_port_auth.clear_command(before) if target.table == cisco_port_auth.REAUTH else target.write]
        firmware = device.firmware
        snapshot_hash = ios.clear_snapshot_digest(snapshot_text)
        versions = (ios.WIRELESS_FIRMWARE if request.table == ios.WIRELESS_CLIENT
                    else ios.CLEAR_FIRMWARE[request.table])
        if versions:
            support = tested.support(device.platform, firmware, versions, function="this clear operation")
        else:
            support = {"status": tested.UNTESTED, "platform": device.platform, "device_version": firmware,
                       "model": None, "tested_versions": [], "message": None}
        checks = ["IOS clear scope verified with the check account"]
        rollback = ("The previous authentication or VTY session cannot be restored by Admin." if e09_clear else
                    "The client can reconnect. The previous wireless association cannot be restored by Admin."
                    if request.table == ios.WIRELESS_CLIENT
                    else "Cleared counters and cache entries cannot be restored by Admin.")
    else:
        return None
    return after, scope, commands, firmware, support, snapshot_hash, checks, rollback


def refresh_impact(device, request, plan):
    from ..plan import cisco_bgp_profiles, cisco_routing

    if device.platform in cisco_routing.PLATFORMS and request.table == cisco_bgp_profiles.REFRESH:
        plan["endpoint_impact"] = request.endpoint_impact


def clear_impact(device, request, target, plan):
    from ..plan import ios

    if device.platform in ios.PLATFORMS and request.endpoint_impact is not None:
        plan["endpoint_impact"] = target.key


def _ios_clear_prediction(target, before):
    from ..plan import cisco_management_auth, cisco_port_auth, ios

    if target.table in (cisco_port_auth.REAUTH, cisco_management_auth.CLEAR):
        if len(before["entries"]) != 1:
            raise Rejected(["the selected scope has no single identifiable session"], reason_codes=["clear_no_entry"])
        effect = "restart client authentication on" if target.table == cisco_port_auth.REAUTH else "disconnect VTY"
        return dict(before, entries=[]), [effect + " " + target.key]
    if target.table == ios.WIRELESS_CLIENT:
        if len(before["entries"]) != 1:
            raise Rejected(["the selected wireless client is absent"], reason_codes=["clear_no_entry"])
        return dict(before, entries=[]), [f"Disconnect only the wireless client {target.key}"]
    if target.table == "port-counters":
        return (dict(before, counters=dict.fromkeys(ios.CLEAR_COUNTER_NAMES, 0), last_clearing="00:00:00"),
                ["interface %s: show interfaces counters will be reset" % target.port])
    entries = before["entries"]
    if not entries or not any(row["dynamic"] for row in entries):
        raise Rejected(["the selected IOS scope has no dynamic entry to clear"], reason_codes=["clear_no_entry"])
    if target.table != "fdb" or target.port is None:
        if len(entries) != 1:
            raise Rejected(["the selected IOS address matches multiple entries"], reason_codes=["clear_ambiguous_entry"])
    return (dict(before, entries=[]),
            ["%s %s%s: %d dynamic entries in scope" % (target.table, target.key,
             " in VRF " + target.vrf if target.vrf else "", len(entries))])


def clear_tables():
    """The clear tables by platform."""
    from ..plan import cisco_bgp_profiles, cisco_capture_profiles, ios
    from . import nxos_clear

    return {"nxos": (*nxos_clear.TABLES, cisco_bgp_profiles.REFRESH),
            "ios": (*ios.CLEAR_TABLES, cisco_bgp_profiles.REFRESH),
            "iosxe": (*ios.CLEAR_TABLES, ios.WIRELESS_CLIENT, cisco_bgp_profiles.REFRESH, cisco_capture_profiles.EPC)}
