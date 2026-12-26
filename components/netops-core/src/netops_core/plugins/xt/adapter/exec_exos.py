from __future__ import annotations

import datetime
import ipaddress
import re

from netops_core.api import ANSWER_UNREADABLE, AccessError, DEVICE_STATE_CHANGED, PRECONDITION_FAILED, Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.port_protection import port_protected

from ..audit import management_exos as _management_exos
from ..plan import exos, exos_aaa as aaa, exos_access_profiles as access_profiles, exos_acl as acl
from ..plan import exos_g44, exos_g46, exos_secrets, exos_services, membership
from . import device_access_extreme, exos_save

TIMER_TOLERANCE_SECONDS = 10
# The enrollment self-test proves that the UPM timer returns a change by itself; the timer takes seconds, so the proof
# needs no longer countdown than the write and its readback (about 15 s on X440-G2).
ENROLLMENT_SECONDS = 60
# A failed or interrupted change is returned at once (revert_now) while this much of the own timer is left. The timer
# and its profile stay until a fresh snapshot proves the state before.
REVERT_NOW_SECONDS = 30
REVERT_NOW_KEEPS_SAFEGUARD = True
REVERT_NOW_OBJECT_ONLY = True
UNSAVED_MARKER = b"*"
SEPARATE_SAVE = frozenset((exos_g44.JUMBO, exos_g44.PEER, exos_g44.STP_BINDING))
RUNNING_ONLY = SEPARATE_SAVE.union(exos.SCOPED_TABLES)
# Maintenance runs only through its own commands (admin exos-restore, admin exos-maintenance) with a console proof for
# a restart; no profile plan, undo or safeguard may carry a boot choice, an image, a restart or a file removal.
MAINTENANCE_KINDS = ("exos-restore", "exos-maintenance")
MAINTENANCE_COMMAND = re.compile(r"^\s*(?:reboot|use\s+(?:configuration|config|image)|download\s+(?:image|url)"
                                 r"|install\s+image|rm|unconfigure\s+switch|run\s+failover)\b", re.IGNORECASE)


def prompt_spec(hostname: str, others=()):
    return current_host(Role.ADMIN).execute.exos_prompt_spec(
        anchor=("%s." % hostname).encode("ascii"), ends=(b"# ", b"> "), continuation=None,
        anchors=tuple((name + ".").encode("ascii") for name in others))


def plan_hostnames(plan, hostname):
    if plan["table"] != exos_services.NAME:
        return ()
    return tuple(sorted({side["sysname"] for side in plan["predicted"].values()} - {hostname}))


def safeguard_label(change_id: str) -> str:
    return exos.safeguard_names(change_id)["timer"]


def _identity_text(access, section, command) -> str:
    """The version or the model answer that the snapshot of this operation read, else a new read. For the release, the
    system name and the System Type only; the clock and the saved state are always read again."""
    known = device_access_extreme.identity_answers(access).get(section)
    return access.query(command) if known is None else known


def hostname(access, snapshot_text: str) -> str:
    access = current_host(Role.ADMIN).execute.as_api(access)
    return exos.switch_field(exos.SYSNAME, _identity_text(access, "model", exos.QUERY_SWITCH), "system name")


def link_model(access, snapshot_text: str):
    """System Type of show switch for a port link plan whose configuration has no vsm module (exos_g44.without_mlag);
    None otherwise, without a read."""
    access = current_host(Role.ADMIN).execute.as_api(access)
    if "# Module %s configuration." % exos_g44.MODULE[exos_g44.BINDING] in snapshot_text:
        return None
    return exos.system_type(_identity_text(access, "model", exos.QUERY_SWITCH))


def vr_model(access):
    """System Type of show switch for a virtual-router plan: the option of create virtual-router depends on the model
    (exos_vlan_vr.vr_type)."""
    access = current_host(Role.ADMIN).execute.as_api(access)
    return exos.system_type(_identity_text(access, "model", exos.QUERY_SWITCH))


def clock(access) -> datetime.datetime:
    access = current_host(Role.ADMIN).execute.as_api(access)
    text = exos.switch_field(exos.SWITCH_TIME, access.query(exos.QUERY_SWITCH), "clock")
    return datetime.datetime.strptime(text, exos.SWITCH_CLOCK_FORMAT)


def accounts_check(access, device, snapshot_text) -> str:
    snapshot = exos.Snapshot(snapshot_text, device.firmware)
    managed = tuple(getattr(device, "managed_accounts", ()) or ())
    present = exos.accounts(snapshot, managed)
    if present != sorted(device.accounts):
        raise Rejected(["the switch accounts differ from the expected list (%d present, %d expected)"
                        % (len(present), len(device.accounts))], reason_codes=[DEVICE_STATE_CHANGED])
    return exos.account_fingerprint(snapshot, managed)


# The refusal of a switch with unsaved changes (prompt marker and a changed line in the comparison with the selected
# startup configuration). The changes may be an earlier change of NetOps itself: a change of a RUNNING_ONLY table
# (services, port controls, VR, objects with a secret ...) stays in the running configuration until the explicit
# save, so the text names no owner and points to that save (4220 live test: after its own RADIUS create Admin refused
# the next operation as a change "of someone else").
UNSAVED = ("the switch has unsaved configuration changes (the running configuration differs from the selected "
           "startup configuration); they can come from an earlier NetOps change that Admin keeps in the running "
           "configuration until an explicit save (for example an object with a secret) or from someone else: review "
           "them in the preview of startup-config save and save them with that operation before the next change")


# The prompt marker with an empty comparison is accepted (running_is_saved): the comparison is read with | count and
# counts only with its matching Total lines (exos_save.comparison), so an empty one proves that the running
# configuration is the selected startup configuration and the confirmed change is saved as usual. X440-G2 with
# ExtremeXOS 33.7.1.6-patch1-11 answers the read without the filter with nothing above about 8 KB although the files
# differ; before the counted read, such an empty answer accepted the marker of a manual change of someone else, and
# the automatic save stored it with the change of Admin.


def prechecks(access, device, snapshot_text, spec, *, allow_unsaved=False) -> list:
    """The reasons that refuse a change before any write; unsaved changes are refused here with their own code."""
    access = current_host(Role.ADMIN).execute.as_api(access)
    reasons = []
    base, build = exos.image_versions(_identity_text(access, "version", exos.QUERY_VERSION))
    if device.firmware != base and (build is None or device.firmware != build):
        reasons.append("the switch runs %s, not the configured %s; update firmware in the Admin configuration"
                       % (build or f"an unknown build of {base}", device.firmware))
    if not allow_unsaved and UNSAVED_MARKER in access.login_prefix(spec) and not running_is_saved(access):
        raise Rejected([*reasons, UNSAVED],
                       reason_codes=["unsaved_configuration", *([PRECONDITION_FAILED] if reasons else [])])
    return reasons


def running_is_saved(access) -> bool:
    """The prompt marker alone does not prove a configuration change: Switch Engine 33.7.1.6-patch1-32 (4220) keeps
    it after disable/enable ports of a port bounce, with show configuration unchanged. The marker is not taken as
    unsaved changes (UNSAVED) only when the switch's own comparison of the running configuration with the
    selected startup configuration (the read of the Admin startup-config save, show configuration difference ...
    context 256 | count) shows no changed line and its Total lines confirms the complete answer. An unreadable,
    refused, unrecognised or uncounted comparison keeps the refusal (fail-closed)."""
    try:
        selected = exos_save._selected(access)
        diff, changes = exos_save._diff(access, selected)
    except Exception:  # noqa: BLE001 - any failure leaves the marker standing as unsaved changes
        return False
    return changes == () and not diff.strip()


def maintenance_commands(plan) -> list:
    """Commands of a plan that belong to the maintenance operations (never sent by a profile change)."""
    lines = [*plan.get("commands", ()), *plan.get("inverse", ())]
    return [line for line in lines if isinstance(line, str) and MAINTENANCE_COMMAND.match(line)]


def plan_prechecks(access, device, plan, snapshot_text="", *, undo=False) -> list:
    access = current_host(Role.ADMIN).execute.as_api(access)
    if maintenance_commands(plan):
        raise Rejected(["a boot choice, image, restart or file removal runs only through admin exos-restore or "
                        "admin exos-maintenance"], reason_codes=["exos_maintenance_command"])
    if plan["table"] == acl.BINDING:
        from . import exec_exos_acl

        exec_exos_acl.binding_prechecks(access, device, plan, snapshot_text)
        return []
    before, after = plan["predicted"]["before"] or {}, plan["predicted"]["after"] or {}
    if plan["table"] in exos.DHCP_TABLES:
        _dhcp_prechecks(access, device, plan, snapshot_text, undo=undo)
    if plan["table"] in exos_g44.TABLES:
        _link_prechecks(access, device, plan, snapshot_text, undo=undo)
    if plan["table"] in exos_g46.TABLES:
        _routing_prechecks(access, device, plan, snapshot_text)
    if plan["table"] in exos_services.TABLES:
        _service_vr_precheck(access, plan, before, after, snapshot_text)
    if plan["table"] in (aaa.RADIUS, aaa.TACACS) and after:
        _aaa_client_precheck(access, plan, after)
    if plan["table"] == aaa.ACCOUNT:
        _account_prechecks(access, device, plan, plan["predicted"]["before"], plan["predicted"]["after"])
    if aaa.management_login(plan["table"], plan["key"]):
        _protected_prechecks(access, device, plan)
    if plan.get("oneshot"):
        if plan["table"] == exos.POE_CYCLE_TABLE:
            _poe_prechecks(access, device, plan, snapshot_text)
        _port_prechecks(access, device, plan, snapshot_text)
    elif plan["table"] in ("ports", exos.BOUNCE_TABLE) and before.get("admin-state") != after.get("admin-state"):
        _port_prechecks(access, device, plan, snapshot_text)
    elif plan["table"] == "inline-power":
        _poe_prechecks(access, device, plan, snapshot_text)
    elif plan["table"] == "vlan" and exos.plan_kind(before or None, after or None) == "ports":
        _vlan_port_prechecks(plan, before, after)
        _membership_prechecks(access, device, plan, snapshot_text, _vlan_membership_changes(
            plan, before, after, snapshot_text), undo=undo)
    elif plan["table"] == "vlan-membership":
        _membership_prechecks(access, device, plan, snapshot_text,
                              {plan["key"]: (_membership_pairs(before), _membership_pairs(after))}, undo=undo)
    if exos.plan_kind(before or None, after or None) != "rename" and exos.l3_changed(
            plan["table"], plan["predicted"]["before"], plan["predicted"]["after"]):
        _l3_prechecks(access, plan, snapshot_text)
    if plan["table"] in SEPARATE_SAVE:
        plan["prechecks"].append("This change affects running configuration only. Saving requires a separate approved plan.")
    return []


def _login_names(access):
    names = set()
    for credential in (getattr(access, "credential", None), getattr(access, "check_credential", None)):
        login = getattr(credential, "login", None)
        if login:
            names.add(login)
    return names


def _account_prechecks(access, device, plan, before, after):
    """An account Admin changes is one the device configuration names in managed_accounts, never an account the
    enrollment binds (device accounts) and never a login of Admin; a rotation and a delete first prove the vault
    entry of the current password by a fresh login of the account (nothing is written when it fails)."""
    key = plan["key"]
    folded = key.casefold()
    # account names are compared without case: a name that differs only in case is the same account
    if folded not in {str(name).casefold() for name in getattr(device, "managed_accounts", ()) or ()}:
        raise Rejected(["account %s is not in managed_accounts of the device configuration" % key],
                       reason_codes=[aaa.PROTECTED])
    if folded in {str(name).casefold() for name in tuple(device.accounts) + tuple(_login_names(access))}:
        raise Rejected(["account %s is an account of the enrollment or a login of Admin" % key],
                       reason_codes=[aaa.PROTECTED])
    if before is None:
        return
    bundle = getattr(access, "exos_secret_bundle", None)
    attribute = "previous-password" if after is not None else "password"
    password = bundle.value(attribute) if bundle is not None else None
    if bundle is None or not aaa.fresh_login(access, key, password):
        raise Rejected(["a fresh login of account %s with the vault entry of its current password failed" % key],
                       reason_codes=[aaa.LOGIN])
    plan["prechecks"].append("a fresh login of account %s proved the vault entry of its current password" % key)


# the State of the protected accounts in show accounts before a management login change, read by plan_prechecks and
# kept on the access of the same operation (as exos_secret_bundle; the plan document has a fixed set of fields);
# fresh_logins takes it (once) and requires listed and enabled only of the accounts enabled here; without it the
# confirmation is refused
PROTECTED_BEFORE = "exos_protected_accounts_before"


def _protected_prechecks(access, device, plan):
    states = aaa.protected_accounts_before(access, aaa.protected_accounts(device))
    setattr(access, PROTECTED_BEFORE, states)
    plan["prechecks"].append("protected accounts before the change: %s" % ", ".join(
        "%s %s" % (name, {"absent": "not on the switch"}.get(state, state)) for name, state in states.items()))


def fresh_logins(access, device, plan) -> str:
    """New SSH sessions of the write and check accounts (and of a created or rotated account) after an AAA change;
    after a change of the management login path (TACACS+, RADIUS mgmt-access) also the protected accounts (the
    device accounts of the enrollment and the default accounts admin and user) that were listed and enabled before
    the change (plan_prechecks of the same operation, kept on its access): still listed and enabled in show accounts of the write account
    (Admin has no credential of most of them); one disabled or not listed already before the change is reported
    only. An exception, a
    missing switch answer or a missing or incomplete baseline of the precheck refuses the confirmation."""
    reader = current_host(Role.ADMIN).execute.as_api(access)
    checked = []
    for name, read in (("write", reader.query), ("check", reader.check_query)):
        if "SysName:" not in read(exos.QUERY_SWITCH):
            raise Rejected(["the %s account could not log in again" % name], reason_codes=[aaa.LOGIN])
        checked.append(name)
    if plan["table"] == aaa.ACCOUNT and plan["predicted"]["after"] is not None:
        bundle = getattr(access, "exos_secret_bundle", None)
        password = bundle.value("password") if bundle is not None else None
        if bundle is None or not aaa.fresh_login(reader, plan["key"], password):
            raise Rejected(["the account %s could not log in with its new password" % plan["key"]],
                           reason_codes=[aaa.LOGIN])
        checked.append(plan["key"])
    if aaa.management_login(plan["table"], plan["key"]):
        # the baseline of this operation's precheck is used once: a later confirmation needs its own precheck
        before = getattr(access, PROTECTED_BEFORE, None)
        if before is not None:
            delattr(access, PROTECTED_BEFORE)
        usable, absent, disabled = aaa.protected_accounts_usable(
            reader, aaa.protected_accounts(device), before)
        checked += ["%s (listed, enabled)" % name for name in usable]
        checked += ["%s (disabled before the change)" % name for name in disabled]
        checked += ["%s (not listed before the change)" % name for name in absent]
    return ", ".join(checked)


def _dump_unreadable(exc) -> bool:
    return device_access_extreme.DUMP_UNREADABLE in getattr(exc, "reason_codes", ())


def saved_snapshot(access) -> str:
    """The snapshot after the save. The change is already proven and saved, so an incomplete dump is read once more."""
    try:
        return access.snapshot()
    except Exception as exc:
        if not _dump_unreadable(exc):
            raise
        incomplete = exc
    try:
        return access.snapshot()
    except Exception as exc:
        # without a whole dump the first refusal stays the result, also when the second read failed otherwise
        raise (exc if _dump_unreadable(exc) else incomplete) from None


def saved_check_result(exc) -> str:
    """The result of a saved change whose last snapshot failed: a dump that arrived incomplete twice never confirms."""
    return "unknown" if _dump_unreadable(exc) else "confirmed"


def observe_clear(access, table, target):
    access = current_host(Role.ADMIN).execute.as_api(access)
    if target.vr is not None and target.vr.casefold() in {vr.casefold() for vr in exos.SYSTEM_VRS}:
        _refuse_clear("%s is a system VR" % target.vr)
    try:
        text = access.check_query(target.read)
    except AccessError:
        raise Rejected(["the check account could not read the Switch Engine clear target"],
                       reason_codes=["clear_readback_unreadable"]) from None
    return exos.clear_observation(table, target, text)


# Counters that were 0 or small before the clear may count control traffic (ND, LLDP, ...) sent
# between the clear and the readback; a counter passes when it fell or stays within this tolerance.
CLEAR_COUNTER_TOLERANCE_PACKETS = 64
CLEAR_COUNTER_TOLERANCE_BYTES = CLEAR_COUNTER_TOLERANCE_PACKETS * 1522


def _refuse_clear(why):
    raise Rejected(["the selected clear scope includes a protected object: " + why],
                   reason_codes=["clear_protected_target"])


def _entry_ports(row) -> set:
    return {port.strip() for port in row["port"].split(",") if port.strip()}


def clear_prechecks(access, device, table, target, before, snapshot_text="") -> list:
    """the protections of the admin-state path apply to the clear scope and to every learned entry it
    removes: protected and policy ports, ports carrying a management VLAN (running configuration or the port_vlans
    allowlist of the audit policy), ports with an LLDP neighbor (uplinks), management and protected VLANs, the
    built-in Mgmt VLAN and the system VRs (VR-Mgmt, VR-Control). An unreadable answer refuses the clear."""
    access = current_host(Role.ADMIN).execute.as_api(access)
    policy = device.audit_policy or {}
    management = ({name.casefold() for name in policy.get("management_vlans", ())}
                  | {exos.MANAGEMENT_VLAN.casefold()})
    vlans = management | {name.casefold() for name in device.protected.get("vlan", ())}
    ports = set(device.protected.get("ports", ())) | set(policy.get("protected_ports", ()))
    for port, modes in (policy.get("port_vlans") or {}).items():
        if {name.casefold() for names in modes.values() for name in names} & management:
            ports.add(port)
    if target.key.casefold() in {value.casefold() for value in device.protected.get(table, ())}:
        _refuse_clear("%s is protected" % target.key)
    if target.scope == "vlan" and target.value.casefold() in vlans:
        _refuse_clear("VLAN %s is a management or protected VLAN" % target.value)
    learned = [row for row in before.get("entries", ()) if row["dynamic"]]
    for row in learned:
        if row["vlan"].casefold() in vlans:
            _refuse_clear("a learned entry is in the management or protected VLAN %s" % row["vlan"])
    touched = ({target.value} if target.scope == "port" else set()).union(*map(_entry_ports, learned))
    if not touched:
        return []
    named = sorted(touched & ports, key=exos.port_order)
    if named:
        _refuse_clear("port %s is protected or carries a management VLAN of the audit policy" % ",".join(named))
    snapshot = exos.Snapshot(snapshot_text, device.firmware)
    if not exos.vlan_module_closed(snapshot):
        raise Rejected(["the configuration ends inside its vlan module; VLAN membership of the cleared ports cannot"
                        " be read completely"], reason_codes=["port_usage_unreadable"])
    snapshot.inventory = frozenset(exos.switch_ports(access.query(exos.QUERY_PORTS)))
    members = sorted((port for port in touched if exos.management_vlan_member(snapshot, port, management)),
                     key=exos.port_order)
    if members:
        _refuse_clear("port %s is a member of a management VLAN" % ",".join(members))
    uplinks = sorted(touched & exos.lldp_ports(access.query(exos.QUERY_LLDP)), key=exos.port_order)
    if uplinks:
        _refuse_clear("port %s has an LLDP neighbor (uplink or managed device)" % ",".join(uplinks))
    return ["port %s: not protected, no management VLAN, no LLDP neighbor"
            % ",".join(sorted(touched, key=exos.port_order))]


def _counter_cleared(name, before, after) -> bool:
    limit = CLEAR_COUNTER_TOLERANCE_BYTES if name.endswith("bytes") else CLEAR_COUNTER_TOLERANCE_PACKETS
    return after < before or after <= limit


def _static_entry(entry) -> bool:
    return not entry["dynamic"] and bool(re.fullmatch(exos.CLEAR_MAC, entry["mac"]))


def _entry_order(entry):
    return tuple(sorted(entry.items()))


def clear_readback(plan, observed):
    """Check that the selected learned entries are gone
    or learned again by live traffic (marked `relearned`), every static entry stays, and the readback stays in the
    scope of the target. Counters fall or stay within a small tolerance for control traffic.
    Returns (matches, readback)."""
    before = plan["predicted"]["before"]
    if plan["table"] == "port-counters":
        return (observed["port"] == before["port"] and observed["link"] == before["link"] and
                all(_counter_cleared(name, value, observed["counters"][name])
                    for name, value in before["counters"].items())), observed
    scope = all(observed[name] == before[name] for name in ("scope", "target", "vr"))
    kept = sorted(filter(_static_entry, before["entries"]), key=_entry_order)
    seen = sorted(filter(_static_entry, observed["entries"]), key=_entry_order)
    entries = []
    for entry in observed["entries"]:
        if entry["dynamic"]:
            entry = dict(entry, relearned=True)
        elif not _static_entry(entry):
            entry = dict(entry, relearned=False, status="incomplete")
        entries.append(entry)
    return scope and seen == kept, dict(observed, entries=entries)


def _routing_vrs(access, snapshot) -> list[str]:
    # VR-Control holds no user interface route and does not support show iproute.
    return sorted(exos.verified_virtual_routers(access.check_query_status, snapshot) - {"VR-Control"})


# A row of the VLAN list (show vlan): name, VID, the primary address and its prefix length (or a dashed column),
# flags, protocol, ports and the VR as the last column (measured on X440-G2 and X435, exos_switch_rest/exos_port_poe,
# and on 4220 with the address of Mgmt in VR-Mgmt, exos_live_1018). The prefix length may follow the address
# without a space when the address fills its column ("192.0.2.129/24").
VLAN_LIST_ROW = re.compile(r"^(?P<name>\S+)[ \t]+\d{1,4}[ \t]+(?:(?P<address>\d{1,3}(?:\.\d{1,3}){3})[ \t]*/\d{1,2}[ \t]+)?"
                           r"\S.*?[ \t](?P<vr>[A-Za-z][A-Za-z0-9_-]{0,31})[ \t]*$", re.MULTILINE)
VLAN_LIST_TOTAL = re.compile(r"^Total number of VLAN\(s\)\s*:\s*(\d+)\s*$", re.MULTILINE)
# The IPv4 addresses of one VLAN (show vlan <name>): "Primary IP:" with one address, "Secondary IPs:" with the first
# secondary address and every further one alone on the following lines (form of the ExtremeXOS/Switch Engine
# command reference of show vlan; no lab switch had a secondary address to measure), and "Virtual router:".
VLAN_DETAIL_VR = re.compile(r"^[^\S\n]*Virtual router:[^\S\n]*(\S+)[^\S\n]*$", re.MULTILINE)
VLAN_DETAIL_PRIMARY = re.compile(r"^[^\S\n]*Primary IP:[^\S\n]*(\d{1,3}(?:\.\d{1,3}){3})/\d{1,2}[^\S\n]*$", re.MULTILINE)
VLAN_DETAIL_SECONDARY = re.compile(r"^[^\S\n]*Secondary IPs?:(.*)$")
VLAN_DETAIL_ADDRESS = re.compile(r"^[^\S\n]*(\d{1,3}(?:\.\d{1,3}){3})/\d{1,2}[^\S\n]*$")


def vlan_list(text: str):
    """[(VLAN, VR casefolded, primary IPv4 address or None)] of the VLAN list (show vlan); None when the list is
    incomplete (no total or another number of rows)."""
    rows = list(VLAN_LIST_ROW.finditer(text))
    total = VLAN_LIST_TOTAL.findall(text)
    if len(total) != 1 or int(total[0]) != len(rows):
        return None
    return [(row["name"], row["vr"].casefold(), row["address"]) for row in rows]


def switch_addresses(text: str):
    """{VR: {primary IPv4 addresses}} of the VLAN list (show vlan); None when the list is incomplete."""
    rows = vlan_list(text)
    if rows is None:
        return None
    found = {}
    for _name, vr, address in rows:
        addresses = found.setdefault(vr, set())
        if address:
            addresses.add(address)
    return found


def vlan_addresses(text: str, vr: str, primary: str):
    """The primary and secondary IPv4 addresses of one VLAN (show vlan <name>); None unless the answer names the VR
    and the primary address of the VLAN list (an answer of another VLAN or a cut answer proves nothing)."""
    named = VLAN_DETAIL_VR.findall(text)
    primaries = VLAN_DETAIL_PRIMARY.findall(text)
    if [name.casefold() for name in named] != [vr.casefold()] or primaries != [primary]:
        return None
    found, secondary = {primary}, False
    for line in text.splitlines():
        heading = VLAN_DETAIL_SECONDARY.match(line)
        if heading:
            line, secondary = heading[1], True
        elif not secondary:
            continue
        address = VLAN_DETAIL_ADDRESS.match(line)
        if address is None:
            # the list of secondary addresses ends at the first line that is not one address
            secondary = False
            continue
        found.add(address[1])
    return found


def _aaa_client_precheck(access, plan, after) -> None:
    """A RADIUS or TACACS+ server needs a client-ip that is a local IPv4 address of the switch in the VR of the
    server; the switch refuses another one only at the write ("IP address ... is not configured in virtual router
    ...", 4220 live test), after the safeguard is installed. The check account reads the VLAN list (show vlan: the
    primary address and the VR of every VLAN, Mgmt with its address in VR-Mgmt); an address that is no primary one is
    looked up among the secondary addresses of each VLAN of the VR with a primary address (show vlan <name>; a
    secondary address needs a primary one). An unreadable VLAN answer is noted and the search goes on: any readable
    VLAN that lists the address passes. Without such a VLAN the preview is refused - exos_aaa_readback_unreadable
    (incomplete verification) when the VLAN list or the answer of a VLAN could not be read, exos_aaa_scope only when
    every VLAN of the VR was read and none has the address (fail-closed both ways)."""
    vr, client = after["vr"], after["client-ip"]
    try:
        listed = vlan_list(access.check_query("show vlan"))
    except (AccessError, Rejected, TimeoutError):
        listed = None
    if listed is None:
        raise Rejected(["the VLAN list (show vlan) cannot be read completely, so client-ip %s cannot be verified as an "
                        "address of the switch in %s" % (client, vr)], reason_codes=[aaa.UNREADABLE])
    vlans = [(name, address) for name, row_vr, address in listed if row_vr == vr.casefold() and address]
    addresses = {address for _name, address in vlans}
    if client in addresses:
        plan["prechecks"].append("client-ip %s is a primary address of the switch in %s (show vlan)" % (client, vr))
        return
    unread = []
    for name, primary in vlans:
        try:
            found = vlan_addresses(access.check_query("show vlan %s" % name), vr, primary)
        except (AccessError, Rejected, TimeoutError):
            found = None
        if found is None:
            # one unreadable VLAN (a timeout, a cut answer) must not hide the address of another VLAN of the VR
            unread.append(name)
            continue
        addresses |= found
        if client in found:
            plan["prechecks"].append("client-ip %s is a secondary address of VLAN %s in %s (show vlan %s)"
                                     % (client, name, vr, name))
            return
    if unread:
        raise Rejected(["the addresses of VLAN %s cannot be read completely and no readable VLAN of %s lists "
                        "client-ip %s, so it cannot be verified as an address of the switch (incomplete verification, "
                        "%d of %d VLANs read)" % (", ".join("%s (show vlan %s)" % (name, name) for name in unread), vr,
                                                  client, len(vlans) - len(unread), len(vlans))],
                       reason_codes=[aaa.UNREADABLE])
    raise Rejected(["client-ip %s is not an address of the switch in %s (show vlan lists %s there); the switch "
                    "would refuse the server line" % (client, vr, ", ".join(sorted(addresses)) or "no address")],
                   reason_codes=[aaa.SCOPE])


def _service_vr_precheck(access, plan, before, after, snapshot_text) -> None:
    table = plan["table"]
    if table in (exos_services.NTP_SERVER, exos_services.DNS, exos_services.SYSLOG):
        names = {plan["key"].split("/", 1)[0]}
    elif table == exos_services.NTP:
        names = {plan["key"]}
    elif table == exos_services.SNTP:
        names = {state["vr"] for state in (before, after)}
    else:
        return
    exos_services.check_service_vrs(access, table, names,
                                    snapshot=exos.load(snapshot_text, plan["firmware"]))


def _l3_prechecks(access, plan, snapshot_text) -> None:
    """A static route or a VLAN subnet never carries or takes the path of a session client. The VR of a
    session comes from the route tables of the check account (including dynamic routes). These tables
    are read only when the plan holds a client address."""
    try:
        clients = exos.session_addresses(access.query(exos.QUERY_SESSIONS))
    except (AccessError, Rejected) as exc:
        raise Rejected(["the session list cannot be read, so the session clients are unknown: %s" % exc],
                       reason_codes=["port_management_interface"]) from None
    try:
        vr_names = _routing_vrs(access, exos.load(snapshot_text, plan["firmware"]))
    except (AccessError, TimeoutError, Rejected) as exc:
        raise Rejected(["the virtual-router inventory cannot be verified, so the VR of the session is unknown: %s"
                        % exc], reason_codes=["port_management_interface"]) from None
    tables = {}

    def route_rows(vr, version):
        if (vr, version) not in tables:
            try:
                text = access.check_query("show iproute%s vr %s" % (" ipv6" if version == 6 else "", vr))
                tables[vr, version] = exos.route_rows(text, version)
            except (AccessError, TimeoutError, Rejected) as exc:
                raise Rejected(["the route table of %s cannot be read, so the VR of the session is unknown: %s"
                                % (vr, exc)], reason_codes=["port_management_interface"]) from None
        return tables[vr, version]

    reasons = exos.management_refusals(vr_names, plan["table"], plan["key"], plan["predicted"]["before"],
                                       plan["predicted"]["after"], clients, route_rows)
    if reasons:
        raise Rejected(reasons, reason_codes=["port_management_interface"])
    plan["prechecks"].append("%s does not carry or take the path of the session clients (%s)"
                             % (plan["key"], ", ".join(sorted({str(client) for client in clients}))))


def _vlan_port_prechecks(plan, before, after) -> None:
    """Every port named by a VLAN port plan is reported by the switch."""
    named = set()
    for state in (before, after):
        for attribute in exos.PORT_ATTRIBUTES:
            named.update((state.get(attribute) or "").split())
    missing = sorted(named.difference(plan["ports"]), key=exos.port_order)
    if missing:
        raise Rejected(["port %s is not reported by the switch" % ",".join(missing)],
                       reason_codes=["port_usage_unreadable"])
    plan["prechecks"].append("ports %s are reported by the switch" % ",".join(sorted(named, key=exos.port_order)))


def _membership_pairs(state) -> set:
    """The (VLAN, mode) pairs of a vlan-membership state (untagged VLAN and the space-separated tagged VLANs)."""
    pairs = {(name, "tagged") for name in (state or {}).get("tagged", "").split()}
    if (state or {}).get("untagged"):
        pairs.add((state["untagged"], "untagged"))
    return pairs


def _vlan_membership_changes(plan, before, after, snapshot_text) -> dict:
    """The (VLAN, mode) pairs before and after of every port a VLAN port plan changes: an untagged port that joins
    the VLAN leaves its earlier native VLAN (auto-move), an untagged port that leaves it returns to Default
    (exos.render_vlan)."""
    snapshot = exos.Snapshot(snapshot_text, plan["firmware"])
    if "ports" in plan:
        snapshot.inventory = frozenset(plan["ports"])
    _vlans, members, _descriptions = membership.model(snapshot)
    vlan = plan["key"]
    folded = vlan.casefold()
    changes = {}
    for port in exos.changed_vlan_ports(before, after):
        modes = members.get(port, {})
        current = {(name, mode) for mode in ("tagged", "untagged") for name in modes.get(mode, ())}
        joined = {mode for mode, attribute in (("tagged", "tagged-ports"), ("untagged", "untagged-ports"))
                  if port in (after or {}).get(attribute, "").split()}
        native = port in (before or {}).get("untagged-ports", "").split()
        result = {(name, mode) for name, mode in current if name.casefold() != folded}
        if "untagged" in joined:
            result = {(name, mode) for name, mode in result if mode != "untagged"}
        elif native and not any(mode == "untagged" for _name, mode in result):
            result.add((membership.DEFAULT_VLAN, "untagged"))
        result |= {(vlan, mode) for mode in joined}
        changes[port] = (current, result)
    return changes


# The enabled LLDP capabilities of an endpoint that may also act as a bridge (an access point bridges its wireless
# clients, a phone its PC port); a neighbor with Bridge enabled and none of these is a switch.
ENDPOINT_BRIDGES = frozenset(("wlan ap", "telephone"))


def _bridge_neighbor(query, key) -> str:
    """'none' (no LLDP neighbor or only neighbors without an enabled Bridge capability), 'bridge' or 'unreadable'
    (the summary or the port detail is not recognised, or a neighbor sends no readable Enabled Capabilities, as an
    ExtremeXOS neighbor without the capabilities TLV)."""
    try:
        count = exos.lldp_neighbor_counts(query(exos.QUERY_LLDP)).get(key, 0)
        if not count:
            return "none"
        found = exos.lldp_enabled_capabilities(query(lldp_detail_command(key)), key, count)
    except (AccessError, Rejected, OSError, EOFError, TimeoutError):
        return "unreadable"
    if found is None:
        return "unreadable"
    return "bridge" if any("bridge" in names and not names & ENDPOINT_BRIDGES for names in found) else "none"


def _membership_prechecks(access, device, plan, snapshot_text, changes, *, undo=False) -> None:
    """The port checks of a VLAN membership change (vlan-membership and the ports of a VLAN plan), as for the ports
    table. changes maps each changed port to its (VLAN, mode) pairs before and after; a pair that disappears is a
    removal (also a native VLAN that is replaced). Static: a protected port, a link aggregation member that is not
    the master, a master with a protected member (port_protected / port_lag_member), the removal of Mgmt or of a
    management VLAN of the audit policy (port_management_vlan, also with endpoint_impact). A removal on a trunk
    (tagged VLANs), on a link aggregation master or on a port with a Bridge LLDP neighbor (or an unreadable one)
    needs endpoint_impact naming the plan key (endpoint_impact_required; the undo of an approved change returns the
    state before it and needs none) and the SSH management path must not leave over the port in a removed VLAN
    (port_management_interface, also with endpoint_impact). A pure addition and the removal on an access port
    without a Bridge neighbor need no consent; the access port is read only for its LLDP neighbor."""
    policy = getattr(device, "audit_policy", None) or {}
    guarded = list((getattr(device, "protected", None) or {}).get("ports", ())) + list(policy.get("protected_ports", ()))
    management = {name.casefold() for name in policy.get("management_vlans", ())} | {exos.MANAGEMENT_VLAN.casefold()}
    snapshot = exos.Snapshot(snapshot_text, plan["firmware"])
    if "ports" in plan:
        snapshot.inventory = frozenset(plan["ports"])
    if not exos.vlan_module_closed(snapshot):
        raise Rejected(["the configuration ends inside its vlan module; VLAN and link aggregation membership of the "
                        "changed ports cannot be read completely"], reason_codes=["port_usage_unreadable"])
    masters = membership.lag_masters(snapshot)
    lag = membership.lag_ports(snapshot)
    impact = plan.get("endpoint_impact") == plan["key"]
    removals = {}
    for port in sorted(changes, key=exos.port_order):
        before, after = changes[port]
        group = masters.get(port, set())
        if port_protected("exos", port, guarded):
            raise Rejected(["port %s is protected" % port], reason_codes=["port_protected"])
        if port in lag and port not in masters:
            raise Rejected(["port %s: %s" % (port, membership.LAG_MEMBER_REFUSAL)], reason_codes=["port_lag_member"])
        if any(port_protected("exos", member, guarded) for member in group):
            raise Rejected(["a port in the link aggregation of master port %s is protected" % port],
                           reason_codes=["port_protected"])
        removed = before - after
        names = {name for name, _mode in removed}
        if {name.casefold() for name in names} & management:
            raise Rejected(["the change removes management VLAN %s from port %s"
                            % (", ".join(sorted(name for name in names if name.casefold() in management)), port)],
                           reason_codes=["port_management_vlan"])
        if removed:
            removals[port] = names
    if not removals:
        plan["prechecks"].append("VLAN membership: only additions; no port check beyond the static ones")
        return
    _vlans, members, _descriptions = membership.model(snapshot)
    for port, names in removals.items():
        scope = masters.get(port) or {port}
        trunk = bool(members.get(port, {}).get("tagged")) or port in masters
        neighbor = "none" if trunk else _bridge_neighbor(access.query, port)
        kind = ("link aggregation master" if port in masters else "trunk" if trunk
                else "port with a Bridge LLDP neighbor" if neighbor == "bridge"
                else "port with an LLDP neighbor without readable capabilities" if neighbor == "unreadable"
                else None)
        if kind is None:
            plan["prechecks"].append("port %s is an access port without a Bridge LLDP neighbor" % port)
            continue
        if not impact and not undo:
            raise Rejected(["the change removes VLAN %s from %s %s; it requires endpoint_impact naming %s"
                            % (", ".join(sorted(names)), kind, port, plan["key"])],
                           reason_codes=["endpoint_impact_required"])
        _management_path(access, snapshot, scope, {name.casefold() for name in names})
        plan["prechecks"].append("VLAN %s leaves %s %s; the SSH management path does not leave over it"
                                 % (", ".join(sorted(names)), kind, port))


def changeset_vlan_ports(access, plan, snapshot_text):
    access = current_host(Role.ADMIN).execute.as_api(access)
    ports = plan["predicted"]["after"].get("tagged-ports", "").split()
    if not ports:
        return
    snapshot = exos.Snapshot(snapshot_text, plan["firmware"])
    snapshot.inventory = frozenset(plan["ports"])
    _, members, _ = membership.model(snapshot)
    for port in ports:
        # The isolated trunk check applies to ports already carrying tagged VLANs.
        if not members.get(port, {}).get("tagged"):
            continue
        try:
            shown = exos.port_configuration(access.query(f"show ports {port} configuration no-refresh"), port,
                                            summary_query=access.query)
        except (AccessError, OSError, EOFError):
            shown = None
        if shown is None or shown["link_state"] not in ("ready", "active", "loopback"):
            raise Rejected(["the affected port and link state could not be read"], reason_codes=["port_usage_unreadable"])
        if shown["link_state"] in ("active", "loopback"):
            raise Rejected(["port %s has an active link" % port], reason_codes=["port_uplink"])


def _sides(plan) -> set:
    return set(plan["predicted"]["before"] or {}) | set(plan["predicted"]["after"] or {})


class _PathOnPort(ValueError):
    """The next hop of an SSH client is learned on an affected port."""


def _management_path(access, snapshot, scope, vlan_names, *, whole_vlan=False, routing_origins=(),
                     check_sessions=False, guard=None, fdb=None) -> None:
    """Find each SSH client's return path before allowing a potentially disruptive port change.

    guard: the plan of a one-shot action. In admin_gate enforce the result goes to the port check (port_guard): a path
    over the port refuses with port_management_path, a failed step with port_management_path_unreadable, and a path
    elsewhere (also over the out-of-band VR-Mgmt) is reported as such; fdb (the complete forwarding database that the
    prechecks already read) then also confirms the port of the next hop. warn keeps port_management_interface."""
    port_guard = current_host(Role.ADMIN).port_guard
    endpoint_neighbors = current_host(Role.ADMIN).endpoint_neighbors
    access = current_host(Role.ADMIN).execute.as_api(access)
    enforced = guard is not None and port_guard.enforced(guard)
    route_tables = {}
    known_vlans = {vlan.casefold() for vlan in snapshot.vlans} | {"default", exos.MANAGEMENT_VLAN.casefold()}
    try:
        clients = exos.session_addresses(access.query(exos.QUERY_SESSIONS))
        if check_sessions:
            clients.extend(exos.session_addresses(access.check_query(exos.QUERY_SESSIONS)))
        vr_names = _routing_vrs(access, snapshot)
        for client in clients:
            reachable = False
            family = " ipv6" if client.version == 6 else ""
            for vr in vr_names:
                table = (vr, client.version)
                if table not in route_tables:
                    route_tables[table] = exos.route_rows(access.check_query(f"show iproute{family} vr {vr}"),
                                                         client.version)
                matches = [row for row in route_tables[table] if row.active_unicast and client in row.network]
                if not matches:
                    continue
                reachable = True
                length = max(row.network.prefixlen for row in matches)
                for row in matches:
                    if row.network.prefixlen != length:
                        continue
                    if row.origin in routing_origins:
                        raise ValueError("the SSH return path is learned by the affected protocol")
                    vlan = row.vlan.casefold()
                    if vlan not in known_vlans:
                        raise ValueError("unknown egress VLAN")
                    if vlan not in vlan_names:
                        continue
                    if whole_vlan:
                        raise ValueError("the affected VLAN carries the SSH return path")
                    gateway = client if row.origin == "d" else ipaddress.ip_address(row.gateway.split("%")[0])
                    table_name = "iparp" if client.version == 4 else "neighbor-discovery"
                    target = exos.clear_target(table_name, str(gateway), {"vr": vr})
                    entries = exos.clear_observation(table_name, target, access.check_query(target.read))["entries"]
                    found = [entry for entry in entries if entry["vlan"].casefold() == row.vlan.casefold()
                             and re.fullmatch(exos.CLEAR_MAC, entry["mac"])]
                    ports = {entry["port"] for entry in found}
                    if not ports or not all(membership.PORT_NUMBER.fullmatch(port) for port in ports):
                        raise ValueError("management next hop uses an affected port or is unresolved" if not enforced
                                         else "the next hop %s of SSH client %s in VLAN %s has no ARP entry with a "
                                         "port" % (gateway, client, row.vlan))
                    if enforced and fdb is not None:
                        # The Port column of show iparp comes from the forwarding database; the complete FDB that the
                        # prechecks read also names the port of the next hop (no further command).
                        macs = {endpoint_neighbors.mac_address(entry["mac"]) for entry in found}
                        ports = ports.union(*(learned for (mac, vlan), learned in fdb.items()
                                              if mac in macs and vlan == row.vlan.casefold()))
                    used = scope.intersection(ports)
                    if used and enforced:
                        raise _PathOnPort("SSH client %s, next hop %s %s learned on port %s in VLAN %s" % (
                            client, gateway, ", ".join(sorted({entry["mac"] for entry in found})),
                            ", ".join(sorted(used, key=exos.port_order)), row.vlan))
                    if used:
                        raise ValueError("management next hop uses an affected port or is unresolved")
            if not reachable:
                raise ValueError("no active route to an SSH client")
    except (AccessError, TimeoutError, Rejected, ValueError) as exc:
        if routing_origins and isinstance(exc, (AccessError, TimeoutError)):
            _routing_read_failure(exc)
        if enforced:
            _refuse_management_path(guard, exc)
        # The reason names the cause (for example an unrecognised row of show virtual-router), not only the code.
        raise Rejected(["the SSH management path may use an affected port or could not be determined: %s"
                        % (exc or type(exc).__name__)], reason_codes=["port_management_interface"]) from None
    if enforced:
        port_guard.observe_management(port_guard.ELSEWHERE, "the management path of this session does not use the port")


def _refuse_management_path(plan, exc):
    """admin_gate enforce: the management path of a one-shot action uses the port or was not determined."""
    port_guard = current_host(Role.ADMIN).port_guard
    on_port = isinstance(exc, _PathOnPort)
    detail = str(exc) or type(exc).__name__
    if not on_port:
        detail = "the SSH management path could not be determined: " + detail
    port_guard.observe_management(port_guard.THIS_PORT if on_port else None, detail)
    decision = port_guard.Decision(False, port_guard.MANAGEMENT_PATH if on_port else port_guard.MANAGEMENT_PATH_UNREADABLE,
                                   detail)
    raise port_guard.refusal(plan["key"], plan["oneshot"]["action"], decision) from None


def _port_membership(device, plan, snapshot_text):
    key = plan["key"]
    snapshot = exos.Snapshot(snapshot_text, device.firmware)
    if not exos.vlan_module_closed(snapshot):
        raise Rejected(["the configuration ends inside its vlan module; VLAN membership of port %s cannot be read "
                        "completely" % key], reason_codes=["port_usage_unreadable"])
    if "ports" in plan:
        snapshot.inventory = frozenset(plan["ports"])
    policy = device.audit_policy or {}
    vlans = {name.casefold() for name in policy.get("management_vlans", ())} | {exos.MANAGEMENT_VLAN.casefold()}
    lag = next((group for group in membership.lag_groups(snapshot) if key in group), set())
    scope = lag or {key}
    if lag and (lag.intersection(device.protected.get("ports", ())) or lag.intersection(policy.get("protected_ports", ()))):
        raise Rejected(["a port in the affected link aggregation is protected"], reason_codes=["port_protected"])
    _vlans, members, _descriptions = membership.model(snapshot)
    names = {name.casefold() for port in scope for names in members.get(port, {}).values() for name in names}
    for port in scope:
        modes = policy.get("port_vlans", {}).get(port, {})
        names.update(name.casefold() for allowed in modes.values() for name in allowed)
    if names & vlans:
        raise Rejected(["port %s is a member of a management VLAN of the audit policy" % key],
                       reason_codes=["port_management_vlan"])
    return snapshot, lag, members, names


def _port_mlag_prechecks(access, snapshot, scope, members):
    # A peer can use an untagged VLAN for its ISC or alternate path.
    if not any(command.tokens[:2] in (("create", "mlag"), ("enable", "mlag"), ("configure", "mlag"))
               for command in snapshot.commands):
        return
    try:
        peers, bindings = _link_mlag_inventory(access, snapshot)
        isc_vlans = set().union(*(peer[2] for peer in peers.values()))
        if isc_vlans - ({name.casefold() for name in snapshot.vlans} | {"default", exos.MANAGEMENT_VLAN.casefold()}):
            exos_g44.read_error("an operational MLAG peer VLAN is absent from the configuration")
    except (AccessError, OSError, EOFError, Rejected):
        raise Rejected(["the port cannot be ruled out as an MLAG port or peer path"],
                       reason_codes=["port_uplink"]) from None
    vlan_names = {name.casefold() for port in scope for names in members.get(port, {}).values() for name in names}
    if scope.intersection(bindings) or vlan_names.intersection(isc_vlans):
        raise Rejected(["the port belongs to an MLAG binding or carries an MLAG peer path"],
                       reason_codes=["port_uplink"])


def port_configuration(query, key):
    shown = exos.port_configuration(query(f"show ports {key} configuration no-refresh"), key, summary_query=query)
    if shown is None or shown["link_state"] not in exos.LINK_STATES.values():
        raise Rejected(["the affected port and link state could not be read"], reason_codes=["port_usage_unreadable"])
    return shown


def lldp_detail_command(key):
    """The port detail that port_neighbors reads; port_neighbor_ages finds the same answer by it."""
    return f"show lldp port {key} neighbors detailed"


def _confirm_lldp_endpoints(query, key, count):
    if not count:
        return []
    return current_host(Role.ADMIN).endpoint_neighbors.read_confirmed(
        query, lldp_detail_command(key),
        lambda text: exos.lldp_endpoint_neighbors(text, key, count), key, "port_lldp_neighbor")


def port_neighbors(query, key):
    count = exos.lldp_neighbor_counts(query(exos.QUERY_LLDP)).get(key, 0)
    return count, _confirm_lldp_endpoints(query, key, count)


LLDP_DETAIL_AGE = re.compile(r"(?m)^  Neighbor: .+, age (\d+) seconds?[ \t]*\r?$")


def port_neighbor_ages(answers, key):
    """The age of each LLDP entry in the port detail that port_neighbors read (age N seconds), or None."""
    text = answers.get(lldp_detail_command(key))
    return None if text is None else [int(age) for age in LLDP_DETAIL_AGE.findall(text)]


def _port_prechecks(access, device, plan, snapshot_text) -> None:
    admin = current_host(Role.ADMIN)
    port_guard = admin.port_guard
    endpoint_neighbors = admin.endpoint_neighbors
    key = plan["key"]
    impact = plan.get("endpoint_impact") == key
    action = plan.get("oneshot")
    try:
        shown = port_configuration(access.query, key)
    except AccessError:
        raise Rejected(["the port configuration could not be read"], reason_codes=["port_usage_unreadable"]) from None
    plan["prechecks"].append("port %s now: port state %s, link state %s"
                             % (key, shown["port_state"], shown["link_state"]))
    # Data port admin state changes check membership in either direction.
    snapshot, lag, members, names = _port_membership(device, plan, snapshot_text)
    scope = lag or {key}
    tagged = bool(members.get(key, {}).get("tagged"))
    if action:
        if port_protected("exos", key, (device.audit_policy or {}).get("protected_ports", ())):
            raise Rejected(["port %s is protected by audit policy" % key], reason_codes=["port_protected"])
        _port_mlag_prechecks(access, snapshot, scope, members)
        if lag:
            raise Rejected(["port %s belongs to a link aggregation" % key], reason_codes=["port_lag_member"])
        if shown["port_state"] != "enabled" or shown["link_state"] == "loopback":
            raise Rejected(["the port is not an enabled, ordinary data port"], reason_codes=["port_disabled"])
    try:
        neighbors = exos.lldp_neighbor_counts(access.query(exos.QUERY_LLDP))
        lldp = set(neighbors)
        identities = []
        if action:
            count = neighbors.get(key, 0)
            identities = _confirm_lldp_endpoints(access.query, key, count)
        elif key in lldp and not impact:
            raise Rejected(["port %s has an LLDP neighbor (uplink or managed device); changing its admin state is refused" % key],
                           reason_codes=["port_lldp_neighbor"])
    except AccessError:
        raise Rejected(["LLDP neighbors or the forwarding database could not be read"],
                       reason_codes=["port_usage_unreadable"]) from None
    try:
        locations = exos.fdb_locations(access.query(exos.QUERY_FDB))
    except (AccessError, Rejected) as exc:
        if action and port_guard.enforced(plan):
            # admin_gate enforce: a failed reading of the learned MAC addresses (a command error or an answer that is
            # not recognised) is a failed port fact of the port check, as on the other platforms (port_guard)
            why = "; ".join(exc.reasons) if isinstance(exc, Rejected) else str(exc)
            detail = "%s: %s" % (exos.QUERY_FDB, why or type(exc).__name__)
            port_guard.observe_port_unreadable("mac_count", detail)
            raise port_guard.refusal(key, action["action"], port_guard.Decision(
                False, port_guard.NEIGHBOR_UNREADABLE, "reading the port failed: learned MAC addresses: " + detail)) from None
        if isinstance(exc, Rejected):
            raise
        raise Rejected(["LLDP neighbors or the forwarding database could not be read"],
                       reason_codes=["port_usage_unreadable"]) from None
    fdb = set().union(*locations.values())
    if action:
        # admin_gate enforce (port_guard): a Switch Engine port is never routed (addresses belong to VLANs), the LAG
        # member was refused above and the complete FDB counts the learned MAC addresses; no new command.
        port_guard.observe_port(lag=False, routed=False,
                                mac_count=len({mac for (mac, _vlan), ports in locations.items() if key in ports}))
    link_up = shown["link_state"] == "active"
    switch_code = "port_uplink" if tagged else "port_lldp_neighbor"
    if action and not impact:
        # Without consent the refusal names endpoint_impact before the management path check, as on the other
        # platforms.
        endpoint_neighbors.guard_switch(plan, count, identities, switch_code, tagged=tagged)
        if link_up or key in lldp or tagged or key in fdb or plan["table"] == exos.POE_CYCLE_TABLE:
            raise Rejected(["the active port requires endpoint_impact naming %s" % key],
                           reason_codes=["endpoint_impact_required"])
    if action and port_guard.enforced(plan):
        # admin_gate enforce: a switch or router behind the port is refused before the management path is read
        port_guard.observe_neighbors(plan, count, identities, tagged=tagged)
    if impact or action:
        separate_check_path = bool(action and device.check_address and device.check_address != device.address)
        _management_path(access, snapshot, scope, names, check_sessions=separate_check_path,
                         guard=plan if action else None, fdb=locations if action else None)
        if action and not count and port_guard.enforced(plan):
            # A port without a discovery neighbor passes the port check only when it is not the root port.
            _observe_root_port(access, key)
    if action:
        endpoint_neighbors.guard_switch(plan, count, identities, switch_code, tagged=tagged)
        plan.setdefault("cycle_state", {}).update(link="up" if link_up else "down",
                                                 lldp=str(key in lldp), learned_macs=str(key in fdb))
        if tagged and count != 1:
            raise Rejected(["tagged port %s requires exactly one LLDP endpoint neighbor" % key],
                           reason_codes=["port_uplink"])
    if impact:
        plan["port_impact"] = {
            "tagged_vlans": ", ".join(sorted({name for port in scope for name in members.get(port, {}).get("tagged", ())})),
            "lag_ports": ", ".join(sorted(lag, key=exos.port_order)),
            "link": shown["link_state"],
            "lldp": ", ".join(sorted(lldp & scope, key=exos.port_order)),
            "learned_macs": ", ".join(sorted(fdb & scope, key=exos.port_order)),
        }
        endpoint_neighbors.bind(plan, identities)
    elif key in fdb:
        raise Rejected(["port %s has learned MAC addresses; changing the admin state of a port in use is refused" % key],
                       reason_codes=["port_learned_mac"])
    elif shown["link_state"] in ("active", "loopback"):
        raise Rejected(["port %s has an active link; preview its impact before changing its admin state" % key],
                       reason_codes=["port_uplink"])
    else:
        plan["prechecks"].append("port %s has no LLDP neighbor and no learned MAC address" % key)


def _observe_root_port(access, key):
    """admin_gate enforce: whether the port is the root port of an STP domain (show stpd, the check account)."""
    port_guard = current_host(Role.ADMIN).port_guard
    try:
        roots = exos.stpd_root_ports(access.check_query(exos.QUERY_STPD))
    except (AccessError, TimeoutError, ValueError) as exc:
        port_guard.observe_port_unreadable("stp_root", "%s: %s" % (exos.QUERY_STPD, exc or type(exc).__name__))
        return
    port_guard.observe_port(stp_root=key in roots)


def poe_state(access, key: str, check=False) -> dict:
    """Configured admin state and inline power state of a port, read by the check account or the write account."""
    access = current_host(Role.ADMIN).execute.as_api(access)
    query = access.check_query if check else access.query
    return exos.poe_detail(query("show inline-power info detail ports %s" % key), key)


def data_admin_state(access, key: str) -> str:
    access = current_host(Role.ADMIN).execute.as_api(access)
    shown = exos.shown_port(access.check_query("show ports %s information detail" % key), key, admin_state=True)
    if shown is None:
        raise Rejected(["the check account did not find the selected port"], reason_codes=["port_usage_unreadable"])
    return shown.get("admin-state", "enabled")


def _poe_prechecks(access, device, plan, snapshot_text) -> None:
    access = current_host(Role.ADMIN).execute.as_api(access)
    key = plan["key"]
    command = "show inline-power info ports %s" % key
    try:
        rc, text = access.query_status(command)
    except AccessError:
        raise Rejected(["the inline-power port state could not be read"],
                       reason_codes=["poe_state_unreadable"]) from None
    if exos.poe_not_capable_answer(rc, text, key):
        raise exos.NotInlinePower(["port %s is not inline-power capable" % key], reason_codes=["poe_not_capable"])
    if rc != 0:
        raise AccessError("query ended with exit status %s" % rc)
    row = exos.poe_info(text, key)
    if row["state"] == "disabled" and not (plan["predicted"]["before"] or {}).get("admin-state"):
        raise Rejected(["inline power of port %s is disabled (not delivering and not searching); a cycle is refused"
                        % key], reason_codes=["poe_disabled"])
    if plan.get("oneshot"):
        if row["state"] != "delivering":
            raise Rejected(["the port does not power a device"], reason_codes=["poe_device_not_powered"])
        plan["cycle_state"] = {"poe": row["state"]}
    elif (plan["predicted"]["after"] or {}).get("admin-state") == "disabled":
        snapshot, lag, _members, names = _port_membership(device, plan, snapshot_text)
        if lag:
            raise Rejected(["port %s belongs to a link aggregation; interrupting inline power is refused" % key],
                           reason_codes=["port_lag_member"])
        _management_path(access, snapshot, {key}, names)
    plan["prechecks"].append("port %s inline power before the cycle: %s, class %s, %s W, fault %s"
                             % (key, row["state"], row["class"], row["power_watts"], row["fault"]))


def ports(access, table: str, changes=None):
    access = current_host(Role.ADMIN).execute.as_api(access)
    grouped = table == "vlan" and changes is not None and exos.names_vlan_ports(changes)
    if not grouped and table not in (*exos.PORT_TABLES, *exos_g44.TABLES, *exos.DHCP_TABLES, acl.BINDING, "vlan-membership",
                                     *exos.exos_port_controls.TABLES, *access_profiles.TABLES,
                                     exos.exos_vlan_vr.TAG):
        return None
    return exos.switch_ports(access.query(exos.QUERY_PORTS))


def leftovers(access) -> list:
    access = current_host(Role.ADMIN).execute.as_api(access)
    return sorted(set(exos.listed_names(access.query(exos.QUERY_PROFILES)))
                  | set(exos.listed_names(access.query(exos.QUERY_TIMERS))))


def install_safeguard(access, record, plan, device, spec) -> list:
    # Recovery starts a new operation. Keep the end of an unknown model for its first readback.
    end = getattr(access, "exos_unverified_end", None)
    if end is not None:
        record["safeguard"]["last_module"] = end[2]
    access = current_host(Role.ADMIN).execute.as_api(access)
    names = exos.safeguard_names(record["change_id"])
    access.apply(exos.render_safeguard(record["change_id"], plan["inverse"], device.safeguard_seconds), spec)
    problems = []
    contents = exos.profile_contents(access.query("%s %s" % (exos.QUERY_PROFILES, names["profile"])))
    bundle = getattr(spec, "secret_bundle", None)
    if bundle is not None and contents is not None:
        # an encrypted device value the safeguard restores is compared as its placeholder (never kept)
        contents = [bundle.mask(line) for line in contents]
    if contents != exos.safeguard_script(plan["inverse"]):
        problems.append("safeguard profile differs from the planned inverse")
    row = exos.timer_row(access.query(exos.QUERY_TIMERS), names["timer"])
    if row is None or row["profile"] != names["profile"] or "o" not in row["flags"] or not row["next"]:
        problems.append("safeguard timer is missing, periodic, unscheduled or bound to another profile")
    else:
        planned = datetime.datetime.strptime(record["safeguard"]["fire_at"], exos.TIME_FORMAT)
        scheduled = datetime.datetime.strptime(row["next"], exos.TIME_FORMAT)
        if abs((scheduled - planned).total_seconds()) > TIMER_TOLERANCE_SECONDS:
            problems.append("safeguard timer fires at another time than planned")
        record["safeguard"]["fire_at"] = row["next"]
    return problems


def remove_safeguard(access, record, spec) -> bool:
    access = current_host(Role.ADMIN).execute.as_api(access)
    try:
        access.apply(exos.render_safeguard_removal(record["change_id"]), spec)
    except Exception:
        pass
    return safeguard_absent(access, record)


def safeguard_absent(access, record) -> bool:
    access = current_host(Role.ADMIN).execute.as_api(access)
    names = exos.safeguard_names(record["change_id"])
    try:
        profiles = access.query(exos.QUERY_PROFILES)
        timers = access.query(exos.QUERY_TIMERS)
    except Exception:
        return False
    if not (exos.upm_listing_complete(profiles, "Profiles") and exos.upm_listing_complete(timers, "Timers")):
        return False
    listed = set(exos.listed_names(profiles)) | set(exos.listed_names(timers))
    return not ({names["profile"], names["timer"]} & listed)


def remove_remaining(access, record, spec) -> bool:
    access = current_host(Role.ADMIN).execute.as_api(access)
    names = exos.safeguard_names(record["change_id"])
    try:
        listed = set(exos.listed_names(access.query(exos.QUERY_PROFILES))) | set(exos.listed_names(access.query(exos.QUERY_TIMERS)))
        lines = [line for line, name in zip(exos.render_safeguard_removal(record["change_id"]),
                                            (names["timer"], names["profile"])) if name in listed]
        if lines:
            access.apply(lines, spec)
    except Exception:
        pass
    return safeguard_absent(access, record)


def safeguard_disarmed(access, record) -> bool:
    access = current_host(Role.ADMIN).execute.as_api(access)
    try:
        timers = access.query(exos.QUERY_TIMERS)
    except Exception:
        return False
    return (exos.upm_listing_complete(timers, "Timers")
            and exos.safeguard_names(record["change_id"])["timer"] not in exos.listed_names(timers))


def _pending_seconds(access, record) -> float:
    """The seconds until the own timer runs, on the clock of the switch; 0 when it is not the own pending timer."""
    names = exos.safeguard_names(record["change_id"])
    timers = access.query(exos.QUERY_TIMERS)
    row = exos.timer_row(timers, names["timer"])
    if (not exos.upm_listing_complete(timers, "Timers") or row is None or row["profile"] != names["profile"]
            or "o" not in row["flags"] or not row["next"]):
        return 0
    return (datetime.datetime.strptime(row["next"], exos.TIME_FORMAT) - clock(access)).total_seconds()


def revert_now(access, record, spec) -> bool:
    """Send the inverse of the plan, the same lines as in the profile of the own pending timer. False leaves the return
    to the timer. Like the profile (ignore-error) a refused line does not stop the lines after it: a change that failed
    halfway has nothing to return for some of them, and the caller decides by a fresh snapshot. No line is sent twice.

    An inverse with a secret waits: the plan holds only a placeholder of the value, the profile on the switch holds the
    value. So does a port cycle that recover could not prove, as every interrupted cycle does (execute_recover)."""
    access = current_host(Role.ADMIN).execute.as_api(access)
    lines = [line.strip() for line in record["plan"]["inverse"]]
    if (not lines or any(map(exos_secrets.names_placeholder, lines))
            or any(step["step"] == "cycle_unproven" for step in record["steps"])):
        return False
    while lines:
        if _pending_seconds(access, record) < REVERT_NOW_SECONDS:
            return False
        try:
            access.apply(lines, spec)
            break
        except AccessError as exc:
            lines = lines[exc.accepted_lines + 1:]
    return True


FIRING_OBSERVED = True


def safeguard_fired(access, record) -> bool:
    access = current_host(Role.ADMIN).execute.as_api(access)
    names = exos.safeguard_names(record["change_id"])
    try:
        timers = access.query(exos.QUERY_TIMERS)
    except Exception:
        return False
    row = exos.timer_row(timers, names["timer"])
    return (exos.upm_listing_complete(timers, "Timers") and row is not None and row["profile"] == names["profile"]
            and not row["next"] and "o" not in row["flags"])


def persist(access, spec) -> bool:
    access = current_host(Role.ADMIN).execute.as_api(access)
    access.apply([("ask", "save configuration", b"(y/N)"), "y"], spec)
    return True


def _shown_membership(access, key):
    text = access.check_query("show ports %s vlan" % key)
    alias = None
    if membership.label(text) is not None:
        port = exos.shown_port(access.check_query("show ports %s information detail" % key), key)
        alias = (port or {}).get("display-string")
    return membership.shown(text, key, alias)


def observe(access, plan):
    access = current_host(Role.ADMIN).execute.as_api(access)
    if plan["table"] == acl.BINDING:
        from . import exec_exos_acl

        return exec_exos_acl.observe_binding(access, plan)
    if plan["table"] in exos.DHCP_TABLES:
        _dhcp_vlan(access, plan["key"])
        return _read_exos_dhcp(access, plan["table"], plan["key"])
    if plan["table"] in aaa.TABLES:
        return aaa.observe(access, plan["table"], plan["key"], plan)
    if plan["table"] in exos.SCOPED_TABLES:
        scoped = exos.scoped_module(plan["table"])
        return scoped.observe(access, plan["table"], plan["key"])
    if plan["table"] in exos_g46.TABLES:
        return _observe_routing(access, plan)
    if plan["table"] in exos_g44.TABLES:
        return _observe_link(access, plan)
    if plan["table"] == "vlan-membership":
        state = _shown_membership(access, plan["key"])
        # a LAG master: every member port must report the VLANs of the master (the members follow the master)
        for member in plan.get("lag_members", ()):
            if _shown_membership(access, member) != state:
                raise Rejected(["link aggregation port %s reports other VLANs than its master %s"
                                % (member, plan["key"])], reason_codes=["port_usage_unreadable"])
        return state
    if plan["table"] == exos.BOUNCE_TABLE:
        return {"admin-state": "disabled"} if data_admin_state(access, plan["key"]) == "disabled" else {}
    if plan["table"] == "ports":
        return exos.shown_port(access.check_query("show ports %s information detail" % plan["key"]), plan["key"],
                               admin_state="admin-state" in _sides(plan),
                               description="description-string" in _sides(plan))
    if plan["table"] in exos.POE_TABLES:
        state = poe_state(access, plan["key"], check=True)
        return {"admin-state": "disabled"} if state["configured"] == "disabled" else {}
    if plan["table"] == exos.ROUTE_TABLE:
        # the routes of the VR of the key (the list must be complete)
        vr, network = exos.route_key(plan["key"])
        text = access.check_query("show iproute%s vr %s" % (" ipv6" if network.version == 6 else "", vr))
        return exos.shown_route(text, plan["key"])
    if plan["table"] == exos.VRRP_TABLE:
        vlan, _vrid = exos.vrrp_key(plan["key"])
        state = exos.shown_vrrp(access.check_query("show vrrp vlan %s" % vlan), plan["key"])
        if state is None and not exos.vrrp_absent_from_list(access.check_query("show vrrp"), plan["key"]):
            raise Rejected(["the check account cannot establish the VRRP state"], reason_codes=[ANSWER_UNREADABLE])
        return state
    predicted = plan.get("predicted") or {}
    kind = exos.plan_kind(predicted.get("before"), predicted.get("after"))
    if kind == "rename":
        # exactly one of the two names exists, before and after the rename
        names = (plan["predicted"]["before"][exos.RENAME], plan["predicted"]["after"][exos.RENAME])
        found = {name: state for name in names for state in [_shown_vlan(access, name, include_l3=False)]
                 if state is not None}
        if len(found) != 1:
            raise Rejected(["the check account sees %s of the VLAN names %s" % ("both" if found else "neither",
                                                                                 " and ".join(names))],
                           reason_codes=[DEVICE_STATE_CHANGED])
        name, state = found.popitem()
        state[exos.RENAME] = name
        return state
    # A plan with IP attributes reads the forwarding rows strictly
    strict = exos.touches_l3("vlan", predicted.get("before"), predicted.get("after"))
    return _shown_vlan(access, plan["key"], ports=kind == "ports", strict_l3=strict,
                       include_l3=strict or plan.get("op") != "update")


def _shown_vlan(access, key, ports=False, strict_l3=False, include_l3=True):
    text = access.check_query("show vlan %s" % key)
    try:
        state = exos.shown_vlan(text, key, strict_l3=strict_l3, include_l3=include_l3)
    except Rejected as exc:
        if (exos.VLAN_STATE_UNREADABLE not in exc.reason_codes
                and "A number within the range of 1-4094 is expected." not in text):
            raise
        try:
            listing = access.check_query("show vlan")
        except (AccessError, OSError, EOFError):
            raise Rejected(["the check account could not read the VLAN list"],
                           reason_codes=[exos.VLAN_STATE_UNREADABLE]) from None
        if exos.vlan_absent_from_list(listing, key):
            return None
        raise Rejected(["the check account cannot establish the VLAN state"],
                       reason_codes=[exos.VLAN_STATE_UNREADABLE]) from None
    if state is not None and ports:
        state.update(exos.shown_vlan_ports(text))
    return state


def _routing_read_failure(exc):
    if isinstance(exc, TimeoutError) or any(
            phrase in str(exc).lower() for phrase in ("timeout", "timed out", "did not finish within")):
        raise Rejected(["the Switch Engine routing preflight or readback timed out"],
                       reason_codes=["exos_routing_read_timeout"]) from None
    exos_g46.read_error("the Switch Engine routing state could not be read")


def _routing_query(access, command, *, absent=None, admin=False, statuses=(0,)):
    try:
        query = access.query_status if admin else access.check_query_status
        rc, text = query(command)
    except (AccessError, TimeoutError) as exc:
        _routing_read_failure(exc)
    if absent is not None and re.fullmatch(absent, text.strip()):
        return None
    if re.search(r"(?im)^(?:%%|Error:).*licen[cs]", text):
        exos_g46.refuse("the switch license does not allow this routing feature")
    if rc not in statuses or not text.strip() or re.search(r"(?im)^(?:%%|Error:)|--More--|Press <SPACE>", text):
        exos_g46.read_error("the requested Switch Engine routing state could not be read")
    return text


def _routing_prechecks(access, device, plan, snapshot_text):
    table, key = plan["table"], plan["key"]
    snapshot = exos.load(snapshot_text, plan["firmware"])
    protected = dict(device.protected)
    policy = device.audit_policy or {}
    protected["vlan"] = set(protected.get("vlan", ())) | set(policy.get("management_vlans", ()))
    protected["ports"] = set(protected.get("ports", ())) | set(policy.get("protected_ports", ()))
    vlans = exos.routing_scope(snapshot, table, key, protected)
    if vlans:
        origins = ("be", "bg", "bi", "mb", "mbe", "mbi") if table == exos_g46.PEER else (
            "mo", "o", "o1", "o2", "oa", "oe", "oiv", "or")
        _management_path(access, snapshot, set(), {name.casefold() for name in vlans}, whole_vlan=True,
                         routing_origins=origins)
    if table == exos_g46.BGP:
        enabled, _asn = exos_g46.bgp_status(_routing_query(access, "show bgp"))
        if enabled or exos_g46.bgp_peers(_routing_query(access, "show bgp neighbor")):
            exos_g46.refuse("the local AS can only change while BGP is disabled and has no neighbors")
    if table == exos_g46.PEER:
        before = plan["predicted"]["before"] or {}
        after = plan["predicted"]["after"] or {}
        # Check the files used by the forward and inverse commands. A file can exist without any current binding.
        names = {state[attr] for attr in exos_g46.POLICIES if before.get(attr) != after.get(attr)
                 for state in (before, after) if attr in state}
        for name in sorted(names):
            missing = rf"Error:\s+Policy {re.escape(name)} does not exist on file"
            result = _routing_query(access, f"check policy {name}", absent=missing, admin=True)
            if result is None:
                exos_g46.refuse("a BGP route policy file required by the change or undo is missing")
            if not re.search(r"(?m)^Policy file check successful\.\s*$", result):
                exos_g46.read_error("the BGP route policy file could not be validated")


def _observe_routing(access, plan):
    table, key = plan["table"], plan["key"]
    proto = exos_g46.protocol(table, key)
    if table == exos_g46.OSPF:
        return exos_g46.ospf_status(_routing_query(access, f"show {proto}"), proto)
    if table == exos_g46.AREA:
        area = key.split(":", 1)[1]
        command = f"show {proto} area"
        areas = exos_g46.ospf_areas(_routing_query(access, command), proto)
        if area in areas:
            if areas[area] != "NORM":
                exos_g46.refuse("the existing OSPF area is not a normal area")
            return {}
        # EXOS 33.6 returns a CLI parser error when a specific area is absent. The independently parsed
        # inventory must also exclude it before accepting that error as an absence.
        missing = rf"(?:\x07)?%% Unrecognized command:\s+\"{re.escape(command)} {re.escape(area)}\"\s+%% Invalid input detected\."
        if _routing_query(access, f"{command} {area}", absent=missing) is not None:
            exos_g46.read_error("the OSPF area inventory and detailed state differ")
        return None
    if table == exos_g46.INTERFACE:
        vlan = key.split(":", 1)[1]
        # EXOS 33.6 emits status 250 with a complete detail answer for a VLAN with OSPF disabled.
        text = _routing_query(access, f"show {proto} interfaces vlan {vlan}", statuses=(0, 250))
        return exos_g46.ospf_interface(text, proto, vlan)
    if table == exos_g46.BGP:
        _enabled, asn = exos_g46.bgp_status(_routing_query(access, "show bgp"))
        return {"local-as": asn} if asn != "0" else {}
    peers = exos_g46.bgp_peers(_routing_query(access, "show bgp neighbor"))
    if key not in peers:
        return None
    return exos_g46.bgp_peer(_routing_query(access, f"show bgp neighbor {key}"), key, peers[key])


def foreign_sessions(access, device) -> int:
    access = current_host(Role.ADMIN).execute.as_api(access)
    return exos.foreign_sessions(access.query(exos.QUERY_SESSIONS))


def _link_prechecks(access, device, plan, snapshot_text, *, undo=False):
    admin = current_host(Role.ADMIN)
    access = admin.execute.as_api(access)
    table, key = plan["table"], plan["key"]
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    snapshot = exos.load(snapshot_text, plan["firmware"])
    snapshot.inventory = frozenset(plan["ports"])
    snapshot.model = link_model(access, snapshot_text)
    policy = device.audit_policy or {}
    if not exos.vlan_module_closed(snapshot):
        exos_g44.read_error("the VLAN module ended before the port scope could be evaluated")
    protected = dict(device.protected)
    protected["ports"] = set(protected.get("ports", ())) | set(policy.get("protected_ports", ()))
    try:
        scope = exos_g44.validate(snapshot, table, key, before, after, protected, exos.Entry)
        _vlans, members, _descriptions = membership.model(snapshot)
        vlan_names = {name.casefold() for port in scope for names in members.get(port, {}).values() for name in names}
        for port in scope:
            allowed = policy.get("port_vlans", {}).get(port, {})
            vlan_names.update(name.casefold() for names in allowed.values() for name in names)
        if table == exos_g44.STPD:
            vlan_names = exos_g44.stpd_scope_vlans(snapshot, key, vlan_names)
        if vlan_names.intersection(name.casefold() for name in policy.get("management_vlans", ())):
            exos_g44.refuse("an affected port is a member of a management VLAN in the audit policy", "port_management_vlan")
        if table == exos_g44.STPD:
            reported = exos_g44.stpd_ports(access.check_query(f"show stpd {key}"), key, snapshot.inventory)
            if not reported <= scope:
                exos_g44.read_error("the operational STP domain includes ports absent from the configured scope")
        elif not exos_g44.without_mlag(snapshot):
            # a platform without MLAG (X435) has no MLAG inventory to compare: no show mlag read
            _link_mlag_prechecks(access, snapshot, table, key, scope, vlan_names, undo and after is None)
        if table == exos_g44.STP_BINDING:
            vlan = key.split(":", 2)[1]
            _management_path(access, snapshot, scope, {vlan.casefold()}, whole_vlan=True)
            try:
                root_ports = exos.stpd_root_ports(_link_readback(access, exos.QUERY_STPD))
            except ValueError:
                exos_g44.read_error("the STPD root ports could not be established")
            if scope & root_ports:
                exos_g44.refuse("the affected port is an STPD root port", admin.port_guard.SPANNING_TREE_ROOT)
        if table == exos_g44.ELRP:
            state = re.findall(r"^ELRP Standalone Client:[ \t]+(Enabled|Disabled)[ \t]*$",
                               access.check_query("show elrp"), re.M)
            if len(state) != 1:
                exos_g44.read_error("the standalone ELRP client state is incomplete")
            if state[0] == "Disabled":
                exos_g44.refuse("the standalone ELRP client must already be enabled")
        if scope or vlan_names:
            _management_path(access, snapshot, scope, vlan_names, whole_vlan=table == exos_g44.STPD)
        if scope and table not in (exos_g44.PEER, exos_g44.STPD):
            lldp = exos.lldp_ports(access.query(exos.QUERY_LLDP))
            fdb = exos.fdb_ports(access.query(exos.QUERY_FDB))
            if scope & lldp:
                exos_g44.refuse("an affected port has an LLDP neighbor", "port_lldp_neighbor")
            if scope & fdb:
                exos_g44.refuse("an affected port has learned MAC addresses", "port_learned_mac")
            for port in sorted(scope, key=exos.port_order):
                text = access.check_query(f"show ports {port} information detail")
                identity = exos.PORT_HEADER.search(text)
                link = re.findall(r"^[ \t]*Link State:[ \t]+([^\n]+)", text, re.M)
                if (identity is None or identity.group(1) != port or len(link) != 1
                        or not exos.PORT_DETAIL_END.search(text)):
                    exos_g44.read_error("an affected port's link state cannot be established")
                if link[0].strip().casefold() != "ready":
                    exos_g44.refuse("an affected port is active or unavailable", "port_uplink")
                if table == exos_g44.LINK and port == key:
                    exos_g44.media_check(text, key, before, after)
        plan["prechecks"].append("affected ports and management path checked against the live switch")
    except (AccessError, TimeoutError) as exc:
        if isinstance(exc, TimeoutError) and table != exos_g44.STP_BINDING:
            raise
        exos_g44.read_error("the Switch Engine link scope could not be read")


def _link_readback(access, command):
    status, answer = access.check_query_status(command)
    if status != 0:
        exos_g44.read_error("the Switch Engine check account could not complete %s" % command)
    return answer


def _link_mlag_inventory(access, snapshot):
    peers = exos_g44.peers_readback(_link_readback(access, "show mlag peer"))
    bindings = exos_g44.bindings_readback(_link_readback(access, "show mlag ports"))
    mismatch = (set(peers) != set(snapshot.entries(exos_g44.PEER))
                or set(bindings) != set(snapshot.entries(exos_g44.BINDING)))
    if mismatch:
        exos_g44.read_error("the operational MLAG inventory differs from the configuration")
    return peers, bindings


def _link_mlag_prechecks(access, snapshot, table, key, scope, vlan_names, deleting_created_peer):
    peers, bindings = _link_mlag_inventory(access, snapshot)
    if (scope if table != exos_g44.BINDING else scope - {key}).intersection(bindings):
        exos_g44.refuse("the change overlaps an operational MLAG binding")
    if table == exos_g44.PEER and key in peers:
        _, status, _, count = peers[key]
        if count or any(binding["peer"].casefold() == key.casefold() for binding in bindings.values()):
            exos_g44.refuse("the existing MLAG peer has operational port bindings")
        if status.casefold() == "up" and not deleting_created_peer:
            exos_g44.refuse("the existing MLAG peer checkpoint is active")
    isc_vlans = set().union(*(peer[2] for name, peer in peers.items() if table != exos_g44.PEER or name != key))
    if vlan_names & isc_vlans:
        exos_g44.refuse("the change overlaps an operational MLAG ISC or alternate path")


def _configured_link(access, plan):
    table, key = plan["table"], plan["key"]
    module = exos_g44.MODULE[table]
    command = "show configuration " + ("mlag" if module == "vsm" else module)
    # The independent account cannot read configuration. This targeted read
    # distinguishes command defaults from explicit values with the same effect.
    text = access.query(command)
    if module != "vlan":
        text = "# Module vlan configuration.\n" + text
    snapshot = exos.load(text, plan["firmware"], inventory=frozenset(plan["ports"]))
    entry = snapshot.entries(table).get(key)
    if entry is not None and entry.unsupported:
        exos_g44.read_error("the configured link state contains settings outside the profile")
    return None if entry is None else entry.attributes


def _observe_link(access, plan):
    table, key = plan["table"], plan["key"]
    try:
        if table == exos_g44.LINK:
            return exos_g44.link_readback(access.check_query(f"show ports {key} configuration no-refresh"),
                                         access.check_query(f"show ports {key} information detail"), key)
        if table == exos_g44.JUMBO:
            return exos_g44.jumbo_readback(_link_readback(access, "show ports information"), plan["ports"])
        if table == exos_g44.ELRP:
            return exos_g44.elrp_readback(access.check_query("show elrp"), key, frozenset(plan["ports"]))
        if table == exos_g44.LAG:
            return exos_g44.sharing_readback(access.check_query("show sharing"), key, _configured_link(access, plan))
        if table == exos_g44.STPD:
            return exos_g44.stpd_readback(access.check_query(f"show stpd {key}"), key)
        if table == exos_g44.STP_PORT:
            domain, port = key.split(":", 1)
            command = f"show stpd {domain} ports {port}"
            return exos_g44.stp_port_readback(access.check_query(command), access.check_query(command + " detail"),
                                             key, _configured_link(access, plan) or {})
        if table == exos_g44.STP_BINDING:
            domain, _vlan, port = key.split(":", 2)
            command = f"show stpd {domain}"
            # Use the same switch-wide port source as the precheck snapshot.
            inventory = frozenset(ports(access, table))
            mode = exos_g44.binding_port_mode(_link_readback(access, command),
                                             _link_readback(access, command + " ports"), key, inventory)
            if mode is None:
                return None
            detail = _link_readback(access, f"{command} ports {port} detail")
            return exos_g44.binding_readback(detail, key, mode)
        if table == exos_g44.BINDING:
            return exos_g44.bindings_readback(_link_readback(access, "show mlag ports")).get(key)
        peers = exos_g44.peers_readback(_link_readback(access, "show mlag peer"))
        return peers[key][0] if key in peers else None
    except (AccessError, TimeoutError) as exc:
        if isinstance(exc, TimeoutError) and table != exos_g44.STP_BINDING:
            raise
        exos_g44.read_error("the Switch Engine link state could not be read")


_DHCP_UNREADABLE = "exos_dhcp_readback_unreadable"


def _dhcp_query(access, command, *, vlan_status=False):
    try:
        rc, text = access.check_query_status(command)
    except AccessError as exc:
        code = "exos_dhcp_read_timeout" if re.search(r"timed out|timeout", str(exc), re.I) else _DHCP_UNREADABLE
        raise exos.dhcp_refusal("the check account could not read Switch Engine DHCP state", code) from None
    # Both lab families can return 250 for a complete show vlan response. Only
    # this query accepts it, and its VLAN identity and complete ports block are parsed below.
    if (rc and not (vlan_status and rc == 250)) or re.search(
            r"(?im)^\s*(?:%%|Error:|Permission denied|Access denied|Ambiguous command)", text):
        if re.search(r"(?im)^(?:%% (?:Invalid input|Unrecognized command)|Error:.*(?:not supported|license))", text):
            raise exos.dhcp_refusal("the switch did not accept the DHCP operational command",
                                    "exos_dhcp_unsupported")
        raise exos.dhcp_refusal("the check account could not read Switch Engine DHCP state", _DHCP_UNREADABLE)
    return text.strip()


def _dhcp_fields(lines):
    fields = {}
    for line in lines:
        label, separator, value = line.partition(":")
        label = label.strip()
        if not separator or not label or label in fields:
            raise exos.dhcp_refusal("the DHCP operational answer is incomplete or ambiguous", _DHCP_UNREADABLE)
        fields[label] = value.strip()
    return fields


def _dhcp_ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        raise exos.dhcp_refusal("the DHCP operational answer has an invalid IPv4 address", _DHCP_UNREADABLE) from None


def _relay_readback(text, vlan):
    lines = [line for line in text.splitlines() if line.strip()]
    header = re.fullmatch(r'DHCPv4 BOOTP Relay\s*:\s*(Enabled|Disabled) on virtual router "VR-Default"'
                          r'(, but enabled on some VLANs)?', lines[0]) if lines else None
    if header is None:
        raise exos.dhcp_refusal("the IPv4 relay VR header is missing or outside the profile", _DHCP_UNREADABLE)
    if header[1] == "Enabled":
        raise exos.dhcp_refusal("VR-wide IPv4 relay is outside the VLAN profile", "exos_dhcp_conflict")
    if len(lines) == 1 and not header[2]:
        return {}
    identity = f'VLAN "{vlan}":'
    if lines.count(identity) != 1:
        raise exos.dhcp_refusal("the IPv4 relay answer does not identify the selected VLAN", _DHCP_UNREADABLE)
    index = lines.index(identity)
    vr = _dhcp_fields(lines[1:index - 2])
    if (index < 4 or not re.fullmatch(r"VLAN\s+DHCPv4 BOOTP Relay", lines[index - 2])
            or not re.fullmatch(r"-+\s+-+", lines[index - 1])
            or "BOOTP Relay Servers" not in vr):
        raise exos.dhcp_refusal("the IPv4 relay answer lacks its complete VLAN section", _DHCP_UNREADABLE)
    fields = _dhcp_fields(lines[index + 1:])
    if fields == {"BOOTP Relay": "Disabled"}:
        return {}
    if vr["BOOTP Relay Servers"]:
        raise exos.dhcp_refusal("the VLAN could inherit VR-wide IPv4 relay targets", "exos_dhcp_conflict")
    if (fields.get("BOOTP Relay") != "Enabled"
            or not {"BOOTP Relay Servers", "DHCP Relay Agent Information Option", "DHCP Relay Agent Information Check",
                    "DHCP Relay Agent Information Policy"} <= fields.keys()):
        raise exos.dhcp_refusal("the IPv4 relay state or target is incomplete", _DHCP_UNREADABLE)
    return {"server-ip": _dhcp_ipv4(fields["BOOTP Relay Servers"])}


def _pool_readback(text):
    fields = _dhcp_fields(text.splitlines())
    first, sep, last = fields.pop("DHCP Address Range", "").partition("->")
    lease = fields.pop("DHCP Lease Timer", "")
    netlogin = fields.pop("Netlogin Lease Timer", "")
    ports = fields.pop("Ports DHCP Enabled", "")
    if not sep or not netlogin or not ports:
        raise exos.dhcp_refusal("the DHCP pool answer is incomplete", _DHCP_UNREADABLE)
    state = {"range-start": _dhcp_ipv4(first), "range-end": _dhcp_ipv4(last)}
    if lease != "Not configured (Default = 7200 seconds)":
        explicit = re.fullmatch(r"([0-9]+) seconds", lease)
        if explicit is None:
            raise exos.dhcp_refusal("the DHCP lease answer is incomplete", _DHCP_UNREADABLE)
        state["lease-seconds"] = explicit[1]
    if ports != "No ports enabled":
        try:
            found = _management_exos.ports(re.sub(r"\s*,\s*|\s+", ",", ports))
        except ValueError:
            raise exos.dhcp_refusal("the DHCP port list is incomplete", _DHCP_UNREADABLE) from None
        if not found:
            raise exos.dhcp_refusal("the DHCP port list is empty", _DHCP_UNREADABLE)
        state["ports"] = " ".join(sorted(found))
    for label, attribute in (("Default Gateway", "default-gateway"), ("Primary DNS Server", "primary-dns"),
                             ("Secondary DNS Server", "secondary-dns")):
        if label in fields:
            state[attribute] = _dhcp_ipv4(fields.pop(label))
    if fields:
        raise exos.dhcp_refusal("the DHCP pool answer contains options outside the profile", _DHCP_UNREADABLE)
    return state


def _read_exos_dhcp(access, table, vlan):
    if table == exos.DHCP_RELAY:
        return _relay_readback(_dhcp_query(access, f"show bootprelay configuration ipv4 vlan {vlan}"), vlan)
    config = _dhcp_query(access, f"show vlan {vlan} dhcp-config")
    if config:
        return _pool_readback(config)
    if _dhcp_query(access, f"show dhcp-server vlan {vlan}"):
        raise exos.dhcp_refusal("the two DHCP server reads disagree", _DHCP_UNREADABLE)
    return {}


def _dhcp_vlan(access, vlan):
    text = _dhcp_query(access, f"show vlan {vlan}", vlan_status=True)
    if not re.search(r"(?m)^\s*Virtual router:\s+VR-Default\s*$", text):
        raise exos.dhcp_refusal("the VLAN's virtual router cannot be established or is outside VR-Default")
    try:
        attributes = exos.shown_vlan(text, vlan, include_l3=False)
        ports = exos.shown_vlan_ports(text)
    except Rejected:
        raise exos.dhcp_refusal("the VLAN identity or membership answer is incomplete", _DHCP_UNREADABLE) from None
    active = re.search(r"(?m)^\s*Ports:\s+(\d+)\.\s*\(Number of active ports=(\d+)\)", text)
    if attributes is None or active is None or int(active[2]) > int(active[1]):
        raise exos.dhcp_refusal("the VLAN's active port count is incomplete", _DHCP_UNREADABLE)
    return set(" ".join(ports.values()).split()), int(active[2])


def _dhcp_prechecks(access, device, plan, snapshot_text, *, undo):
    vlan, table = plan["key"], plan["table"]
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    snapshot = exos.load(snapshot_text, device.firmware)
    snapshot.inventory = frozenset(plan["ports"])
    observed_ports, active_ports = _dhcp_vlan(access, vlan)
    if observed_ports != exos.dhcp_vlan_ports(snapshot, vlan):
        raise exos.dhcp_refusal("configured and operational VLAN membership disagree", _DHCP_UNREADABLE)
    policy = device.audit_policy or {}
    if observed_ports.intersection(policy.get("protected_ports", ())):
        raise exos.dhcp_refusal("the VLAN contains a port protected by the audit policy", "port_protected")
    management = {name.casefold() for name in policy.get("management_vlans", ())}
    impact = plan.get("endpoint_impact") == vlan
    if vlan.casefold() in management and not (impact or undo):
        raise exos.dhcp_refusal("endpoint_impact must name the management VLAN", "endpoint_impact_required")
    if _read_exos_dhcp(access, table, vlan) != before:
        raise exos.dhcp_refusal("configured and operational DHCP state disagree", _DHCP_UNREADABLE)
    peer = exos.DHCP_SERVER if table == exos.DHCP_RELAY else exos.DHCP_RELAY
    if _read_exos_dhcp(access, peer, vlan):
        raise exos.dhcp_refusal("the VLAN already has a conflicting DHCP server or relay", "exos_dhcp_conflict")
    new_ports = set(after.get("ports", "").split()) - set(before.get("ports", "").split())
    if table == exos.DHCP_SERVER and active_ports and (new_ports or (not before and after)):
        raise exos.dhcp_refusal("new DHCP service requires an inactive VLAN to exclude another DHCP server",
                                "exos_dhcp_conflict")
    if active_ports and not (impact or undo):
        try:
            _management_path(access, snapshot, set(), {vlan.casefold()}, whole_vlan=True)
        except Rejected:
            raise exos.dhcp_refusal("endpoint_impact must name the VLAN if it may carry an SSH management path",
                                    "endpoint_impact_required") from None
    plan["prechecks"].append("VLAN membership and DHCP state checked by the read-only account")
