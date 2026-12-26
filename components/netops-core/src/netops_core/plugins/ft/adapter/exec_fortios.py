"""FortiOS execution steps. Bind host-dependent steps to the current Admin operation only."""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import re
import time
from dataclasses import dataclass

from netops_core.api import (
    ANSWER_UNREADABLE, AccessError, AuditSessionLost, Capability, CapabilityKind, DEVICE_STATE_CHANGED, NotSent,
    PRECONDITION_FAILED, PluginResources, Rejected, StateUnreadable,
)
from netops_core.domain import Role
from netops_core.host import AdminHost
from netops_core.plan_state import persist  # noqa: F401  (member of the execution adapter)
from netops_core.port_protection import port_protected
from netops_core.profile_request import Request

from ..disclosure import fortios_redact
from ..identity import fortios as core_fortios
from ..plan import (
    fortios, fortios_ap, fortios_lease, fortios_ntp, fortios_path_profiles, fortios_scoped_actions, fortios_tab_admin,
    fortios_tab_wifi, fortios_tables, fortios_write_scope,
)
from . import access as _read


@dataclass(frozen=True)
class PromptSpec:
    anchor: bytes
    ends: tuple
    continuation: bytes | None
    error: object
    typed: object = None
    # seconds a line may take before its prompt returns (None: access.LINE_TIMEOUT_SECONDS); Junos commits take
    # minutes
    seconds: object = None
    # alternative anchors (the old and the new Junos host name of a host-name change)
    anchors: tuple = ()
    # Optional exact command and its empty-response confirmation prompt.
    command_confirmation: tuple[str, bytes] | None = None


def prompt_spec(hostname: str) -> PromptSpec:
    return PromptSpec(anchor=("\n%s" % hostname).encode("ascii"), ends=(b"$ ", b"# "),
                      continuation=b"\n> ", error=fortios.cli_error, typed=fortios.typed)


FIRE_AT_FORMAT = "%Y-%m-%d %H:%M:%S"


def safeguard_label(change_id: str) -> str:
    return fortios.safeguard_names(change_id)["stitch"]


def hostname(access, snapshot_text: str, *, host: AdminHost) -> str:
    domain = getattr(getattr(access, "device", None), "vdom", None)
    node = fortios.Snapshot(snapshot_text, vdom=domain, requests=host.request).root.sub.get("system global")
    name = None if node is None else node.value("hostname")
    if not name:
        raise Rejected(["the snapshot does not name the device hostname"], reason_codes=[ANSWER_UNREADABLE])
    return name


def clock(access) -> datetime.datetime:
    return datetime.datetime.strptime(fortios.clock_text(access.query(fortios.QUERY_CLOCK)), fortios.CLOCK_FORMAT)


def accounts_check(access, device, snapshot_text, *, tag_key=None, host: AdminHost):
    table, raw_table = account_table(access, tag_key, host=host)
    visible = set(fortios.visible_admins(table))
    expected = set(device.accounts or (access.credential.login,))
    rescue = getattr(device, "rescue_admin", None)
    if rescue is not None:
        expected.add(rescue["name"])
    missing = sorted(expected - visible)
    if rescue is not None and fortios_tab_admin.TABLE in device.opt_in:
        if missing:
            raise fortios_tab_admin.refuse("required administrator accounts are not visible: " + ", ".join(missing))
    elif visible != expected:
        parts = [label + ": " + ", ".join(names) for label, names in
                 (("not configured", sorted(visible - expected)), ("not visible", missing)) if names]
        raise Rejected(["the write account sees other administrators than the configured ones: " + "; ".join(parts)],
                       reason_codes=["accounts_inventory_mismatch"])
    # The fingerprint covers the entire visible inventory, including accounts outside the write scope.
    return account_fingerprints(table, snapshot_text, tag_key=tag_key, raw_table=raw_table)


def account_fingerprints(table, snapshot_text, *, tag_key, raw_table=None):
    options = {"immutable_profiles": fortios.BUILTIN_ADMIN_PROFILES}
    if tag_key is None:
        return bound_fingerprint(fortios.admin_fingerprint(table, snapshot_text, **options), table)
    accounts, trust = fortios.admin_fingerprint(table, snapshot_text, tag_key=tag_key, **options)
    legacy = fortios.admin_fingerprint(raw_table if raw_table is not None else table, snapshot_text, **options)
    return bound_fingerprint(accounts, table), trust, legacy


def account_table(access, tag_key, *, host: AdminHost):
    raw_query = getattr(access, "raw_query", None)
    if tag_key is None:
        return access.query(fortios.QUERY_ADMINS), None
    raw = raw_query(fortios.QUERY_ADMINS) if raw_query is not None else access.query(fortios.QUERY_ADMINS)
    # the same known values as every public read of the access, so both digests of one table agree; a keyed FortiOS
    # access declares them explicitly (DeviceAccess, SchemaAccess), an access without them is refused, not read
    # without them
    return fortios_redact.public_text(raw, tag_key, forbidden=access.fortios_redaction_values,
                                     configuration=host.configuration), raw


def bound_fingerprint(fingerprint: str, table) -> str:
    """the public administrator table hides the passwords; the tags of the table (its secret_digest)
    keep a password change visible. The profile and the schema path both bind them."""
    digest = getattr(table, "secret_digest", None)
    if digest is None:
        return fingerprint
    return hashlib.sha256(json.dumps({"admins": fingerprint, "secrets": digest, "input": fortios_redact.SNAPSHOT_INPUT},
                                     sort_keys=True).encode("ascii")).hexdigest()


def legacy_accounts_match(access, device, snapshot_text, known, fingerprint_text=None) -> bool:
    """Whether a baseline of Admin 1.0.13 (the fingerprint over the unredacted administrator table) still holds: the
    raw table stays in this function, only the verdict leaves (the upgrade of the baseline, DK3)."""
    raw = getattr(access, "raw_query", None)
    if raw is None or not isinstance(known, str):
        return False
    try:
        table = raw(fortios.QUERY_ADMINS)
        text = snapshot_text if fingerprint_text is None else fingerprint_text(access, snapshot_text)
        return fortios.admin_fingerprint(table, text, immutable_profiles=fortios.BUILTIN_ADMIN_PROFILES) == known
    except Exception:
        return False


def prechecks(access, device, snapshot_text, spec, *, host: AdminHost) -> list:
    if getattr(device, "vdom", None) is not None:
        snapshot = fortios.load(snapshot_text, device.firmware, vdom=device.vdom, requests=host.request)
        name = fortios.write_account_profile(snapshot, access.credential.login)
        if name != "super_admin":
            profile = (snapshot.entries("system accprofile") or {}).get(name)
            if profile is None or profile.value("scope") != "global" or profile.value("sysgrp") != "read-write":
                raise fortios_write_scope.refuse(
                    "the write account needs a global profile with system read-write to install the VDOM safeguard")
    return []


def request_prechecks(device, request):
    if request.table in fortios_scoped_actions.TABLES:
        fortios_scoped_actions.target(request)
    if request.table == fortios_tab_admin.TABLE and (
        request.key not in device.accounts or not getattr(device, "rescue_admin", None)
        or not getattr(device, "management_sources", None)
    ):
        raise fortios_tab_admin.refuse("the target must be a configured NetOps administrator with a rescue path")


def manual_policy_uuid(access) -> bool:
    state = access.query("diagnose sys uuid allow-manual-set").strip()
    if state not in ("allow-manual-set is enabled", "allow-manual-set is disabled"):
        raise Rejected(["the write account could not read whether FortiOS allows manual policy UUIDs"],
                       reason_codes=[ANSWER_UNREADABLE])
    return state == "allow-manual-set is enabled"


def clear_query(access, command, *, check=False):
    query = access.check_query_status if check else access.query_status
    try:
        status, text = query(command)
    except AuditSessionLost:
        raise
    except (AccessError, OSError) as exc:
        if isinstance(exc, TimeoutError) or any(term in str(exc).lower() for term in ("timed out", "timeout")):
            raise Rejected(["the scoped FortiOS read timed out"],
                           reason_codes=["fortios_clear_read_timeout"]) from None
        raise Rejected(["the scoped FortiOS read could not complete"],
                       reason_codes=["clear_readback_unreadable"]) from None
    if status or "\ufffd" in text or fortios.cli_error("\n" + text):
        raise Rejected(["the scoped FortiOS command was refused or returned unreadable output"],
                       reason_codes=["clear_readback_unreadable"])
    return text


def clear_identity(access, *, check=False, host: AdminHost):
    status = clear_query(access, fortios.QUERY_CLOCK, check=check)
    identity = host.access.fortios_version_record(status)
    if identity is None:
        raise Rejected(["could not verify the FortiOS session table identity"],
                       reason_codes=["clear_readback_unreadable"])
    model, version, build = identity
    hostname = re.findall(r"(?m)^Hostname:[ \t]+([A-Za-z0-9_.-]{1,63})[ \t]*$", status)
    mode = re.findall(r"(?m)^Virtual domain configuration:[ \t]+([^\n]+)$", status)
    vdom = re.findall(r"(?m)^Current virtual domain:[ \t]+([^\n]+)$", status)
    if len(hostname) != 1 or [item.strip() for item in mode] != ["disable"] or vdom != ["root"]:
        raise Rejected(["FortiOS session clear requires a verified single-VDOM root session"],
                       reason_codes=["clear_scope_unverified"])
    return model, f"{version} build{build}", hostname[0]


def clear_checksum(access, *, check=False):
    text = clear_query(access, fortios.SESSION_CHECKSUM, check=check)
    sections = re.split(r"(?m)^checksum[ \t]*$", text)
    digest = re.findall(r"(?m)^all:[ \t]+([0-9a-fA-F]{2}(?: [0-9a-fA-F]{2}){15})[ \t]*$",
                        sections[1]) if len(sections) == 2 else []
    if len(digest) != 1:
        raise Rejected(["the FortiOS configuration checksum could not be read"],
                       reason_codes=["clear_readback_unreadable"])
    return hashlib.sha256(bytes.fromhex(digest[0])).hexdigest()


def _scoped_session(access, *, all_endpoints=False):
    login = access.credential.login
    actions = fortios_scoped_actions
    text = clear_query(access, actions.SESSIONS)
    ssh_text = text
    if all_endpoints:
        # Verify the write SSH session separately from the other protocols checked below.
        lines = actions._lines(text)
        ssh_text = "\n".join(lines[:1] + [line for line in lines[1:] if line.split()[1:2] == ["ssh"]])
    rows = fortios_tab_admin.session_rows(ssh_text, [login])
    matches = [] if rows is None else rows[login]
    if not matches or any(row is None or not evidence["ingress"] for evidence, row in matches):
        raise actions.refuse("the FortiOS SSH session endpoints could not be verified", "fortios_session_source_unknown")
    if not all_endpoints:
        # A shared login can have several held SSH sessions. Protect the endpoints of every match.
        return [row[:3] for _, row in matches]
    endpoints = []
    for line in lines[1:]:
        fields = line.split()
        try:
            # A direct console row explicitly has no network device or remote endpoint.
            if (fields[1:3] == ["console", "N/A"]
                    and (len(fields) == 7 or len(fields) == 8 and fields[5] == "N/A")):
                datetime.datetime.fromisoformat(" ".join(fields[-2:]))
                continue
            if len(fields) != 8:
                raise ValueError
            interface, local = fields[2].split(":", 1)
            if not fortios_tab_admin.INGRESS.fullmatch(interface):
                raise ValueError
            endpoints.append((interface, fortios_tab_admin.endpoint(local)[0],
                              fortios_tab_admin.endpoint(fields[5])[0]))
        except ValueError:
            raise actions.unreadable("administrator sessions") from None
    return endpoints


def _scoped_protection(access, device, target):
    actions = fortios_scoped_actions
    if target.table == actions.ARP:
        sessions = _scoped_session(access, all_endpoints=True)
        command = f'show system interface "{target.interface}"'
        entry = fortios._single_entry(clear_query(access, command), fortios.INTERFACE_TABLE, target.interface)
        dedicated = entry.value("dedicated-to") if entry is not None else None
        if entry is None or dedicated not in (None, "none", "management"):
            raise actions.unreadable("dedicated management interface")
        endpoints = actions.protect_arp(target, sessions, clear_query(access, actions.GATEWAYS),
                                       device.protected, dedicated == "management")
        if target.address and _scoped_management_address(access, device, target.address):
            raise actions.refuse("the ARP target matches a management trusthost", "clear_protected_target")
        return endpoints
    if target.table == actions.QUARANTINE and target.op == "create":
        sessions = _scoped_session(access)
        if (ipaddress.ip_address(target.key) in actions.session_addresses(sessions)
                or _scoped_management_address(access, device, target.key)):
            raise actions.refuse("the banned-IP target is an SSH endpoint or matches a management trusthost",
                                 "clear_protected_target")
    return ()


def _scoped_management_address(access, device, key):
    address = ipaddress.ip_address(key)
    admins = fortios._admin_table(clear_query(access, fortios.QUERY_ADMINS))
    fortios_tab_admin.check_accounts_table(admins)
    networks = [net for entry in admins.entries.values()
                for net in fortios_tab_admin.networks(fortios_tab_admin.state(entry), address.version)]
    for sources in (getattr(device, "management_sources", None) or {}).values():
        networks.extend(ipaddress.ip_network(source) for source in sources)
    return any(address in net for net in networks)


def _scoped_read(access, target, *, check):
    actions = fortios_scoped_actions
    text = clear_query(access, target.read, check=check)
    if target.table == actions.QUARANTINE:
        return actions.ban_entry(text, target.key)
    if target.table == actions.ARP:
        return actions.arp_entries(text, target)
    if target.table == actions.BGP:
        return actions.bgp_neighbor(text, target.key)
    return actions.update_state(text, clear_query(access, actions.VERSIONS, check=check), clock(access))


def prepare_scoped(access, device, request, undo_plan=None):
    actions = fortios_scoped_actions
    target = actions.target(request)
    session_endpoints = _scoped_protection(access, device, target)
    before = _scoped_read(access, target, check=True)
    inverse = []
    if target.table == actions.QUARANTINE:
        if target.op == "create":
            if before is not None:
                raise actions.refuse("the IP is already banned", "plan_changed")
            inverse = [actions.delete_ban(target.key)]
            after = {"expiry-seconds": target.expiry, "cause": "ADMIN"}
            if undo_plan is not None:
                after = undo_plan["predicted"]["before"]
                restored = _scoped_restore(access, after)
                if restored != after:
                    raise actions.refuse("the original banned-IP clock parameters changed", "plan_changed")
                target = actions.target(request, restore=restored)
        else:
            if before is None:
                raise actions.refuse("the IP does not have a banned entry", "clear_no_entry")
            before = _scoped_restore(access, before)
            inverse = [actions.add_ban(target.key, before)]
            after = None
    elif target.table == actions.ARP:
        if session_endpoints.intersection(ipaddress.IPv4Address(ip) for ip in before):
            raise actions.refuse("the ARP scope contains a management session endpoint", "clear_protected_target")
        if not before:
            raise actions.refuse("the ARP scope has no entries", "clear_no_entry")
        if any(not entry["dynamic"] for entry in before.values()):
            raise actions.refuse("the ARP scope contains a static entry", "clear_protected_target")
        after = {}
    elif target.table == actions.BGP:
        if before is None:
            raise actions.refuse("the requested BGP peer is absent", "clear_no_entry")
        if before["state"] != "Established":
            raise actions.refuse("the BGP peer must be Established before a soft reset", "clear_scope_unverified")
        after = before
    else:
        # An automatic update can run while the operator reviews the plan. Take a new baseline before dispatch.
        before, after = {}, {}
    return target, before, after, inverse


def _scoped_restore(access, entry):
    actions = fortios_scoped_actions
    if entry["expires"] == "indefinite":
        duration, _ = actions.ban_times(entry)
    else:
        zone = actions.ban_zone(clear_query(access, actions.TIMEZONE))
        duration, _ = actions.ban_times(entry, zone, clock(access))
    return {**entry, "expiry-seconds": duration}


def run_scoped(runtime, access, device, record, request, undo_plan=None, *, host: AdminHost):
    execute = host.execute
    actions = fortios_scoped_actions
    plan = record["plan"]
    checked = plan["predicted"]["before"]
    try:
        target, before, after, inverse = prepare_scoped(access, device, request, undo_plan)
        observed = _scoped_read(access, target, check=False)
        if target.table == actions.QUARANTINE and observed is not None:
            observed = _scoped_restore(access, observed)
        if (checked != before or after != plan["predicted"]["after"] or [target.write] != plan["commands"]
                or inverse != plan["inverse"] or (target.table != actions.UPDATE and observed != before)
                or clear_checksum(access) != plan["snapshot_sha256"]):
            raise actions.refuse(execute.PLAN_CHANGED, "plan_changed")
        command = target.write
        zone = dispatched_at = None
        if target.table == actions.QUARANTINE and target.op == "create" and target.expiry:
            code = "undo_not_applicable" if undo_plan is not None else "fortios_timezone_unknown"
            zone = actions.ban_zone(clear_query(access, actions.TIMEZONE), code=code)
            dispatched_at = clock(access)
            if undo_plan is not None:
                _, seconds = actions.ban_times(after, zone, dispatched_at)
                command = actions.add_ban(target.key, {"expiry-seconds": seconds, "cause": after["cause"]})
    except AuditSessionLost:
        raise
    except Rejected as exc:
        execute.step(runtime, record, "change_refused", exc.reason_codes[0])
        return execute.finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return execute.finish(runtime, record, "rejected", "the FortiOS runtime preflight could not complete",
                               reason_code="clear_readback_unreadable")

    execute.step(runtime, record, "change_start")
    reason, success = "the runtime command could not be acknowledged", False
    refused_code = None
    try:
        if access.apply([command], execute.spec(record)) == 1:
            execute.step(runtime, record, "change_applied")
            applied_at = clock(access) if dispatched_at is not None else None
            success, reason = _scoped_readback(runtime, access, record, target, observed, dispatched_at,
                                               applied_at, zone)
    except Rejected as exc:
        reason = exc.reasons[0]
    except AuditSessionLost:
        raise
    except AccessError as exc:
        match = re.search(r"^line 1 was refused by the device: command parse error .*\bReturn code (-61)\b", str(exc))
        if exc.accepted_lines == 0 and match is not None:
            refused_code = match[1]
            reason = f"FortiOS refused the runtime command (CLI return code {refused_code})"
        else:
            reason = "the runtime command or its readback could not complete"
    except Exception:
        reason = "the runtime command or its readback could not complete"
    try:
        unchanged = clear_checksum(access, check=True) == plan["snapshot_sha256"]
    except Rejected:
        unchanged = False
    if not unchanged:
        success, reason = False, "the checksum of the FortiOS configuration could not be reconfirmed"
    if refused_code and unchanged:
        execute.step(runtime, record, "change_refused", reason)
        return execute.finish(runtime, record, "rejected", reason, reason_code="action_unsupported")
    execute.step(runtime, record, "postcheck_passed" if success else "postcheck_failed", reason)
    return execute.finish(runtime, record, "confirmed" if success else "unknown", reason,
                           verified_clear_config=unchanged)


def _scoped_readback(runtime, access, record, target, before, dispatched_at, applied_at, zone):
    actions = fortios_scoped_actions
    wait = {actions.BGP: 12, actions.UPDATE: 30}.get(target.table, 0)
    deadline = runtime.monotonic() + wait
    previous_timeout = access.read_seconds
    reason = "the runtime verification deadline elapsed"
    try:
        while True:
            if wait:
                remaining = deadline - runtime.monotonic()
                if remaining <= 0:
                    return False, reason
                per_read = remaining / (3 if target.table == actions.UPDATE else 1)
                access.read_seconds = per_read if previous_timeout is None else min(previous_timeout, per_read)
            after = _scoped_read(access, target, check=True)
            success, reason = actions.effect(record, target, before, after, dispatched_at, applied_at, zone)
            if wait and runtime.monotonic() > deadline:
                return False, reason or "the runtime verification deadline elapsed"
            if success or not wait or runtime.monotonic() + 1 >= deadline:
                return success, reason
            runtime.sleep(1)
    finally:
        access.read_seconds = previous_timeout


def with_clear_filter(access, target, firmware, action, *, check=False):
    """Install, read and remove a filter in one held SSH session."""
    def query(command):
        return clear_query(access, command, check=check)

    prefix = fortios.SESSION_FILTER
    if not fortios.clear_filter_matches(query(prefix)):
        raise Rejected(["the initial FortiOS session filter is not empty or is unreadable"],
                       reason_codes=["clear_scope_unverified"])
    failure = None
    try:
        for command in target.commands(firmware):
            query(command)
        return action(query)
    except Rejected as exc:
        failure = exc
        raise
    finally:
        try:
            query(prefix + " clear")
            if not fortios.clear_filter_matches(query(prefix)):
                raise ValueError
        except (Rejected, ValueError):
            if failure is not None:
                raise Rejected([*failure.reasons, "the FortiOS session filter reset could not be verified"],
                               reason_codes=[*failure.reason_codes, "fortios_clear_cleanup_unverified"]) from None
            raise Rejected(["the FortiOS session filter reset could not be verified"],
                           reason_codes=["fortios_clear_cleanup_unverified"]) from None


def clear_protected(query, entries, protected):
    policies = set(protected.get(fortios.POLICY_TABLE, ()))
    if any(str(entry["policy_id"]) in policies for entry in entries):
        raise Rejected(["the FortiOS session crosses a protected firewall policy"],
                       reason_codes=["clear_protected_target"])
    interfaces = {name.casefold() for table in (fortios.INTERFACE_TABLE, "interface")
                  for name in protected.get(table, ())}
    if not interfaces:
        return
    for index in sorted({index for entry in entries for index in entry["interface_indices"]}):
        rows = query(f'diagnose netlink interface list | grep "index={index} "')
        names = re.findall(rf"(?m)^if=(\S+)[ \t]+[^\n]*\bindex={index}(?=[ \t]|$)", rows)
        if len(names) != 1:
            raise Rejected(["a FortiOS session interface could not be verified"],
                           reason_codes=["clear_scope_unverified"])
        if names[0].casefold() in interfaces:
            raise Rejected(["the FortiOS session crosses a protected interface"],
                           reason_codes=["clear_protected_target"])


def clear_observe(query, target, *, protected=None):
    def verify_filter():
        if not fortios.clear_filter_matches(query(fortios.SESSION_FILTER), target):
            raise Rejected(["the FortiOS session filter does not match the requested scope"],
                           reason_codes=["clear_scope_unverified"])

    verify_filter()
    observed = fortios.clear_observation(target, query(fortios.SESSION_LIST))
    if query(fortios.SESSION_LIST + " expectation").strip() not in ("", "total session: 0", "total session 0"):
        raise Rejected(["the scoped FortiOS expectation table is not verifiably empty"],
                       reason_codes=["clear_scope_unverified"])
    clear_protected(query, observed["entries"], protected or {})
    verify_filter()
    return observed


def clear_checked_observation(access, target, firmware, *, protected=None):
    return with_clear_filter(access, target, firmware,
                             lambda query: clear_observe(query, target, protected=protected), check=True)


def _webhook(plan) -> bool:
    return fortios.webhook_firmware((plan or {}).get("firmware"))


def _request(plan, device, *, host: AdminHost) -> dict:
    profile = host.profiles.find_profile("fortios", plan["table"], plan["firmware"])
    return fortios.rest_inverse(profile, plan["op"], plan["key"], plan["inverse"], device.address)


def _webhook_preflight(access, device, snapshot_text, *, host: AdminHost) -> tuple:
    snapshot = fortios.Snapshot(snapshot_text, requests=host.request)
    reasons, runtime = [], None
    try:
        runtime = fortios.read_management_addresses(snapshot, access.query, device.address)
    except Rejected as exc:
        reasons.extend(exc.reasons)
    reasons.extend(fortios.webhook_prechecks(snapshot, device.address, getattr(access.credential, "kind", None),
                                             runtime))
    login = getattr(access.credential, "login", None)
    reasons.extend(fortios.write_permission(login, fortios.write_account_profile(snapshot, login)))
    port = None
    try:
        port = fortios.admin_sport(access.query(fortios.QUERY_GLOBAL))
    except Rejected as exc:
        reasons.extend(exc.reasons)
    holder = fortios.management_interface(snapshot, device.address, runtime)
    return reasons, port, holder[0] if holder else None


# E15 (1.0.16): the access group the write account (and with it the timed cli-script safeguard, which FortiOS 7.6
# runs without an access profile of its own) needs read-write for a table
WRITE_GROUPS = {"system snmp sysinfo": "sysgrp", fortios_redact.SNMP_COMMUNITY: "sysgrp",
                fortios.URL_ENTRIES_TABLE: "utmgrp"}
WRITE_PERMISSION = "fortios_write_permission_required"


def _write_group(snapshot, login, table) -> None:
    """The write account's access profile grants the group of the table read-write (super_admin grants every group).
    A custom group, an unidentified account or an unreadable profile refuses the write."""
    name = fortios.write_account_profile(snapshot, login)
    if name is None:
        raise Rejected(["the snapshot does not identify the write account's access profile for " + table],
                       reason_codes=[WRITE_PERMISSION])
    if name == "super_admin":
        return
    group = WRITE_GROUPS[table]
    profile = (snapshot.entries("system accprofile") or {}).get(name)
    value = None if profile is None else profile.value(group, "none")
    if value != "read-write":
        raise Rejected(["the write account %s needs %s read-write in its access profile %s for %s (it has %s)"
                        % (login, group, name, table, value or "no readable profile")],
                       reason_codes=[WRITE_PERMISSION])


def plan_prechecks(access, device, plan, snapshot_text="", *, preview_details=None, host: AdminHost) -> list:
    if plan["table"] in fortios_tab_admin.MANAGEMENT_TABLES:
        fortios_tab_admin.verify_management_inventory(access)
    if plan["table"] == fortios_tab_admin.API_TABLE:
        if access.credential.kind != "password":
            raise fortios_tab_admin.refuse("API administrator writes need a password write credential")
        status = access.query("get log memory setting")
        if not re.search(r"(?m)^status\s*:\s*enable[ \t]*$", status):
            raise fortios_tab_admin.refuse("API administrator writes need FortiOS memory event logging")
        fortios_tab_admin.api_events(access)
        plan["api_checksum"] = fortios_tab_admin.api_checksum(access)
    if fortios_ntp.applies(plan):
        fortios_ntp.clock(access.query, time.monotonic, admission=True)
        _ntp_events(access)
    if plan["table"] in fortios.SWITCH_PORT_TABLES:
        key = plan["key"]
        basis = None if snapshot_text else {"mode": None, "fortilink": None,
                                            "error": "port mode: the plan has no configuration snapshot"}
        if plan.get("oneshot") and port_protected("fortios", key, (device.audit_policy or {}).get("protected_ports", ())):
            raise Rejected(["the managed switch port is protected by audit policy"], reason_codes=["port_protected"])
        if snapshot_text:
            snapshot = fortios.load(snapshot_text, plan["firmware"], requests=host.request)
            if plan.get("oneshot"):
                _protect_management_vlans(snapshot, device, key)
                if host.port_guard.enforced(plan):
                    # the configuration facts of the port check from the snapshot of the plan (no new read)
                    basis = guard_basis((snapshot.entries(fortios.SWITCH_PORT) or {}).get(key),
                                        snapshot.entries("system interface"),
                                        snapshot.entries(fortios.PHASE1_TABLE) or {},
                                        snapshot.entries(EXTENDER_TABLE) or {})
            name = fortios.write_account_profile(snapshot, access.credential.login)
            profile = (snapshot.entries("system accprofile") or {}).get(name)
            if profile is not None and profile.value("wifi", "none") in ("none", "read"):
                raise Rejected(["the write account needs Read/Write access to WiFi & Switch Controller"],
                               reason_codes=["fortiswitch_write_permission_required"])
        plan["cycle_state"] = switch_port_preflight(access, plan, basis=basis, host=host)
        if "downstream_switch" in plan["cycle_state"]:
            plan["prechecks"].append(f"Port {key} has a downstream switch. The outage affects all devices behind it.")
    if plan["table"] == fortios_tab_wifi.WTP_PROFILE:
        plan["wireless_impact"] = wireless_impact(access, plan, snapshot_text, preview_details, host=host)
    if plan["table"] == fortios_tab_wifi.WTP and _ap_online(access, [plan["key"]]):
        if plan.get("endpoint_impact") != plan["key"]:
            raise Rejected(["endpoint_impact must name the connected access point"],
                           reason_codes=["endpoint_impact_required"])
    if snapshot_text and plan["table"] in WRITE_GROUPS:
        _write_group(fortios.load(snapshot_text, plan["firmware"], vdom=plan.get("vdom"), requests=host.request),
                     access.credential.login, plan["table"])
    reasons = []
    if plan["table"] == fortios.ROUTE6_TABLE and fortios_tables.hooks(plan["table"]) is not None and \
            not fortios.management_ipv4(device.address, getattr(device, "check_address", None)):
        # IPv6 routes change only while the sessions of Admin run over IPv4
        raise Rejected(["an IPv6 static route is changed only while Admin reaches the device over IPv4 literals"
                        " (address and check_address)"], reason_codes=["fortios_route6_protected"])
    fields = plan.get("predicted", {}).get("after") or {}
    if plan["table"] == fortios.POLICY_TABLE and plan["op"] != "move":
        for name in fortios.l1_fortios.tokenize(fields.get("internet-service-name", "")):
            command = 'show %s "%s"' % (fortios.ISDB_TABLE, name)
            if _nat_read(access, command, fortios.ISDB_TABLE, name, host=host) is None:
                raise Rejected(["the named Internet Service does not exist"],
                               reason_codes=["fortios_policy_internet_service_missing"])
    # a runtime action (fortios_scoped_actions) installs no safeguard: it is returned by its own undo, and its
    # firmware and scope come from the live identity reads of both accounts, not from a configuration snapshot
    if _webhook(plan) and not plan.get("oneshot") and plan["table"] not in fortios_scoped_actions.TABLES:
        reasons.extend(_webhook_preflight(access, device, snapshot_text, host=host)[0])
        try:
            _request(plan, device, host=host)
        except Rejected as exc:
            reasons.extend(exc.reasons)
        if log_guarded(plan):
            exposed = (fortios.safeguard_log_exposure_text(snapshot_text, requests=host.request) if snapshot_text
                       else ["the configuration that shows the log exports and the log readers was not read"])
            if exposed:
                raise Rejected(reasons + ["the webhook safeguard token would reach the FortiOS event log or the"
                                          " automation action outside its owners: " + "; ".join(exposed)],
                               reason_codes=[fortios.LOG_EXPOSED])
    return reasons


def log_guarded(plan) -> bool:
    """The webhook safeguard of this plan needs restricted access to the event log and its exports (the IPsec
    tables): the check runs before the safeguard is installed, and the record names the check and the revocation."""
    return _webhook(plan) and not plan.get("oneshot") and plan.get("table") in fortios.LOG_GUARDED_TABLES


WRITE_BUDGET_SECONDS = 20


def batch_read_error(exc):
    if re.search(r"timed out|timeout", str(exc), re.IGNORECASE):
        return Rejected(["the FortiOS profile batch preflight read timed out"],
                        reason_codes=["fortios_batch_read_timeout"])
    return Rejected(["the FortiOS profile batch preflight read could not complete"],
                    reason_codes=["fortios_batch_read_unreadable"])


def batch_prechecks(access, device, plan, snapshot_text, earlier, *, undo=False, host: AdminHost):
    """Check the step against the current device: the plan prechecks and the starting state seen by the check account."""
    try:
        reasons = plan_prechecks(access, device, plan, snapshot_text, host=host)
        if reasons:
            raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])
        observed = observe(access, plan, before=True, host=host)
    except AuditSessionLost:
        raise
    except AccessError as exc:
        raise batch_read_error(exc) from None
    except Rejected:
        raise
    except Exception as exc:
        raise batch_read_error(exc) from None
    if host.engine.observed_state(plan, observed) != host.engine.check_view(plan, plan["predicted"]["before"]):
        raise Rejected(["the check account sees the object in another state than the planned starting state"],
                       reason_codes=[DEVICE_STATE_CHANGED])


def before_write(access, record, left, device):
    """None when a batch step may be written: the own safeguard is still installed and enough of its time is left
    for the write, the readback and the confirmation margin; else the reason (nothing is written then)."""
    needed = WRITE_BUDGET_SECONDS + device.confirm_margin_seconds
    if left < needed:
        return "%d s of the safeguard left, %d s needed to write, read back and confirm" % (max(left, 0), needed)
    if safeguard_disarmed(access, record):
        return "the own safeguard is no longer installed"
    return None


def safeguard_preflight(access, device, snapshot_text, firmware, *, host: AdminHost) -> str:
    if getattr(device, "vdom", None) is not None and fortios.webhook_firmware(firmware):
        raise Rejected(["the FortiOS REST safeguard has no verified VDOM inverse"],
                       reason_codes=["safeguard_no_rest_inverse"])
    if not fortios.webhook_firmware(firmware):
        return "not used: firmware %s keeps the cli-script safeguard" % firmware
    reasons, port, holder = _webhook_preflight(access, device, snapshot_text, host=host)
    if reasons:
        raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])
    return ("the safeguard webhook can call %s on HTTPS port %s through interface %s; preview and apply check"
            " the table and the request" % (device.address, port, holder))


def ports(access, table: str):
    return None


def leftovers(access) -> list:
    return fortios.leftover_safeguards(access.query(fortios.QUERY_STITCHES))


def _raw(access, command):
    # the own safeguard objects (script, webhook body, header and key) are compared with the plan over
    # the unredacted answer; the comparisons return fixed problem texts or a bool, never a value of the answer
    return getattr(access, "raw_query", access.query)(command)


def _answers(access, change_id: str) -> dict:
    return {kind: _raw(access, command) for kind, command in fortios.safeguard_queries(change_id).items()}


def _webhook_answers(access, change_id: str, parts=fortios.WEBHOOK_PARTS) -> dict:
    queries = fortios.webhook_queries(change_id)
    return {part: _raw(access, queries[part]) for part in parts}


def _install_webhook(access, record, plan, device, spec, *, host: AdminHost) -> list:
    change_id, fire_at = record["change_id"], record["safeguard"]["fire_at"]
    request = _request(plan, device, host=host)
    port = fortios.admin_sport(access.query(fortios.QUERY_GLOBAL))
    access.apply(fortios.render_webhook_identity(change_id, device.address, plan["table"]), spec)
    token = fortios.api_key(access.generate_api_key(fortios.render_key_request(change_id), spec))
    try:
        access.apply(fortios.render_webhook_safeguard(change_id, request, port, token, fire_at), spec)
    except AuditSessionLost:
        raise
    except Exception as exc:
        if isinstance(exc, AccessError) and token in str(exc):
            raise AccessError(str(exc).replace(token, "<token>"), exc.accepted_lines) from None
        raise
    return fortios.webhook_state(change_id, _webhook_answers(access, change_id), request, port, token, fire_at,
                                 device.address, plan["table"])


def _install(access, record, plan, device, spec, *, host: AdminHost) -> list:
    if _webhook(plan):
        return _install_webhook(access, record, plan, device, spec, host=host)
    lines = fortios.render_safeguard(record["change_id"], plan["inverse"], record["safeguard"]["fire_at"])
    access.apply(fortios_write_scope.wrap(None, lines) if "vdom" in plan else lines, spec)
    return fortios.safeguard_state(record["change_id"], _answers(access, record["change_id"]), plan["inverse"],
                                   record["safeguard"]["fire_at"])


# The countdown of the enrollment self-test, which only proves the timed return. The trigger has a time in seconds.
ENROLLMENT_SECONDS = 60


def install_safeguard(access, record, plan, device, spec, *, host: AdminHost) -> list:
    problems = _install(access, record, plan, device, spec, host=host)
    configured = getattr(getattr(access, "device", None), "safeguard_seconds", 0)
    if problems or record.get("kind") != "enrollment" or record["safeguard"]["seconds"] >= configured:
        return problems
    # The write, its readback and one more snapshot have to fit in what the installation left of the short countdown.
    # Nothing is written yet, so a slower device gets the configured countdown, once.
    needed = WRITE_BUDGET_SECONDS + getattr(access, "_fortios_snapshot_seconds", 0)
    now = clock(access)
    if (host.execute.fire_at(record) - now).total_seconds() >= needed:
        return problems
    if not remove_safeguard(access, record, spec):
        return ["the safeguard with the short countdown could not be removed"]
    fire_at = clock(access) + datetime.timedelta(seconds=configured)
    record["safeguard"].update(fire_at=fire_at.strftime(FIRE_AT_FORMAT), seconds=configured)
    return _install(access, record, plan, device, spec, host=host)


# The immediate return writes the inverse of the plan. The one-shot stitch stays installed until a snapshot proves the
# state before: both write the same inverse, so the order in which they run does not matter.
REVERT_NOW_KEEPS_SAFEGUARD = True
REVERT_NOW_OBJECT_ONLY = True
REVERT_NOW_SECONDS = 60
# Accounts and their rights are verified only after the timed return (slots, API checksum, new logins).
RETURN_WAITS = frozenset((fortios_tab_admin.TABLE, *fortios_tab_admin.MANAGEMENT_TABLES))
# A return of the path to the device is proven by a new login before the safeguard goes.
MANAGEMENT_PATH = frozenset((fortios.INTERFACE_TABLE, fortios.ROUTE_TABLE, fortios.ROUTE6_TABLE,
                             *fortios_path_profiles.TABLE_NAMES))


def _changed_tables(plan) -> set:
    if "schema_plan" in plan:
        return {step["operation"]["path"] for step in plan["schema_plan"]["operations"]}
    return {step["table"] for step in plan.get("batch_steps", [plan])}


def _touches(changed, tables) -> bool:
    return any(name == table or name.startswith((table + "/", table + " ")) for name in changed for table in tables)


def revert_now(access, record, spec, *, host: AdminHost) -> bool:
    """Write the inverse once, only over the own change. FortiOS does not show whether its stitch ran, so only the
    snapshot decides, also when the device refuses a line because the timed return came first."""
    plan = record["plan"]
    changed = _changed_tables(plan)
    if _touches(changed, RETURN_WAITS):
        return False

    def verified(text, side):
        return host.engine.verify(plan, text, expect=side)

    text = access.snapshot().encode("utf-8")
    if not verified(text, "before")["object_matches"]:
        if not verified(text, "after")["object_matches"]:
            return False
        try:
            access.apply(plan["inverse"], spec)
        except AuditSessionLost:
            raise
        except Exception:
            if not verified(access.snapshot().encode("utf-8"), "before")["object_matches"]:
                raise
    if plan.get("policy_uuid_generated"):
        from .batch import checked_policy_return

        returned = verified(access.snapshot().encode("utf-8"), "before")
        warnings = checked_policy_return(access, plan, returned, host=host)
        if warnings:
            record["warnings"] = warnings
    if _touches(changed, MANAGEMENT_PATH):
        login = getattr(access, "base", access)
        login.space_fortios_login(fresh=True)
        login.fresh_fortios_query(fortios.QUERY_CLOCK)
    return True


def remove_safeguard(access, record, spec) -> bool:
    if _webhook(record.get("plan")):
        return remove_remaining(access, record, spec)
    try:
        _remove_cli_safeguard(access, record, spec, fortios.SAFEGUARD_PARTS)
    except Exception:
        pass
    return safeguard_absent(access, record)


def safeguard_absent(access, record) -> bool:
    if _webhook(record.get("plan")):
        try:
            return fortios.webhook_absent(record["change_id"], _webhook_answers(access, record["change_id"]))
        except Exception:
            return False
    try:
        return fortios.safeguard_absent(record["change_id"], _answers(access, record["change_id"]))
    except Exception:
        return False


def _remove_webhook_parts(access, record, spec, parts) -> bool:
    change_id = record["change_id"]
    renew = getattr(access, "renew_lost_session", None)
    if renew is not None:
        # an installation interrupted after the device issued the key closes the held session (the answer was not
        # read): the removal of the API user, its profile and key logs in again instead of failing on the closed one
        renew()
    try:
        answers = _webhook_answers(access, change_id, parts)
        present = [part for part in parts if not fortios.webhook_absent(change_id, answers, (part,))]
        if present:
            access.apply(fortios.render_webhook_removal(change_id, present), spec)
    except Exception:
        pass
    try:
        return fortios.webhook_absent(change_id, _webhook_answers(access, change_id, parts), parts)
    except Exception:
        return False


def cleanup_pending(record):
    """The instruction an unknown result names when the removal of an unverified webhook safeguard failed: its API
    user, access profile and key may remain on the device until recover removes them (None for the cli-script)."""
    if not _webhook(record.get("plan")):
        return None
    names = fortios.webhook_names(record["change_id"])
    # the audit takes at most 200 printable ASCII characters (both names have 25)
    return ("API user %s, access profile %s and their key may remain on the device; it stays blocked: run admin"
            " recover for this device" % (names["api-user"], names["accprofile"]))


def revoke_token(access, record, spec):
    if not _webhook(record.get("plan")):
        return None
    return _remove_webhook_parts(access, record, spec, ("user", "profile"))


def remove_remaining(access, record, spec) -> bool:
    if _webhook(record.get("plan")):
        return _remove_webhook_parts(access, record, spec, fortios.WEBHOOK_PARTS)
    names = fortios.safeguard_names(record["change_id"])
    try:
        answers = _answers(access, record["change_id"])
        parts = [part for part in fortios.SAFEGUARD_PARTS
                 if not fortios._entry_absent(answers[part], "system automation-" + part, names[part])]
        if parts:
            _remove_cli_safeguard(access, record, spec, parts)
    except Exception:
        pass
    return safeguard_absent(access, record)


def _remove_cli_safeguard(access, record, spec, parts):
    lines = fortios.render_safeguard_removal(record["change_id"], parts)
    access.apply(fortios_write_scope.wrap(None, lines) if "vdom" in (record.get("plan") or {}) else lines, spec)


def _ntp_events(access):
    try:
        events = access.query(fortios_ntp.EVENTS)
        if (re.search(r"(?m)^\s*\d+ logs? returned\.\s*$", events) and "--More--" not in events
                and not fortios.cli_error("\n" + events)):
            return events
    except Exception:
        pass
    raise Rejected(["the FortiOS event log cannot be read for the NTP safeguard"],
                   reason_codes=["fortios_service_readback_unreadable"])


def ntp_completion_observed(access, names, scheduled, observed) -> bool:
    # 46600 is the start event; the event log has no completion entry. The completion is read from autod
    # (ntp_fired_observed).
    return False


def ntp_fired_observed(access, names, fire_at) -> bool:
    """The one-shot of the safeguard ran its action (fortios_ntp.autod_fired); after a clock step past the fire time
    the event log held no start entry, so this scheduler state is the proof of start and completion (measured)."""
    try:
        text = access.query(fortios_ntp.AUTOD)
    except Exception:
        return False
    return fortios_ntp.autod_fired(text, names, fire_at)


def ntp_pending_observed(access, names, fire_at) -> bool:
    """The configured objects survive firing and a missing log entry does not prove that the one-shot is armed; the
    proof is the scheduler state of autod (fortios_ntp.autod_pending). An unreadable answer proves nothing."""
    try:
        text = access.query(fortios_ntp.AUTOD)
    except Exception:
        return False
    return fortios_ntp.autod_pending(text, names, fire_at)


def safeguard_state(access, record, plan, sample) -> str:
    """Read the state of the NTP safeguard named by this operation."""
    scheduled = fortios_ntp.scheduled_utc(record["safeguard"], sample.zone)
    change_id = record["change_id"]
    names = fortios.safeguard_names(change_id)
    try:
        events = _ntp_events(access)
    except Rejected:
        return "unknown"
    started = fortios_ntp.firing_started(events, names, scheduled, sample.utc)
    completed = started and ntp_completion_observed(access, names, scheduled, sample.utc)
    if not completed and ntp_fired_observed(access, names, record["safeguard"]["fire_at"]):
        started = completed = True
    future = sample.utc < scheduled
    installed = False
    if not started and future:
        answers = _answers(access, change_id)
        stitch = fortios._single_entry(answers.get("stitch", ""), "system automation-stitch", names["stitch"])
        actions = None if stitch is None else stitch.section("actions")
        installed = (actions is not None and len(actions.entries) == 1
                     and not fortios.safeguard_state(change_id, answers, plan["inverse"],
                                                      record["safeguard"]["fire_at"])
                     and ntp_pending_observed(access, names, record["safeguard"]["fire_at"]))
    return fortios_ntp.state(installed=installed, future=future, started=started, completed=completed)


def safeguard_disarmed(access, record) -> bool:
    names = fortios.safeguard_names(record["change_id"])
    try:
        answer = access.query(fortios.safeguard_queries(record["change_id"])["stitch"])
        return fortios._entry_absent(answer, "system automation-stitch", names["stitch"])
    except Exception:
        return False


# FortiOS keeps a one-shot automation stitch configured after it ran: the firing is never observed, so the adapter has
# no safeguard_fired and the settlement after expiry decides from the state of the object (execute._wait_for_proof)
FIRING_OBSERVED = False


def observe(access, plan, *, before=False, host: AdminHost):
    if plan["table"] in fortios.SWITCH_PORT_TABLES:
        serial, _port = plan["key"].split(":")
        text = _switch_query(access, f"show {fortios.MANAGED_SWITCH} {serial}")
        return fortios.shown_switch_port(text, plan["key"], requests=host.request)
    if "policy_order" in plan:
        try:
            text = access.check_query("show firewall policy")
            root = fortios.parse_snapshot(text)
            if set(root.sub) != {fortios.POLICY_TABLE} or fortios.cli_error("\n" + text):
                raise Rejected(["the answer does not contain one complete firewall policy table"],
                               reason_codes=[ANSWER_UNREADABLE])
            section = root.section(fortios.POLICY_TABLE)
            order = fortios.policy_order(section, text)
        except Exception as exc:
            if isinstance(exc, TimeoutError) or any(marker in str(exc).lower()
                                                     for marker in ("timed out", "idle timeout")):
                raise Rejected(["the check account firewall policy read timed out"],
                               reason_codes=["fortios_policy_read_timeout"]) from None
            raise Rejected(["the check account could not read the complete firewall policy order"],
                           reason_codes=["fortios_policy_order_unreadable"]) from None
        if order != plan["policy_order"]["before" if before else "after"]:
            raise Rejected(["the check account sees a different firewall policy order"],
                           reason_codes=["fortios_policy_order_changed"])
        if "policy_move_sha256" in plan:
            entry = section.entries[plan["key"]]
            if fortios.policy_move_digest(entry) != plan["policy_move_sha256"]:
                raise Rejected(["the check account sees different firewall policy configuration"],
                               reason_codes=["fortios_policy_order_changed"])
            return fortios._shown_attributes(entry, requests=host.request)
    if fortios.rename_plan(plan):
        return observe_rename(access, plan, host=host)
    registered = fortios_tables.hooks(plan["table"])
    if registered is not None:
        return _observe_registered(access, plan, registered, host=host)
    if plan["table"] in fortios.NESTED:
        command = "show %s %s" % (fortios.NESTED[plan["table"]][0], fortios.split_nested(plan["table"], plan["key"])[0])
    else:
        command = 'show %s "%s"' % (plan["table"], plan["key"])
    if plan["table"] in fortios.NAT_TABLES:
        return _nat_read(access, command, plan["table"], plan["key"], host=host)
    if plan["table"] == fortios.PHASE2_TABLE:
        status, answer = _ipsec_check(access, command)
        try:
            state = fortios.shown_object(answer, plan["table"], plan["key"], requests=host.request)
        except Rejected:
            raise fortios.ipsec_refused("the check account returned incomplete Phase 2 configuration",
                                        "clear_readback_unreadable") from None
        if status != 0 and state is not None:
            raise fortios.ipsec_refused("the check account refused the Phase 2 read", "clear_readback_unreadable")
        return state
    answer = access.check_query(command)
    return fortios.shown_object(answer, plan["table"], plan["key"], requests=host.request)


def observe_rename(access, plan, *, host: AdminHost):
    """The check account read of a renamed firewall address: both names are read; the attributes of the one
    that exists come back with their name, none means absent, both is no state a rename can leave (refused)."""
    found = []
    for side in ("before", "after"):
        name = plan["predicted"][side][fortios.RENAME]
        state = fortios.shown_object(access.check_query('show %s "%s"' % (fortios.ADDRESS_TABLE, name)),
                                     fortios.ADDRESS_TABLE, name, requests=host.request)
        if state is not None:
            found.append(dict(state, **{fortios.RENAME: name}))
    if len(found) > 1:
        raise Rejected(["the check account sees the firewall address under both names of the rename"],
                       reason_codes=[DEVICE_STATE_CHANGED])
    return found[0] if found else None


def readback_command(plan, registered) -> str:
    """show <table> (singleton), show <parent> <parent id> (nested), show <table> "<key>" (object)."""
    if registered.readback_command is not None:
        return registered.readback_command(plan)
    if registered.kind == "singleton":
        return "show " + plan["table"]
    if registered.kind == "nested":
        parent_table, _child = registered.parent
        parent = fortios.split_nested(plan["table"], plan["key"])[0]
        return "show %s %s" % (parent_table, parent if parent.isdigit() else '"%s"' % parent)
    return 'show %s "%s"' % (plan["table"], plan["key"])


def _observe_registered(access, plan, registered, *, host: AdminHost):
    """The check account read of a registered table in the held session; an incomplete or refused answer carries the
    readback reason code of the table. The API account precheck reads the target in the held write session,
    since the independent read-only session can verify the inventories and events but cannot see the target."""
    command = readback_command(plan, registered)
    try:
        if plan["table"] == fortios_tab_admin.API_TABLE:
            rc, answer = access.query_status(command)
            if rc and not fortios._answers_not_found(answer):
                raise Rejected(["the write account could not read the API administrator"],
                               reason_codes=[ANSWER_UNREADABLE])
        else:
            answer = access.check_query(command)
        if registered.readback_parse is not None:
            return registered.readback_parse(answer, plan)
        return fortios.shown_registered(answer, plan["table"], plan["key"], requests=host.request)
    except Rejected as exc:
        if registered.readback_code is None:
            raise
        raise Rejected(exc.reasons, reason_codes=[registered.readback_code]) from None


def verify_management_readback(access, plan, deadline, *, host: AdminHost):
    fortios_tab_admin.verify_management_inventory(access)
    registered = fortios_tables.hooks(plan["table"])
    access.space_fortios_login(fresh=True, deadline=deadline)
    command = readback_command(plan, registered)
    if plan["table"] == fortios_tab_admin.PROFILE_TABLE:
        command = command.replace("show ", "show full-configuration ", 1)
    # Full API account configuration emits an encrypted api-key even for a keyless account.
    # The scoped ordinary show distinguishes a configured key from that default.
    answer = access.fresh_fortios_query(command, allow_missing=True)
    if plan["table"] == fortios_tab_admin.PROFILE_TABLE:
        # Full configuration includes options outside the managed profile. The scoped ordinary show
        # inventory above compares those options with the write session.
        return _verify_full_access_profile(registered, answer, plan, host=host)
    attrs = fortios.shown_registered(answer, plan["table"], plan["key"], requests=host.request)
    state = host.engine.observed_state(plan, attrs)
    if state != host.engine.check_view(plan, plan["predicted"]["after"]):
        raise Rejected(["the new FortiOS write session did not see the expected API administrator state"],
                       reason_codes=[fortios_tab_admin.MANAGEMENT_READBACK])
    return state


def _verify_full_access_profile(registered, answer, plan, *, host: AdminHost):
    profile = host.profiles.find_profile("fortios", plan["table"], plan["firmware"])
    attrs = fortios.shown_registered(answer, registered.table, plan["key"], requests=host.request)
    state = None if attrs is None else host.engine.observed_state(
        plan, {name: value for name, value in attrs.items() if name in profile.attributes}
    )
    if state != host.engine.check_view(plan, plan["predicted"]["after"]):
        raise fortios_tab_admin.refuse("the new FortiOS write session did not see the expected access profile state",
                                      fortios_tab_admin.MANAGEMENT_READBACK)
    return state


def api_write_commands(commands):
    """Keep passwords out of the plan and answer a verification prompt only when FortiOS presents it."""
    return [("password", line) if line.strip() == "next" or line.lstrip().startswith("delete ") else line
            for line in commands]


def _nat_read(access, command, table, key, *, host: AdminHost):
    try:
        status, answer = access.check_query_status(command)
    except Exception as exc:
        timed_out = isinstance(exc, TimeoutError) or "timeout" in str(exc).lower() or "timed out" in str(exc).lower()
        code = "fortios_nat_read_timeout" if timed_out else "fortios_nat_read_unreadable"
        raise Rejected(["the check account could not read the FortiOS NAT configuration"],
                       reason_codes=[code]) from None
    try:
        state = fortios.shown_object(answer, table, key, requests=host.request)
        if status not in (0, 1) or status and state is not None:
            raise Rejected(["the check account returned a CLI failure"], reason_codes=[ANSWER_UNREADABLE])
    except Rejected:
        raise Rejected(["the check account returned incomplete or refused FortiOS NAT configuration"],
                       reason_codes=["fortios_nat_read_unreadable"]) from None
    return state


def _ipsec_check(access, command):
    try:
        return access.check_query_status(command)
    except Exception as exc:
        timed_out = isinstance(exc, TimeoutError) or "timed out" in str(exc).lower()
        code = "fortios_ipsec_read_timeout" if timed_out else "clear_readback_unreadable"
        raise fortios.ipsec_refused("the check account could not read the scoped IPsec output", code) from None


def observe_ipsec(access, target):
    # Ask FortiOS for the selector status rows only.
    command = "diag vpn tunnel list name " + target[1] + r" | grep '^proxyid\|^ *SA:'"
    status, answer = _ipsec_check(access, command)
    if status != 0:
        raise fortios.ipsec_refused("the check account refused the scoped IPsec read", "clear_readback_unreadable")
    # FortiOS may add a space and backspace where the echoed input wraps at the terminal edge.
    echo, _, body = answer.partition("\n")
    if echo.replace(" \b", "").rstrip("\r") == command:
        answer = body
    observed = fortios.ipsec_observation(answer, target, lifetimes=True)
    expiry = observed.pop("sa_expiry_seconds")
    return observed, expiry


def prepare_ipsec(access, device, snapshot_text, target, *, host: AdminHost):
    snapshot = fortios.load(snapshot_text, device.firmware, requests=host.request)
    fortios.ipsec_target_prechecks(snapshot, target, device.protected)
    config = observe(access, {"table": fortios.PHASE2_TABLE, "key": target[0]}, host=host)
    if config is None or config["phase1name"] != target[1]:
        raise fortios.ipsec_refused("the check account did not confirm the Phase 2 parent", "clear_readback_unreadable")
    return observe_ipsec(access, target)[0]


def recover_ipsec(access, spec, target, plan, sleep):
    before = plan["predicted"]["before"]
    commands = plan["commands"]
    readback = {"down_observed": None, "sas_replaced": None, "after": None}
    fresh, expiry_before = observe_ipsec(access, target)
    if fresh != before:
        return readback
    if before["up"]:
        try:
            if access.apply(commands[:1], spec) == 1:
                readback["down_observed"] = False
                readback["sas_replaced"] = False
                for attempt in range(4):
                    if attempt:
                        sleep(0.25)
                    observed, expiry = observe_ipsec(access, target)
                    if observed == dict(before, up=False):
                        readback["down_observed"] = True
                        break
                    # A peer may negotiate before the first probe. The remaining lifetime of every
                    # replacement SA must exceed that of every original SA, allowing for rounding.
                    if observed == before and expiry and min(expiry) > max(expiry_before) + 2:
                        readback["sas_replaced"] = True
                        break
        except Exception:
            # Try bring-up even if acceptance or the intermediate read could not be determined.
            readback["down_observed"] = False
    if access.apply(commands[-1:], spec) != 1:
        return readback
    for attempt in range(10):
        if attempt:
            sleep(1)
        observed, _expiry = observe_ipsec(access, target)
        readback["after"] = observed
        if observed == plan["predicted"]["after"]:
            break
    return readback


def foreign_sessions(access, device) -> int:
    own = {access.credential.login, access.check_credential.login}
    return fortios.foreign_sessions(access.query(fortios.QUERY_SESSIONS), own)


def wireless_station(access, target, protected, *, check=False):
    station = fortios_ap.stations(clear_query(access, fortios_ap.STATIONS, check=check)).get(target.key)
    if station is None:
        return {"entries": []}
    bssids = fortios_ap.bss(clear_query(access, fortios_ap.BSS, check=check))
    return {"entries": [fortios_ap.station_scope(station, bssids, protected)]}


def _ap_online(access, aps):
    text = clear_query(access, "get wireless-controller wtp-status", check=True)
    status = _wtp_status(text)
    return [ap for ap in aps if ap in status and status[ap][0] == "Connected"]


def _radio_bssids(access, radio, vap, aps):
    targets = fortios_ap.bss(clear_query(access, fortios_ap.BSS, check=True))
    return {mac: row["ap"] for mac, row in targets.items()
            if row["ap"] in aps and row["radio"] == radio and row["vap"] == vap}


def wireless_impact(access, plan, snapshot_text, preview_details, *, host: AdminHost):
    radio, vap, enabled = fortios_tab_wifi.radio_change(plan["predicted"]["before"], plan["predicted"]["after"])
    snapshot = fortios.load(snapshot_text, plan["firmware"], requests=host.request)
    aps = fortios_tab_wifi.radio_aps(snapshot, plan["key"], radio)
    online = _ap_online(access, aps) if aps else []
    bssids = _radio_bssids(access, radio, vap, aps) if online else {}
    if set(bssids.values()) != (set() if enabled else set(online)):
        raise fortios_ap.unreadable()
    clients = []
    if bssids:
        try:
            stations = fortios_ap.stations(clear_query(access, fortios_ap.STATIONS, check=True))
            clients = sorted(mac for mac, row in stations.items() if row["bssid"] in bssids)
        except Rejected:
            clients = None
    if preview_details is not None:
        preview_details["clients"] = clients
    return {"radio": radio, "vap": vap, "enabled": enabled, "access_points": aps, "online": online,
            "client_count": None if clients is None else len(clients)}


def verify_wireless_broadcast(access, plan, poll):
    impact = plan["wireless_impact"]
    online = impact["online"]
    if not impact["access_points"]:
        return
    while True:
        current = _ap_online(access, impact["access_points"])
        active = _radio_bssids(access, impact["radio"], impact["vap"], current) if current else {}
        if current == online and set(active.values()) == (set(online) if impact["enabled"] else set()):
            return
        if not poll():
            raise Rejected(["FortiOS did not report the expected VAP on the affected access points"],
                           reason_codes=["clear_readback_unreadable"])


def observe_clear(access, target):
    """Every DHCP lease of the device, read with the check account."""
    return fortios_lease.observation(access.check_query(target.read))


def preview_leases(access, plan):
    """The preview of a change of a DHCP address range shows the current leases of that range (a new read of the
    lease list by the check account, only in the preview; see fortios_lease.range_leases). Returns None for any other
    plan, else the count, which the preview reports as dhcp_leases and in one line of its prechecks."""
    if plan.get("platform") != "fortios" or plan.get("table") != fortios_lease.RANGE_TABLE \
            or plan.get("op") not in ("create", "update", "delete"):
        return None
    try:
        text = access.check_query(fortios_lease.LIST)
    except Exception:
        text = None
    count, line = fortios_lease.range_leases(plan, text)
    plan["prechecks"].append(line)
    return count


TABLES = {"port-bounce": fortios.SWITCH_BOUNCE, "poe-cycle": fortios.SWITCH_POE_CYCLE}
# Observation windows of a FortiSwitch port bounce through FortiLink (NetOps 1.0.19). The FortiGate passes the port
# status to the managed switch over FortiLink, and port-stats shows it only when the switch has applied it. Measured
# from the write to the first matching readback: 4.9 s down and 11 s up (FortiGate-60F, NetOps 1.0.18), 6.7 s down and
# 27.9 s up on the primary of an HA FortiGate-80F 8.0.3 reached over a VPN, where in another bounce the first
# matching down-state readback came about 22 s after the write. The wait ends at the first matching sample (about
# every 1.25 s), so the limit only bounds a slow switch: 60 s is more than twice the largest measured delay. A state
# not observed within the limit stays unverified (unknown) as before. The PoE reset is a switch command that the
# FortiGate relays at once (no configuration push); its windows stay.
BOUNCE_OFF_SECONDS = 60
BOUNCE_ON_SECONDS = 60
ACTION_CHANGES = {"port-bounce": {"status": "down"}, "poe-cycle": {"poe-status": "disable"}}


def oneshot_plan(profile, key, before=None, *, host: AdminHost):
    if profile.action == "poe-cycle":
        off = "zero watts with either zero current or lower current while Searching"
        off += ", or loss of a previously observed LLDP neighbor"
        return {
            "action": profile.action, "primitive": "reset",
            "steps": [{"phase": "reset", "commands": [fortios.switch_poe_reset(key)]}],
            "criteria": {"off": off,
                         "on": "Delivering Power with nonzero watts and current",
                         "outage_estimate": "device-controlled power interruption plus endpoint startup",
                         "off_seconds": 10, "pause_seconds": 0, "on_seconds": 30},
        }
    return {
        "action": profile.action, "primitive": "off-on",
        "steps": [{"phase": "off", "commands": fortios.render_update(profile, key, {"status": "down"}, [], requests=host.request)},
                  {"phase": "on", "commands": fortios.render_update(profile, key, {"status": "up"}, [], requests=host.request)}],
        "criteria": {"off": "software admin down and link down",
                     "on": "admin up and link up if it was up before the action",
                     "outage_estimate": "FortiLink state propagation, two-second hold and link renegotiation",
                     "off_seconds": BOUNCE_OFF_SECONDS, "pause_seconds": 2,
                     "on_seconds": BOUNCE_ON_SECONDS},
    }


SWITCH_INFO = "diagnose switch-controller switch-info"
SWITCH_SERIAL_LINE = re.compile(r"(?m)^[ \t]*([A-Z0-9]{12,17}):[ \t]*$")
PORT_HEADER = core_fortios.SWITCH_PORT_HEADER
MAC_ROW = re.compile(r"MAC: (?P<mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})\s+VLAN: \d+ "
                     r"(?P<kind>Port|Trunk): (?P<port>[^ (]+)\(")


@dataclass(frozen=True)
class SwitchPoeSample:
    status: str
    watts: str
    current_ma: int
    lldp_neighbor: bool = False

    def draws_power(self):
        # The parser accepts digits and an optional decimal point. Test for exact zero at any precision.
        return bool(self.watts.strip("0."))

    def delivering(self):
        return self.status == "Delivering Power" and self.draws_power() and self.current_ma > 0

    def depleted(self, baseline):
        return not self.draws_power() and (self.current_ma == 0 or (
            self.status == "Searching" and self.current_ma < baseline.current_ma))

    def readback(self):
        status = self.status if self.status in ("Delivering Power", "Requesting Power", "Searching", "Disabled", "Fault") else "other"
        return {"poe": status, "watts": self.watts, "current_ma": self.current_ma}


def _switch_query(access, command, *, poe_key=None, writer=False):
    try:
        if writer:
            status, text = access.query_status(command)
        else:
            status, text = 0, access.check_query(command)
    except AuditSessionLost:
        raise
    except (AccessError, OSError) as exc:
        if isinstance(exc, TimeoutError) or re.search(r"timed out|timeout", str(exc), re.I):
            raise Rejected(["the managed switch diagnostic timed out"], reason_codes=["fortiswitch_read_timeout"]) from None
        raise StateUnreadable(["the managed switch diagnostic could not be read"]) from None
    if poe_key is not None:
        serial, _port = poe_key.split(":")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if (len(lines) == 3 and lines[0].casefold() == "vdom: root"
                and lines[1:] == [f"switch:{serial} is not PoE capable", "Command fail. Return code -7622"]):
            raise Rejected(["the managed switch does not support PoE"], reason_codes=["poe_not_capable"])
    if (status or not text.strip() or "--More--" in text
            or re.search(r"(?im)^(?:command (?:parse error|fail)|permission denied)", text)):
        raise StateUnreadable(["the managed switch diagnostic is refused or incomplete"])
    return text


def switch_poe_status(access, key):
    serial, port = key.split(":")
    text = _switch_query(access, f"{SWITCH_INFO} poe detail {serial} {port}", poe_key=key)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if lines and lines[0].casefold() == "vdom: root":
        lines.pop(0)
    if not lines or not re.fullmatch(r"Managed Switch\s*:\s*" + re.escape(serial) + r"\s+\d+", lines[0]):
        raise StateUnreadable(["the PoE diagnostic does not identify the target switch"])
    match = re.fullmatch(r"Port\(" + port[4:] + r"\)\s+Power:\s*([0-9]+(?:\.[0-9]+)?)W,\s*Power-Status:\s*(.+)",
                         lines[1]) if len(lines) > 1 else None
    last = len(lines) - 1
    if re.fullmatch(r"Temperature:\s*-?[0-9]+(?:\.[0-9]+)?\s+Centigrade", lines[last]):
        last -= 1
    current = re.fullmatch(r"Current:\s*([0-9]+)\s*mA", lines[last])
    if (not match or sum(line.startswith("Port(") for line in lines) != 1
            or not current or sum(line.startswith("Current:") for line in lines) != 1
            or not any(line.startswith("Defined Max Power:") for line in lines)):
        raise StateUnreadable(["the PoE diagnostic does not identify one complete port"])
    return SwitchPoeSample(match[2], match[1], int(current[1]))


def switch_port_status(access, key):
    serial, port = key.split(":")
    text = _switch_query(access, f"{SWITCH_INFO} port-stats {serial} {port}")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if (lines[-1:] == ["(collisions are not counted by this switch ASIC)"]
            and re.search(r", n/a collisions, \d+ jabbers$", "".join(lines[-2:-1]))):
        lines.pop()  # the 324G adds this note below its `n/a collisions` line
    head = PORT_HEADER.fullmatch(lines[2]) if len(lines) > 2 else None
    if (not head or lines[:2] != ["Vdom: root", f"{serial}:"] or head[1] != port
            or SWITCH_SERIAL_LINE.findall(text) != [serial]
            or sum(line.startswith("Port(") for line in lines) != 1
            or sum(line.startswith("input") for line in lines) != 1
            or sum(line.startswith("output") for line in lines) != 1
            or not re.fullmatch(r"\d+ fragments, \d+ undersizes, (?:\d+|n/a) collisions, \d+ jabbers", lines[-1])):
        raise StateUnreadable(["the port-stats answer does not identify one complete port"])
    return {"admin": head[3], "link": head[4]}


def switch_trunk_ports(access, serial):
    text = _switch_query(access, f"{SWITCH_INFO} trunk status {serial}")
    if (SWITCH_SERIAL_LINE.findall(text) != [serial]
            or "Switch Trunk Information," not in text):
        raise StateUnreadable(["the managed switch trunk listing is incomplete"])
    members = set(re.findall(r"(?m)^\s*(?:slave:\s*)?(port[1-9][0-9]*)[ \t]+\S", text))
    members.update(re.findall(r"(?m)^slave:[ \t]*(port[1-9][0-9]*)[ \t]*$", text))
    counts = [int(count) for count in re.findall(r"(?m)^ports:[ \t]*(\d+)[ \t]*$", text)]
    if not members or sum(counts) > len(members):
        raise StateUnreadable(["the managed switch trunk members are incomplete"])
    return members


SWITCH_HEADER = re.compile(r"(?m)^Managed Switch[ \t]*:[ \t]*([A-Z0-9]{12,17})[ \t]+\d+[ \t]*$")


def _switch_mac_rows(access, serial, *, writer=False):
    text = _switch_query(access, f"{SWITCH_INFO} mac-table {serial}", writer=writer)
    lines = text.splitlines()
    rows = [(MAC_ROW.match(line.strip()), lines[i + 1].strip())
            for i, line in enumerate(lines[:-1]) if line.strip().startswith("MAC:")]
    total = re.search(r"(?m)^Total Displayed:[ \t]*(\d+)[ \t]*\Z", text.rstrip())
    if (not total or int(total[1]) != len(rows) or not all(row for row, _ in rows)
            or SWITCH_HEADER.findall(text) != [serial]):
        raise StateUnreadable(["the managed switch MAC table is incomplete"])
    return rows


def switch_client_ports(access, serial):
    return {row["port"] for row, _ in _switch_mac_rows(access, serial)}


def _protect_management_vlans(snapshot, device, key):
    port = (snapshot.entries(fortios.SWITCH_PORT) or {}).get(key)
    if port is None:
        raise StateUnreadable(["the configuration snapshot has no managed switch port %s" % key])
    vlans = {name.casefold() for field in ("vlan", "allowed-vlans", "untagged-vlans") for name in port.values(field)}
    interfaces = snapshot.entries("system interface") or {}
    if port.value("allowed-vlans-all") == "enable":
        serial, _ = key.split(":")
        switch = (snapshot.entries(fortios.MANAGED_SWITCH) or {}).get(serial)
        if switch is None:
            raise StateUnreadable(["the configuration snapshot has no managed switch %s" % serial])
        link = switch.value("fsw-wan1-peer")
        parent = interfaces.get(link)
        if parent is None or parent.value("fortilink") != "enable":
            raise StateUnreadable(["the switch FortiLink interface is unknown"])
        vlans.update(name.casefold() for name, node in interfaces.items() if node.value("interface") == link)
    if not vlans:
        return
    protected = device.protected or {}
    guarded = fortios.protected_interfaces(snapshot, protected)
    zones = guarded | {name.casefold() for name in protected.get("system zone", ())}
    for name, zone in (snapshot.entries("system zone") or {}).items():
        if name.casefold() in zones:
            guarded.update(member.casefold() for member in zone.values("interface"))
    addresses = {address for address in (device.address, device.check_address) if address}
    admin_protocols = {"ssh", "https", "http", "telnet"}
    for name, node in interfaces.items():
        ipv6 = node.section("ipv6")
        if (admin_protocols.intersection(node.values("allowaccess"))
                or any(addresses.intersection(node.values(field)[:1]) for field in ("ip", "management-ip"))
                or (ipv6 is not None and admin_protocols.intersection(ipv6.values("ip6-allowaccess"))
                    and fortios.interface_networks6(node))):
            guarded.add(name.casefold())
    if vlans & guarded:
        raise Rejected(["the port carries a management VLAN"], reason_codes=["port_management_vlan"])


WTP_HEADER = re.compile(r"(?m)^WTP:[ \t]+[^\r\n]+?[ \t]+(?:\d+-\S+:\d+|N/A)[ \t]*$")
WTP_LLDP = re.compile(r"(?m)^ {2}LLDP[ \t]*:[ \t]*enabled \(total 1\)[ \t]*\n"
                      r"((?: {4}[^\n]+\n?)*)")
WTP_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE)
AP_LLDP_MAX_AGE_SECONDS = 35


def _wtp_field(text, key):
    values = re.findall(r"(?m)^ {4}" + re.escape(key) + r"[ \t]*:[ \t]*(\S+)[ \t]*$", text)
    return values[0] if len(values) == 1 else None


def _wtp_status(text):
    # FortiOS prints the configured name in the heading after an AP is named.
    # The wtp-id in the body remains the serial and is the identity to bind.
    sections = WTP_HEADER.split(text.replace("\r\n", "\n"))
    if len(sections) == 1 or sections[0].strip() or len(sections) != 1 + len(re.findall(r"(?m)^WTP:", text)):
        raise fortios_ap.unreadable()
    status = {}
    for body in sections[1:]:
        serial, state = _wtp_field(body, "wtp-id"), _wtp_field(body, "connection-state")
        if (serial is None or not fortios.WTP_SERIAL.fullmatch(serial) or serial in status
                or _wtp_field(body, "vdom") != "root" or state not in ("Connected", "Disconnected")):
            raise fortios_ap.unreadable()
        status[serial] = state, body
    return status


def _ap_control_readback(access, ap, mac):
    # A cached Connected status can outlive an unplugged AP. Request current status over
    # the encrypted CAPWAP control channel so the AP has to send traffic before the FDB read.
    text = _switch_query(access, f"diagnose wireless-controller wlac -c wtp {ap}", writer=True)
    if (not re.fullmatch(r"root, \d+-" + re.escape(ap) + r"\s+\S+",
                         _single_line(text, r"WTP vd\s*:\s*(.+)") or "")
            or _single_line(text, r"-+Total\s+(\d+) WTPs-+") != "1"
            or _wtp_field(text, "plain_ctl") != "disabled"):
        return False
    connection = _single_line(text, r"    connection state\s*:\s*Connected \((\d+-[0-9.]+:[0-9]+)\)")
    if not connection:
        return False
    address, port = connection.split("-", 1)[1].split(":")
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    if str(ip) != _wtp_field(text, "local IP addr") or not 1 <= int(port) <= 65535:
        return False
    command = f"diagnose wireless-controller wlac wtpcmd {ip} {int(port)} r&s fap-get-status"
    answer = _switch_query(access, command, writer=True)
    return (
        _single_line(answer, r'Collecting data from AP ([0-9.]+:[0-9]+)\.\.\.') == f"{ip}:{int(port)}"
        and _single_line(answer, r".+ \(([0-9.:-]+)\) output is displayed") == connection
        and _single_line(answer, r"Serial-Number:\s*(\S+)") == ap
        and (_single_line(answer, r"Base MAC:\s*(\S+)") or "").casefold() == mac
        and answer.rstrip().endswith('***AP cmd "fap-get-status" is done***')
    )


def _single_line(text, pattern):
    matches = re.findall(r"(?m)^" + pattern + r"[ \t]*$", text)
    return matches[0].strip() if len(matches) == 1 else None


def _ap_switch_readback(access, serial, port, mac):
    text = _switch_query(access, f"{SWITCH_INFO} lldp neighbors-detail {serial} {port}", writer=True)
    age = _single_line(text, r"Last packet received ([0-9]+) seconds ago")
    ttl = _single_line(text, r"Time To Live: ([0-9]+) seconds")
    if (SWITCH_HEADER.findall(text) != [serial]
            or _single_line(text, r"Neighbor learned on port (\S+) by LLDP protocol") != port
            or (_single_line(text, r"Chassis ID: (\S+) \(mac\)") or "").casefold() != mac
            or not age or not ttl or int(age) >= int(ttl) or int(age) > AP_LLDP_MAX_AGE_SECONDS):
        return False
    matches = [(row, flags) for row, flags in _switch_mac_rows(access, serial, writer=True)
               if row["mac"].casefold() == mac]
    if len(matches) != 1:
        return False
    row, flag_text = matches[0]
    flags = re.fullmatch(r"Flags: 0x[0-9a-fA-F]+ \[ ([a-z -]+) \]", flag_text)
    return (row["kind"] == "Port" and row["port"] == port and flags
            and {"dynamic", "src-hit"}.issubset(flags[1].split()))


def _managed_ap(access, serial, port, neighbor, port_id, *, writer=False):
    try:
        status = _wtp_status(_switch_query(access, "get wireless-controller wtp-status", writer=writer))
    except Rejected:
        return None
    matches = []
    for ap, (state, body) in status.items():
        mac = _wtp_field(body, "board-mac")
        if neighbor == ap or (mac and WTP_MAC.fullmatch(mac) and mac != "00:00:00:00:00:00"
                              and port_id.casefold() == mac.casefold()):
            matches.append((ap, state, body))
    if len(matches) != 1:
        return None
    ap, state, body = matches[0]
    peer = WTP_LLDP.findall(body)
    mac = (_wtp_field(body, "board-mac") or "").casefold()
    if (state != "Connected" or not WTP_MAC.fullmatch(mac) or mac == "00:00:00:00:00:00"
            or len(peer) != 1 or _wtp_field(peer[0], "sys name") != serial
            or _wtp_field(peer[0], "port id") != port):
        return None
    if _ap_control_readback(access, ap, mac) and _ap_switch_readback(access, serial, port, mac):
        return ap
    return None


def _switch_lldp_row(access, serial, port, *, writer=False):
    text = _switch_query(access, f"{SWITCH_INFO} lldp neighbors-summary {serial}", writer=writer)
    rows = [re.split(r"\s{2,}", line.strip()) for line in text.splitlines()
            if line.strip().split(maxsplit=1)[:1] == [port]]
    if (len(rows) != 1 or len(rows[0]) != 7 or rows[0][1] not in {"Up", "Down"}
            or not re.fullmatch(r"\d+|-", rows[0][3])
            or not re.fullmatch(r"[RBTCWPSO]+|-", rows[0][4])
            or SWITCH_HEADER.findall(text) != [serial]):
        raise StateUnreadable(["managed switch LLDP does not identify the requested port"])
    return rows[0]


# --- port check of a one-shot action in admin_gate enforce (port_guard, NetOps 1.0.19) ---------------------------
# The bounce is two writes of Admin (status down, status up) over its own SSH session, so the port check needs the
# management path of that session; the PoE cycle is one device command and gets the same facts. warn reads nothing
# new (1.0.18). The facts come from the configuration snapshot of the plan (port mode, FortiLink interfaces) and from
# these reads; a failed read is reported as unreadable, never as a missing neighbor or path.
GUARD_SESSIONS = "get system admin list"
GUARD_ROUTE = "get router info routing-table details {}"
GUARD_ARP = "get system arp"
GUARD_INTERFACES = "show system interface"
# the IPsec tunnels of a management path over a tunnel: the interface each phase1-interface is bound to and its remote
# gateway (FortiOS CLI reference: config vpn ipsec phase1-interface, set interface, set remote-gw, set type)
GUARD_PHASE1 = "show vpn ipsec phase1-interface"
# the FortiExtender of a management path over its WAN (system interface with set type fext-wan): the extender entry whose
# wan-extension names the interface holds the serial number (FortiOS CLI reference: config extension-controller
# extender, set id, config wan-extension, set modem1-extension, set modem1-pdn1-interface); get extender sys-info
# prints the address and the MAC address of the FortiExtender (measured on FortiOS 8.0.3)
EXTENDER_TABLE = "extension-controller extender"
GUARD_EXTENDERS = "show extension-controller extender"
GUARD_EXTENDER = "get extender sys-info {}"
EXTENDER_INTERFACE = re.compile(r"modem\d+-(?:extension|pdn\d+-interface)")
EXTENDER_SERIAL = re.compile(r"[A-Z0-9]{12,17}")
EXTENDER_PATH = "this-port-extender"  # port_guard.EXTENDER_PATH
# A selected path of `get router info routing-table details <ip>` (a line starting with `*`), in the layouts printed
# by FortiOS 7.6 and 8.0: `* [vrf 0 | vrf default(0)] <gateway>, via <if>[, ...]`, `* is directly connected, <if>`,
# a static route into an IPsec tunnel `* via <tunnel> tunnel <peer> vrf default(0), tun_id` and a recursive route
# (BGP) `* vrf default(0) <next hop> priority 1 (recursive via <tunnel> tunnel <peer>[ [weight]])`, whose further
# resolutions of an ECMP next hop follow on own lines `(recursive via <tunnel> tunnel <peer> [weight])`.
_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
ROUTE_PATH = re.compile(r"[ \t]*\*[ \t]*(?:vrf[ \t]+(?:\d+|[\w.-]+\(\d+\))[ \t]+)?"
                        r"(?:(?P<gateway>%s),[ \t]*via[ \t]*(?P<interface>[^,\s]+)"
                        r"|(?:is[ \t]+)?directly[ \t]+connected,[ \t]*(?P<connected>[^,\s]+)"
                        r"|via[ \t]+(?P<tunnel>[^,\s()]+)[ \t]+tunnel[ \t]+(?P<peer>%s)(?![\d.])"
                        r"|(?P<recursive>%s)(?:[ \t]+priority[ \t]+\d+)?[ \t]*(?=\(recursive[ \t]))" % (_IPV4, _IPV4, _IPV4))
ROUTE_RECURSIVE = re.compile(r"\(recursive[ \t]+via[ \t]+(?P<tunnel>[^,\s()]+)[ \t]+tunnel[ \t]+(?P<peer>%s)"
                             r"(?:[ \t]+\[\d+\])?\)" % _IPV4)
STP_ROW = re.compile(r"(?m)^[ \t]*(?P<port>\S+)[ \t]+\S+[ \t]+\d+[ \t]+\d+[ \t]+(?P<role>[A-Z]+)[ \t]+[A-Z]+\b")


class _GuardUnreadable(Exception):
    """A read of the port check failed; the text names the step and the reason."""


def guard_basis(port, interfaces, phase1=None, extenders=None):
    """The configuration facts the port check needs, from the managed switch port entry, the system interface
    entries and the phase1-interface entries: the port mode (tagged VLANs or allowed-vlans-all = trunk, untagged only
    = access), the FortiLink interfaces (the interface with fortilink enable and the VLAN interfaces on it), the
    IPsec tunnels (tunnel_underlay), the FortiExtender WANs (type fext-wan) and their FortiExtenders
    (extender_serials)."""
    mode = None
    if port is not None:
        untagged = {name.casefold() for field in ("vlan", "untagged-vlans") for name in port.values(field)}
        tagged = {name.casefold() for name in port.values("allowed-vlans")} - untagged
        mode = "trunk" if tagged or port.value("allowed-vlans-all") == "enable" else "access"
    interfaces = interfaces or {}
    links = {name.casefold() for name, node in interfaces.items() if node.value("fortilink") == "enable"}
    vlans = {name.casefold() for name, node in interfaces.items() if (node.value("interface") or "").casefold() in links}
    return {"mode": mode, "fortilink": sorted(links | vlans) if links else None, "tunnels": tunnel_underlay(phase1),
            "extender_wans": sorted(name.casefold() for name, node in interfaces.items()
                                    if node.value("type") == "fext-wan"),
            "extenders": extender_serials(extenders),
            "error": None if port is not None else "port mode: the managed switch port is not in the configuration"}


def tunnel_underlay(entries):
    """{tunnel interface (casefolded): (bound interface or None, remote gateway or None)} of the phase1-interface
    entries. The tunnel interface carries the name of its phase1-interface; the remote gateway is the fixed IPv4
    address of a static gateway (type static, the default), None for a dial-up or DDNS gateway or without one."""
    tunnels = {}
    for name, node in (entries or {}).items():
        remote = node.value("remote-gw") if (node.value("type") or "static") == "static" else None
        try:
            remote = str(ipaddress.IPv4Address(remote)) if remote else None
        except ValueError:
            remote = None
        tunnels[name.casefold()] = ((node.value("interface") or "").casefold() or None,
                                    None if remote in (None, "0.0.0.0") else remote)
    return tunnels


def extender_serials(entries):
    """{FortiExtender WAN (casefolded): [serial number]} of the extension-controller extender entries."""
    serials = {}
    for node in (entries or {}).values():
        serial, extension = node.value("id") or "", node.section("wan-extension")
        if extension is None or not EXTENDER_SERIAL.fullmatch(serial):
            continue
        for name in extension.attrs:
            if EXTENDER_INTERFACE.fullmatch(name) and extension.value(name):
                serials.setdefault(extension.value(name).casefold(), set()).add(serial)
    return {name: sorted(found) for name, found in serials.items()}


# the interfaces, the IPsec tunnels and the FortiExtenders of a basis read before the write: read only when the
# management path needs them
LIVE_INTERFACES = object()
LIVE_TUNNELS = object()
LIVE_EXTENDERS = object()


def _live_basis(access, plan, *, writer=False):
    """The configuration facts read immediately before the write: the managed switch (the read of observe); the system
    interfaces only when the management-path check needs them."""
    serial, port = plan["key"].split(":")
    try:
        root = fortios.parse_snapshot(_switch_guard_query(access, "port mode",
                                                          f"show {fortios.MANAGED_SWITCH} {serial}", writer=writer))
        switches = root.section(fortios.MANAGED_SWITCH)
        switch = None if switches is None else switches.entries.get(serial)
        ports = None if switch is None else switch.section("ports")
        entry = None if ports is None else ports.entries.get(port)
    except (_GuardUnreadable, fortios.SnapshotRejected):
        entry = None
    return {**guard_basis(entry, None), "fortilink": LIVE_INTERFACES, "tunnels": LIVE_TUNNELS,
            "extenders": LIVE_EXTENDERS}


def _live_interfaces(access):
    """(FortiLink interfaces, FortiExtender WANs) of show system interface (the write account); (None, None) when
    unreadable."""
    try:
        section = fortios.parse_snapshot(_guard_query(access, "FortiLink interfaces", GUARD_INTERFACES)).section(
            "system interface")
    except (_GuardUnreadable, fortios.SnapshotRejected):
        return None, None
    basis = guard_basis(None, None if section is None else section.entries)
    return basis["fortilink"], basis["extender_wans"]


def _live_tunnels(access):
    """The IPsec tunnels of show vpn ipsec phase1-interface (the write account); the text stays in this function, only
    the bound interface and the remote gateway of each entry leave."""
    try:
        section = fortios.parse_snapshot(_guard_query(access, "IPsec tunnels", GUARD_PHASE1)).section(
            fortios.PHASE1_TABLE)
    except fortios.SnapshotRejected:
        raise _GuardUnreadable("IPsec tunnels: the phase1-interface answer is not readable") from None
    if section is None:
        raise _GuardUnreadable("IPsec tunnels: the answer has no phase1-interface section")
    return tunnel_underlay(section.entries)


def _live_extenders(access):
    """The FortiExtenders of show extension-controller extender (the write account); the text stays in this function,
    only the serial number and the WAN of each entry leave."""
    try:
        section = fortios.parse_snapshot(_guard_query(access, "FortiExtenders", GUARD_EXTENDERS)).section(
            EXTENDER_TABLE)
    except fortios.SnapshotRejected:
        raise _GuardUnreadable("FortiExtenders: the extension-controller extender answer is not readable") from None
    return extender_serials(None if section is None else section.entries)


def _guard_query(access, step, command):
    """A FortiGate read of the write account (the session whose path matters); a refusal or a transport failure is
    unreadable."""
    try:
        status, text = access.query_status(command)
    except AuditSessionLost:
        raise
    except (AccessError, OSError) as exc:
        raise _GuardUnreadable("%s: the read failed (%s)" % (step, type(exc).__name__)) from None
    error = fortios.cli_error("\n" + text)
    if status or error or "�" in text or not text.strip():
        reason = error or ("rc %s" % status if status else "an empty or unreadable answer")
        raise _GuardUnreadable("%s: the device refused the read (%s)" % (step, reason))
    return text


def _switch_guard_query(access, step, command, *, writer=False):
    try:
        return _switch_query(access, command, writer=writer)
    except (Rejected, StateUnreadable) as exc:
        raise _GuardUnreadable("%s: %s" % (step, exc.reasons[0] if exc.reasons else "the read failed")) from None


def route_paths(text):
    """[(gateway or None, interface)] of the selected paths of get router info routing-table details <ip>; [] without
    a routing entry; None when a selected path is printed in a layout that is not known (never a partial list).

    A path into an IPsec tunnel is (tunnel peer, tunnel interface); a recursive path resolved over tunnels gives one
    path per resolution (the interface a packet to the next hop leaves on). A recursive path resolved otherwise is
    not a known layout."""
    paths = route_selection(text)
    return None if paths is None else [(gateway, interface) for gateway, interface, _ in paths]


def route_selection(text):
    """route_paths with a third element per path: True for a path into an IPsec tunnel (its interface is the tunnel,
    its gateway the peer that FortiOS prints after "tunnel", not the separate tun_id and not the remote gateway of the
    phase1-interface)."""
    if not re.search(r"(?m)^Routing entry for \S+", text):
        return []
    paths, recursive = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("*"):
            match = ROUTE_PATH.match(stripped)
            if match is None:
                return None
            recursive = match["recursive"] is not None
            if not recursive:
                if match["tunnel"]:
                    paths.append((match["peer"], match["tunnel"], True))
                else:
                    paths.append((match["gateway"], match["interface"] or match["connected"], False))
                continue
            rest = stripped[match.end():]
        elif stripped.startswith("(recursive") and recursive:
            rest = stripped
        elif stripped.startswith("(recursive"):
            return None
        else:
            # a blank line keeps a recursive path open (some captures print an empty line after every line)
            recursive = recursive and not stripped
            continue
        # the rest of the line is one or more resolutions and nothing else
        hops = list(ROUTE_RECURSIVE.finditer(rest))
        if not hops or ROUTE_RECURSIVE.sub("", rest).strip():
            return None
        paths += [(hop["peer"], hop["tunnel"], True) for hop in hops]
    return paths


def arp_macs(text, address, interface):
    """The MAC addresses of get system arp for one address on one interface; None when the header is missing."""
    lines = [line.split() for line in text.splitlines() if line.strip()]
    if not lines or lines[0] != ["Address", "Age(min)", "Hardware", "Addr", "Interface"]:
        return None
    return {words[2].casefold() for words in lines[1:]
            if len(words) == 4 and words[0] == address and words[3].casefold() == interface.casefold()}


def arp_interfaces(text, address, mac):
    """The interfaces of get system arp with this address and MAC address; None when the header is missing."""
    lines = [line.split() for line in text.splitlines() if line.strip()]
    if not lines or lines[0] != ["Address", "Age(min)", "Hardware", "Addr", "Interface"]:
        return None
    return {words[3].casefold() for words in lines[1:]
            if len(words) == 4 and words[0] == address and words[2].casefold() == mac}


def extender_identity(text, serial):
    """(IPv4 address, MAC address) of get extender sys-info."""
    address = re.findall(r"(?m)^ip_address:[ \t]*(%s)[ \t]*$" % _IPV4, text)
    mac = re.findall(r"(?m)^ext_mac:[ \t]*((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})[ \t]*$", text)
    if len(address) != 1 or len(mac) != 1 or address[0] == "0.0.0.0" or mac[0] == "00:00:00:00:00:00":
        raise _GuardUnreadable("FortiExtender %s: the answer names no IPv4 and MAC address" % serial)
    return address[0], mac[0].casefold()


def lldp_detail(text, serial, port, *, host: AdminHost):
    """[{protocol, chassis_id, system_name, capabilities}] of the neighbors of one port in diagnose switch-controller
    switch-info lldp neighbors-detail; capabilities are the ENABLED ones (the summary shows the supported ones)."""
    if SWITCH_HEADER.findall(text) != [serial] or "Capability codes:" not in text:
        raise _GuardUnreadable("LLDP detail: the answer does not identify the switch")
    blocks = re.split(r"(?m)^Neighbor learned on port ", text)[1:]
    neighbors = []
    for block in blocks:
        local = re.match(r"(\S+) by LLDP protocol[ \t]*$", block.splitlines()[0])
        if local is None or local[1] != port:
            raise _GuardUnreadable("LLDP detail: the answer lists another port")
        chassis = re.search(r"(?m)^Chassis ID:[ \t]*(\S+)", block)
        name = re.search(r"(?m)^System Name:[ \t]*(.*?)[ \t]*$", block)
        enabled = re.search(r"(?m)^Enabled Capabilities:[ \t]*(.*?)[ \t]*$", block)
        capabilities = host.port_guard.capabilities(enabled[1], "codes") if enabled else None
        neighbors.append({"protocol": host.port_guard.LLDP, "chassis_id": chassis and chassis[1].casefold(),
                          "system_name": (name and name[1]) or None, "capabilities": tuple(capabilities or ())})
    return neighbors


def stp_root(text, serial, port):
    """True when the port is the root port of a spanning-tree instance of diagnose switch-controller switch-info stp."""
    if SWITCH_SERIAL_LINE.findall(text) != [serial] or not re.search(r"(?m)^Instance ID 0\b", text):
        raise _GuardUnreadable("spanning tree: the answer does not identify the switch")
    roles = [match["role"] for match in STP_ROW.finditer(text) if match["port"] == port]
    if not roles:
        raise _GuardUnreadable("spanning tree: the port is not listed")
    return "ROOT" in roles


def _session_sources(access):
    """[(ingress names, peer address)] of the SSH sessions of the write account (get system admin list)."""
    login = access.credential.login
    rows = fortios_tab_admin.session_rows(_guard_query(access, "administrator sessions", GUARD_SESSIONS), [login])
    matches = [] if rows is None else rows[login]
    if rows is None or not matches or any(row is None for _, row in matches):
        raise _GuardUnreadable("administrator sessions: the SSH session of %s is not listed completely" % login)
    return sorted({(tuple(name.casefold() for name in re.split(r"[()]", row[0]) if name), str(row[2]))
                   for _, row in matches})


def management_path(access, plan, basis, mac_rows, *, host: AdminHost):
    """(result, detail) of the management path of the write session for the port (port_guard rule g, FortiOS):
    session peer -> route -> ARP -> MAC table of the managed switch -> port. A path that leaves the FortiGate outside
    the FortiLink interfaces and is not an IPsec tunnel does not cross the switch (one route read; the phase1-interface
    entries decide which interfaces are tunnels). On a path over a gateway only the ARP entry of the gateway (the next
    hop) names the port, on a directly connected path the entry of the address itself.

    A path into an IPsec tunnel (the route, or the ingress interface of the session; an interface is a tunnel when a
    phase1-interface entry carries its name, also for the connected route of a numbered tunnel) is followed to its
    underlay: the interface its phase1-interface is bound to and the route to its remote gateway. Over the FortiLink or
    one of its VLANs (a WAN VLAN carried by the managed switch) the ARP entry of the remote gateway or of the next hop
    names the port in the MAC table; an underlay that cannot be determined (no phase1-interface entry, no bound
    interface, a dial-up or DDNS gateway, a route to the gateway into another tunnel) is unreadable.

    A path over the WAN of a FortiExtender (the route or the ingress interface of the session, or the WAN of the
    tunnel) depends on the port the FortiExtender is plugged into: its MAC address in the MAC table of the managed
    switch names that port; without a row there its ARP entry on an interface outside the FortiLink shows that it is not
    behind the switch. A FortiExtender that cannot be located is unreadable. Without such a WAN on the path nothing
    more is read."""
    serial, port = plan["key"].split(":")
    links, wans = (basis or {}).get("fortilink"), (basis or {}).get("extender_wans")
    if links is LIVE_INTERFACES:
        links, wans = _live_interfaces(access)
    links, wans = set(links or ()), set(wans or ())
    if not links:
        raise _GuardUnreadable("FortiLink interfaces: the configuration snapshot names none")
    tunnels, extenders = (basis or {}).get("tunnels"), (basis or {}).get("extenders")
    found, behind, located, routes, arp = [], [], set(), {}, None

    def route(address):
        if address not in routes:
            paths = route_selection(_guard_query(access, "route to %s" % address, GUARD_ROUTE.format(address)))
            if paths is None:
                raise _GuardUnreadable("route to %s: a selected path is not in a known layout" % address)
            if not paths:
                raise _GuardUnreadable("route to %s: no route entry in the answer" % address)
            routes[address] = [(gateway, interface.casefold(), tunnel) for gateway, interface, tunnel in paths]
        return routes[address]

    def tunnel_table():
        nonlocal tunnels
        if tunnels is LIVE_TUNNELS:
            tunnels = _live_tunnels(access)
        if tunnels is None:
            raise _GuardUnreadable("IPsec tunnels: the configuration snapshot has no phase1-interface entries")
        return tunnels

    def arp_table():
        nonlocal arp
        if arp is None:
            arp = _guard_query(access, "ARP", GUARD_ARP)
        return arp

    def check_extender(wan, label):
        """Locate the FortiExtenders of one WAN on the path (once per WAN)."""
        nonlocal extenders
        if wan in located:
            return
        located.add(wan)
        if extenders is LIVE_EXTENDERS:
            extenders = _live_extenders(access)
        serials = (extenders or {}).get(wan)
        if not serials:
            raise _GuardUnreadable("FortiExtender WAN %s: no extension-controller extender entry names the interface"
                                   % wan)
        for extender in serials:
            address, mac = extender_identity(
                _guard_query(access, "FortiExtender %s" % extender, GUARD_EXTENDER.format(extender)), extender)
            rows = [row for row, _ in mac_rows() if row["mac"].casefold() == mac]
            if any(row["kind"] == "Port" and row["port"] == port for row in rows):
                behind.append("%s over %s, FortiExtender %s %s learned on %s" % (label, wan, extender, mac, port))
            if rows:
                continue
            interfaces = arp_interfaces(arp_table(), address, mac)
            if interfaces is None:
                raise _GuardUnreadable("ARP: the answer has no ARP table header")
            if len(interfaces) != 1:
                raise _GuardUnreadable("ARP: no single entry for FortiExtender %s %s %s" % (extender, address, mac))
            if interfaces & links:
                raise _GuardUnreadable("MAC table: FortiExtender %s %s on %s is not learned on %s"
                                       % (extender, mac, next(iter(interfaces)), serial))

    def check(address, gateway, interface, label):
        arp = arp_table()
        # a path over a gateway leaves to the gateway (the next hop): only its ARP entry names the port, an entry of
        # the address itself on the same interface may be stale (a route changed from connected to routed); a
        # directly connected path reaches the address itself
        hop = gateway or address
        macs = arp_macs(arp, hop, interface)
        if macs is None:
            raise _GuardUnreadable("ARP: the answer has no ARP table header")
        if len(macs) != 1:
            raise _GuardUnreadable("ARP: no single entry for %s on %s" % (hop, interface))
        mac = next(iter(macs))
        rows = [row for row, _ in mac_rows() if row["mac"].casefold() == mac]
        if not rows:
            raise _GuardUnreadable("MAC table: %s is not learned on %s" % (mac, serial))
        ports = sorted({row["port"] for row in rows if row["kind"] == "Port"})
        if port in ports:
            found.append("%s, next hop %s %s learned on %s over %s" % (label, hop, mac, port, interface))

    def tunnels_of(paths, names=()):
        """The IPsec tunnels among the interfaces of the paths and the names. Whether an interface is a tunnel is
        decided by the phase1-interface entries, not only by the layout of the route: a numbered tunnel (an IP
        address on the tunnel interface) has a connected route `* is directly connected, <tunnel>`. Any interface
        outside the FortiLink may be a tunnel, so the entries are read for it."""
        over = {interface for _, interface, tunnel in paths if tunnel}
        others = {interface for _, interface, _ in paths if interface not in links} | {
            name for name in names if name not in links}
        if over or others:
            over |= others & set(tunnel_table())
        return over

    for ingress, peer in _session_sources(access):
        paths = route(peer)
        # the session ingress interface counts too: a session in on a tunnel with the route back elsewhere (an
        # asymmetric path) depends on that tunnel
        over = tunnels_of(paths, ingress)
        hops = [(gateway, interface) for gateway, interface, tunnel in paths if not tunnel and interface in links]
        # the ingress interface adds a step only when the route leaves elsewhere: with the route over a gateway on the
        # same interface the gateway step is the path (a remote peer behind the router has no ARP entry there)
        hops += [(None, name) for name in ingress if name in links and all(name != hop[1] for hop in hops)]
        table = tunnel_table() if over else None
        for gateway, interface in hops:
            check(peer, gateway, interface, "peer %s" % peer)
        for wan in sorted(wans & ({interface for _, interface, tunnel in paths if not tunnel} | set(ingress))):
            check_extender(wan, "peer %s" % peer)
        for name in sorted(over):
            if name not in table:
                raise _GuardUnreadable("IPsec tunnel %s: no phase1-interface entry" % name)
            bound, remote = table[name]
            if bound is None:
                raise _GuardUnreadable("IPsec tunnel %s: the phase1-interface names no interface" % name)
            if remote is None:
                raise _GuardUnreadable("IPsec tunnel %s: the remote gateway is not a fixed IPv4 address" % name)
            underlay = route(remote)
            if tunnels_of(underlay):
                raise _GuardUnreadable("IPsec tunnel %s: the route to its remote gateway %s leads into a tunnel"
                                       % (name, remote))
            steps = [(gateway, interface) for gateway, interface, _ in underlay if interface in links]
            if bound in links and all(bound != step[1] for step in steps):
                steps.append((None, bound))
            for gateway, interface in steps:
                check(remote, gateway, interface,
                      "peer %s over IPsec tunnel %s, remote gateway %s" % (peer, name, remote))
            # a tunnel leaves over its bound interface; bound to one that is no egress (a loopback) every egress counts
            egress = {interface for _, interface, _ in underlay}
            for wan in sorted(wans & ({bound} if bound in egress else egress | {bound})):
                check_extender(wan, "peer %s over IPsec tunnel %s" % (peer, name))
    if found:
        return host.port_guard.THIS_PORT, "; ".join(found)
    if behind:
        return EXTENDER_PATH, "; ".join(behind)
    return host.port_guard.ELSEWHERE, None


def _port_guard_facts(access, plan, basis, row, *, writer=False, host: AdminHost):
    """(identities, count, port facts, unreadable port facts, management) of the port for port_guard. Reads only what
    the rules need: the neighbors decide first; the MAC table and the management path for a port without a discovery
    neighbor and for an identified access point, phone or station (port_guard rule g); the spanning-tree role only for
    a port without a discovery neighbor."""
    serial, port = plan["key"].split(":")
    mode = basis.get("mode")
    # a managed switch port of FortiLink is a switched port (the managed-switch port table has no routed mode) and a
    # trunk member was refused before (port_protected)
    facts = {"mode": mode, "lag": False, "routed": False}
    failed = [("mode", basis["error"])] if basis.get("error") else []
    identities, count = [], 0
    # a summary row without TTL and capability has no LLDP neighbor (the 108E prints "-" in every column)
    if row is not None and not (row[3] == "-" and row[4] == "-"):
        try:
            identities = lldp_detail(_switch_guard_query(access, "LLDP detail", f"{SWITCH_INFO} lldp neighbors-detail "
                                                         f"{serial} {port}", writer=writer), serial, port, host=host)
        except _GuardUnreadable:
            identities = []
        if not identities:
            # the summary lists a neighbor whose detail is not readable: an unreadable neighbor, never none
            identities = [{"protocol": host.port_guard.LLDP, "chassis_id": None,
                           "system_name": row[2] if row[2] != "-" else None, "capabilities": ()}]
        count = len(identities)
    if count:
        if not host.port_guard.management_needed(identities, count, tagged=None if mode is None else mode == "trunk"):
            return identities, count, facts, failed, None
    elif mode != "access":
        return identities, count, facts, failed, None
    try:
        rows = _switch_mac_rows(access, serial, writer=writer)
    except (Rejected, StateUnreadable) as exc:
        rows = "MAC table: %s" % (exc.reasons[0] if exc.reasons else "the read failed")
        failed.append(("mac_count", rows))
    else:
        facts["mac_count"] = len({row["mac"].casefold() for row, _ in rows
                                  if row["kind"] == "Port" and row["port"] == port})

    def mac_rows():
        if isinstance(rows, str):
            raise _GuardUnreadable(rows)
        return rows

    if not count and facts.get("mac_count", 0) > 1:
        return identities, count, facts, failed, None
    try:
        management = management_path(access, plan, basis, mac_rows, host=host)
    except _GuardUnreadable as exc:
        management = (None, str(exc))
    if count:
        return identities, count, facts, failed, management
    try:
        facts["stp_root"] = stp_root(_switch_guard_query(access, "spanning tree", f"{SWITCH_INFO} stp {serial}",
                                                         writer=writer), serial, port)
    except _GuardUnreadable as exc:
        failed.append(("stp_root", str(exc)))
    return identities, count, facts, failed, management


def _port_guard(access, plan, basis, row, *, recheck=False, writer=False, host: AdminHost):
    """Report the facts to port_guard (preview and apply, inside port_guard.observing); immediately before the write
    (recheck) read the configuration facts again, decide on the fresh facts and refuse. Return whether the tagged
    port has a single confirmed access point or phone."""
    if basis is None:
        basis = _live_basis(access, plan, writer=writer)
    identities, count, facts, failed, management = _port_guard_facts(access, plan, basis, row, writer=writer, host=host)
    mode = facts.get("mode")
    port_guard = host.port_guard
    # a count without a readable identity is an unreadable neighbor (port_guard.decide), never a tagged endpoint
    tagged_endpoint = (mode == "trunk" and count == 1 and len(identities) == 1
                       and port_guard.classify(port_guard.from_identity(identities[0]))[0] == "endpoint")
    if recheck:
        port = port_guard.PortState(**facts, unreadable=tuple(failed))
        decision = port_guard.decide(port_guard.Facts(
            tuple(port_guard.from_identity(identity) for identity in identities), count, port,
            port_guard.ManagementPath(*management) if management else port_guard.ManagementPath()))
        if not decision.allowed:
            raise port_guard.refusal(plan["key"], plan["oneshot"]["action"], decision)
        return tagged_endpoint
    port_guard.observe_neighbors(plan, count, identities, tagged=None if mode is None else mode == "trunk")
    port_guard.observe_port(**facts)
    for fact, detail in failed:
        port_guard.observe_port_unreadable(fact, detail)
    if management is not None:
        port_guard.observe_management(*management)
    return tagged_endpoint


def switch_port_preflight(access, plan, *, state=None, writer=False, recheck=False, basis=None, host: AdminHost):
    serial, port = plan["key"].split(":")
    # a given state is the readback of the one-shot run immediately before the off step (oneshot.run)
    recheck = recheck or state is not None
    if state is None:
        state = switch_port_status(access, plan["key"])
    if state["admin"] != plan["predicted"]["before"].get("status", "up"):
        raise StateUnreadable(["managed switch configuration and software admin state disagree"])
    if port in switch_trunk_ports(access, serial):
        raise Rejected(["the port is a managed switch trunk member"], reason_codes=["port_protected"])
    cycle = plan["table"] == fortios.SWITCH_POE_CYCLE
    before, after = (plan["predicted"][side] for side in ("before", "after"))
    sample = switch_poe_status(access, plan["key"]) if cycle or before.get("poe-status") != after.get("poe-status") else None
    power = sample.status if sample is not None else None
    if cycle:
        if not sample.delivering():
            raise Rejected(["the managed switch port is not delivering power"], reason_codes=["poe_device_not_powered"])
        state["poe"] = power
    active = power == "Delivering Power" or state["link"] == "up" or port in switch_client_ports(access, serial)
    row = None
    tagged_endpoint = False
    if host.port_guard.enforced(plan):
        # admin_gate enforce: the port check reads its facts before the consent is asked for, so a refusal the
        # consent cannot lift comes first (port_guard.before_consent); warn keeps the reads of 1.0.18
        if state["link"] == "up":
            row = _switch_lldp_row(access, serial, port, writer=writer)
        tagged_endpoint = _port_guard(access, plan, basis, row, recheck=recheck, writer=writer, host=host)
    if active and plan.get("endpoint_impact") != plan["key"]:
        raise Rejected(["changing an active managed switch port requires endpoint_impact naming the port key"],
                       reason_codes=["endpoint_impact_required"])
    if state["link"] == "up":
        if row is None:
            row = _switch_lldp_row(access, serial, port, writer=writer)
        if row[1] != "Up":
            raise StateUnreadable(["managed switch LLDP does not identify the active port"])
        if tagged_endpoint:
            # The summary reports supported capabilities, which can include Bridge or Router on an endpoint.
            return state
        # Device names may contain spaces. The last four columns are TTL, capability, MED type and port ID.
        _, _, neighbor, _, capabilities, med_type, port_id = row
        network = med_type in ("Network", "Network Connectivity Device")
        if cycle:
            phone = "T" in capabilities and med_type in (
                "Generic", "Media", "Comms", "Endpoint", "Communication Device Endpoint (Class III)")
            if "R" in capabilities or network or ("B" in capabilities and not phone):
                managed_ap = _managed_ap(access, serial, port, neighbor, port_id, writer=writer)
                if managed_ap is None:
                    raise Rejected(["a PoE cycle cannot interrupt an unverified bridge or infrastructure uplink"],
                                   reason_codes=["port_protected"])
                state["managed_ap"] = managed_ap
        elif "B" in capabilities or network:
            if plan.get("oneshot"):
                # A downstream switch: the one-shot action runs with endpoint_impact naming the port (checked above).
                # The FortiLink summary has a device name and port ID, but no chassis ID, so the plan binds the
                # observed name and port ID and the return is verified by the link or PoE state.
                state["downstream_switch"] = "%s %s" % (neighbor, port_id)
            else:
                raise Rejected(["the port has a bridge or network infrastructure neighbor without confirmed chassis identity"],
                               reason_codes=["port_protected"])
    return state


def request(action, device, port, reason, user_request, request_id, endpoint_impact=None, *, host: AdminHost):
    body = {"device": device, "table": TABLES[action], "key": port, "op": "update",
            "changes": ACTION_CHANGES[action], "reason": reason, "user_request": user_request, "request_id": request_id}
    if endpoint_impact is not None:
        body["endpoint_impact"] = endpoint_impact
    return host.request.parse_request(json.dumps(body).encode("utf-8"))


def preview(runtime, device, action, cycle_request, *, host: AdminHost):
    return host.execute.preview_plan(runtime, device, cycle_request, action=action)[0]


def apply(runtime, device, action, cycle_request, *, expected_plan_sha256=None, host: AdminHost):
    execute = host.execute
    try:
        expected = execute.expected_plan(cycle_request, expected_plan_sha256)
    except Rejected:
        execute.count_rejection(runtime)
        raise
    return execute.apply_counted(runtime, device, cycle_request, execute.ANY_STATE,
                                  action=action, expected_plan=expected)


@dataclass(frozen=True, repr=False)
class CycleCall:
    runtime: object
    request: Request
    preview: bool
    expected_plan_sha256: str | None = None


def _cycle(resources: PluginResources, call: CycleCall):
    host: AdminHost = resources.services.host
    action = resources.services.operation.name
    if call.preview:
        return preview(call.runtime, resources.target, action, call.request, host=host)
    return apply(call.runtime, resources.target, action, call.request,
                 expected_plan_sha256=call.expected_plan_sha256, host=host)


CAPABILITIES = tuple(Capability(Role.ADMIN, CapabilityKind.STEP_ADAPTER, action, handler=_cycle)
                     for action in TABLES)


def wait_switch_state(runtime, access, key, accept, deadline, *, read=switch_port_status, strict_deadline=False):
    while runtime.monotonic() < deadline:
        saved_limit = getattr(access, "read_seconds", None)
        access.read_seconds = max(1, min(5, deadline - runtime.monotonic()))
        try:
            state = read(access, key)
        finally:
            access.read_seconds = saved_limit
        if accept(state) and (not strict_deadline or runtime.monotonic() <= deadline):
            return state
        if runtime.monotonic() + 1 < deadline:
            runtime.sleep(1)
        else:
            break
    raise StateUnreadable(["the managed switch did not reach the requested port state"])


def oneshot_prepare(access, plan):
    if plan["oneshot"]["primitive"] != "reset":
        return switch_port_status(access, plan["key"])
    sample = switch_poe_status(access, plan["key"])
    if not sample.delivering():
        raise Rejected(["the port is no longer delivering power"], reason_codes=["poe_device_not_powered"])
    if plan["cycle_state"]["link"] == "up":
        row = _switch_lldp_row(access, *plan["key"].split(":"))
        if row[1] == "Up" and row[2] != "-" and row[3].isdigit() and int(row[3]) > 0 and row[6] != "-":
            return SwitchPoeSample(sample.status, sample.watts, sample.current_ma, lldp_neighbor=True)
    return sample


def oneshot_before_reset(access, plan, *, host: AdminHost):
    approved = plan["cycle_state"]
    if switch_port_preflight(access, plan, writer="managed_ap" in approved, recheck=True, host=host) != approved:
        raise Rejected(["the port state changed after preflight"], reason_codes=["plan_changed"])


def oneshot_baseline(plan, baseline):
    if plan["oneshot"]["primitive"] != "reset":
        return baseline
    state = {**plan["cycle_state"], **baseline.readback()}
    if baseline.lldp_neighbor:
        state["lldp"] = "present"
    return state


def oneshot_send(access, commands, spec, *, host: AdminHost):
    line = -1
    # The preceding FortiOS lines enter the existing management, switch and port scopes.
    write_line = next(index for index, command in enumerate(commands)
                      if command.lstrip().startswith(("set status ", fortios.SWITCH_POE_RESET)))

    def before_line():
        nonlocal line
        if previous is not None and not previous():
            return False
        line += 1
        return True

    transport = isinstance(access, host.access.DeviceAccess)
    if transport:
        previous = access.line_guard
        access.line_guard = before_line
    try:
        if access.apply(commands, spec) != len(commands):
            raise StateUnreadable(["the switch command was not acknowledged"])
    except Exception:
        if transport and line < write_line:
            raise NotSent from None
        raise
    finally:
        if transport:
            access.line_guard = previous


def _bounce_restored(state, plan):
    return state["admin"] == "up" and (plan["cycle_state"]["link"] == "down" or state["link"] == "up")


def _bounce_down(state):
    return state["admin"] == "down" and state["link"] == "down"


def _wait_bounce(runtime, access, key, accept, seconds, samples):
    started = runtime.monotonic()
    deadline = started + seconds
    saved_limit = getattr(access, "read_seconds", None)
    try:
        while (remaining := deadline - runtime.monotonic()) > 0:
            access.read_seconds = min(5, remaining)
            try:
                state = switch_port_status(access, key)
            except Rejected:
                state = {"admin": None, "link": None}
            observed_at = runtime.monotonic()
            if state["admin"] is None:
                outcome = "unreadable"
            elif observed_at > deadline:
                outcome = "late"
            else:
                outcome = "accepted" if accept(state) else "not_matched"
            samples.append({"elapsed_ms": round((observed_at - started) * 1000), **state, "outcome": outcome})
            if outcome == "accepted":
                return state
            if observed_at + 1 >= deadline:
                break
            runtime.sleep(1)
    finally:
        access.read_seconds = saved_limit
    return None


def _poe_interruption(runtime, access, key, baseline, deadline):
    serial, port = key.split(":")
    original_limit = getattr(access, "read_seconds", None)
    try:
        while (remaining := deadline - runtime.monotonic()) > 0:
            access.read_seconds = min(2, remaining)
            try:
                sample = switch_poe_status(access, key)
                if sample.depleted(baseline) and runtime.monotonic() <= deadline:
                    return sample.readback()
            except Rejected:
                pass
            remaining = deadline - runtime.monotonic()
            if baseline.lldp_neighbor and remaining > 0:
                access.read_seconds = min(2, remaining)
                try:
                    row = _switch_lldp_row(access, serial, port)
                    if row[2:] == ["-"] * 5 and runtime.monotonic() <= deadline:
                        return {"lldp": "absent"}
                except Rejected:
                    pass
            if runtime.monotonic() + 0.25 >= deadline:
                break
            runtime.sleep(0.25)
    finally:
        access.read_seconds = original_limit
    raise StateUnreadable(["neither a power drop nor an LLDP neighbor loss was observed in the sampling window"])


def oneshot_wait(runtime, access, plan, baseline, side, *, samples=None):
    down = side == "down"
    criteria = plan["oneshot"]["criteria"]
    seconds = criteria["off_seconds" if down else "on_seconds"]
    key = plan["key"]
    if plan["oneshot"]["primitive"] == "reset":
        deadline = runtime.monotonic() + seconds
        if down:
            return _poe_interruption(runtime, access, key, baseline, deadline)
        return wait_switch_state(runtime, access, key, SwitchPoeSample.delivering, deadline, read=switch_poe_status,
                                 strict_deadline=True).readback()
    accept = _bounce_down if down else lambda state: _bounce_restored(state, plan)
    return _wait_bounce(runtime, access, key, accept, seconds, samples if samples is not None else [])


def oneshot_readback(access, plan):
    readback = {"admin": None, "link": None, "poe": None, "watts": None, "current_ma": None}
    if access is not None:
        try:
            readback.update(switch_port_status(access, plan["key"]))
        except Exception:
            pass
        if plan["oneshot"]["primitive"] == "reset":
            try:
                readback.update(switch_poe_status(access, plan["key"]).readback())
            except Exception:
                pass
    return readback


def oneshot_recovered(access, plan, cycle):
    try:
        before, down, after = (cycle[side] for side in ("before", "down", "after"))
        if plan["oneshot"]["primitive"] == "reset":
            baseline, restored = (SwitchPoeSample(s["poe"], s["watts"], s["current_ma"]) for s in (before, after))
            interrupted = before.get("lldp") == "present" if down == {"lldp": "absent"} else (
                SwitchPoeSample(down["poe"], down["watts"], down["current_ma"]).depleted(baseline))
            return (baseline.delivering() and interrupted and restored.delivering()
                    and switch_poe_status(access, plan["key"]).delivering())
        return (before == plan["cycle_state"] and _bounce_down(down)
                and _bounce_restored(after, plan) and _bounce_restored(switch_port_status(access, plan["key"]), plan))
    except Exception:
        return False


def oneshot_restored(access, plan, cycle, *, since_on=None):
    if plan["oneshot"]["primitive"] == "reset":
        return switch_poe_status(access, plan["key"]).delivering()
    return _bounce_restored(switch_port_status(access, plan["key"]), plan)


def oneshot_recovery_instruction(plan):
    if plan["oneshot"]["primitive"] == "reset":
        return ("Inspect the port and powered endpoint. Preview any configuration repair with the managed-switch-port "
                "profile." if not fortios.webhook_firmware(plan.get("firmware"))
                else "Inspect the port and powered endpoint. The managed-switch-port profile is refused on this "
                     "firmware; a device administrator repairs the PoE configuration on the console.")
    if fortios.webhook_firmware(plan.get("firmware")):
        # 8.0.1+ refuses the managed-switch-port profile (no REST inverse), so only the console remains
        return ("Inspect the port. Restore status up from the device console if needed. "
                "The managed-switch-port profile is refused.")
    return "Inspect the port. To restore status up, preview the managed-switch-port profile or use the console."


def run_switch_cycle(runtime, adapter, access, record, plan, device, due, *, host: AdminHost):
    execute = host.execute
    spec = execute.spec(record)
    key = plan["key"]
    poe = plan["table"] == fortios.SWITCH_POE_CYCLE
    settle = execute.settle_after_expiry
    started = runtime.monotonic()
    try:
        device_remaining = (execute.fire_at(record) - adapter.clock(access)).total_seconds()
    except Exception as exc:
        execute.step(runtime, record, "clock_unreadable", type(exc).__name__)
        return settle(runtime, access, record, plan, "device clock", due)
    due = min(due, started + device_remaining)
    deadline = due - device.confirm_margin_seconds
    try:
        current = switch_port_preflight(access, plan, host=host)
        baseline = switch_poe_status(access, key) if poe else None
        if baseline is not None and not baseline.delivering():
            raise StateUnreadable(["the managed switch port is no longer delivering measurable power"])
        if current != plan["cycle_state"] or runtime.monotonic() + 10 >= deadline:
            raise StateUnreadable(["the port state or safeguard window changed after preflight"])
    except Rejected:
        return settle(runtime, access, record, plan, "cycle port state changed after preflight", due)
    record["cycle"] = {"before": plan["cycle_state"]}
    if baseline is not None:
        record["cycle"]["before"] = {**current, **baseline.readback()}
    execute.step(runtime, record, "change_start")
    off = None
    try:
        access.apply(plan["commands"], spec)
        if poe:
            depleted = wait_switch_state(
                runtime, access, key,
                lambda sample: sample.depleted(baseline),
                min(deadline - 2, runtime.monotonic() + 10), read=switch_poe_status,
            )
            off = depleted.readback()
        else:
            off = wait_switch_state(runtime, access, key, lambda state: state == {"admin": "down", "link": "down"},
                                    min(deadline - 2, runtime.monotonic() + 10))
        record["cycle"]["down"] = off
        execute.step(runtime, record, "port_down_observed")
        if not poe:
            runtime.sleep(2)
    except Exception as exc:
        execute.step(runtime, record, "cycle_down_unverified", type(exc).__name__)
    if runtime.monotonic() >= deadline:
        return settle(runtime, access, record, plan, "too close to the safeguard", due)
    try:
        restore_by = min(deadline, runtime.monotonic() + 30)
        if poe:
            restored = wait_switch_state(runtime, access, key, SwitchPoeSample.delivering,
                                         restore_by, read=switch_poe_status)
            after = restored.readback()
        else:
            access.apply(plan["inverse"], spec)
            after = wait_switch_state(runtime, access, key, lambda state: state == current, restore_by)
        record["cycle"]["after"] = after
        snapshot = access.snapshot()
        unchanged = host.engine.verify(plan, snapshot.encode("utf-8"), expect="before")["result"] == "match"
        independent = host.engine.observed_state(plan, observe(access, plan, host=host)) == plan["predicted"]["before"]
        accounts = host.admin_accounts.observe(runtime, adapter, access, device, snapshot)
        if not unchanged or not independent or not host.admin_accounts.match(record, accounts):
            raise StateUnreadable(["the managed switch configuration did not return exactly"])
    except Exception as exc:
        execute.step(runtime, record, "cycle_return_unverified", type(exc).__name__)
        return settle(runtime, access, record, plan, "cycle return unverified", due)
    if runtime.monotonic() >= deadline:
        return settle(runtime, access, record, plan, "no time left to confirm", due)
    if off is not None:
        execute.step(runtime, record, "confirm_start")
    if not adapter.remove_safeguard(access, record, spec):
        return settle(runtime, access, record, plan, "confirmation unverified", due)
    result = "confirmed" if off is not None else "reverted"
    reason = None if off is not None else "cycle effect unverified"
    if not execute.persist(runtime, adapter, access, record):
        reason = "not persisted"
    return execute.finish(runtime, record, result, reason)


def snapshot_for_audit(access):
    reader = getattr(access, "snapshot_for_audit", None)
    return reader() if reader is not None else (access.snapshot(), None)


def _audit_read_refused(kind):
    code = "fortios_audit_snapshot_mismatch"
    return Rejected(["the audit gate could not read the configuration of this plan unredacted (%s)" % kind],
                    reason_codes=[code], reason_details=[{"code": code, "class": kind}])


def audit_source(access, public_text, text=None, *, host: AdminHost):
    """Bind the input for the audit to the plan's public configuration and keyed secret digest."""
    raw = getattr(access, "raw_snapshot", None)
    digest = getattr(public_text, "secret_digest", None)
    if digest is None:
        # a read without a key (a simulated device, a plain text): the gate evaluates the text it was given
        return None
    if text is None:
        try:
            text = raw() if raw is not None else None
        except Exception:
            raise _audit_read_refused("read unavailable") from None
        if text is None:
            raise _audit_read_refused("read unavailable")
    if isinstance(text, fortios_redact.Public):
        raise _audit_read_refused("redaction failed")
    try:
        # the firmware of the plan read (its header, or the identity of a schema session for a composed read)
        public = _read.public_fortios(host, access, text, getattr(public_text, "firmware", None))
    except Exception:
        raise _audit_read_refused("redaction failed") from None
    differences = []
    if public != public_text:
        differences.append("public configuration")
    if public.secret_digest != digest:
        differences.append("secret attributes")
    if differences:
        raise _audit_read_refused(" and ".join(differences))
    return text
