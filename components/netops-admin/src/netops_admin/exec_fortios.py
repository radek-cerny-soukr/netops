from __future__ import annotations

import datetime
import hashlib
import json
import re
import time
from dataclasses import dataclass

from netops_admin import admin_accounts, fortios, fortios_lease, fortios_ntp, fortios_redact, fortios_tab_admin, fortios_tables, oneshot
from netops_admin.errors import Rejected, StateUnreadable
from netops_admin.profiles import find_profile
from netops_admin.request import parse_request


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


def prompt_spec(hostname: str) -> PromptSpec:
    return PromptSpec(anchor=("\n%s" % hostname).encode("ascii"), ends=(b"$ ", b"# "),
                      continuation=b"\n> ", error=fortios.cli_error, typed=fortios.typed)


def safeguard_label(change_id: str) -> str:
    return fortios.safeguard_names(change_id)["stitch"]


def hostname(access, snapshot_text: str) -> str:
    node = fortios.Snapshot(snapshot_text).root.sub.get("system global")
    name = None if node is None else node.value("hostname")
    if not name:
        raise Rejected(["the snapshot does not name the device hostname"])
    return name


def clock(access) -> datetime.datetime:
    return datetime.datetime.strptime(fortios.clock_text(access.query(fortios.QUERY_CLOCK)), fortios.CLOCK_FORMAT)


def accounts_check(access, device, snapshot_text, *, tag_key=None):
    table, raw_table = account_table(access, tag_key)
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
        raise Rejected(["the write account sees other administrators than the configured ones: " + "; ".join(parts)])
    # The fingerprint covers the entire visible inventory, including accounts outside the write scope.
    return account_fingerprints(table, snapshot_text, tag_key=tag_key, raw_table=raw_table)


def account_fingerprints(table, snapshot_text, *, tag_key, raw_table=None):
    options = {"immutable_profiles": ("super_admin",)}
    if tag_key is None:
        return bound_fingerprint(fortios.admin_fingerprint(table, snapshot_text, **options), table)
    accounts, trust = fortios.admin_fingerprint(table, snapshot_text, tag_key=tag_key, **options)
    legacy = fortios.admin_fingerprint(raw_table if raw_table is not None else table, snapshot_text, **options)
    return bound_fingerprint(accounts, table), trust, legacy


def account_table(access, tag_key):
    raw_query = getattr(access, "raw_query", None)
    if tag_key is None:
        return access.query(fortios.QUERY_ADMINS), None
    raw = raw_query(fortios.QUERY_ADMINS) if raw_query is not None else access.query(fortios.QUERY_ADMINS)
    return fortios_redact.public_text(raw, tag_key), raw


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
        return fortios.admin_fingerprint(table, text, immutable_profiles=("super_admin",)) == known
    except Exception:
        return False


def prechecks(access, device, snapshot_text, spec) -> list:
    return []


def request_prechecks(device, request):
    if request.table == fortios_tab_admin.TABLE and (
        request.key not in device.accounts or not getattr(device, "rescue_admin", None)
        or not getattr(device, "management_sources", None)
    ):
        raise fortios_tab_admin.refuse("the target must be a configured NetOps administrator with a rescue path")


def manual_policy_uuid(access) -> bool:
    state = access.query("diagnose sys uuid allow-manual-set").strip()
    if state not in ("allow-manual-set is enabled", "allow-manual-set is disabled"):
        raise Rejected(["the write account could not read whether FortiOS allows manual policy UUIDs"])
    return state == "allow-manual-set is enabled"


def clear_query(access, command, *, check=False):
    from netops_admin.access import AccessError

    query = access.check_query_status if check else access.query_status
    try:
        status, text = query(command)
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


def clear_identity(access, *, check=False):
    from netops_admin.access import fortios_version_record

    status = clear_query(access, fortios.QUERY_CLOCK, check=check)
    identity = fortios_version_record(status)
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


def _request(plan, device) -> dict:
    profile = find_profile("fortios", plan["table"], plan["firmware"])
    return fortios.rest_inverse(profile, plan["op"], plan["key"], plan["inverse"], device.address)


def _webhook_preflight(access, device, snapshot_text) -> tuple:
    snapshot = fortios.Snapshot(snapshot_text)
    reasons = fortios.webhook_prechecks(snapshot, device.address, getattr(access.credential, "kind", None))
    login = getattr(access.credential, "login", None)
    reasons.extend(fortios.write_permission(login, fortios.write_account_profile(snapshot, login)))
    port = None
    try:
        port = fortios.admin_sport(access.query(fortios.QUERY_GLOBAL))
    except Rejected as exc:
        reasons.extend(exc.reasons)
    holder = fortios.management_interface(snapshot, device.address)
    return reasons, port, holder[0] if holder else None


def plan_prechecks(access, device, plan, snapshot_text="") -> list:
    if fortios_ntp.applies(plan):
        fortios_ntp.clock(access.query, time.monotonic, admission=True)
        _ntp_events(access)
    if plan["table"] in fortios.SWITCH_PORT_TABLES:
        key = plan["key"]
        if plan.get("oneshot") and oneshot.port_protected("fortios", key, (device.audit_policy or {}).get("protected_ports", ())):
            raise Rejected(["the managed switch port is protected by audit policy"], reason_codes=["port_protected"])
        if snapshot_text:
            snapshot = fortios.load(snapshot_text, plan["firmware"])
            if plan.get("oneshot"):
                _protect_management_vlans(snapshot, device, key)
            name = fortios.write_account_profile(snapshot, access.credential.login)
            profile = (snapshot.entries("system accprofile") or {}).get(name)
            if profile is not None and profile.value("wifi", "none") in ("none", "read"):
                raise Rejected(["the write account needs Read/Write access to WiFi & Switch Controller"],
                               reason_codes=["fortiswitch_write_permission_required"])
        plan["cycle_state"] = switch_port_preflight(access, plan)
        if "downstream_switch" in plan["cycle_state"]:
            plan["prechecks"].append(f"Port {key} has a downstream switch. The outage affects all devices behind it.")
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
            if _nat_read(access, command, fortios.ISDB_TABLE, name) is None:
                raise Rejected(["the named Internet Service does not exist"],
                               reason_codes=["fortios_policy_internet_service_missing"])
    if _webhook(plan) and not plan.get("oneshot"):
        reasons.extend(_webhook_preflight(access, device, snapshot_text)[0])
        try:
            _request(plan, device)
        except Rejected as exc:
            reasons.extend(exc.reasons)
    return reasons


WRITE_BUDGET_SECONDS = 20


def batch_read_error(exc):
    if re.search(r"timed out|timeout", str(exc), re.IGNORECASE):
        return Rejected(["the FortiOS profile batch preflight read timed out"],
                        reason_codes=["fortios_batch_read_timeout"])
    return Rejected(["the FortiOS profile batch preflight read could not complete"],
                    reason_codes=["fortios_batch_read_unreadable"])


def batch_prechecks(access, device, plan, snapshot_text, earlier, *, undo=False):
    """Check the step against the current device: the plan prechecks and the starting state seen by the check account."""
    from netops_admin import engine
    from netops_admin.access import AccessError

    try:
        reasons = plan_prechecks(access, device, plan, snapshot_text)
        if reasons:
            raise Rejected(reasons)
        observed = observe(access, plan, before=True)
    except AccessError as exc:
        raise batch_read_error(exc) from None
    except Rejected:
        raise
    except Exception as exc:
        raise batch_read_error(exc) from None
    if engine.observed_state(plan, observed) != engine.check_view(plan, plan["predicted"]["before"]):
        raise Rejected(["the check account sees the object in another state than the planned starting state"])


def before_write(access, record, left, device):
    """None when a batch step may be written: the own safeguard is still installed and enough of its time is left
    for the write, the readback and the confirmation margin; else the reason (nothing is written then)."""
    needed = WRITE_BUDGET_SECONDS + device.confirm_margin_seconds
    if left < needed:
        return "%d s of the safeguard left, %d s needed to write, read back and confirm" % (max(left, 0), needed)
    if safeguard_disarmed(access, record):
        return "the own safeguard is no longer installed"
    return None


def safeguard_preflight(access, device, snapshot_text, firmware) -> str:
    if not fortios.webhook_firmware(firmware):
        return "not used: firmware %s keeps the cli-script safeguard" % firmware
    reasons, port, holder = _webhook_preflight(access, device, snapshot_text)
    if reasons:
        raise Rejected(reasons)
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


def _install_webhook(access, record, plan, device, spec) -> list:
    change_id, fire_at = record["change_id"], record["safeguard"]["fire_at"]
    request = _request(plan, device)
    port = fortios.admin_sport(access.query(fortios.QUERY_GLOBAL))
    access.apply(fortios.render_webhook_identity(change_id, device.address, plan["table"]), spec)
    token = fortios.api_key(access.generate_api_key(fortios.render_key_request(change_id), spec))
    try:
        access.apply(fortios.render_webhook_safeguard(change_id, request, port, token, fire_at), spec)
    except Exception as exc:
        from netops_admin.access import AccessError

        if isinstance(exc, AccessError) and token in str(exc):
            raise AccessError(str(exc).replace(token, "<token>"), exc.accepted_lines) from None
        raise
    return fortios.webhook_state(change_id, _webhook_answers(access, change_id), request, port, token, fire_at,
                                 device.address, plan["table"])


def install_safeguard(access, record, plan, device, spec) -> list:
    if _webhook(plan):
        return _install_webhook(access, record, plan, device, spec)
    access.apply(fortios.render_safeguard(record["change_id"], plan["inverse"], record["safeguard"]["fire_at"]), spec)
    return fortios.safeguard_state(record["change_id"], _answers(access, record["change_id"]), plan["inverse"],
                                   record["safeguard"]["fire_at"])


def remove_safeguard(access, record, spec) -> bool:
    if _webhook(record.get("plan")):
        return remove_remaining(access, record, spec)
    try:
        access.apply(fortios.render_safeguard_removal(record["change_id"]), spec)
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
            access.apply(fortios.render_safeguard_removal(record["change_id"], parts), spec)
    except Exception:
        pass
    return safeguard_absent(access, record)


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
    # 46600 is the start event. This build has no verified completion reader yet.
    return False


def ntp_pending_observed(access, names) -> bool:
    # The configured objects survive firing. A missing log entry does not prove that the one-shot is armed.
    return False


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
    future = sample.utc < scheduled
    installed = False
    if not started and future:
        answers = _answers(access, change_id)
        stitch = fortios._single_entry(answers.get("stitch", ""), "system automation-stitch", names["stitch"])
        actions = None if stitch is None else stitch.section("actions")
        installed = (actions is not None and len(actions.entries) == 1
                     and not fortios.safeguard_state(change_id, answers, plan["inverse"],
                                                      record["safeguard"]["fire_at"])
                     and ntp_pending_observed(access, names))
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


def persist(access, spec) -> bool:
    return False


def observe(access, plan, *, before=False):
    if plan["table"] in fortios.SWITCH_PORT_TABLES:
        serial, _port = plan["key"].split(":")
        text = _switch_query(access, f"show {fortios.MANAGED_SWITCH} {serial}")
        return fortios.shown_switch_port(text, plan["key"])
    if "policy_order" in plan:
        try:
            text = access.check_query("show firewall policy")
            root = fortios.parse_snapshot(text)
            if set(root.sub) != {fortios.POLICY_TABLE} or fortios.cli_error("\n" + text):
                raise Rejected(["the answer does not contain one complete firewall policy table"])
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
            return fortios._shown_attributes(entry)
    registered = fortios_tables.hooks(plan["table"])
    if registered is not None:
        return _observe_registered(access, plan, registered)
    if plan["table"] in fortios.NESTED:
        command = "show %s %s" % (fortios.NESTED[plan["table"]][0], fortios.split_nested(plan["table"], plan["key"])[0])
    else:
        command = 'show %s "%s"' % (plan["table"], plan["key"])
    if plan["table"] in fortios.NAT_TABLES:
        return _nat_read(access, command, plan["table"], plan["key"])
    if plan["table"] == fortios.PHASE2_TABLE:
        status, answer = _ipsec_check(access, command)
        try:
            state = fortios.shown_object(answer, plan["table"], plan["key"])
        except Rejected:
            raise fortios.ipsec_refused("the check account returned incomplete Phase 2 configuration",
                                        "clear_readback_unreadable") from None
        if status != 0 and state is not None:
            raise fortios.ipsec_refused("the check account refused the Phase 2 read", "clear_readback_unreadable")
        return state
    answer = access.check_query(command)
    return fortios.shown_object(answer, plan["table"], plan["key"])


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


def _observe_registered(access, plan, registered):
    """The check account read of a registered table in the held session; an incomplete or refused answer carries the
    readback reason code of the table (the operation is then not confirmed and the safeguard returns the change)."""
    answer = access.check_query(readback_command(plan, registered))
    try:
        if registered.readback_parse is not None:
            return registered.readback_parse(answer, plan)
        return fortios.shown_registered(answer, plan["table"], plan["key"])
    except Rejected as exc:
        if registered.readback_code is None:
            raise
        raise Rejected(exc.reasons, reason_codes=[registered.readback_code]) from None


def _nat_read(access, command, table, key):
    try:
        status, answer = access.check_query_status(command)
    except Exception as exc:
        timed_out = isinstance(exc, TimeoutError) or "timeout" in str(exc).lower() or "timed out" in str(exc).lower()
        code = "fortios_nat_read_timeout" if timed_out else "fortios_nat_read_unreadable"
        raise Rejected(["the check account could not read the FortiOS NAT configuration"],
                       reason_codes=[code]) from None
    try:
        state = fortios.shown_object(answer, table, key)
        if status not in (0, 1) or status and state is not None:
            raise Rejected(["the check account returned a CLI failure"])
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


def prepare_ipsec(access, device, snapshot_text, target):
    snapshot = fortios.load(snapshot_text, device.firmware)
    fortios.ipsec_target_prechecks(snapshot, target, device.protected)
    config = observe(access, {"table": fortios.PHASE2_TABLE, "key": target[0]})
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
ACTION_CHANGES = {"port-bounce": {"status": "down"}, "poe-cycle": {"poe-status": "disable"}}


def oneshot_plan(profile, key, before=None, *, legacy=False):
    if profile.action == "poe-cycle":
        off = "zero watts with either zero current or lower current while Searching"
        if not legacy:
            off += ", or loss of a previously observed LLDP neighbor"
        return {
            "action": profile.action, "primitive": "reset",
            "steps": [{"phase": "reset", "commands": [fortios.switch_poe_reset(key, legacy=legacy)]}],
            "criteria": {"off": off,
                         "on": "Delivering Power with nonzero watts and current",
                         "outage_estimate": "device-controlled power interruption plus endpoint startup",
                         "off_seconds": 10, "pause_seconds": 0, "on_seconds": 30},
        }
    return {
        "action": profile.action, "primitive": "off-on",
        "steps": [{"phase": "off", "commands": fortios.render_update(profile, key, {"status": "down"}, [])},
                  {"phase": "on", "commands": fortios.render_update(profile, key, {"status": "up"}, [])}],
        "criteria": {"off": "admin down and link down" if legacy else "software admin down and link down",
                     "on": "admin up and link up if it was up before the action",
                     "outage_estimate": ("two-second hold plus link renegotiation" if legacy else
                                         "FortiLink state propagation, two-second hold and link renegotiation"),
                     "off_seconds": 10 if legacy else 20, "pause_seconds": 2, "on_seconds": 30},
    }


SWITCH_INFO = "diagnose switch-controller switch-info"
SWITCH_SERIAL_LINE = re.compile(r"(?m)^[ \t]*([A-Z0-9]{12,17}):[ \t]*$")
PORT_HEADER = re.compile(
    r"Port\(([^()\s]+)\) is HW Admin (up|down), SW Admin (up|down), line protocol is (up|down)"
)
MAC_ROW = re.compile(r"MAC: (?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\s+VLAN: \d+ (?:Port|Trunk): ([^ (]+)\(")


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
        status = self.status if self.status in ("Delivering Power", "Searching", "Disabled", "Fault") else "other"
        return {"poe": status, "watts": self.watts, "current_ma": self.current_ma}


def _switch_query(access, command, *, poe_key=None):
    from netops_admin.access import AccessError

    try:
        text = access.check_query(command)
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
    if (not text.strip() or "--More--" in text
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
    head = PORT_HEADER.fullmatch(lines[2]) if len(lines) > 2 else None
    if (not head or lines[:2] != ["Vdom: root", f"{serial}:"] or head[1] != port
            or SWITCH_SERIAL_LINE.findall(text) != [serial]
            or sum(line.startswith("Port(") for line in lines) != 1
            or sum(line.startswith("input") for line in lines) != 1
            or sum(line.startswith("output") for line in lines) != 1
            or not re.fullmatch(r"\d+ fragments, \d+ undersizes, \d+ collisions, \d+ jabbers", lines[-1])):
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


def switch_client_ports(access, serial):
    text = _switch_query(access, f"{SWITCH_INFO} mac-table {serial}")
    rows = [MAC_ROW.match(line.strip()) for line in text.splitlines() if line.strip().startswith("MAC:")]
    total = re.search(r"(?m)^Total Displayed:[ \t]*(\d+)[ \t]*\Z", text.rstrip())
    if (not total or int(total[1]) != len(rows) or not all(rows)
            or SWITCH_HEADER.findall(text) != [serial]):
        raise StateUnreadable(["the managed switch MAC table is incomplete"])
    return {row[1] for row in rows}


def _protect_management_vlans(snapshot, device, key):
    port = snapshot.entries(fortios.SWITCH_PORT)[key]
    vlans = {name.casefold() for field in ("vlan", "allowed-vlans", "untagged-vlans") for name in port.values(field)}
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
    for name, node in (snapshot.entries("system interface") or {}).items():
        ipv6 = node.section("ipv6")
        if (admin_protocols.intersection(node.values("allowaccess"))
                or any(addresses.intersection(node.values(field)[:1]) for field in ("ip", "management-ip"))
                or (ipv6 is not None and admin_protocols.intersection(ipv6.values("ip6-allowaccess"))
                    and fortios.interface_networks6(node))):
            guarded.add(name.casefold())
    if vlans & guarded:
        raise Rejected(["the port carries a management VLAN"], reason_codes=["port_management_vlan"])


WTP_HEADER = re.compile(r"(?m)^WTP:[ \t]+(" + fortios.WTP_SERIAL.pattern +
                        r")[ \t]+(?:\d+-\S+:\d+|N/A)[ \t]*$")
WTP_LLDP = re.compile(r"(?m)^ {2}LLDP[ \t]*:[ \t]*enabled \(total 1\)[ \t]*\n"
                      r"((?: {4}[^\n]+\n?)*)")
WTP_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE)


def _wtp_field(text, key):
    values = re.findall(r"(?m)^ {4}" + re.escape(key) + r"[ \t]*:[ \t]*(\S+)[ \t]*$", text)
    return values[0] if len(values) == 1 else None


def _managed_ap(access, serial, port, neighbor, port_id):
    try:
        text = _switch_query(access, "get wireless-controller wtp-status").replace("\r\n", "\n")
    except Rejected:
        return None
    sections = WTP_HEADER.split(text)
    if sections[0].strip() or len(sections) != 1 + 2 * len(re.findall(r"(?m)^WTP:", text)):
        return None
    matches = []
    for ap, body in zip(sections[1::2], sections[2::2]):
        mac = _wtp_field(body, "board-mac")
        if neighbor == ap or (mac and WTP_MAC.fullmatch(mac) and mac != "00:00:00:00:00:00"
                              and port_id.casefold() == mac.casefold()):
            matches.append((ap, body))
    if len(matches) != 1:
        return None
    ap, body = matches[0]
    peer = WTP_LLDP.findall(body)
    if (_wtp_field(body, "wtp-id") == ap and _wtp_field(body, "vdom") == "root"
            and _wtp_field(body, "connection-state") == "Connected" and len(peer) == 1
            and _wtp_field(peer[0], "sys name") == serial and _wtp_field(peer[0], "port id") == port):
        return ap
    return None


def _switch_lldp_row(access, serial, port):
    text = _switch_query(access, f"{SWITCH_INFO} lldp neighbors-summary {serial}")
    rows = [re.split(r"\s{2,}", line.strip()) for line in text.splitlines()
            if line.strip().split(maxsplit=1)[:1] == [port]]
    if (len(rows) != 1 or len(rows[0]) != 7 or rows[0][1] not in {"Up", "Down"}
            or not re.fullmatch(r"\d+|-", rows[0][3])
            or not re.fullmatch(r"[RBTCWPSO]+|-", rows[0][4])
            or SWITCH_HEADER.findall(text) != [serial]):
        raise StateUnreadable(["managed switch LLDP does not identify the requested port"])
    return rows[0]


def switch_port_preflight(access, plan, *, state=None):
    serial, port = plan["key"].split(":")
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
    if active and plan.get("endpoint_impact") != plan["key"]:
        raise Rejected(["changing an active managed switch port requires endpoint_impact naming the port key"],
                       reason_codes=["endpoint_impact_required"])
    if state["link"] == "up":
        row = _switch_lldp_row(access, serial, port)
        if row[1] != "Up":
            raise StateUnreadable(["managed switch LLDP does not identify the active port"])
        # Device names may contain spaces. The last four columns are TTL, capability, MED type and port ID.
        _, _, neighbor, _, capabilities, med_type, port_id = row
        if "B" in capabilities or med_type == "Network":
            managed_ap = (_managed_ap(access, serial, port, neighbor, port_id)
                          if cycle and "W" in capabilities else None)
            if managed_ap is not None:
                state["managed_ap"] = managed_ap
            elif plan.get("oneshot"):
                # A downstream switch: the one-shot action runs with endpoint_impact naming the port (checked above).
                # The FortiLink summary has a device name and port ID, but no chassis ID, so the plan binds the
                # observed name and port ID and the return is verified by the link or PoE state.
                state["downstream_switch"] = "%s %s" % (neighbor, port_id)
            else:
                raise Rejected(["the port has a bridge or network infrastructure neighbor without confirmed chassis identity"],
                               reason_codes=["port_protected"])
    return state


def request(action, device, port, reason, user_request, request_id, endpoint_impact=None):
    body = {"device": device, "table": TABLES[action], "key": port, "op": "update",
            "changes": ACTION_CHANGES[action], "reason": reason, "user_request": user_request, "request_id": request_id}
    if endpoint_impact is not None:
        body["endpoint_impact"] = endpoint_impact
    return parse_request(json.dumps(body).encode("utf-8"))


def preview(runtime, device, action, cycle_request):
    from netops_admin import execute
    return execute._preview(runtime, device, cycle_request, action=action)[0]


def apply(runtime, device, action, cycle_request, *, expected_plan_sha256=None):
    from netops_admin import execute
    try:
        expected = execute._expected_plan(cycle_request, expected_plan_sha256)
    except Rejected:
        execute._count_rejection(runtime)
        raise
    return execute._apply_counted(runtime, device, cycle_request, execute.ANY_STATE,
                                  action=action, expected_plan=expected)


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
    if switch_port_preflight(access, plan) != plan["cycle_state"]:
        raise Rejected(["the port state changed after preflight"], reason_codes=["plan_changed"])
    sample = switch_poe_status(access, plan["key"])
    if not sample.delivering():
        raise Rejected(["the port is no longer delivering power"], reason_codes=["poe_device_not_powered"])
    if plan["cycle_state"]["link"] == "up":
        row = _switch_lldp_row(access, *plan["key"].split(":"))
        if row[1] == "Up" and row[2] != "-" and row[3].isdigit() and int(row[3]) > 0 and row[6] != "-":
            return SwitchPoeSample(sample.status, sample.watts, sample.current_ma, lldp_neighbor=True)
    return sample


def oneshot_baseline(plan, baseline):
    if plan["oneshot"]["primitive"] != "reset":
        return baseline
    state = {**plan["cycle_state"], **baseline.readback()}
    if baseline.lldp_neighbor:
        state["lldp"] = "present"
    return state


def oneshot_send(access, commands, spec):
    from netops_admin.access import DeviceAccess

    line = -1
    # The preceding FortiOS lines enter the existing management, switch and port scopes.
    write_line = next(index for index, command in enumerate(commands)
                      if command.lstrip().startswith(("set status ", fortios.SWITCH_POE_RESET,
                                                       fortios.LEGACY_SWITCH_POE_RESET)))

    def before_line():
        nonlocal line
        if previous is not None and not previous():
            return False
        line += 1
        return True

    transport = isinstance(access, DeviceAccess)
    if transport:
        previous = access.line_guard
        access.line_guard = before_line
    try:
        if access.apply(commands, spec) != len(commands):
            raise StateUnreadable(["the switch command was not acknowledged"])
    except Exception:
        if transport and line < write_line:
            raise oneshot.NotSent from None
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


def run_switch_cycle(runtime, adapter, access, record, plan, device, due):
    from netops_admin import engine, execute
    spec = execute._spec(record)
    key = plan["key"]
    poe = plan["table"] == fortios.SWITCH_POE_CYCLE
    settle = execute._settle_after_expiry
    started = runtime.monotonic()
    try:
        device_remaining = (execute._fire_at(record) - adapter.clock(access)).total_seconds()
    except Exception as exc:
        execute._step(runtime, record, "clock_unreadable", type(exc).__name__)
        return settle(runtime, access, record, plan, "device clock", due)
    due = min(due, started + device_remaining)
    deadline = due - device.confirm_margin_seconds
    try:
        current = switch_port_preflight(access, plan)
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
    execute._step(runtime, record, "change_start")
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
        execute._step(runtime, record, "port_down_observed")
        if not poe:
            runtime.sleep(2)
    except Exception as exc:
        execute._step(runtime, record, "cycle_down_unverified", type(exc).__name__)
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
        unchanged = engine.verify(plan, snapshot.encode("utf-8"), expect="before")["result"] == "match"
        independent = engine.observed_state(plan, observe(access, plan)) == plan["predicted"]["before"]
        accounts = admin_accounts.observe(runtime, adapter, access, device, snapshot)
        if not unchanged or not independent or not admin_accounts.match(record, accounts):
            raise StateUnreadable(["the managed switch configuration did not return exactly"])
    except Exception as exc:
        execute._step(runtime, record, "cycle_return_unverified", type(exc).__name__)
        return settle(runtime, access, record, plan, "cycle return unverified", due)
    if runtime.monotonic() >= deadline:
        return settle(runtime, access, record, plan, "no time left to confirm", due)
    if off is not None:
        execute._step(runtime, record, "confirm_start")
    if not adapter.remove_safeguard(access, record, spec):
        return settle(runtime, access, record, plan, "confirmation unverified", due)
    result = "confirmed" if off is not None else "reverted"
    reason = None if off is not None else "cycle effect unverified"
    if not execute._persist(runtime, adapter, access, record):
        reason = "not persisted"
    return execute._finish(runtime, record, result, reason)


LEGACY_RESULTS = ("match", "mismatch", "unreadable")


def legacy_match(access, plan, expect, *, allow_legacy_poe_reset=False) -> dict:
    """a FortiOS record of Admin 1.0.13 (its plan has no snapshot_input) hashed the unredacted snapshot.
    In the held session the raw show stays in this function; the old comparison runs over it and only the verdict
    ``{"result": match | mismatch | unreadable}`` with the identity evidence (uuid warnings, the object UUID) leaves -
    no snapshot_sha256, no difference and no text of an exception. The identity conditions are decided by the
    callers exactly as for a plan of 1.0.14 (recover, the return check of a policy, the undo)."""
    from netops_admin import engine

    raw = getattr(access, "raw_snapshot", None)
    if raw is None:
        return {"result": "unreadable"}
    try:
        text = raw()
    except Exception:
        return {"result": "unreadable"}
    return engine._legacy_compare(plan, text, expect, allow_legacy_poe_reset=allow_legacy_poe_reset)


def snapshot_for_audit(access):
    reader = getattr(access, "snapshot_for_audit", None)
    return reader() if reader is not None else (access.snapshot(), None)


def _audit_read_refused(kind):
    code = "fortios_audit_snapshot_mismatch"
    return Rejected(["the audit gate could not read the configuration of this plan unredacted (%s)" % kind],
                    reason_codes=[code], reason_details=[{"code": code, "class": kind}])


def audit_source(access, public_text, text=None):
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
        public = fortios_redact.public_text(text, getattr(access, "secret_tag_key", None),
                                            getattr(public_text, "firmware", None))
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
