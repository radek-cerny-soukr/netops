"""Ruckus ZoneFlex standalone Admin operations: preview, apply, undo, recover and enrollment.

Every write runs under the journal lock of the device and the host-key lock of the AP (the lock of the whole AP), with
the compensating return of zoneflex_compensation. The transaction (values before, commands, inverses) is part of the
operation record, which is stored before the first write and after every step.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from contextlib import contextmanager
from dataclasses import replace

from netops_core import __version__, tested
from netops_core.admin_gate import CHANGE, UNDO
from netops_core.api import AccessError, Refused, Rejected
from netops_core.domain import Role
from netops_core.host import current_host, role_callback
from netops_core.session import SessionError

from . import exec_ruckus
from . import zoneflex_compensation as compensation
from ..identity.tested_builds import RUCKUS_ZONEFLEX_CORE_BUILDS
from ..plan import zoneflex_admin as profile

KIND = profile.KIND
TRANSACTION = "zoneflex_transaction"
READ_UNAVAILABLE = "zoneflex_read_unavailable"
UNDO_USER_REQUEST = "Undo approved ZoneFlex change"
RESULT_TEXT = {
    compensation.FOREIGN_BEFORE_WRITE: "the AP changed since the preview; nothing was written",
    compensation.READ_UNAVAILABLE: "the AP could not be read before the write; nothing was written",
    compensation.INTERRUPTED_BEFORE_WRITE: "interrupted before the first write; nothing was written",
    compensation.IDENTITY_MISMATCH: "the session reached another AP than the plan names; Admin wrote nothing on it",
    compensation.FOREIGN_STATE: "the AP shows a value Admin did not write; Admin wrote nothing more",
    compensation.INVERSE_REFUSED: ("the AP refused the inverse; the value Admin wrote may still be set; Admin wrote "
                                   "nothing more"),
    compensation.RETURN_UNVERIFIED: ("the return could not be verified; the value Admin wrote may still be set; Admin "
                                     "wrote nothing more"),
    compensation.RECOVERY_REQUIRED: "the stored plan of the change is unusable; recover wrote nothing",
    compensation.JOURNAL_MISMATCH: "the journal of the change differs from its approved plan; nothing was written",
}
ERRORS = (AccessError, SessionError)
# the write was refused before it was sent (any other failure, disconnected included, may follow a sent write)
NOT_SENT = ("invalid_command", "busy")
# The JSON profiles stay in the Admin; it gives their directory with each use of this module (provide_profiles).
_PROFILE_DIRECTORY = []


def provide_profiles(directory) -> None:
    _PROFILE_DIRECTORY[:] = [directory]


def _profile_directory():
    if not _PROFILE_DIRECTORY:
        raise RuntimeError("the Admin did not provide the directory of its profiles")
    return _PROFILE_DIRECTORY[0]


def _admin():
    """The services of the Admin that runs this call."""
    return current_host(Role.ADMIN)


def _profiles() -> dict:
    directory = _profile_directory()
    return {entry.name: hashlib.sha256(entry.read_bytes()).hexdigest() for entry in directory.iterdir()
            if entry.name.startswith(profile.PROFILE_PREFIX) and entry.name.endswith(".json")}


def binding(device) -> str:
    """The enrollment binds the inventory entry of the AP, the ZoneFlex profiles and the write account."""
    fields = {name: getattr(device, name) for name in (
        "name", "platform", "address", "port", "host_key_fingerprint", "credential", "check_credential",
        "check_address", "safeguard_seconds", "confirm_margin_seconds")}
    fields["protected"] = device.protected
    return profile.digest({"protocol": profile.ENROLLMENT_PROTOCOL, "device": fields, "profiles": _profiles(),
                           "account": profile.WRITE_ACCOUNT})


def _certificate(device, identity) -> dict:
    return {"protocol": profile.ENROLLMENT_PROTOCOL, "binding": binding(device), "account": profile.WRITE_ACCOUNT,
            "model": identity.model, "serial": identity.serial}


@contextmanager
def _session(runtime, device, *, check=False):
    # both the credentials (access_factory) and the session fail with the Admin AccessError: take it as the api error
    access = _admin().execute.as_api(role_callback(runtime.access_factory)(device))
    with access.zoneflex_shell(check=check) as shell:
        yield shell


class _PausedWriter:
    """A write session that waits after a sent write of a setting with pause_after, also when its answer was lost or
    refused, so the state is never read while the AP still restarts the service. A write refused before it was sent is
    reported to unsent(command) instead, an answer that does not confirm the write to unwritten(command, result)."""

    def __init__(self, shell, sleep, unsent, unwritten=lambda command, result: None):
        self._shell = shell
        self._sleep = sleep
        self._unsent = unsent
        self._unwritten = unwritten

    def __getattr__(self, name):
        return getattr(self._shell, name)

    def write(self, command):
        sent = True
        try:
            result = self._shell.write(command)
            if not compensation.written(result):
                self._unwritten(command, result)
            return result
        except SessionError as exc:
            sent = exc.code not in NOT_SENT
            if not sent:
                self._unsent(command)
            raise
        finally:
            pause = profile.pause_after(command)
            if sent and pause:
                self._sleep(pause)


def _identity(shell):
    identity = profile.require_identity(shell.inspect_identity(), shell.login)
    support = tested.support(profile.PLATFORM, identity.version, RUCKUS_ZONEFLEX_CORE_BUILDS,
                             model=identity.model)
    return identity, support


def _unavailable():
    return Rejected(["the ZoneFlex AP could not be read"], reason_codes=[READ_UNAVAILABLE])


def _require_enrollment(runtime, device, identity):
    if runtime.store.enrollment(device.name) != _certificate(device, identity):
        raise Rejected(["ZoneFlex requires enrollment for this AP, account and configuration"],
                       reason_codes=["enrollment_required"])


def enroll(runtime, device) -> dict:
    """Record the account and identity evidence: the built-in super account (the only CLI account of the AP; no
    account list is read or kept) and the model and serial number of the AP."""
    with runtime.store.lock(device.name), _admin().execute.device_lock(device):
        _admin().execute.write_preflight(runtime, device)
        try:
            with _session(runtime, device) as shell:
                identity, support = _identity(shell)
        except ERRORS:
            raise _unavailable() from None
        certificate = _certificate(device, identity)
        runtime.audit.event("administrative", device=device.name, action="enrollment", reason_characters=0)
        runtime.store.save_enrollment(device.name, certificate)
    return {"result": "confirmed", "enrollment": "valid", "device": device.name, "account": profile.WRITE_ACCOUNT,
            "identity": identity.document(), "firmware_support": support}


def _read(shell, command, parse):
    result = shell.run(command)
    value = parse(result.stdout) if result.rc == 0 and result.complete else None
    if value is None:
        raise _unavailable()
    return value


def _wlan_state(shell, key):
    wlans = _read(shell, profile.WLAN_LIST, profile.client_wlans)
    if key not in wlans:
        raise profile.Refused("the target is not a client WLAN", profile.REASON_WLAN)
    return wlans[key][0]


def _protected_keys(device, tables):
    return {key for table in tables for key in device.protected.get(table, ())}


def _guard_radio_coverage(shell, device, key):
    protected = _protected_keys(device, profile.WLAN_TABLES | {"interface"})
    if any(wlan.startswith("wlan") for wlan in protected):
        wlans = _read(shell, profile.WLAN_LIST, profile.client_wlans)
        if any(name in protected and radio == key for name, (_state, radio) in wlans.items()):
            raise Rejected(["the ZoneFlex radio serves a protected WLAN"], reason_codes=["protected_object"])


def _snapshot(shell, family, key, wanted):
    frames, current = {}, {}
    for setting in family.settings:
        if setting.name not in wanted:
            continue
        command = setting.read(key)
        if command not in frames:
            frames[command] = _read(shell, command, lambda stdout: stdout)
        value = setting.parse(frames[command], key)
        if value is None:
            raise _unavailable()
        current[setting.name] = value
    return current


def _check_impact(request, active_wlan, steps):
    clears_syslog = any(step.family == "syslog-ip" and step.after in (profile.SYSLOG_UNSET, profile.SYSLOG_CLEAR)
                        for step in steps)
    if (active_wlan or request.table == "radio" or clears_syslog) and request.endpoint_impact != request.key:
        raise profile.Refused("endpoint_impact must name " + request.key, profile.REASON_IMPACT)


def _prepared(runtime, device, request, *, original=None) -> dict:
    """Read the AP and build the plan; a refused family or setting is refused before any device access."""
    undo = original is not None
    family = profile.check_request(request, undo=undo)
    if device.protected_device:
        raise Rejected(["the ZoneFlex AP is protected in the Admin configuration"], reason_codes=["protected_device"])
    protected_tables = {family.table}
    if family.table in profile.WLAN_TABLES:
        protected_tables |= profile.WLAN_TABLES | {"interface"}
    elif family.table == "radio":
        protected_tables.add("interface")
    if request.key in _protected_keys(device, protected_tables):
        raise Rejected(["the ZoneFlex %s is protected in the Admin configuration" % family.table],
                       reason_codes=["protected_object"])
    stored = None if original is None else profile.check_plan(original["plan"])
    try:
        with _session(runtime, device) as shell:
            identity, _support = _identity(shell)
            _require_enrollment(runtime, device, identity)
            active_wlan = family.table in profile.WLAN_TABLES and _wlan_state(shell, request.key) == "up"
            if family.table == "radio":
                _guard_radio_coverage(shell, device, request.key)
            wanted = family.requested(request.changes, undo=undo)
            current = _snapshot(shell, family, request.key, wanted)
            if "channel" in wanted:
                available = _read(shell, "get channelavailability " + request.key, profile.available_channels)
                if {wanted["channel"], current["channel"]} - available - {"auto"}:
                    raise profile.Refused("the requested or prior channel is unavailable", profile.REASON_CHANNEL)
    except ERRORS:
        raise _unavailable() from None
    if stored is None:
        steps = family.steps(request.key, request.changes, current, undo=undo)
    else:
        if (original["plan"]["identity"] != identity.document()
                or original["plan"]["host_key_fingerprint"] != device.host_key_fingerprint):
            raise Rejected(["the AP of the original change differs"], reason_codes=["plan_changed"])
        steps = [step.reversed() for step in reversed(stored)]
        if any(current.get(step.family) != step.before for step in steps):
            raise Rejected(["the AP changed since the original change; undo does not overwrite it"],
                           reason_codes=[compensation.FOREIGN_BEFORE_WRITE])
    _check_impact(request, active_wlan, steps)
    text = (_profile_directory() / (profile.PROFILE_PREFIX + family.table + ".json")).read_bytes()
    # like every Admin profile: the firmware support of the family (untested until the family is measured)
    profiles = _admin().profiles
    support = profiles.firmware_support(profiles.find_profile(profile.PLATFORM, family.table, identity.version),
                                        identity.version, model=identity.model)
    if support["model"] is None:  # a table without live evidence names no model
        support = {**support, "model": identity.model}
    return profile.plan(device, request, identity, support, steps, admin_version=__version__,
                        undo_of=None if original is None else original["change_id"], profile_text=text)


def _gate_kind(original):
    """admin_gate: a new ZoneFlex change is gated, its undo never."""
    return CHANGE if original is None else UNDO


def _digest(document):
    return profile.digest({name: value for name, value in document.items() if name != "plan_sha256"})


def preview(runtime, device, request, *, original=None, issue=False) -> dict:
    _admin().execute.target(runtime, device.name, request)
    with runtime.store.lock(device.name), _admin().execute.device_lock(device):
        if original is not None:
            request = _undo_attempt(runtime, original, request)
        known = _admin().execute.known(runtime, device, request)
        if known is not None:
            if original is not None:
                raise Rejected([_admin().execute.UNDO_DONE], reason_codes=["undo_already_done"])
            return {"result": "known-request", "device": device.name, "change_id": known["change_id"],
                    "reasons": ["request_id already started an operation; apply returns it without running again"]}
        _admin().execute.budgets(runtime, device)
        document = _prepared(runtime, device, request, original=original)
        try:
            _admin().execute.gate_plan(device, document, _gate_kind(original), preview=True, digest=_digest)
        except Refused as exc:
            return _admin().execute.gate_refused(device, exc)
        if issue:
            _admin().execute.issue_preview(runtime, device.name, "undo", original["change_id"], document["plan_sha256"])
    result = profile.preview_result(document, safeguard_seconds=device.safeguard_seconds)
    if original is not None:
        result.update(undo_of=original["change_id"], request_id=request.request_id)
    return result


def _start(runtime, device, request, document):
    record = {
        "kind": KIND, "change_id": secrets.token_hex(16), "request_id": request.request_id,
        "request_sha256": request.fingerprint(), "device": device.name, "status": "running", "result": None,
        "plan": document, "steps": [], "created_at": _admin().audit.now_utc(), "created_at_epoch": time.time(),
        "budget_at_epoch": runtime.store.budget_now(),
        TRANSACTION: compensation.transaction(document["plan_sha256"], document["identity"],
                                              profile.plan_steps(document), document["confirm_seconds"]),
        **({"undo_of": document["undo_of"]} if "undo_of" in document else {}),
    }
    with runtime.store.admission():
        _admin().execute.check_submission_owner(runtime, request.request_id)
        known = _admin().execute.known(runtime, device, request)
        if known is not None:
            return known, False
        _admin().execute.budgets(runtime, device)
        runtime.store.save(record)
        runtime.store.remember_request(request.request_id, record["change_id"], request.fingerprint(), device.name)
    _admin().execute.audit_start(runtime, record, platform=device.platform, firmware=document["firmware"],
                                 table=request.table, op=request.op, key=request.key,
                                 request_sha256=record["request_sha256"], plan_sha256=document["plan_sha256"])
    return record, True


def _executor(runtime, device, record):
    def journal(document):
        record[TRANSACTION] = document
        changed = [step for step in document["steps"] if step["state"] != compensation.PENDING]
        detail = (document["reason"] or "") + "".join(
            " %s:%s" % (step["family"], step["state"]) for step in changed)
        _admin().execute.step(runtime, record, "zoneflex_" + document["phase"], detail.strip() or None)

    def unsent(command):
        """The step of a forward write that never left Admin is pending again: the return must not touch it. An inverse
        keeps its state."""
        document = record[TRANSACTION]
        for step in document["steps"]:
            if (document["phase"] == compensation.WRITING and step["state"] == compensation.SENDING
                    and step["write"] == command):
                step["state"] = compensation.PENDING
                journal(document)

    def unwritten(command, result):
        """Journal the step the AP did not confirm and its masked answer (no ZoneFlex write carries a secret)."""
        steps = record[TRANSACTION]["steps"]
        returning = record[TRANSACTION]["phase"] == compensation.COMPENSATING
        for number, step in enumerate(steps, 1):
            if step["inverse" if returning else "write"] == command:
                prefix = "%sstep %d of %d (%s) %s" % ("return of " if returning else "", number, len(steps),
                                                      step["family"], "refused" if result.refusal else "not confirmed")
                _admin().execute.step(runtime, record, "zoneflex_write_answer",
                                      exec_ruckus.answer_detail(prefix, result.stdout))

    @contextmanager
    def writer():
        with _session(runtime, device) as shell:
            yield _PausedWriter(shell, runtime.sleep, unsent, unwritten)

    @contextmanager
    def checker():
        with _session(runtime, device, check=True) as shell:
            yield shell

    def verify(shell):
        # every write and check session (apply, undo, recover) proves the AP of the approved plan before it reads
        if not profile.same_ap(record["plan"], shell.session_identity(), shell.host_key_fingerprint):
            raise compensation.IdentityMismatch()

    plan = record["plan"]

    def guard(shell):
        if plan["table"] == "radio":
            try:
                _guard_radio_coverage(shell, device, plan["key"])
            except Rejected:
                raise compensation.Unreadable(profile.WLAN_LIST) from None
        if plan["table"] in profile.WLAN_TABLES:
            try:
                state = _wlan_state(shell, plan["key"])
            except Rejected:
                raise compensation.Unreadable(profile.WLAN_LIST) from None
            if record[TRANSACTION]["phase"] == compensation.PREPARED and state == "up":
                if plan.get("endpoint_impact") != plan["key"]:
                    raise compensation.Unreadable(profile.WLAN_LIST)

    return compensation.Executor(record[TRANSACTION], settings=profile.SETTINGS, open_writer=writer,
                                 open_checker=checker, journal=journal, clock=runtime.monotonic, errors=ERRORS,
                                 verify=verify, guard=guard)


def _outcome(runtime, record):
    document = record[TRANSACTION]
    phase, reason = document["phase"], document["reason"]
    if phase == compensation.CONFIRMED:
        record.pop("reason_codes", None)
        return _admin().execute.finish(runtime, record, "confirmed")
    if phase == compensation.REVERTED:
        return _admin().execute.finish(runtime, record, "reverted", "the change was returned (%s)" % reason,
                                       reason_code=reason)
    if phase == compensation.REFUSED:
        return _admin().execute.finish(runtime, record, "rejected", RESULT_TEXT.get(reason, reason), reason_code=reason)
    if phase == compensation.INCIDENT:
        # an unclear or foreign state: Admin wrote nothing more; the device stays blocked for a person
        return _admin().execute.finish(runtime, record, "unknown", RESULT_TEXT[reason], reason_code=reason, block=True)
    # the return did not finish (session lost): the operation stays running until recover settles it
    record.update(result="unknown", reason_codes=[compensation.RECOVERY_REQUIRED])
    runtime.store.save(record)
    return record


def _run(runtime, device, record):
    executor = _executor(runtime, device, record)
    executor.apply()
    return _outcome(runtime, record)


def _write_preflight(runtime, device):
    same_target = {item.name for item in runtime.config.devices.values()
                   if item.host_key_fingerprint == device.host_key_fingerprint}
    # an incident blocks the whole AP: another inventory name with the same pin is the same AP
    for name in sorted(same_target - {device.name}):
        blocked = runtime.store.blocked(name)
        if blocked is not None:
            raise Rejected(["the ZoneFlex AP is blocked under %s (%s, operation %s); a person must investigate and "
                            "unblock it" % (name, blocked.get("reason"), blocked.get("change_id") or "none")],
                           reason_codes=["device_blocked"])
    if any(record.get("kind") == KIND and record.get("status") == "running"
           for record in runtime.store.records() if record.get("device") in same_target):
        raise Rejected(["the ZoneFlex AP has an unresolved change; run recover first"],
                       reason_codes=["operation_unfinished"])
    _admin().execute.write_preflight(runtime, device)


def apply(runtime, device, request, expected_plan, *, original=None) -> dict:
    if expected_plan is None:
        raise Rejected(["a ZoneFlex change requires the approved preview's plan_sha256"],
                       reason_codes=["plan_changed"])
    with runtime.store.lock(device.name), _admin().execute.device_lock(device):
        if original is not None:
            request = _undo_attempt(runtime, original, request)
        _admin().execute.check_submission_owner(runtime, request.request_id)
        known = _admin().execute.known(runtime, device, request)
        if known is not None:
            if original is not None:
                _admin().execute.check_known_plan(known, expected_plan)
            return known
        _write_preflight(runtime, device)
        document = _prepared(runtime, device, request, original=original)
        _admin().execute.gate_plan(device, document, _gate_kind(original), preview=False, digest=_digest)
        if expected_plan != document["plan_sha256"]:
            raise Rejected([_admin().execute.PLAN_CHANGED], reason_codes=["plan_changed"])
        if original is not None:
            _admin().execute.redeem_preview(runtime, device.name, "undo", original["change_id"], expected_plan,
                                            "plan_changed")
        record, created = _start(runtime, device, request, document)
        if not created:
            return record
        return _run(runtime, device, record)


def recover(runtime, device, record):
    """Settle an interrupted change from the actual state of the AP (the caller holds both locks).

    The commands and values come from the stored plan, verified by its hash; the journal supplies only the states of
    the steps. Another AP (pin, model or serial number) or a journal that differs from the plan gets no write."""
    plan = record.get("plan")
    try:
        if not isinstance(plan, dict) or plan.get("device") != device.name or device.platform != profile.PLATFORM:
            raise compensation.TransactionError("the device of the change differs")
        steps = profile.check_plan(plan)
    except (compensation.TransactionError, Rejected):
        return _admin().execute.finish(runtime, record, "unknown", RESULT_TEXT[compensation.RECOVERY_REQUIRED],
                                       reason_code=compensation.RECOVERY_REQUIRED, block=True)
    if plan["host_key_fingerprint"] != device.host_key_fingerprint:
        return _admin().execute.finish(runtime, record, "unknown", RESULT_TEXT[compensation.IDENTITY_MISMATCH],
                                       reason_code=compensation.IDENTITY_MISMATCH, block=True)
    try:
        record[TRANSACTION] = compensation.restore(
            record.get(TRANSACTION), plan_sha256=plan["plan_sha256"], identity=plan["identity"], steps=steps,
            window_seconds=plan["confirm_seconds"])
    except (compensation.TransactionError, TypeError, ValueError):
        return _admin().execute.finish(runtime, record, "unknown", RESULT_TEXT[compensation.JOURNAL_MISMATCH],
                                       reason_code=compensation.JOURNAL_MISMATCH, block=True)
    _executor(runtime, device, record).recover()
    return _outcome(runtime, record)


# -- undo --------------------------------------------------------------------------------------------------------------
def undo_request(runtime, original, reason, endpoint_impact=None):
    if (original.get("kind") != KIND or original.get("status") != "finished" or original.get("result") != "confirmed"
            or original.get("undo_of")):
        raise Rejected(["only a confirmed ZoneFlex change has an approved inverse"],
                       reason_codes=["undo_not_applicable"])
    device = runtime.config.devices.get(original["device"])
    if device is None or device.platform != profile.PLATFORM:
        raise Rejected(["the ZoneFlex device of the change is no longer configured"], reason_codes=["plan_changed"])
    plan = original["plan"]
    steps = profile.check_plan(plan)
    changes = {profile.SETTINGS[step.family].attribute: profile.SETTINGS[step.family].request_value(step.before)
               for step in steps}
    request = _admin().request.parse_request(json.dumps(dict(
        device=device.name, table=plan["table"], op=plan["op"], key=plan["key"], changes=changes, reason=reason,
        user_request=UNDO_USER_REQUEST, request_id="undo-" + original["change_id"],
        **({"endpoint_impact": endpoint_impact} if endpoint_impact is not None else {}))).encode())
    return device, request


def _undo_attempt(runtime, original, request):
    """Keep the request ID for a repeated undo; after a settled failed inverse the next attempt gets a new ID."""
    while True:
        previous = runtime.store.operation_for_request(request.request_id)
        if (previous is None or previous.get("kind") != KIND or previous.get("undo_of") != original["change_id"]
                or previous["status"] != "finished" or previous["result"] not in ("rejected", "reverted")):
            return request
        request = replace(request, request_id="undo-" + previous["change_id"])


def preview_undo(runtime, original, reason, *, issue=False, endpoint_impact=None) -> dict:
    device, request = undo_request(runtime, original, reason, endpoint_impact)
    try:
        return preview(runtime, device, request, original=original, issue=issue)
    except Rejected as exc:
        if exc.reasons == [_admin().execute.REUSED_REQUEST]:
            raise Rejected([_admin().execute.UNDO_DONE], reason_codes=["undo_already_done"]) from None
        raise


def undo(runtime, original, reason, expected_plan, *, endpoint_impact=None) -> dict:
    device, request = undo_request(runtime, original, reason, endpoint_impact)
    try:
        return apply(runtime, device, request, expected_plan, original=original)
    except Rejected as exc:
        if exc.reasons == [_admin().execute.REUSED_REQUEST]:
            raise Rejected([_admin().execute.UNDO_DONE], reason_codes=["undo_already_done"]) from None
        raise
