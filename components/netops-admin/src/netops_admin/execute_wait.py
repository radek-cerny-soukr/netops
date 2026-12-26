"""Waiting for the device timer and the adapter hook contract.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

import dataclasses
import datetime

import netops_admin
from netops_admin.errors import ANSWER_UNREADABLE, Rejected
from netops_admin.execute_values import (
    EXPIRY_GRACE_SECONDS, EXPIRY_POLL_SECONDS, EXPIRY_WAIT_SLACK_SECONDS, READ_FLOOR_SECONDS, RECOVER_REVERT_SECONDS,
    UNOBSERVED_GRACE_SECONDS,
)


class _Deadline:
    def __init__(self, runtime, seconds, expired):
        self.runtime, self.expired = runtime, expired
        self.end, self.unslept = runtime.monotonic() + seconds, seconds

    def left(self) -> float:
        return min(self.end - self.runtime.monotonic(), self.unslept)

    def tighten(self, end, expired) -> None:
        self.end, self.expired = min(self.end, end), expired

    def read(self, access, query, *arguments, floor=READ_FLOOR_SECONDS):
        left = self.left()
        if left < 0 or (floor == 0 and left == 0):
            raise Rejected([self.expired], reason_codes=[ANSWER_UNREADABLE])
        answer = self.query(access, query, *arguments, floor=floor)
        if self.left() < 0:
            raise Rejected([self.expired], reason_codes=[ANSWER_UNREADABLE])
        return answer

    def query(self, access, query, *arguments, floor=READ_FLOOR_SECONDS):
        limited = hasattr(access, "read_seconds")
        strict = floor == 0 and hasattr(access, "read_time_left")
        if limited:
            previous, access.read_seconds = access.read_seconds, max(self.left(), floor)
        if strict:
            previous_clock, access.read_time_left = access.read_time_left, self.left
        try:
            return query(access, *arguments)
        finally:
            if strict:
                access.read_time_left = previous_clock
            if limited:
                access.read_seconds = previous

    def pause(self, wanted) -> None:
        if not self.poll(wanted):
            raise Rejected([self.expired], reason_codes=[ANSWER_UNREADABLE])

    def poll(self, wanted, *, reserve=0) -> bool:
        return self.sleep(min(max(wanted, 1), EXPIRY_POLL_SECONDS), reserve=reserve)

    def sleep(self, wanted, *, reserve=0) -> bool:
        """Sleep to a known moment, without a read in between; False without time left."""
        left = self.left() - reserve
        if left <= 0:
            return False
        pause = min(wanted, left)
        self.runtime.sleep(pause)
        self.unslept -= pause
        return True


def _firing_slack(adapter) -> int:
    # a platform whose return takes longer than the default slack names its own (Junos: minute granularity of the
    # timer and the automatic rollback commit, exec_junos.FIRING_SLACK_SECONDS)
    return getattr(adapter, "FIRING_SLACK_SECONDS", EXPIRY_WAIT_SLACK_SECONDS)


# Adapter hook contract (module attributes; absent means the default below).
# Readers are functions in this module unless qualified; callables run only on their named path.
# Flags must be bool, seconds int/float (not bool), and functions callable.
#
# Attribute                         Type       Default / meaning and reader
# TIMER_WATCH                       bool       False: _watched selects a monotonic timer instead of the device clock.
# FIRING_SLACK_SECONDS              seconds    EXPIRY_WAIT_SLACK_SECONDS (60): extra return time, _firing_slack.
# COMPENSATING                      bool       False: _compensating selects an inverse write without a device timer.
# AUDIT_RULES                       bool       True: _audited_rules enables the auditor rules; readiness._doctor
#                                             checks audit policy (False reports AUDIT_NOT_RUN[2] as unverified).
#                                             FortiADC (True) reads its export before and after (undo.fortiadc_post_audit).
# REVERT_NOW_KEEPS_SAFEGUARD          bool       False: _keeps_safeguard requires cleanup after an immediate return.
# REVERT_NOW_OBJECT_ONLY             bool       False: recover may remove the safeguard on an object match alone.
# REVERT_AFTER_EXPIRY                bool       False: _settle_after_expiry may return a mismatching object again.
# ENROLLMENT_SECONDS                seconds    _countdown shortens the enrollment timer to this limit when present.
# ENROLLMENT_PROBE_ONLY             bool       False: only the probe has a shorter timer, so no retry with a full one.
# INSTALL_JOURNAL                   bool       False: _execute supplies install_safeguard with a journal save callback.
# REFUSED_REASON_CODE               str        "rollback_timer_pending": _execute reports a refused installation.
# REVERT_NOW_SECONDS                seconds    None (no budget check): _settle_after_expiry reserves return time.
# revert_now(access, record, spec)   callable   None (wait for expiry): _revert_now returns the change; bool result.
# safeguard_left(access, record)     callable   None (journal only): _recovery_left asks for the seconds until the own
#                                             timer ends as the device shows them.
# adopt_change_head(access, record)  callable   None (skip): _adopt_change_head records the timer head; bool result;
#                                             _settle_after_expiry calls it only with REVERT_NOW_SECONDS available.
# revoke_token(access, record, spec) callable   None (skip): _settle_after_expiry revokes an unproven safeguard's
#                                             token; bool result (None means no revocation to report).
# cleanup_pending(record)            callable   None (no instruction): _execute names in step safeguard_cleanup_pending
#                                             what an unverified installation it could not remove leaves on the device
#                                             and that recover removes it; returns str or None.
# discard_installation(access, record, spec)
#                                  callable   None (normal cleanup): _execute/recover select _discard_installation
#                                             to remove a partial installation; returns (cleaned: bool, detail).
# safeguard_rearmed(access, record)  callable   None (no restart): _execute verifies/records a restarted timer;
#                                             returns a list of problems (empty means verified).
# safeguard_preflight(access, device, snapshot_text, firmware)
#                                  callable   None (skip webhook check): readiness._doctor checks webhook readiness
#                                             when firmware is known; returns str, raises Rejected on refusal.
# request_prechecks(device, request) callable   None (skip): _prepared refuses a request by its target alone, before any
#                                             device contact (Ruckus: WLAN not selected); raises Rejected.
# line_guard_for(steps, left)        callable   None (use line_allowed): _execute builds a per-line callable returning
#                                             bool; left() gives seconds left on Admin's monotonic clock.
#
# TIMER_WATCH=True additionally requires these attributes (no default):
# FIRE_AT_TEXT                      str        _execute records this description as safeguard.fire_at.
# timer_seconds(device) -> seconds: _timer_end/_restarted_end compute the timer duration.
# before_write(access, record, left, device) -> str | None: _execute refuses with a reason or permits the write.
# line_allowed(left) -> bool: _execute's per-line fallback when line_guard_for is absent.
# `line_guard` belongs to access, not the adapter: _execute installs the guard for access.apply and clears it in finally.
# COMPENSATING=True also requires RETURN_MECHANISM (str); AUDIT_NOT_RUN (rule, state, detail), consumed by
# _execute_compensating and _preview/_prepared, is required only with AUDIT_RULES=False (not FortiADC).
# Common mandatory adapter methods are outside this optional contract.

def _watched(adapter) -> bool:
    """The adapter watches its on-device timer on the monotonic clock of Admin and by reading the timer, never by
    the device clock (TIMER_WATCH: IOS, IOS XE, NX-OS and Junos). The other adapters with an on-device safeguard
    (FortiOS, ExtremeXOS, EOS) plan fire_at on the device clock; FortiADC has no on-device timer and returns by
    compensation (_compensating)."""
    return getattr(adapter, "TIMER_WATCH", False) is True


def _countdown(adapter, device, record) -> int:
    """The safeguard seconds of an operation: those of the device, in the enrollment self-test the shorter ones that
    the adapter names. The self-test proves the timed return, which does not depend on the length of the countdown;
    its second run on a slow device (full_countdown, enrollment.run) takes the seconds of the device."""
    shortest = getattr(adapter, "ENROLLMENT_SECONDS", None)
    if record.get("kind") != "enrollment" or shortest is None or record.get("full_countdown"):
        return device.safeguard_seconds
    return min(shortest, device.safeguard_seconds)


def _recovery_left(runtime, adapter, access, record, device):
    """The seconds until the own timer ends for recover, never more than the device has left, or None when they are not
    known: a missing or future time in the journal, a clock set back, nothing left or an unreadable device."""
    from netops_admin import audit

    safeguard = record.get("safeguard") or {}
    seconds = safeguard.get("seconds")
    if type(seconds) is not int:
        return None
    try:
        times = [datetime.datetime.strptime(step["at"], "%Y-%m-%dT%H:%M:%SZ") for step in record["steps"]]
        [installed] = [at for step, at in zip(record["steps"], times) if step["step"] == "safeguard_install"]
        now = datetime.datetime.strptime(audit.now_utc(), "%Y-%m-%dT%H:%M:%SZ")
        if times != sorted(times) or now < times[-1]:
            return None
        elapsed = (now - installed).total_seconds()
        if _watched(adapter):
            left = [_timer_end(adapter, dataclasses.replace(device, safeguard_seconds=seconds), record, 0) - elapsed]
        else:
            fire_at = netops_admin.execute._fire_at(record)
            left = [seconds - elapsed, (fire_at - adapter.clock(access)).total_seconds()]
        shown = getattr(adapter, "safeguard_left", None)
        if shown is not None:
            left.append(shown(access, record))
        left = min(left)
    except Exception:
        return None
    return left if left > 0 else None


def _returns_at_once(adapter, access, record, device, steps, left) -> bool:
    """recover may return an interrupted change now and not at the end of its timer: the own safeguard was verified and
    is still pending, nobody else is logged in, and the return fits in the time left."""
    needed = getattr(adapter, "REVERT_NOW_SECONDS", None) or RECOVER_REVERT_SECONDS
    if getattr(adapter, "revert_now", None) is None or "safeguard_verified" not in steps or left is None or left < needed:
        return False
    try:
        fired = getattr(adapter, "safeguard_fired", None)
        return not (fired is not None and fired(access, record)) and adapter.foreign_sessions(access, device) == 0
    except Exception:
        return False


def _timer_end(adapter, device, record, requested) -> float:
    """The end of the own timer on the monotonic clock of Admin (watched adapters), counted from the moment before
    it was requested, so never later than the device ends it. An adapter that observed a shorter lead of its timer
    on the device itself (NX-OS: the schedule time against the creation of the checkpoint, both on the device
    clock) records it in safeguard.lead_seconds; the shorter count applies. An adapter that replaced an unused first
    timer by a second one (exec_ios.install_safeguard) records in safeguard.first_timer the seconds before the second
    request; the count starts there."""
    seconds = adapter.timer_seconds(device)
    lead = (record.get("safeguard") or {}).get("lead_seconds")
    if isinstance(lead, (int, float)) and not isinstance(lead, bool):
        seconds = min(seconds, lead)
    first = (record.get("safeguard") or {}).get("first_timer") or {}
    return requested + first.get("seconds", 0) + seconds


def _restarted_end(adapter, device, record, requested, sent, answered) -> float:
    """The end of the own timer after the change commit restarted it (Junos commit confirmed), on the monotonic clock
    of Admin. The restart happened after the change session was started (sent) and before its answer (answered), so
    the timer ends no earlier than sent plus the timer. An adapter that read both commit rows on the device records
    in safeguard.restart_offset_seconds how much later than the start of the safeguard the restart came (both on the
    device clock, shortened for its drift); counted from the moment before the safeguard was requested and never
    past the answer of the session, it gives the later of the two lower bounds."""
    seconds = adapter.timer_seconds(device)
    start = sent
    offset = (record.get("safeguard") or {}).get("restart_offset_seconds")
    if isinstance(offset, (int, float)) and not isinstance(offset, bool) and offset > 0:
        start = max(sent, min(requested + offset, answered))
    return start + seconds


def _wait_for_expiry(runtime, adapter, access, record, due) -> None:
    EXPIRY_WAIT_LIMIT_SECONDS = netops_admin.execute._expiry_wait_limit_seconds()

    if _watched(adapter):
        # the state of the timer decides: it is read again and again until it is no longer the own pending one,
        # limited on the monotonic clock of Admin (the longest timer plus grace and slack)
        # (an adapter whose timed return takes longer names its own slack, Junos: FIRING_SLACK_SECONDS)
        deadline = _Deadline(runtime, EXPIRY_WAIT_LIMIT_SECONDS - EXPIRY_WAIT_SLACK_SECONDS + _firing_slack(adapter),
                             "the safeguard was not seen ended within the wait limit")
        return _wait_for_proof(runtime, adapter, access, record, deadline, due)
    fire_at = netops_admin.execute._fire_at(record)
    slack = _firing_slack(adapter)
    grace = UNOBSERVED_GRACE_SECONDS if getattr(adapter, "safeguard_fired", None) is None else 0
    deadline = _Deadline(runtime, EXPIRY_WAIT_LIMIT_SECONDS - EXPIRY_WAIT_SLACK_SECONDS + slack,
                         "the safeguard did not expire within the wait limit")
    while True:
        remaining = (fire_at - deadline.read(access, adapter.clock)).total_seconds() + grace
        if remaining <= 0:
            deadline.tighten(max(runtime.monotonic(), due + EXPIRY_GRACE_SECONDS) + slack,
                             "the safeguard was not seen fired within the wait limit")
            return _wait_for_proof(runtime, adapter, access, record, deadline)
        _sleep_to_end(deadline, access, remaining)


def _sleep_to_end(deadline, access, remaining) -> None:
    from netops_admin.access import fresh_ssh_readback

    if not deadline.sleep(max(remaining, 1)):
        raise Rejected([deadline.expired], reason_codes=[ANSWER_UNREADABLE])
    if remaining > EXPIRY_POLL_SECONDS:
        # The device or the client may have ended the idle sessions meanwhile.
        fresh_ssh_readback(access)


def _wait_for_proof(runtime, adapter, access, record, deadline, due=None) -> None:
    """Read the end of the timer: at once, at its known end (due) and then every EXPIRY_POLL_SECONDS."""
    fired = getattr(adapter, "safeguard_fired", None)
    if fired is None:
        # an adapter without a readable end of its timer (FortiOS: a one-shot automation stitch stays configured after
        # it ran, FIRING_OBSERVED false) is never asked; the wait ends at the planned fire time plus grace and the
        # settlement decides from the state of the object alone, with no claim that the safeguard fired
        return
    while not deadline.read(access, fired, record):
        remaining = 0 if due is None else due - runtime.monotonic()
        if remaining > 0:
            _sleep_to_end(deadline, access, remaining)
        else:
            deadline.pause(deadline.left())


def _returned_snapshot(runtime, access, read, verify, deadline=None, reserve=0) -> tuple:
    """(snapshot, verdict) after the end of the timer. The device can report the end before it finished the return, so
    another state is read again for EXPIRY_GRACE_SECONDS before it counts."""
    grace = _Deadline(runtime, EXPIRY_GRACE_SECONDS, "")
    while True:
        text = verdict = failure = None
        try:
            text = read()
            verdict = verify(text)
        except Exception as exc:
            failure = exc
        if verdict is not None and verdict["result"] == "match":
            return text, verdict
        again = grace.left() > 0 and (deadline or grace).poll(EXPIRY_POLL_SECONDS, reserve=reserve)
        if not again:
            if failure is not None:
                raise failure
            return text, verdict
