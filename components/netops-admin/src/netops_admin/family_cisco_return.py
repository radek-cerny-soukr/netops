"""The Cisco (IOS, IOS XE) steps of the Admin return by the safeguard and of the wait for its timer.

The modules that import execute are imported on the first call."""

from __future__ import annotations

import netops_admin
from netops_admin import engine
from netops_admin.errors import Rejected
from netops_admin.execute_values import CYCLE_KINDS, EXPIRY_POLL_SECONDS
from netops_admin.family_cisco_dispatch import (
    IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS, IOS_ENROLLMENT_FINAL_READ_SECONDS, IOS_ENROLLMENT_RESERVE_BY_FIRMWARE,
    IOS_ENROLLMENT_TIMER_WAITS,
)


def restores_baseline(adapter, record, plan):
    """An IOS XE cycle restores its saved baseline, so there is nothing to save."""
    from netops_admin import exec_ios

    return adapter is exec_ios and record.get("kind") in CYCLE_KINDS and plan["platform"] == "iosxe"


def running_only(plan):
    """The IOS XE services stay in the running configuration."""
    from netops_admin import ios

    return plan["platform"] == "iosxe" and any(
        step["table"] in ios.ios_services.TABLES for step in plan.get("batch_steps", (plan,)))


def _exec_banner_lost(access, record, plan, text, verdict) -> bool:
    from netops_admin import exec_ios

    return (plan["platform"] == "ios" and record.get("exec_banner_before") is True
            and verdict["object_matches"] and not verdict["rest_matches"]
            and not exec_ios.has_exec_banner(text, plan["firmware"])
            and record["safeguard"].get("verified") is True
            and exec_ios.safeguard_state(access, record) == "fired")


def _block_exec_banner_loss(runtime, record, verdict):
    from netops_admin import exec_ios

    record["reason_codes"] = [exec_ios.EXEC_BANNER_LOST]
    return netops_admin.execute._finish(runtime, record, "unknown", exec_ios.EXEC_BANNER_LOST_REASON, verdict["differences"])


def _snmp_notify_matches(access, plan, side):
    from netops_admin import exec_ios

    vacm = engine.cisco_snmp_vacm
    if (plan["platform"], plan["table"]) != ("iosxe", vacm.GROUP):
        return True
    expected = plan["predicted"][side]
    if vacm.OPERATIONAL_NOTIFY not in plan and vacm.GENERATED_NOTIFY not in (expected or {}):
        return True
    # IOS XE can return running-config without returning a generated binding.
    return exec_ios.observe(access, plan) == expected


def require_notify_binding(access, plan):
    """The returned SNMP group has its original notification binding."""
    if not _snmp_notify_matches(access, plan, "before"):
        raise engine.cisco_snmp_vacm.refuse("the original notification binding could not be verified")


def unverified_return(plan):
    """Why a returned object with other differences is not proven returned; None for any other table."""
    from netops_admin import ios

    return "EtherChannel return unverified" if plan["table"] == ios.MEMBER_TABLE else None


# The enrollment self-test: the device ends its own timer ----------------------------------------------------------

def awaits_enrollment(adapter, record, reason):
    from netops_admin import exec_ios

    return adapter is exec_ios and record.get("kind") == "enrollment" and reason != "interrupted"


def enrollment_deadline(runtime, access, record, due):
    """(deadline of the readback, None) once the timer is gone, else (None, (code, detail, reason to return at once)).

    The reason is None unless the timer is still active."""
    try:
        return netops_admin.execute._wait_for_ios_enrollment_expiry(runtime, access, record, due), None
    except Rejected as exc:
        code, detail = exc.reason_codes[0], exc.reasons[0]
        forced = ("the IOS enrollment revert timer did not expire" if code == "revert_timer_still_active" else None)
        return None, (code, detail, forced)


def settlement_reserve() -> int:
    """The part of the enrollment deadline that another snapshot must leave for the reads after it."""
    from netops_admin import exec_ios

    return exec_ios.READBACK_BUDGET_SECONDS


def bounded_read(deadline, access, query, *args):
    return deadline.read(access, query, *args, floor=0)


def reads_disarmed(adapter, verdict, banner_lost, enrollment):
    """The state of the timer is read within the deadline of the enrollment, before the settlement needs it."""
    return (not banner_lost and verdict["result"] != "match" and not verdict["object_matches"]
            and not adapter.FIRING_OBSERVED and enrollment)


def timer_absent(settle_read, record):
    from netops_admin import exec_ios

    # An expiry proof must not send a confirmation if a later read shows a pending timer.
    try:
        return settle_read(exec_ios.safeguard_absent, record)
    except Rejected:
        return False


def _wait_for_ios_enrollment_expiry(runtime, access, record, due):
    """Return the timer deadline for readback, or report the last timer observation as a refusal."""
    from netops_admin import exec_ios
    from netops_admin.config import SAFEGUARD_MAX_SECONDS

    safeguard = record.get("safeguard") or {}
    minutes = safeguard.get("minutes")
    if (safeguard.get("verified") is not True or type(minutes) is not int
            or not exec_ios.ENROLLMENT_TIMER_SECONDS // 60 <= minutes <= SAFEGUARD_MAX_SECONDS // 60):
        raise Rejected(["the IOS enrollment revert timer has no verified duration within the limit"],
                       reason_codes=["revert_timer_read_failed"])
    final_read = IOS_ENROLLMENT_FINAL_READ_SECONDS
    # _timer_end is shortened for write safety. Restore the allowance for the verified whole-minute timer.
    due += minutes * 60 * exec_ios.DRIFT_FRACTION
    firmware = record["plan"]["firmware"]
    reserve = IOS_ENROLLMENT_RESERVE_BY_FIRMWARE.get(firmware, IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS)
    # The device decides when its timer has ended: while it reports the own timer pending, Admin polls up to the
    # safety cap of one more full timer past the nominal end (IOS_ENROLLMENT_TIMER_WAITS).
    end = due + minutes * 60 * (IOS_ENROLLMENT_TIMER_WAITS - 1) + reserve
    deadline = netops_admin.execute._Deadline(runtime, end - runtime.monotonic(),
                                              "the IOS enrollment revert timer wait limit was reached")
    deadline.tighten(end, deadline.expired)
    remaining = due - runtime.monotonic()
    if remaining > 0:
        # Nothing before the end of the timer can end this wait; the idle sessions are opened again after it.
        netops_admin.execute._sleep_to_end(deadline, access, remaining)
    while True:
        observed = runtime.monotonic()
        try:
            identity = deadline.read(access, exec_ios.enrollment_pending_timer, record, floor=0)
        except Exception as exc:
            reason_code = "revert_timer_read_failed"
            reason = "could not read the IOS revert timer at the enrollment wait limit (%s)" % type(exc).__name__
        else:
            if identity is None:
                remaining = due - runtime.monotonic()
                if remaining > 0:
                    if not deadline.poll(remaining, reserve=final_read):
                        raise Rejected(["the IOS revert timer duration has not elapsed on the Admin clock"],
                                       reason_codes=["revert_timer_read_failed"])
                    continue
                # The device reported its timer gone: the return and its verification get the reserve from
                # this observation, also after a timer that ended later than nominal on a slow device clock.
                return netops_admin.execute._Deadline(runtime, reserve - (runtime.monotonic() - observed),
                                                      "the IOS enrollment readback limit after the revert timer was reached")
            reason_code = "revert_timer_still_active"
            reason = "the IOS revert timer is still active at the enrollment wait limit (%s)" % identity
        if not deadline.poll(EXPIRY_POLL_SECONDS, reserve=final_read):
            raise Rejected([reason], reason_codes=[reason_code])
