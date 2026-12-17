"""Clock and timed-safeguard evidence for the FortiOS NTP profiles."""
from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from netops_core.api import Rejected
from netops_core.host import AdminHost
from . import fortios, fortios_tab_ntp

if TYPE_CHECKING:
    from zoneinfo import ZoneInfo

CLOCK_FORMAT = "%d %H:%M:%S %Y"
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
FIRE_FORMAT = "%Y-%m-%d %H:%M:%S"
UTC = dt.timezone.utc
STATUS = "get system status"
# the whole block: FortiOS 7.6.8 answers "| grep timezone" with the bare set line outside any config block, which the
# redaction of a write-account read refuses (measured 2026-12-02); full-configuration also lists a default zone
ZONE = "show full-configuration system global"
EVENTS = "execute log display"
MAX_SKEW = 10
MAX_STEP = 5
LATE_CLOCK_STEP = "safeguard_late_clock_step"
OPERATOR_UNBLOCK = "inspect the device, resolve any remaining NTP safeguard objects, then run admin unblock"
TIMEZONE_LINE = re.compile(r'^\s*set timezone "([A-Za-z0-9_+/-]+)"\s*$', re.M)


def utc_now():
    return dt.datetime.now(UTC)


def local_to_utc(local, zone):
    candidates = {local.replace(tzinfo=zone, fold=fold).astimezone(UTC) for fold in (0, 1)}
    valid = [value for value in candidates if value.astimezone(zone).replace(tzinfo=None) == local]
    if len(valid) != 1:
        raise ValueError("the wall time is ambiguous or nonexistent")
    return valid[0]


@dataclass(frozen=True)
class Clock:
    utc: dt.datetime
    zone: ZoneInfo
    host: dt.datetime
    monotonic: float

    @property
    def offset(self):
        return (self.utc - self.host).total_seconds()

    def schedule(self, delay):
        utc = (self.utc + dt.timedelta(seconds=delay)).replace(microsecond=0)
        local = utc.astimezone(self.zone).replace(tzinfo=None)
        try:
            local_to_utc(local, self.zone)
            if local <= self.utc.astimezone(self.zone).replace(tzinfo=None):
                raise ValueError("scheduled local time has passed")
        except ValueError:
            raise unreadable() from None
        return local.strftime(FIRE_FORMAT), utc

    def step_from(self, previous):
        elapsed = self.monotonic - previous.monotonic
        return round((self.utc - previous.utc).total_seconds() - elapsed, 3)


def unreadable():
    return Rejected(["the FortiOS NTP clock or its time zone cannot be verified"],
                    reason_codes=["fortios_ntp_clock_unreadable"])


def clock(query, monotonic, *, admission=False):
    from zoneinfo import ZoneInfo

    try:
        # the interactive session answers the pager of the long block itself (session.FORTINET_MAX_PAGES); a marker
        # left in the answer is a cut-off read
        global_block = query(ZONE)
        if "--More--" in global_block:
            raise ValueError("paged answer")
        zones = TIMEZONE_LINE.findall(global_block)
        if len(zones) != 1:
            raise ValueError("time zone missing or ambiguous")
        zone = ZoneInfo(zones[0])
        wall_start, tick_start = utc_now(), monotonic()
        status = query(STATUS)
        tick_end, wall_end = monotonic(), utc_now()
        if not 0 <= tick_end - tick_start <= MAX_STEP:
            raise ValueError("clock sample took too long")
        if abs((wall_end - wall_start).total_seconds() - (tick_end - tick_start)) > 1:
            raise ValueError("host clock changed while sampling")
        if len(fortios.CLOCK_LINE.findall(status)) != 1:
            raise ValueError("clock row missing or ambiguous")
        weekday, month, *fields = fortios.clock_text(status).split()
        local = dt.datetime.strptime(" ".join(fields), CLOCK_FORMAT).replace(month=MONTHS.index(month) + 1)
        if ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[local.weekday()] != weekday:
            raise ValueError("inconsistent weekday")
        value = Clock(local_to_utc(local, zone), zone, wall_start + (wall_end - wall_start) / 2,
                      (tick_start + tick_end) / 2)
    except Exception:
        # Transport, parser and time-zone exceptions can include raw data.
        raise unreadable() from None
    if admission and abs(value.offset) > MAX_SKEW:
        raise Rejected(["the FortiOS NTP clock differs from Admin UTC by more than 10 seconds"],
                       reason_codes=["fortios_ntp_clock_skew"])
    return value


def scheduled_utc(safeguard, zone):
    planned = dt.datetime.fromisoformat(safeguard["fire_at_utc"])
    local = dt.datetime.strptime(safeguard["fire_at"], FIRE_FORMAT)
    if (zone.key != safeguard["timezone"] or planned.tzinfo is None
            or local_to_utc(local, zone) != planned):
        raise ValueError("safeguard time does not match the original time zone")
    return planned


def firing_started(text, names, scheduled, observed):
    """A matching 46600 proves that the stitch was triggered."""
    start = int(scheduled.timestamp())
    end = int(observed.timestamp()) + 1
    for row in text.splitlines():
        if "0100046600" not in row or names["stitch"] not in row:
            continue
        if any(fortios.l1_fortios._quote_state(row)):
            continue
        pairs = [token.split("=", 1) for token in fortios.l1_fortios.tokenize(row) if "=" in token]
        fields = dict(pairs)
        if len(fields) != len(pairs) or (
            fields.get("type"), fields.get("subtype"), fields.get("logid"),
            fields.get("stitch"), fields.get("trigger"), fields.get("stitchaction")
        ) != ("event", "system", "0100046600", names["stitch"], names["trigger"], names["action"]):
            continue
        stamp = fields.get("eventtime", "")
        if re.fullmatch(r"[0-9]{19}", stamp):
            seconds = int(stamp) // 1_000_000_000
        elif re.fullmatch(r"[0-9]{10}", stamp):
            seconds = int(stamp)
        else:
            continue
        if start <= seconds <= end:
            return True
    return False


AUTOD = "diagnose test application autod 3"
AUTOD_CLOCK = "%a %b %d %H:%M:%S %Y"


def autod_pending(text, names, fire_at) -> bool:
    """Positive proof that the one-shot stitch of the safeguard is armed (FG-38, measured on FortiOS 7.6.8 build3744):
    ``diagnose test application autod 3`` lists it once as ``stitch: <name> (scheduled)`` with ``local hit: 0``,
    ``next scheduled trigger:<local time>`` equal to the planned fire time, its single action with ``done: 0``, and
    names it among the scheduled stitches. After the run the stitch shows ``local hit: 1``, ``done: 1`` and ``next
    scheduled trigger:trigger expired``. Admin never changes the trigger of a safeguard (a changed trigger-datetime
    was still listed with the old time, measured), so the listed time is the one Admin installed. Anything else, a
    missing, repeated or cut-off block included, is no proof."""
    try:
        planned = dt.datetime.strptime(fire_at, FIRE_FORMAT)
    except (TypeError, ValueError):
        return False
    if not isinstance(text, str) or "--More--" in text or fortios.cli_error("\n" + text):
        return False
    head = "stitch: %s (scheduled)" % names["stitch"]
    blocks = [block for block in re.split(r"\n(?=stitch: )", text) if block.split("\n", 1)[0].rstrip() == head]
    if len(blocks) != 1:
        return False
    block = blocks[0].split("\nlogid to stitch mapping:", 1)[0]
    hits = re.findall(r"^\tlocal hit: ([0-9]+) ", block, re.M)
    times = re.findall(r"^\tnext scheduled trigger:([^\t\n]*)", block, re.M)
    actions = re.findall(r"^\t\t(\S[^\n]*):\n\t\t\tdone: ([0-9]+) ", block, re.M)
    if hits != ["0"] or len(times) != 1 or actions != [(names["action"], "0")]:
        return False
    try:
        listed = dt.datetime.strptime(times[0].strip(), AUTOD_CLOCK)
    except ValueError:
        return False
    mapping = text.split("\nlogid to stitch mapping:", 1)
    scheduled = len(mapping) == 2 and re.search(
        r"^id:0 \(scheduled stitches\)[^\n]*\n((?:\t[^\n]*\n?)*)", mapping[1], re.M)
    listed_names = [] if not scheduled else [line.strip() for line in scheduled.group(1).splitlines()]
    return listed == planned and listed_names.count(names["stitch"]) == 1


def autod_fired(text, names, fire_at) -> bool:
    """Positive proof that the one-shot stitch of the safeguard ran its action to the end (FG-38, measured on FortiOS
    7.6.8 build3744, also after a clock step past the fire time when the event log held no start entry 0100046600):
    ``diagnose test application autod 3`` lists it once as ``stitch: <name> (scheduled)`` with ``local hit: 1``,
    ``next scheduled trigger:trigger expired``, a ``last trigger`` not before the planned local fire time, its single
    action with ``done: 1`` and the same ``last trigger``, and names it among the scheduled stitches. ``done`` counts a
    finished action; Admin still settles only after both accounts read the configuration before the change. Anything
    else, a missing, repeated or cut-off block included, is no proof. The comparison is in local time: Clock.schedule
    never plans a fire time in the repeated or skipped hour of a DST change (local_to_utc refuses it), so that hour
    lies wholly before or wholly after the planned time and its local order equals the order in UTC."""
    try:
        planned = dt.datetime.strptime(fire_at, FIRE_FORMAT)
    except (TypeError, ValueError):
        return False
    if not isinstance(text, str) or "--More--" in text or fortios.cli_error("\n" + text):
        return False
    head = "stitch: %s (scheduled)" % names["stitch"]
    blocks = [block for block in re.split(r"\n(?=stitch: )", text) if block.split("\n", 1)[0].rstrip() == head]
    if len(blocks) != 1:
        return False
    block = blocks[0].split("\nlogid to stitch mapping:", 1)[0]
    hits = re.findall(r"^\tlocal hit: ([0-9]+) ", block, re.M)
    times = re.findall(r"^\tnext scheduled trigger:([^\t\n]*)", block, re.M)
    fired = re.findall(r"^\tlast trigger:([^\t\n]*)", block, re.M)
    actions = re.findall(r"^\t\t(\S[^\n]*):\n\t\t\tdone: ([0-9]+) [^\n]*\n\t\t\tlast trigger:([^\t\n]*)", block, re.M)
    if hits != ["1"] or [item.strip() for item in times] != ["trigger expired"] or len(fired) != 1 \
            or len(actions) != 1 or actions[0][:2] != (names["action"], "1"):
        return False
    try:
        ran = dt.datetime.strptime(" ".join(fired[0].split()), AUTOD_CLOCK)
        action_ran = dt.datetime.strptime(" ".join(actions[0][2].split()), AUTOD_CLOCK)
    except ValueError:
        return False
    mapping = text.split("\nlogid to stitch mapping:", 1)
    scheduled = len(mapping) == 2 and re.search(
        r"^id:0 \(scheduled stitches\)[^\n]*\n((?:\t[^\n]*\n?)*)", mapping[1], re.M)
    listed_names = [] if not scheduled else [line.strip() for line in scheduled.group(1).splitlines()]
    return ran >= planned and action_ran == ran and listed_names.count(names["stitch"]) == 1


def state(*, installed, future, started, completed):
    if started:
        return "fired-completed" if completed else "fired-started"
    return "pending" if installed and future else "unknown"


def applies(plan):
    return plan.get("platform") == "fortios" and plan.get("table") in fortios_tab_ntp.TABLE_NAMES


def safeguard(runtime, access, record, device):
    sample = clock(access.query, runtime.monotonic, admission=True)
    fire_at, utc = sample.schedule(device.safeguard_seconds)
    record["safeguard"] = {"fire_at": fire_at, "fire_at_utc": utc.isoformat(), "timezone": sample.zone.key,
                           "clock_offset_seconds": sample.offset,
                           "name": fortios.safeguard_names(record["change_id"])["stitch"]}
    return sample


def _verified_side(access, record, plan, device, side, runtime, host: AdminHost, exec_fortios):
    text = access.snapshot()
    if host.engine.verify(plan, text.encode("utf-8"), expect=side)["result"] != "match":
        return False
    accounts = host.admin_accounts.observe(runtime, exec_fortios, access, device, text)
    if not host.admin_accounts.match(record, accounts):
        return False
    observed = fortios_tab_ntp.readback_signature(access.check_query(fortios_tab_ntp.readback_command(plan)))
    expected = fortios_tab_ntp.signature(*fortios_tab_ntp.parent(fortios.parse_snapshot(text)))
    return observed == expected


def _pending_checkpoint(runtime, access, record, plan, sample, margin, exec_fortios):
    state = exec_fortios.safeguard_state(access, record, plan, sample)
    latest = clock(access.query, runtime.monotonic)
    fire = scheduled_utc(record["safeguard"], latest.zone)
    now = runtime.monotonic()
    # Use the shorter of the device and monotonic deadlines across the safeguard reads.
    remaining = min((fire - item.utc).total_seconds() - (now - item.monotonic) for item in (sample, latest))
    pending = state == "pending" and remaining >= margin and abs(latest.step_from(sample)) <= MAX_STEP
    return latest, pending


def _cancel_before_write(runtime, access, record, plan, device, host: AdminHost, exec_fortios, reason):
    execute = host.execute

    # The change was never sent. The NTP inverse can only restore the original values or remove the absent new
    # entry, even if the stitch has already fired. Verify object removal and the before state independently.
    execute.step(runtime, record, "change_not_written", reason)
    if not exec_fortios.remove_safeguard(access, record, execute.spec(record)):
        execute.step(runtime, record, "safeguard_removal_unverified")
        return execute.finish(runtime, record, "unknown",
                               f"{reason}. NTP safeguard cleanup unverified; {OPERATOR_UNBLOCK}")
    execute.step(runtime, record, "safeguard_removed")
    try:
        if _verified_side(access, record, plan, device, "before", runtime, host, exec_fortios):
            return execute.finish(runtime, record, "reverted", reason)
    except Exception as exc:
        execute.step(runtime, record, "ntp_before_state_unverified", type(exc).__name__)
    return execute.finish(runtime, record, "unknown", reason + ". NTP state before the change unverified")


def clock_checkpoint(runtime, access, record, plan, device, baseline, *,
                     host: AdminHost, exec_fortios, phase=None):
    """Sample after readbacks throughout the apply and immediately before confirmation."""
    execute = host.execute

    try:
        sample = clock(access.query, runtime.monotonic)
        fire = scheduled_utc(record["safeguard"], sample.zone)
    except (Rejected, ValueError, KeyError):
        execute.step(runtime, record, "ntp_clock_unverified", phase)
        if phase == "after-confirm":
            return execute.finish(runtime, record, "unknown",
                                   "NTP clock verification failed after confirmation; " + OPERATOR_UNBLOCK)
        if phase == "before-write":
            return _cancel_before_write(runtime, access, record, plan, device, host, exec_fortios,
                                        "NTP clock or time zone could not be verified before the write")
        return settle(runtime, access, record, plan, device, host=host, exec_fortios=exec_fortios,
                      reason="NTP clock could not be verified")
    step = sample.step_from(baseline)
    if abs(step) <= MAX_STEP and phase in ("before-write", "before-confirm"):
        margin = device.confirm_margin_seconds
        if phase == "before-write":
            margin += exec_fortios.WRITE_BUDGET_SECONDS
        try:
            latest, pending = _pending_checkpoint(runtime, access, record, plan, sample, margin, exec_fortios)
        except Exception as exc:
            execute.step(runtime, record, "ntp_safeguard_unverified", type(exc).__name__)
            pending = False
        else:
            step = latest.step_from(baseline)
            if abs(step) <= MAX_STEP:
                step = latest.step_from(sample)
        if abs(step) <= MAX_STEP and not pending:
            if phase == "before-write":
                return _cancel_before_write(runtime, access, record, plan, device, host, exec_fortios,
                                            "NTP safeguard was not verified pending with enough time before the write")
            return settle(runtime, access, record, plan, device, host=host, exec_fortios=exec_fortios,
                          reason="NTP safeguard was not verified pending with enough time before confirmation")
    if abs(step) <= MAX_STEP:
        if phase == "after-confirm" and sample.utc >= fire:
            return settle(runtime, access, record, plan, device, host=host, exec_fortios=exec_fortios,
                          reason="NTP deadline passed during confirmation")
        return None
    record["clock_step_seconds"] = step
    execute.step(runtime, record, "ntp_clock_step", str(step))
    if phase == "after-confirm":
        return execute.finish(runtime, record, "unknown",
                               "NTP clock stepped during confirmation; " + OPERATOR_UNBLOCK)
    if phase == "before-write":
        return _cancel_before_write(runtime, access, record, plan, device, host, exec_fortios,
                                    "NTP clock stepped before the write")
    try:
        def still_pending(margin):
            current = clock(access.query, runtime.monotonic)
            _, pending = _pending_checkpoint(runtime, access, record, plan, current, margin, exec_fortios)
            return pending

        if (_verified_side(access, record, plan, device, "after", runtime, host, exec_fortios)
                and still_pending(exec_fortios.WRITE_BUDGET_SECONDS + device.confirm_margin_seconds)):
            execute.step(runtime, record, "revert_now_start", "NTP clock stepped")
            access.apply(plan["inverse"], execute.spec(record))
            if (_verified_side(access, record, plan, device, "before", runtime, host, exec_fortios)
                    and still_pending(device.confirm_margin_seconds)
                    and exec_fortios.remove_safeguard(access, record, execute.spec(record))
                    and _verified_side(access, record, plan, device, "before", runtime, host, exec_fortios)):
                execute.step(runtime, record, "safeguard_removed")
                if execute.persist(runtime, exec_fortios, access, record):
                    return execute.finish(runtime, record, "reverted", "NTP clock stepped")
                return execute.finish(runtime, record, "reverted", "not persisted")
    except Exception as exc:
        execute.step(runtime, record, "revert_unverified", type(exc).__name__)
    return settle(runtime, access, record, plan, device, host=host, exec_fortios=exec_fortios,
                  reason="NTP clock stepped")


def settle(runtime, access, record, plan, device, *, host: AdminHost, exec_fortios, reason=None):
    """Inspect the NTP change and await proof. This path never writes to the appliance."""
    execute = host.execute

    if reason is not None:
        execute.step(runtime, record, "ntp_settlement_start", reason)
    prefix = f"{reason}. " if reason is not None else ""
    deadline = execute.Deadline(runtime, execute.EXPIRY_WAIT_LIMIT_SECONDS,
                                 "NTP safeguard evidence did not arrive within the wait limit")
    waiting = False

    def observe(conn):
        sample = clock(conn.query, runtime.monotonic)
        original = record["safeguard"]
        fire = scheduled_utc(original, sample.zone)
        late = round(sample.offset - original["clock_offset_seconds"], 3)
        if abs(late) > MAX_STEP:
            record["reason_details"] = [{"code": LATE_CLOCK_STEP, "clock_step_seconds": late}]
        return exec_fortios.safeguard_state(conn, record, plan, sample), (fire - sample.utc).total_seconds()

    try:
        while True:
            status, remaining = deadline.read(access, observe)
            if status == "fired-completed":
                restored = deadline.read(access, _verified_side, record, plan, device, "before", runtime, host, exec_fortios)
                if restored:
                    absent = deadline.read(access, exec_fortios.safeguard_absent, record)
                    execute.step(runtime, record, "ntp_safeguard_completed",
                                  "objects absent" if absent else "leftovers require operator review")
                    return execute.finish(
                        runtime, record, "reverted",
                        prefix + "NTP safeguard completed" + ("" if absent else ". " + OPERATOR_UNBLOCK),
                        block=not absent)
                break
            if status == "pending" and not waiting:
                deadline.tighten(runtime.monotonic() + max(remaining, 0) + device.confirm_margin_seconds,
                                 deadline.expired)
                waiting = True
            if not waiting or record.get("reason_details") or deadline.left() <= 0:
                break
            deadline.pause(deadline.left())
    except Exception as exc:
        execute.step(runtime, record, "ntp_safeguard_unverified", type(exc).__name__)
    return execute.finish(runtime, record, "unknown",
                           prefix + "NTP return unverified; " + OPERATOR_UNBLOCK)
