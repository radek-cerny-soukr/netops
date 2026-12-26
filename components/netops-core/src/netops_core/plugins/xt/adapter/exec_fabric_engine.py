"""Fabric Engine Admin transaction with a device-side delayed restart."""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field, replace
from typing import Protocol

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.session import SessionError

from ..identity import fabric_engine
from ..identity.fabric_engine_ssh import Prompt, Result
from ..plan import fabric_engine_enrollment as enrollment
from . import fabric_engine_save as persistence

UPTIME = "show sys-info | include UpTime"
CANCEL = "reset -cancel"
CANCELED = "Scheduled reset successfully canceled!"
_CLOCK_ERROR = 2
_CANCEL_MARGIN = 5
# How long one read of the countdown stays the proof for the next command of the same transaction.
_FRESH_SECONDS = 2
_UPTIME = re.compile(r"SysUpTime\s*:\s*([0-9]{1,6}) day\(s\), ([0-9]{2}):([0-9]{2}):([0-9]{2})")
_TIMER = re.compile(r"Reset in\s*:\s*(?:(\d{1,2}) days?(?:, | and | ))?"
                    r"(?:(\d{1,2}) hours?(?:, | and | ))?"
                    r"(?:(\d{1,2}) minutes?(?:, | and | ))?(\d{1,2}) seconds?", re.I)
_STATUS = (re.compile(r"Auto Commit\s*:\s*(?:enabled|disabled)", re.I),
           re.compile(r"Commit Timeout\s*:\s*[0-9]+ minutes?", re.I))

# Command heads emitted by supported configuration profiles, including submodes.
# Keep EXEC, boot and mode-exit commands outside the renderer's command set.
_CONFIG_VERBS = frozenset((
    "c-vid", "c-vlan", "default-vlan-id", "description", "flex-uni", "hostname", "name",
    "i-sid", "interface", "ip", "ipv6", "ipvpn", "isis", "lacp", "logging", "mlt", "mtu",
    "neighbor", "network", "ntp", "router", "shutdown", "smlt", "snmp-server", "spbm",
    "syslog", "system", "tagging", "username", "virtual-ist", "vlan", "vrf",
))
_FORBIDDEN_VERBS = (
    "boot", "clear", "commit", "configure", "copy", "delete", "disable", "do", "enable",
    "end", "erase", "exit", "exit-vrf", "format", "install", "load", "logout", "more",
    "quit", "reboot", "reload", "rename", "reset", "run", "save", "show", "software",
    "source", "terminal", "write",
)


class AdminShell(Protocol):
    """Pinned ACLI adapter. Writes each supplied command at most once and waits for its final prompt.

    run permits vetted show commands and the selected local startup read. arm_reset answers
    only the measured scheduling question and removes it from the final response. configure
    enters global configuration, stops at the first refusal, and ends in Privileged EXEC.
    The adapter must raise SessionError on transport, session or framing failures.
    It must never reconnect transparently or replay a write.
    """

    login: str

    def enable(self) -> Prompt: ...
    def run(self, command: str) -> Result: ...
    def arm_reset(self, minutes: int) -> Result: ...
    def configure(self, commands: tuple[str, ...]) -> Result: ...
    def execute(self, command: str) -> Result: ...


def countdown(software):
    """Only absence from a complete, recognizable show software means no scheduled reset."""
    rows = [line.strip() for line in software.splitlines() if line.strip()]
    if (any(ord(char) < 32 and char not in "\r\n\t" for char in software)
            or any(sum(pattern.fullmatch(line) is not None for line in rows) != 1 for pattern in _STATUS)):
        raise persistence.reject("fabric_engine_timer_unreadable", "Fabric Engine software status is incomplete")
    timers = [line for line in rows if re.match(r"reset\b", line, re.I)]
    if not timers:
        return None
    match = _TIMER.fullmatch(timers[0]) if len(timers) == 1 else None
    if match is not None:
        days, hours, minutes, seconds = (int(value or 0) for value in match.groups())
        if days <= 9 and hours <= 23 and minutes <= 59 and seconds <= 59:
            return days * 86400 + hours * 3600 + minutes * 60 + seconds
    raise persistence.reject("fabric_engine_timer_unreadable", "Fabric Engine returned an unknown reset countdown")


def boot_time(shell, clock=time.time):
    observed = clock()
    text = persistence.read(shell, UPTIME)
    match = _UPTIME.fullmatch("\n".join(persistence.command_output_lines(text)))
    if not match:
        raise persistence.reject("fabric_engine_uptime_unverified", "Fabric Engine uptime could not be verified")
    days, hours, minutes, seconds = map(int, match.groups())
    if hours > 23 or minutes > 59 or seconds > 59:
        raise persistence.reject("fabric_engine_uptime_unverified", "Fabric Engine uptime is invalid")
    return observed - (days * 86400 + hours * 3600 + minutes * 60 + seconds)


@dataclass(frozen=True)
class ChangePlan:
    binding: str
    boot: tuple[str, str]
    baseline: str
    predicted: str
    timer_minutes: int
    commands: tuple[str, ...] = field(repr=False)
    diff: tuple[str, ...] = ()
    changed_lines: int = 0
    predicted_text: str = field(default="", repr=False, compare=False)
    domain_plan: object = field(default=None, repr=False)
    reverse: bool = False
    comparison: object = field(default=None, repr=False, compare=False)

    @property
    def plan_sha256(self):
        return persistence.digest(dict(self._approval_body(), snapshot_input=persistence.SNAPSHOT_INPUT))

    def _approval_body(self):
        body = {key: value for key, value in vars(self).items()
                if key not in ("predicted_text", "domain_plan", "reverse", "comparison")}
        if self.domain_plan is not None:
            body.update(domain_plan=asdict(self.domain_plan), reverse=self.reverse)
        return body

    def check_approval(self, configs, expected):
        if self.plan_sha256 == expected:
            return
        predicted, _ = persistence._parsed(self.predicted_text, "running")
        for diff in (persistence.diff, persistence.legacy_diff):
            previous = diff(configs.running, predicted)
            if persistence.digest(dict(self._approval_body(), diff=previous["diff"],
                                       changed_lines=previous["changed_lines"])) == expected:
                raise current_host(Role.ADMIN).errors.redaction_changed()
        raise persistence.reject("plan_changed", "The approved Fabric Engine change plan is missing or stale")

    def preview(self):
        return {"plan_sha256": self.plan_sha256, "boot": self.boot, "timer_minutes": self.timer_minutes,
                "changed_lines": self.changed_lines, "diff": list(self.diff), "snapshot_input": persistence.SNAPSHOT_INPUT}


def _config_command(line):
    if not isinstance(line, str) or not re.fullmatch(r"[ -~]+", line) or re.search(r"[;|?]", line):
        return False
    words = line.lower().split()
    if words and words[0] in ("no", "default"):
        words = words[1:]
    if not words:
        return False
    verb = words[0]
    return not any(word.startswith(verb) for word in _FORBIDDEN_VERBS) and verb in _CONFIG_VERBS


def _require_config_commands(commands, *, domain=False):
    if (not isinstance(commands, (tuple, list)) or not commands
            or not all(_config_command(command) or domain and command == "exit" for command in commands)):
        raise persistence.reject("fabric_engine_config_commands_invalid", "The Fabric Engine profile has invalid configuration commands")


def plan_change(enrolled, configs, predicted, commands, *, timer_minutes=5, domain_plan=None,
                reverse=False, comparison=None):
    """Build from the G4 renderer and a complete predicted running snapshot."""
    if type(timer_minutes) is not int or not 1 <= timer_minutes <= 59:
        raise persistence.reject("fabric_engine_timer_invalid", "Fabric Engine reset delay must be 1 through 59 minutes")
    if configs.running_sha256 != configs.startup_sha256 or configs.boot[0] != configs.boot[1]:
        raise persistence.reject("fabric_engine_baseline_unverified",
                                 "Fabric Engine running, startup and the standby boot path must agree")
    _require_config_commands(commands, domain=domain_plan is not None)
    predicted_snapshot, predicted_hash = persistence._parsed(predicted, "running")
    if predicted_hash == configs.running_sha256 and domain_plan is None:
        raise persistence.reject("fabric_engine_no_change", "Fabric Engine running configuration already matches the plan")
    predicted_text = predicted.decode("utf-8") if isinstance(predicted, bytes) else predicted
    preview = persistence.diff(configs.running, predicted_snapshot, before_text=configs.running_text,
                               after_text=predicted_text)
    return ChangePlan(enrolled.binding, configs.boot, configs.startup_sha256, predicted_hash, timer_minutes,
                      tuple(commands), tuple(preview["diff"]), preview["changed_lines"],
                      predicted_text, domain_plan, reverse, comparison)


@dataclass(frozen=True)
class Record:
    """Store atomically at every transition using the enclosing Admin device lock."""

    binding: str
    plan_sha256: str
    boot: tuple[str, str]
    baseline: str
    predicted: str
    phase: str
    arming_started: float
    deadline_earliest: float
    deadline_latest: float
    prior_boot: float
    remaining: int | None = None
    reason: str | None = None


@dataclass(frozen=True)
class SaveRecord:
    binding: str
    plan_sha256: str
    phase: str
    reason: str | None = None


class Executor:
    """Keep the caller's exclusive device lease across each operation and between arm and confirm.

    The lease must cover operators outside Admin as well. ACLI gives the countdown no owner
    or generation, so even repeated reads cannot distinguish a replacement at the same deadline.
    A journal callback must commit before returning, and the caller must resume from the stored
    phase after interruption. Mutating entry points use the original pinned writer session.

    With saving, save_unknown, or a recovery_pending record with restart_unverified, retain
    the lease and journal and suspend writes. On a fresh pinned session verify identity, timer,
    uptime, boot paths and complete running and startup snapshots against the approved plan
    and recorded baseline. Wait out any active countdown and recheck. For an ambiguous save,
    matching approved running and startup at the approved paths establishes persistence.
    An unverified restart may leave the change active after an unacknowledged cancel.
    Reconcile any mismatch under a separate operator approval, then verify the resulting
    state and record the evidence and operator decision before releasing the journal block.

    planned_here states that the plan was built from the identity and configurations which this
    writer session read under the same lease. Each phase then reads them once: the baseline with
    the plan, the result after the write and again after the cancel. Only the running configuration
    is read once more right before arming, since the restart would drop a foreign unsaved change.
    The countdown read right after arming, or by observe, is the proof for the next command while
    it is fresh.
    """

    def __init__(self, shell: AdminShell, enrolled, *, load, journal, exclusive, clock=time.time,
                 confirm_margin_seconds=_CANCEL_MARGIN, planned_here=False):
        self.shell = shell
        self.enrolled = enrolled
        self.load = load
        self.journal = journal
        self.exclusive = exclusive
        self.clock = clock
        self.confirm_margin = max(_CANCEL_MARGIN, confirm_margin_seconds)
        self.planned_here = planned_here
        self._armed_plan = None
        self._observed = None

    def _transition(self, record, **changes):
        record = replace(record, **changes)
        self.journal(record)
        return record

    def _known_boot(self, record):
        return record.boot if self.planned_here else None

    def _require_lease(self):
        if not self.exclusive() or self.shell.login != self.enrolled.writer_login:
            raise persistence.reject("fabric_engine_exclusive_required", "Fabric Engine requires its enrolled writer and an exclusive device lease")
        enrollment.require_write_firmware(self.enrolled.identity)

    def _require_record(self, record, phase):
        if record != self.load() or record.binding != self.enrolled.binding or record.phase != phase:
            raise persistence.reject("fabric_engine_state_invalid", "The Fabric Engine transaction phase does not permit this operation")

    def _status(self, shell):
        start = self.clock()
        software = persistence.read(shell, fabric_engine.SOFTWARE)
        end = self.clock()
        if end < start:
            raise persistence.reject("fabric_engine_clock_changed", "Fabric Engine countdown observation crossed a clock correction")
        return start, end, countdown(software), software

    def observe(self, shell):
        """Read the countdown through either enrolled account as the proof for the next command."""
        self._observed = self._status(shell)
        return self._observed

    def _clean(self, shell):
        if self._status(shell)[2] is not None:
            raise persistence.reject("fabric_engine_foreign_timer", "Fabric Engine already has a scheduled reset")

    def _boot_time(self, shell):
        return boot_time(shell, self.clock)

    @staticmethod
    def _answer(call, *args):
        reply = call(*args)
        if reply.rc or not reply.complete or reply.prompt is None or reply.prompt.mode != "privileged_exec":
            raise persistence.reject("fabric_engine_write_unverified", "Fabric Engine did not complete the command in Privileged EXEC")
        try:
            return reply.stdout.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise persistence.reject("fabric_engine_write_unverified", "Fabric Engine returned invalid ACLI text") from None

    def _timer_failure(self, record, exc):
        code = next(iter(exc.reason_codes), "fabric_engine_timer_unreadable")
        phase = ("recovery_pending" if code in ("fabric_engine_timer_elapsed", "fabric_engine_writer_session_lost")
                 else "unknown")
        return self._transition(record, phase=phase, reason=code)

    def _owned(self, record):
        if self.clock() >= record.deadline_earliest:
            raise persistence.reject("fabric_engine_timer_elapsed", "The earliest Fabric Engine restart deadline has passed")
        fresh = (self.planned_here and self._observed is not None
                 and 0 <= self.clock() - self._observed[1] <= _FRESH_SECONDS)
        start, end, remaining, _ = self._observed if fresh else self.observe(self.shell)
        now = self.clock() if fresh else end
        if now >= record.deadline_earliest:
            raise persistence.reject("fabric_engine_timer_elapsed", "The earliest Fabric Engine restart deadline has passed")
        if (remaining is None or remaining <= self.confirm_margin or start < record.arming_started
                or now + self.confirm_margin >= record.deadline_earliest
                or start + remaining > record.deadline_latest + _CLOCK_ERROR
                or end + remaining < record.deadline_earliest - _CLOCK_ERROR
                or (record.remaining is not None and remaining > record.remaining)):
            raise persistence.reject("fabric_engine_timer_ownership_unknown",
                                     "The Fabric Engine countdown cannot be attributed to this operation")
        return remaining

    def arm(self, plan, *, expected_plan_sha256):
        return self._arm(plan, expected_plan_sha256, plan.baseline)

    def _arm(self, plan, expected_plan_sha256, running_sha256, *, recovery=False):
        self._require_lease()
        previous = self.load()
        if previous is not None and (previous.binding != self.enrolled.binding
                                     or not recovery and previous.phase not in ("refused", "confirmed", "recovered", "saved")):
            raise persistence.reject("fabric_engine_recovery_required", "Fabric Engine has an unresolved change or save")
        if plan.binding != self.enrolled.binding or plan.plan_sha256 != expected_plan_sha256:
            raise persistence.reject("plan_changed", "The approved Fabric Engine change plan is missing or stale")
        _require_config_commands(plan.commands, domain=plan.domain_plan is not None)
        if not self.planned_here:
            if enrollment.identity(self.shell) != self.enrolled.identity:
                raise persistence.reject("fabric_engine_identity_changed", "The Fabric Engine identity changed since enrollment")
            current = persistence.snapshot(self.shell)
            if (current.boot != plan.boot or current.running_sha256 != running_sha256
                    or current.startup_sha256 != plan.baseline):
                raise persistence.reject("plan_changed", "The Fabric Engine rollback baseline changed since preview")
        prior_boot = self._boot_time(self.shell)
        if not self.planned_here:
            self._clean(self.shell)
        started = self.clock()
        deadline = started + plan.timer_minutes * 60
        # Until the recovery inverse is verified, retain the approved hash of the state it will invert.
        predicted = running_sha256 if recovery else plan.predicted
        record = Record(plan.binding, plan.plan_sha256, plan.boot, plan.baseline, predicted,
                        "arming", started, deadline, deadline, prior_boot)
        self.journal(record)
        try:
            self._require_lease()
            if self.planned_here:
                running = persistence.read(self.shell, persistence.RUNNING)
                if persistence._parsed(running, "running")[1] != running_sha256:
                    raise persistence.reject("plan_changed", "The Fabric Engine configuration changed since it was read for the plan")
            self._clean(self.shell)
        except Rejected as exc:
            self._transition(record, phase="refused", reason=exc.reason_codes[0])
            raise
        # The first -in on the measured build returns only the confirmation and the prompt.
        # The distinct "updated" response means an existing timer was replaced.
        command_started = self.clock()
        delay = plan.timer_minutes * 60
        try:
            try:
                answer = self._answer(self.shell.arm_reset, plan.timer_minutes)
            finally:
                record = replace(record, deadline_earliest=command_started + delay,
                                 deadline_latest=max(command_started, self.clock()) + delay)
            if answer:
                raise persistence.reject("fabric_engine_arming_unknown", "Fabric Engine did not report a fresh reset")
            remaining = self._owned(record)
        except (Rejected, SessionError):
            return self._transition(record, phase="unknown", reason="fabric_engine_arming_unknown")
        record = self._transition(record, phase="armed", remaining=remaining)
        self._armed_plan = record.plan_sha256
        return record

    def _on_writer(self, record):
        if self._armed_plan != record.plan_sha256:
            raise persistence.reject("fabric_engine_writer_session_lost", "The original Fabric Engine writer is unavailable")

    def apply(self, record, plan, *, credentials=None):
        from . import fabric_engine_execution

        self._require_lease()
        self._require_record(record, "armed")
        if plan.plan_sha256 != record.plan_sha256:
            raise persistence.reject("plan_changed", "The Fabric Engine change plan differs from the armed transaction")
        _require_config_commands(plan.commands, domain=plan.domain_plan is not None)
        try:
            self._on_writer(record)
            if not self.planned_here:
                self._owned(record)
                current = persistence.snapshot(self.shell)
                if (current.boot != record.boot or current.running_sha256 != record.baseline
                        or current.startup_sha256 != record.baseline):
                    return self._transition(record, phase="recovery_pending", reason="plan_changed")
            remaining = self._owned(record)
        except Rejected as exc:
            return self._timer_failure(record, exc)
        record = self._transition(record, phase="applying", remaining=remaining)
        try:
            self._require_lease()
            self._owned(record)
        except Rejected as exc:
            return self._timer_failure(record, exc)
        self._observed = None
        try:
            if plan.domain_plan is None:
                self._answer(self.shell.configure, plan.commands)
            else:
                fabric_engine_execution.execute_plan(self.shell, plan.domain_plan, undo=plan.reverse,
                                                     credentials=credentials)
            current = persistence.snapshot(self.shell, boot=self._known_boot(record))
        except fabric_engine_execution.Refused as exc:
            return self._transition(record, phase="recovery_pending", reason=exc.code)
        except (Rejected, SessionError):
            return self._transition(record, phase="recovery_pending", reason="fabric_engine_apply_unverified")
        matches = (current.running_sha256 == record.predicted if plan.comparison is None
                   else plan.comparison(current.running))
        if current.boot != record.boot or current.startup_sha256 != record.baseline or not matches:
            return self._transition(record, phase="recovery_pending", reason="fabric_engine_prediction_mismatch")
        if self.planned_here:
            # The independent check reads the countdown next, and confirm requires it.
            return self._transition(record, phase="verified", predicted=current.running_sha256)
        try:
            remaining = self._owned(record)
        except Rejected as exc:
            return self._timer_failure(record, exc)
        return self._transition(record, phase="verified", remaining=remaining, predicted=current.running_sha256)

    def confirm(self, record):
        self._require_lease()
        self._require_record(record, "verified")
        try:
            remaining = self.confirmable(record)
        except Rejected as exc:
            if next(iter(exc.reason_codes), None) == "plan_changed":
                return self._transition(record, phase="recovery_pending", reason="plan_changed")
            return self._timer_failure(record, exc)
        record = self._transition(record, phase="canceling", remaining=remaining)
        try:
            self._require_lease()
            self._owned(record)
        except Rejected as exc:
            return self._timer_failure(record, exc)
        self._observed = None
        try:
            if (self._answer(self.shell.execute, CANCEL) != CANCELED
                    or not self.planned_here and self._status(self.shell)[2] is not None):
                raise persistence.reject("fabric_engine_cancel_unknown", "Fabric Engine did not verify cancellation")
            current = persistence.snapshot(self.shell, boot=self._known_boot(record))
            if (current.boot != record.boot or current.startup_sha256 != record.baseline
                    or current.running_sha256 != record.predicted):
                raise persistence.reject("fabric_engine_cancel_unknown", "Fabric Engine changed during cancellation")
            self._clean(self.shell)
        except (Rejected, SessionError):
            return self._transition(record, phase="unknown", reason="fabric_engine_cancel_unknown")
        return self._transition(record, phase="confirmed", remaining=None)

    def confirmable(self, record):
        self._on_writer(record)
        if self.planned_here:
            # apply read the result through the writer and the caller through the check account.
            return self._owned(record)
        self._owned(record)
        current = persistence.snapshot(self.shell)
        if (current.boot != record.boot or current.startup_sha256 != record.baseline
                or current.running_sha256 != record.predicted):
            raise persistence.reject("plan_changed", "Fabric Engine state changed before cancellation")
        return self._owned(record)

    def _pair_baseline_state(self, record):
        current = persistence.snapshot(self.shell)
        if current.boot != record.boot or current.startup_sha256 != record.baseline:
            raise persistence.reject("plan_changed", "The Fabric Engine rollback baseline has changed")
        return current

    def pair_rollback_ready(self, record, plan, *, started, safe_to_invert):
        """Check that the approved inverse is safe before either peer is changed."""
        self._require_lease()
        self._require_record(record, record.phase)
        if record.plan_sha256 != plan.plan_sha256:
            raise persistence.reject("plan_changed", "The pair inverse is outside the armed transaction")
        self._on_writer(record)
        current = self._pair_baseline_state(record)
        remaining = None
        if record.phase == "confirmed":
            self._clean(self.shell)
            if current.running_sha256 != record.predicted:
                raise persistence.reject("plan_changed", "The confirmed peer changed outside the approved plan")
        else:
            remaining = self._owned(record)
        if current.running_sha256 != record.baseline:
            if not started or not safe_to_invert(current.running):
                raise persistence.reject("plan_changed", "The peer changed outside the approved plan")
            commands = plan.domain_plan.commands if plan.reverse else plan.domain_plan.inverse
            _require_config_commands(commands, domain=True)
        return current, remaining

    def rearm_pair_rollback(self, record, plan, *, started, safe_to_invert):
        """Restore a confirmed peer's safeguard before any pair inversion."""
        self._require_record(record, "confirmed")
        self.pair_rollback_ready(record, plan, started=started, safe_to_invert=safe_to_invert)
        return self._arm(plan, plan.plan_sha256, record.predicted, recovery=True)

    def restore_pair_baseline(self, record, plan, *, started, safe_to_invert):
        """Restore the saved baseline on the original pinned session, holding its timer."""
        from . import fabric_engine_execution

        if record.phase == "confirmed":
            raise persistence.reject("fabric_engine_pair_timer", "Rearm the confirmed peer before inversion")
        current, remaining = self.pair_rollback_ready(record, plan, started=started, safe_to_invert=safe_to_invert)
        if current.running_sha256 != record.baseline:
            if not started or not safe_to_invert(current.running):
                raise persistence.reject("plan_changed", "The peer changed outside the approved plan")
            record = self._transition(record, phase="recovery_pending", reason="fabric_engine_pair_inverting")
            self._owned(record)
            try:
                fabric_engine_execution.execute_plan(self.shell, plan.domain_plan, undo=not plan.reverse)
            except fabric_engine_execution.Refused:
                # The command response can be lost after the device has applied the inverse.
                pass
            current = persistence.snapshot(self.shell)
        if (current.boot != record.boot or current.startup_sha256 != record.baseline
                or current.running_sha256 != record.baseline):
            return self._transition(record, phase="recovery_pending", reason="fabric_engine_recovery_mismatch")
        return self._transition(record, phase="verified", predicted=record.baseline, remaining=remaining, reason=None)

    def check_pair_boot(self, record):
        """Compare runtime boot epochs independently of the configured boot paths."""
        self._require_lease()
        return self._boot_time(self.shell) - record.prior_boot

    def resume_pair_cancel(self, record):
        """Resume cancellation only after the coordinator proved both peers' approved state."""
        self._require_lease()
        self._require_record(record, record.phase)
        if record.phase not in ("verified", "canceling", "unknown") or abs(self.check_pair_boot(record)) > _CLOCK_ERROR:
            raise persistence.reject("fabric_engine_recovery_mismatch", "The peer cannot resume approved cancellation")
        self._owned(record)
        # The pair coordinator already checked both peers' boot epochs and approved readbacks.
        self._armed_plan = record.plan_sha256
        if record.phase != "verified":
            record = self._transition(record, phase="verified", reason=None)
        return self.confirm(record)

    def arm_pair_recovery(self, record, plan):
        """Guard inversion of an unchanged peer after its partner returns to baseline."""
        self._require_lease()
        self._require_record(record, record.phase)
        if abs(self.check_pair_boot(record)) > _CLOCK_ERROR or record.predicted == record.baseline:
            raise persistence.reject("fabric_engine_recovery_mismatch", "The peer has changed since its safeguard was armed")
        return self._arm(plan, plan.plan_sha256, record.predicted, recovery=True)

    def observe_recovery(self, record, *, verify=None):
        """One read-only availability probe on a fresh pinned writer session."""
        if (not self.exclusive() or not isinstance(record, Record) or record != self.load()
                or record.binding != self.enrolled.binding or self.shell.login != self.enrolled.writer_login
                or record.phase not in ("arming", "armed", "applying", "verified", "canceling",
                                        "unknown", "recovery_pending")):
            raise persistence.reject("fabric_engine_state_invalid", "Fabric Engine has no unresolved restart transaction")
        if self.clock() < record.deadline_latest:
            return record
        try:
            if enrollment.identity(self.shell) != self.enrolled.identity:
                return self._transition(record, phase="recovery_pending", reason="fabric_engine_identity_changed")
            self._clean(self.shell)
            boot = self._boot_time(self.shell)
            if boot <= record.prior_boot + _CLOCK_ERROR or boot < record.deadline_earliest - _CLOCK_ERROR:
                return self._transition(record, phase="recovery_pending", reason="fabric_engine_restart_unverified")
            current = persistence.snapshot(self.shell)
            if (current.boot != record.boot or current.running_sha256 != record.baseline
                    or current.startup_sha256 != record.baseline):
                return self._transition(record, phase="recovery_pending", reason="fabric_engine_recovery_mismatch")
            if verify is not None and not verify():
                return self._transition(record, phase="recovery_pending", reason="fabric_engine_recovery_mismatch")
        except Rejected as exc:
            return self._transition(record, phase="recovery_pending", reason=exc.reason_codes[0])
        return self._transition(record, phase="recovered", remaining=None, reason=None)

    def save(self, *, expected_plan_sha256, boot=None):
        """A separate approval is required even after a successful confirmation. boot is the pair of boot choices that
        this session read with the plan."""
        self._require_lease()
        record = self.load()
        if record is not None and (record.binding != self.enrolled.binding
                                   or record.phase not in ("refused", "confirmed", "recovered", "saved")):
            raise persistence.reject("fabric_engine_recovery_required", "Fabric Engine has an unresolved change or save")
        if not self.planned_here and enrollment.identity(self.shell) != self.enrolled.identity:
            raise persistence.reject("fabric_engine_identity_changed", "The Fabric Engine identity changed since enrollment")
        current = persistence.snapshot(self.shell, allow_unparsed=True, boot=boot)
        plan = persistence.verify_plan(current, self.enrolled.binding, expected_plan_sha256)
        if record is not None and record.phase == "confirmed" and (current.running_sha256 != record.predicted
                                   or current.startup_sha256 != record.baseline or current.boot != record.boot):
            raise persistence.reject("plan_changed", "Fabric Engine configuration changed since confirmation")
        saved = current.startup_sha256 == current.running_sha256
        if saved or not self.planned_here:
            self._clean(self.shell)
        if saved:
            self.journal(SaveRecord(self.enrolled.binding, plan["plan_sha256"], "saved"))
            return plan
        saving = SaveRecord(self.enrolled.binding, plan["plan_sha256"], "saving")
        self.journal(saving)
        try:
            self._require_lease()
            self._clean(self.shell)
        except Rejected as exc:
            if record is None:
                self._transition(saving, phase="refused", reason=exc.reason_codes[0])
            else:
                self.journal(record)
            raise
        try:
            self._answer(self.shell.execute, persistence.COMMAND)
            persistence.verify_saved(persistence.snapshot(self.shell, allow_unparsed=True, boot=boot), plan)
            self._clean(self.shell)
        except (Rejected, SessionError):
            self._transition(saving, phase="save_unknown")
            raise persistence.reject("fabric_engine_save_unknown", "Fabric Engine startup persistence could not be verified") from None
        self._transition(saving, phase="saved")
        return plan
