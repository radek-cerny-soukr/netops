from __future__ import annotations

import datetime
import fcntl
import json
import math
import os
import re
import stat
import time
from pathlib import Path

from netops_admin.config import DEVICE_NAME
from netops_admin.errors import ADMIN_CONFIGURATION_INVALID, Rejected, STATE_UNREADABLE
from netops_admin.jsontext import parse
from netops_admin.request import list_items
from netops_core.inputs import InputError, read_regular

MAX_EVENT_BYTES = 8192
EXPORT_STATUS_MAX_BYTES = 64 * 1024
UNNAMED_REFUSED = "export status does not name the audit file (export_status_require_audit_file is enabled)"
AUDIT_FLAGS = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
AUDIT_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
AUDIT_FILE_MODE = 0o640
SAFE_TEXT = re.compile(r"^[\x20-\x7e]{0,200}$")
EVENT_FIELDS = {
    "start": frozenset((
        "change_id", "request_id", "device", "platform", "firmware", "table", "op", "key", "request_sha256",
        "plan_sha256", "snapshot_sha256", "reason_characters", "user_request_characters", "changes",
        "commands", "inverse_commands", "safeguard", "firmware_tested", "lab_measurement",
    )),
    "change": frozenset(("change_id", "request_id", "device", "plan_sha256", "lab_measurement")),
    "step": frozenset(("change_id", "device", "step", "detail")),
    "result": frozenset((
        "change_id", "request_id", "device", "status", "result", "reason", "differences", "notification",
        "audit_delivery", "safeguard", "measured_evidence", "lab_measurement",
    )),
    "certificate-import": frozenset(("device", "key", "plan_sha256", "status", "error_code", "change_id")),
    "exos-maintenance": frozenset(("device", "action", "plan_sha256", "status", "error_code",
                                  "reboot_answer_acknowledged")),
    "exos-restore": frozenset(("device", "action", "plan_sha256", "status", "error_code",
                              "reboot_answer_acknowledged")),
    "administrative": frozenset(("device", "action", "reason_characters", "change_id", "transition_id")),
    "preview-rejected": frozenset(("device", "platform", "table", "op", "reason_code")),
    "poe-status": frozenset(("device", "key", "result", "reason_code")),
    "delivery": frozenset(("change_id", "device", "notification", "audit_delivery")),
    "changeset-preview": frozenset(("changeset_id", "phase", "sha256", "result", "steps", "reason_characters",
                                    "user_request_characters", "manual_steps")),
    "changeset-start": frozenset(("changeset_id", "phase", "run", "sha256", "steps")),
    "changeset-step": frozenset(("changeset_id", "phase", "run", "index", "device", "state", "change_id",
                                 "foreign_change_id", "notification", "reason_codes", "plan_sha256")),
    "changeset-result": frozenset(("changeset_id", "phase", "run", "result", "stopped_at", "unverified")),
    # the human approval of an MCP apply (netops_admin.approval): approved, redeemed, refused, not-required, mode-set
    "approval": frozenset(("action", "preview_id", "device", "tool", "plan_sha256", "mode", "reason_characters")),
}


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _checked(value):
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, str):
        if not SAFE_TEXT.fullmatch(value):
            raise ValueError("audit text must be short printable ASCII")
        return value
    if isinstance(value, list):
        return [_checked(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _checked(item) for key, item in value.items()}
    raise ValueError("audit value of unsupported type %s" % type(value).__name__)


def summarized_changes(profile, changes: dict, defaults=frozenset()) -> dict:
    """defaults: the attributes whose internal null an undo writes as an explicit set of the measured default
    (engine.default_restorations); every other null is an unset."""
    summary = {}
    for name, value in sorted(changes.items()):
        attribute = profile.attributes[name]
        if value is None and name in defaults:
            summary[name] = "set to the default"
        elif value is None:
            summary[name] = "removed"
        elif attribute.type == "text":
            summary[name] = "text of %d characters" % len(value)
        elif attribute.type == "name-list":
            summary[name] = "%d object names" % len(list_items(attribute, value, profile.platform))
        elif attribute.type == "mac-address-list":
            summary[name] = "%d MAC addresses or ranges" % len(value.split())
        elif attribute.type in ("ipv4-network", "ipv4-address", "ipv4-interface", "mac-address"):
            summary[name] = attribute.type + " changed"
        else:
            summary[name] = value
    return summary


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)

    def _open(self, *, read_only=False) -> int:
        try:
            descriptor = os.open(self.path, AUDIT_READ_FLAGS if read_only else AUDIT_FLAGS, AUDIT_FILE_MODE)
        except OSError:
            if self.path.is_symlink():
                raise OSError("the audit log is a symbolic link") from None
            raise
        try:
            status = os.fstat(descriptor)
            if not stat.S_ISREG(status.st_mode):
                raise OSError("the audit log is not a regular file")
            if status.st_uid != os.geteuid():
                raise OSError("the audit log belongs to another user")
            if status.st_nlink != 1:
                raise OSError("the audit log has more than one name")
            if not read_only:
                os.fchmod(descriptor, AUDIT_FILE_MODE)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def lab_measurement_history(self) -> set[str]:
        """Rebuild the last recorded lab state from the complete local audit."""
        active = set()
        try:
            with os.fdopen(self._open(read_only=True), "rb") as stream:
                fcntl.flock(stream.fileno(), fcntl.LOCK_SH)
                while line := stream.readline(MAX_EVENT_BYTES + 1):
                    if len(line) > MAX_EVENT_BYTES or not line.endswith(b"\n"):
                        raise ValueError
                    event = parse(line)
                    if not isinstance(event, dict) or event.get("event") not in EVENT_FIELDS:
                        raise ValueError
                    action = event.get("action")
                    if event["event"] != "administrative" or action not in (
                            "lab-measurement: enabled", "lab-measurement: disabled"):
                        continue
                    device = event.get("device")
                    if not isinstance(device, str) or DEVICE_NAME.fullmatch(device) is None:
                        raise ValueError
                    if action == "lab-measurement: enabled":
                        active.add(device)
                    else:
                        active.discard(device)
        except (OSError, ValueError, TypeError):
            raise Rejected(["the complete local Admin audit is required to restore lab measurement state"],
                           reason_codes=[STATE_UNREADABLE]) from None
        return active

    def check_writable(self) -> None:
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            descriptor = self._open()
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError as exc:
            raise Rejected(["the audit log cannot be written durably: %s" % (exc.strerror or exc)],
                           reason_codes=[ADMIN_CONFIGURATION_INVALID]) from None

    def event(self, kind: str, *, once=False, **fields) -> dict:
        allowed = EVENT_FIELDS[kind]
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError("audit event %s does not carry %s" % (kind, sorted(unknown)))
        if kind == "changeset-step":
            device = fields.get("device")
            if not isinstance(device, str) or DEVICE_NAME.fullmatch(device) is None:
                raise ValueError("changeset-step requires a valid device alias")
        checked = {name: _checked(value) for name, value in fields.items()}

        def encode(at):
            document = {"event": kind, "at": at, **checked}
            line = (json.dumps(document, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
            if len(line) > MAX_EVENT_BYTES:
                raise ValueError("audit event is larger than %d bytes" % MAX_EVENT_BYTES)
            return document, line

        # Reject an oversized event before touching the log; the timestamp has a fixed width.
        encode(now_utc())
        descriptor = self._open()
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            # Stamp under the exclusive lock: a projection holding LOCK_SH takes cutoff_at
            # after its lock, so no event appended later can carry an earlier time.
            document, line = encode(now_utc())
            if once:
                with os.fdopen(os.dup(descriptor), "rb") as stream:
                    for existing in stream:
                        try:
                            saved = json.loads(existing)
                        except (ValueError, UnicodeError):
                            continue
                        if isinstance(saved, dict) and all(saved.get(key) == value
                                                           for key, value in document.items() if key != "at"):
                            os.fsync(descriptor)
                            return saved
            start = os.fstat(descriptor).st_size
            if start and os.pread(descriptor, 1, start - 1) != b"\n":
                line = b"\n" + line
            try:
                written = 0
                while written < len(line):
                    progress = os.write(descriptor, line[written:])
                    if progress < 1:
                        raise OSError("short write to the audit log")
                    written += progress
                os.fsync(descriptor)
            except BaseException:
                os.ftruncate(descriptor, start)
                raise
        finally:
            os.close(descriptor)
        return document


def _export_status(status_file):
    return parse(read_regular(status_file, EXPORT_STATUS_MAX_BYTES))


def export_updated_at(status_file):
    if status_file is None:
        return None
    try:
        updated = float(_export_status(status_file)["updated_at"])
    except (OSError, InputError, ValueError, KeyError, TypeError, OverflowError):
        return None
    return updated if math.isfinite(updated) else None


def export_state(status_file, limits: dict, clock=time.time, audit_file=None, require_audit_file=False) -> tuple:
    if status_file is None:
        return "not-configured", None
    try:
        status = _export_status(status_file)
        updated = float(status["updated_at"])
        pending = status["pending"]
        oldest = float(status.get("oldest_pending_age_seconds", 0))
        covered = status.get("audit_file")
        if (not isinstance(pending, int) or isinstance(pending, bool) or pending < 0
                or not math.isfinite(updated) or not math.isfinite(oldest) or oldest < 0
                or updated > clock() + 5
                or (covered is not None and not (isinstance(covered, str) and os.path.isabs(covered)))):
            raise ValueError("invalid export status")
    except (OSError, InputError, ValueError, KeyError, TypeError, OverflowError, AttributeError):
        return "blocked", "export status cannot be read"
    if audit_file is not None and covered is not None and os.path.normpath(covered) != os.path.normpath(audit_file):
        return "blocked", "the export status covers another audit file"
    if require_audit_file and covered is None:
        return "blocked", UNNAMED_REFUSED
    if clock() - updated > limits["export_status_max_age_seconds"]:
        return "blocked", "export status is stale"
    if pending > limits["export_max_pending"]:
        return "blocked", "export queue holds %d events, over the limit" % pending
    if pending and oldest > limits["export_max_age_seconds"]:
        return "blocked", "the oldest unsent audit event is older than the limit"
    unnamed = None if covered is not None else "the export status does not name the audit file"
    if pending:
        return "pending", unnamed
    return "acknowledged", unnamed
