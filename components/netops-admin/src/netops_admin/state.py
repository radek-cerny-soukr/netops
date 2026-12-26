from __future__ import annotations

import fcntl
import hashlib
from contextlib import contextmanager
import json
from logging import getLogger
import math
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from pathlib import Path

from netops_admin import plugin_host
from netops_admin.config import DEVICE_NAME
from netops_admin.errors import DeviceBusy, OPERATION_RUNNING, Rejected, STATE_UNREADABLE, StateUnreadable, VALUE_INVALID
from netops_admin.jsontext import parse
from netops_core.inputs import InputError, read_regular

DIRECTORY_MODE = 0o700
FILE_MODE = 0o600
REJECTIONS_FILE = "rejections.json"
REJECTIONS_LOCK = ".rejections.lock"
ADMISSION_LOCK = ".admission.lock"
ADMISSION_WAIT_SECONDS = 10
ADMISSION_POLL_SECONDS = 0.05
CHANGE_NAME = re.compile(r"^[0-9a-f]{32}$")
REQUEST_NAME = re.compile(r"^[A-Za-z0-9._:-]{8,64}$")
REJECTION_WINDOW = 3600
MAX_REJECTION_ENTRIES = 10000
REQUEST_FIELDS = ("request_id", "change_id", "request_sha256", "device")
OPERATION_FIELDS = ("change_id", "request_id", "device", "status")
OPERATION_STATUSES = ("running", "finished")
OPERATION_TEXTS = ("result", "reason", "notification", "audit_delivery", "hostname", "kind", "accounts",
                   "created_at", "request_sha256", "device_model")
OPERATION_NUMBERS = ("created_at_epoch", "finished_at_epoch", "budget_at_epoch", "requested_at", "device_requested_at")
OPERATION_LISTS = ("differences", "postcheck_differences", "final_check_differences", "reason_details")
SAFE_TEXT = re.compile(r"^[\x20-\x7e]{0,200}$")
MAX_STATE_BYTES = 16 * 1024 * 1024

_ft = plugin_host.exports("state")
PREVIEW_KINDS = ("undo", "unblock", "save", "fortiadc-enc", "poe-cycle", "fortios-maintenance", "fabric-engine-pair",
                 "fortios-restore")
PREVIEW_FIELDS = ("device", "kind", "subject", "sha256", "generation")
APPLY_SUBMISSION_TOOLS = ("admin_apply", "admin_schema_apply", "admin_fabric_engine_pair_apply")
SUBMISSION_FINGERPRINT_PREFIX = "hmac-sha256:"
LOCK_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
SECRET_TAG_KEY = "secret-tag.key"
SECRET_TAG_KEY_BYTES = 32
# the permanent note that this state directory founded its key; with it, a missing key is a
# lost key (state_unreadable), never a first upgrade. It holds a check value of the key, never the key.
SECRET_TAG_FOUNDED = "secret-tag.founded"
SECRET_TAG_FORMAT = "netops-admin-secret-tag-key/1"
SECRET_TAG_LOCK = ".secret-tag.lock"
SECRET_TAG_RESTORE = ("restore secret-tag.key of this state directory from its backup (32 bytes, mode 0600, owned by"
                      " the Admin account); a new key would make every plan and baseline bound to the old one unusable")


def _key_check(key: bytes) -> str:
    return hashlib.sha256(b"netops-admin secret-tag key check\0" + key).hexdigest()


def _key_unusable(problem: str):
    return StateUnreadable(["the secret tag key of the state directory %s; %s" % (problem, SECRET_TAG_RESTORE)])


def _read_founded(path: Path):
    document = read_json(path)
    if document is None:
        return None
    if (not isinstance(document, dict) or set(document) != {"format", "key_check"}
            or document["format"] != SECRET_TAG_FORMAT or not isinstance(document["key_check"], str)
            or re.fullmatch(r"[0-9a-f]{64}", document["key_check"]) is None):
        raise _key_unusable("note %s is not readable" % SECRET_TAG_FOUNDED)
    return document["key_check"]


def _found_key(path: Path) -> None:
    """The first upgrade to 1.0.14: 32 random bytes in a private temporary file, published under the lock with a
    link that never replaces an existing key (a second process sees either no key or the complete one)."""
    data = secrets.token_bytes(SECRET_TAG_KEY_BYTES)
    temporary = path.with_name(".%s.%s.tmp" % (path.name, secrets.token_hex(8)))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, FILE_MODE)
    try:
        try:
            if os.write(descriptor, data) != len(data):
                raise OSError("short write of the secret tag key")
            os.fchmod(descriptor, FILE_MODE)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    _fsync_directory(path.parent)


def _load_key(path: Path) -> bytes:
    # O_NONBLOCK: a FIFO in place of the key does not block the open; fstat refuses it before any read
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        status = os.fstat(descriptor)
        if (not stat.S_ISREG(status.st_mode) or stat.S_IMODE(status.st_mode) != FILE_MODE
                or status.st_size != SECRET_TAG_KEY_BYTES or status.st_uid != os.getuid()):
            raise _key_unusable("is not a regular 32-byte file of mode 0600 owned by the Admin account")
        data = os.read(descriptor, SECRET_TAG_KEY_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(data) != SECRET_TAG_KEY_BYTES:
        raise _key_unusable("cannot be read completely")
    return data


def secret_tag_key(root: Path, *, already_used=None) -> bytes:
    """The key of the FortiOS secret tags (fortios_redact): ``root/secret-tag.key``, exactly 32 raw random bytes (no
    text encoding, no line end), a regular file of mode 0600 owned by the Admin account. Never shown or exported.

    Under the lock ``.secret-tag.lock``: without the key and without the note ``secret-tag.founded`` this is the first
    upgrade - the key is founded and the note written. A missing key after the note, a key of another size, type,
    owner or mode, or a key whose check value differs from the note raise ``StateUnreadable`` with the hint to restore
    the original key from the backup; a new key is never founded silently."""
    root = Path(root)
    path = root / SECRET_TAG_KEY
    descriptor = _lock_descriptor(root / SECRET_TAG_LOCK)
    try:
        try:
            # Report lock failures as state_unreadable.
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            founded = _read_founded(root / SECRET_TAG_FOUNDED)
            try:
                path.lstat()
            except FileNotFoundError:
                if founded is not None or (already_used is not None and already_used()):
                    raise _key_unusable("is missing after it was founded") from None
                _found_key(path)
            key = _load_key(path)
            if founded is None:
                write_atomic(root / SECRET_TAG_FOUNDED, {"format": SECRET_TAG_FORMAT, "key_check": _key_check(key)})
            elif not secrets.compare_digest(founded, _key_check(key)):
                raise _key_unusable("is not the key this state directory founded")
            return key
        except (OSError, ValueError) as exc:
            raise _key_unusable("cannot be used (%s)" % (getattr(exc, "strerror", None) or type(exc).__name__)) from None
    finally:
        os.close(descriptor)


def _text(value) -> bool:
    return isinstance(value, str) and SAFE_TEXT.fullmatch(value) is not None


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _optional(document, names, valid) -> bool:
    return all(document.get(name) is None or valid(document[name]) for name in names)


def _valid_account_fingerprints(document) -> bool:
    if "fp_version" not in document:
        return "trust" not in document
    return (type(document["fp_version"]) is int and document["fp_version"] == 2
            and all(isinstance(document.get(field), str) and re.fullmatch(r"[0-9a-f]{64}", document[field])
                    for field in ("accounts", "trust")))


def _cisco_inventory_valid(document):
    return (isinstance(document, dict) and set(document) == {"names", "configured", "enrolled_accounts"}
            and isinstance(document["enrolled_accounts"], str)
            and re.fullmatch(r"[a-f0-9]{64}", document["enrolled_accounts"]) is not None
            and all(isinstance(document[field], list) and all(_text(name) for name in document[field])
                    and document[field] == sorted(set(document[field])) for field in ("names", "configured")))


def _baseline_valid(document):
    return (isinstance(document.get("accounts"), str) and _valid_account_fingerprints(document)
            and ("cisco_inventory" not in document or _cisco_inventory_valid(document["cisco_inventory"]))
            and ("pending_trust_change" not in document
                 or isinstance(document["pending_trust_change"], str)
                 and CHANGE_NAME.fullmatch(document["pending_trust_change"]) is not None))


def _cisco_transition_valid(document, *, before):
    fingerprint = "configured" if before else "target"
    if not isinstance(document, dict) or set(document) != {"accounts", "names", fingerprint}:
        return False
    names = document["names"]
    configured = document["configured"] if before else []
    digests = (document["accounts"],) if before else (document["accounts"], document["target"])
    return (all(isinstance(group, list) and all(_text(name) for name in group)
                and group == sorted(set(group)) for group in (names, configured))
            and all(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) for value in digests))


def _operation_valid(document, name: str) -> bool:
    steps = document.get("steps", [])
    safeguard = document.get("safeguard", {})
    sessions = document.get("foreign_sessions")
    return (
        all(_text(document.get(field)) for field in OPERATION_FIELDS)
        and document["change_id"] == name and document["status"] in OPERATION_STATUSES
        and _optional(document, OPERATION_TEXTS, _text)
        and _valid_account_fingerprints(document)
        and ("cisco_before" not in document or _cisco_transition_valid(document["cisco_before"], before=True))
        and ("cisco_after" not in document or _cisco_transition_valid(document["cisco_after"], before=False))
        and _optional(document, OPERATION_NUMBERS, _number)
        and ("budget_changes" not in document or type(document["budget_changes"]) is int and 1 <= document["budget_changes"] <= 32)
        and _optional(document, OPERATION_LISTS, lambda value: isinstance(value, list))
        and _optional(document, ("reason_codes",), lambda value: isinstance(value, list) and all(_text(code) for code in value))
        and _optional(document, ("plan", "audit_policy"), lambda value: isinstance(value, dict))
        and isinstance(steps, list) and all(isinstance(step, dict) and _text(step.get("step")) for step in steps)
        and isinstance(safeguard, dict) and ("safeguard" not in document or _text(safeguard.get("fire_at")))
        and _optional(safeguard, ("name",), _text)
        and (sessions is None or isinstance(sessions, int) and not isinstance(sessions, bool) and sessions >= 0)
    )


def _block_valid(document) -> bool:
    change = document.get("change_id")
    return (_text(document.get("device")) and _text(document.get("reason"))
            and (change is None or isinstance(change, str) and CHANGE_NAME.fullmatch(change) is not None))


def _directory(path: Path) -> Path:
    path.mkdir(mode=DIRECTORY_MODE, parents=True, exist_ok=True)
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise OSError("the state directory is not a physical directory")
    with _atomic_lock(path):
        _cleanup_temporaries(path)
    return path


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_atomic(path: Path, document) -> None:
    data = (json.dumps(document, sort_keys=True, ensure_ascii=True, indent=1) + "\n").encode("ascii")
    _write_atomic_bytes(path, data)


def _write_atomic_bytes(path: Path, data: bytes) -> None:
    temporary = path.with_name(".%s.%s.tmp" % (path.name, secrets.token_hex(8)))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        try:
            written = os.write(descriptor, data)
            if written != len(data):
                raise OSError("short write")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    _fsync_directory(path.parent)


@contextmanager
def _atomic_lock(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def _cleanup_temporaries(directory):
    changed = False
    for path in directory.iterdir():
        if re.fullmatch(r"\..+\.[0-9a-f]{16}\.tmp", path.name):
            information = path.lstat()
            if stat.S_ISREG(information.st_mode) and information.st_uid == os.getuid():
                path.unlink()
                changed = True
    if changed:
        _fsync_directory(directory)


def write_atomic(path: Path, document) -> None:
    with _atomic_lock(path.parent):
        _write_atomic(path, document)


def read_json(path: Path):
    try:
        raw = read_regular(path, MAX_STATE_BYTES, follow=False)
    except FileNotFoundError:
        return None
    except InputError as error:
        raise ValueError(str(error)) from None
    return parse(raw)


def _revision(path: Path):
    try:
        information = path.lstat()
    except FileNotFoundError:
        return None
    return information.st_ino, information.st_mtime_ns, information.st_size


def _lock_descriptor(path: Path) -> int:
    try:
        descriptor = os.open(path, LOCK_FLAGS, FILE_MODE)
    except OSError as exc:
        raise Rejected(["the lock file %s cannot be used: %s" % (path.name, exc.strerror)],
                       reason_codes=["state_unreadable"]) from None
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise Rejected(["the lock file %s is not a regular file" % path.name], reason_codes=["state_unreadable"])
    return descriptor


class Store:
    def __init__(self, root):
        self.root = Path(root)
        self.submissions = self.root / "submissions"
        self._held = set()
        try:
            _directory(self.root)
            self.operations = _directory(self.root / "operations")
            self.requests = _directory(self.root / "requests")
            self.locks = _directory(self.root / "locks")
            self.blocks = _directory(self.root / "blocked")
            self.baselines = _directory(self.root / "baselines")
            self.enrollments = _directory(self.root / "enrollments")
        except (OSError, ValueError) as exc:
            raise StateUnreadable(["the state directory cannot be used: %s"
                                   % (getattr(exc, "strerror", None) or type(exc).__name__)]) from None

    def secret_tag_key(self) -> bytes:
        """Local HMAC key for FortiOS secret tags and FortiADC preview scope comparisons."""
        return secret_tag_key(self.root, already_used=self._fingerprints_use_secret_tag_key)

    def budget_now(self):
        try:
            return self._budget_now()
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise StateUnreadable(["the host budget clock cannot be read: %s" % type(error).__name__]) from None

    def _budget_now(self):
        if sys.platform == "darwin":
            boot = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"],
                                  capture_output=True, text=True, timeout=2, check=True).stdout.strip()
        else:
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if not re.fullmatch(r"[0-9A-Fa-f-]{36}", boot):
            raise StateUnreadable(["the host boot identity cannot be read for change budgets"])
        descriptor = _lock_descriptor(self.root / ".budget-clock.lock")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            path = self.root / "budget-clock.json"
            anchor = read_json(path)
            now = time.monotonic()
            if anchor is not None and (not isinstance(anchor, dict) or set(anchor) != {"boot", "epoch", "monotonic"}
                                       or not isinstance(anchor["boot"], str) or not re.fullmatch(r"[0-9A-Fa-f-]{36}", anchor["boot"]) or not _number(anchor["epoch"])
                                       or not _number(anchor["monotonic"])):
                raise self.unreadable(path)
            if anchor is None or anchor["boot"] != boot:
                anchor = {"boot": boot, "epoch": time.time(), "monotonic": now}
                write_atomic(path, anchor)
            if now < anchor["monotonic"]:
                raise StateUnreadable(["the host monotonic clock moved backwards for change budgets"])
            return anchor["epoch"] + now - anchor["monotonic"]
        finally:
            os.close(descriptor)

    def check_writable(self) -> None:
        probe = self.root / (".write-probe-%s" % secrets.token_hex(8))
        try:
            write_atomic(probe, {"probe": True})
            probe.unlink()
        except OSError as exc:
            raise Rejected(["the journal cannot be written durably: %s" % exc.strerror],
                           reason_codes=["state_unreadable"]) from None

    def lock(self, device: str):
        if not isinstance(device, str) or DEVICE_NAME.fullmatch(device) is None:
            raise Rejected(["the device name of the journal cannot name a lock"], reason_codes=[VALUE_INVALID])
        return DeviceLock(self.locks / ("%s.lock" % device), self._held, device)

    def admission(self):
        return AdmissionLock(self.root / ADMISSION_LOCK)

    def unreadable(self, path: Path) -> StateUnreadable:
        return StateUnreadable(["the state file %s cannot be read; a person must check it"
                                % path.relative_to(self.root)])

    def _document(self, path: Path, fields=(), valid=None):
        try:
            document = read_json(path)
            readable = document is None or isinstance(document, dict) and all(
                isinstance(document.get(name), str) for name in fields) and (valid is None or valid(document))
        except (OSError, ValueError):
            readable = False
        if not readable:
            raise self.unreadable(path)
        return document

    def request(self, request_id: str):
        if not isinstance(request_id, str) or not REQUEST_NAME.fullmatch(request_id):
            return None
        path = self.requests / ("%s.json" % request_id)
        document = self._document(path, REQUEST_FIELDS)
        if document is not None and (not CHANGE_NAME.fullmatch(document["change_id"])
                                     or document["request_id"] != request_id or not _text(document["device"])):
            raise self.unreadable(path)
        return document

    def remember_request(self, request_id: str, change_id: str, fingerprint: str, device: str) -> None:
        write_atomic(self.requests / ("%s.json" % request_id),
                     {"request_id": request_id, "change_id": change_id, "request_sha256": fingerprint, "device": device})

    def operation_for_request(self, request_id: str, *, scan=True, strict=True):
        if not isinstance(request_id, str) or not REQUEST_NAME.fullmatch(request_id):
            return None
        known = self.request(request_id)
        if known is not None:
            path = self.operations / ("%s.json" % known["change_id"])
            record = self._operation(path)
            if record is None or record["request_id"] != request_id:
                raise self.unreadable(path)
            return record
        if scan:
            # The journal entry is durable before the request index is published.
            records = []
            for path in sorted(self.operations.glob("*.json")):
                try:
                    record = self._operation(path)
                except StateUnreadable:
                    if strict:
                        raise
                    getLogger(__name__).warning("Skipped an unreadable operation journal during request lookup")
                    continue
                if record is not None and record["request_id"] == request_id:
                    records.append(record)
            if len(records) > 1:
                raise self.unreadable(self.requests / ("%s.json" % request_id))
            return records[0] if records else None
        return None

    def submission(self, request_id: str):
        if not isinstance(request_id, str) or not REQUEST_NAME.fullmatch(request_id):
            return None
        try:
            mode = self.submissions.lstat().st_mode
        except FileNotFoundError:
            return None
        except OSError:
            raise self.unreadable(self.submissions) from None
        if not stat.S_ISDIR(mode):
            raise self.unreadable(self.submissions)
        path = self.submissions / ("%s.json" % request_id)
        receipt = self._document(path, ("tool", "fingerprint"), lambda item: (
            item.get("request_id") == request_id and ("response" not in item or isinstance(item["response"], dict))))
        if receipt is not None:
            fingerprint = receipt["fingerprint"]
            if not fingerprint.startswith(SUBMISSION_FINGERPRINT_PREFIX):
                raise StateUnreadable(["the submission receipt for %s lacks an hmac-sha256 fingerprint; "
                                       "a person must check it" % request_id])
            if not re.fullmatch(r"[a-f0-9]{64}", fingerprint[len(SUBMISSION_FINGERPRINT_PREFIX):]):
                raise self.unreadable(path)
        return receipt

    def save_submission(self, record: dict) -> None:
        path = self.submissions / ("%s.json" % record["request_id"])
        try:
            _directory(self.submissions)
            write_atomic(path, record)
        except OSError:
            raise self.unreadable(path) from None

    def try_submission_lock(self, request_id: str, *, create=True) -> int | None:
        if not isinstance(request_id, str) or not REQUEST_NAME.fullmatch(request_id):
            raise Rejected(["invalid request_id"], reason_codes=["submission_input_invalid"])
        path = self.submissions / (".%s.lock" % request_id)
        try:
            if create:
                _directory(self.submissions)
            # Serialize opening and unlinking the lock file so no caller can lock an unlinked inode.
            with _atomic_lock(self.submissions):
                descriptor = _lock_descriptor(path)
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BaseException:
                    os.close(descriptor)
                    raise
        except BlockingIOError:
            return None
        except OSError as exc:
            if not create and isinstance(exc, FileNotFoundError):
                raise
            raise self.unreadable(path) from None
        return descriptor

    def release_submission_lock(self, request_id: str, descriptor: int) -> None:
        try:
            with _atomic_lock(self.submissions):
                try:
                    (self.submissions / ("%s.json" % request_id)).lstat()
                except FileNotFoundError:
                    (self.submissions / (".%s.lock" % request_id)).unlink(missing_ok=True)
        except OSError:
            getLogger(__name__).warning("Could not remove an unused submission lock")
        finally:
            os.close(descriptor)

    def submission_status(self, request_id: str):
        receipt = self.submission(request_id)
        if receipt is None:
            return None
        live = False
        if "response" not in receipt:
            try:
                descriptor = self.try_submission_lock(request_id, create=False)
            except FileNotFoundError:
                return None
            if descriptor is None:
                live = True
            else:
                try:
                    receipt = self.submission(request_id)
                finally:
                    self.release_submission_lock(request_id, descriptor)
        if receipt is None:
            return None
        return receipt, live

    def submission_result(self, request_id: str, format_record):
        state = self.submission_status(request_id)
        if state is None:
            return None
        receipt, live = state
        result = {"request_id": request_id, "tool": receipt["tool"]}
        response = receipt.get("response")
        reboot_pending = response is not None and response.get("result") == "restarting"
        if response is not None and not reboot_pending:
            return dict(result, status="finished", result=response.get("result"), response=response)
        record = (self.operation_for_request(request_id, scan=not live, strict=False)
                  if receipt["tool"] in APPLY_SUBMISSION_TOOLS else None)
        if record is not None:
            if not live and (reboot_pending or record.get("result") == "restarting"):
                current = format_record(record)
                return dict(result, status=current["status"], result=current["result"], response=current,
                            change_id=record["change_id"])
            if not live and record["status"] == "finished":
                return dict(result, status="finished", result=record["result"], response=format_record(record))
            result.update(change_id=record["change_id"], steps=[step["step"] for step in record.get("steps", [])])
        if live:
            return dict(result, status="running", result="accepted")
        return dict(result, status="interrupted", result="unknown", reason_codes=["operation_interrupted"],
                    reasons=["The server stopped before saving the response. Inspect the operation journal."])

    def _operation(self, path: Path):
        return self._document(path, OPERATION_FIELDS, lambda document: _operation_valid(document, path.stem))

    def operation(self, change_id: str):
        if not isinstance(change_id, str) or not CHANGE_NAME.fullmatch(change_id):
            return None
        return self._operation(self.operations / ("%s.json" % change_id))

    def save(self, record: dict) -> None:
        write_atomic(self.operations / ("%s.json" % record["change_id"]), record)

    def update(self, change_id: str, change):
        record = self.operation(change_id)
        if record is None:
            return None
        if record["device"] in self._held:
            return self._updated(change_id, change)
        with self.lock(record["device"]):
            return self._updated(change_id, change)

    def _updated(self, change_id: str, change):
        path = self.operations / ("%s.json" % change_id)
        with _atomic_lock(self.operations):
            record, revision = self._operation(path), _revision(path)
        if record is None:
            raise self.unreadable(path)
        if not change(record):
            return record
        with _atomic_lock(self.operations):
            if _revision(path) != revision:
                raise Rejected(["the journal record %s changed during the update; nothing was saved" % change_id],
                               reason_codes=[OPERATION_RUNNING])
            _write_atomic(path, record)
        return record

    def running(self, device: str) -> list:
        found = []
        for path in sorted(self.operations.glob("*.json")):
            record = self._operation(path)
            if record and record.get("device") == device and record.get("status") == "running":
                found.append(record)
        return found

    def records(self) -> list:
        return [record for record in (self._operation(path)
                                      for path in sorted(self.operations.glob("*.json"))) if record]

    def _rejections(self) -> list:
        try:
            moments = read_json(self.root / REJECTIONS_FILE)
            readable = moments is None or isinstance(moments, list) and all(
                isinstance(moment, (int, float)) and not isinstance(moment, bool) for moment in moments)
        except (OSError, ValueError):
            readable = False
        if not readable:
            raise Rejected(["the count of refused requests (%s) cannot be read; a person must check it"
                            % REJECTIONS_FILE], reason_codes=["state_unreadable"])
        return moments or []

    def rejections_since(self, since: float) -> int:
        return sum(1 for moment in self._rejections() if moment >= since)

    def note_rejection(self, now: float) -> None:
        descriptor = _lock_descriptor(self.root / REJECTIONS_LOCK)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            kept = [moment for moment in self._rejections() if moment >= now - REJECTION_WINDOW]
            write_atomic(self.root / REJECTIONS_FILE, (kept + [now])[-MAX_REJECTION_ENTRIES:])
        finally:
            os.close(descriptor)

    def baseline(self, device: str):
        document = self.baseline_document(device)
        return None if document is None else document.get("accounts")

    def baseline_document(self, device: str):
        return self._document(self.baselines / ("%s.json" % device), valid=_baseline_valid)

    def _fingerprints_use_secret_tag_key(self) -> bool:
        if any((self.baseline_document(item.stem) or {}).get("fp_version") == 2
               for item in self.baselines.glob("*.json")):
            return True
        from netops_admin.enrollment import ONESHOT_PROTOCOL

        with _atomic_lock(self.enrollments):
            scoped = set()
            for path in sorted(self.enrollments.glob("*.json")):
                stem = path.stem
                namespaced = stem.startswith(".oneshot.")
                name = stem.removeprefix(".oneshot.")
                legacy = stem.removesuffix(".oneshot")
                if not (DEVICE_NAME.fullmatch(name) or DEVICE_NAME.fullmatch(legacy)):
                    continue
                certificate = self._document(path)
                if certificate is None:
                    continue
                if namespaced:
                    scoped.add(name)
                elif certificate.get("protocol") == ONESHOT_PROTOCOL:
                    if legacy == stem or legacy in scoped or DEVICE_NAME.fullmatch(legacy) is None:
                        continue
                elif DEVICE_NAME.fullmatch(name) is None:
                    continue
                if certificate.get("fp_version") == 2:
                    return True
        return False

    def _removed(self, path: Path) -> bool:
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        except OSError:
            raise self.unreadable(path) from None
        _fsync_directory(path.parent)
        return True

    def save_baseline(self, device: str, fingerprint: str, trust=None, *, pending=None, cisco_inventory=None) -> None:
        document = {"device": device, "accounts": fingerprint}
        if trust is not None:
            document.update(trust=trust, fp_version=2)
            if pending is not None:
                document["pending_trust_change"] = pending
        if cisco_inventory is not None:
            document["cisco_inventory"] = cisco_inventory
        write_atomic(self.baselines / ("%s.json" % device), document)

    def replace_baseline(self, device: str, document: dict) -> None:
        """Write a complete baseline document read by baseline_document; the caller holds the device lock."""
        if not isinstance(document, dict) or document.get("device") != device or not _baseline_valid(document):
            raise ValueError("invalid account baseline")
        write_atomic(self.baselines / ("%s.json" % device), document)

    def clear_baseline(self, device: str) -> None:
        self._removed(self.baselines / ("%s.json" % device))

    def _lab_measurement_state(self, path):
        try:
            document = parse(read_regular(path, MAX_STATE_BYTES, follow=False))
        except FileNotFoundError:
            return None, None
        except (OSError, ValueError, InputError):
            raise self.unreadable(path) from None
        if not isinstance(document, dict) or not {"active"} <= document.keys() <= {"active", "pending"}:
            raise self.unreadable(path)
        active = document["active"]
        if (not isinstance(active, list)
                or not all(isinstance(name, str) and DEVICE_NAME.fullmatch(name) for name in active)
                or len(set(active)) != len(active)):
            raise self.unreadable(path)
        pending = document.get("pending")
        if "pending" in document and (
                not isinstance(pending, dict) or set(pending) != {"device", "enabled", "id"}
                or not isinstance(pending["device"], str) or not DEVICE_NAME.fullmatch(pending["device"])
                or type(pending["enabled"]) is not bool
                or pending["enabled"] == (pending["device"] in active)
                or not isinstance(pending["id"], str) or not CHANGE_NAME.fullmatch(pending["id"])):
            raise self.unreadable(path)
        return set(active), pending

    def audit_lab_measurement(self, audit, configured, *, restore=False):
        """Serialize comparison, durable audit, and checkpoint for CLI transitions."""
        path = self.root / "lab-measurement.json"

        def finish(transition):
            name, enabled = transition["device"], transition["enabled"]
            audit.event("administrative", device=name, once=True, transition_id=transition["id"],
                        action="lab-measurement: enabled" if enabled else "lab-measurement: disabled")
            if enabled:
                active.add(name)
            else:
                active.remove(name)
            _write_atomic(path, {"active": sorted(active)})

        try:
            # The operator instance lock, when present, is already held. Audit
            # locks are acquired inside this lock and never call into Store.
            with _atomic_lock(self.root):
                try:
                    active, pending = self._lab_measurement_state(path)
                except StateUnreadable:
                    if not restore:
                        raise
                    active, pending = None, None
                if active is None:
                    active = audit.lab_measurement_history() if restore else set()
                    if restore or not configured:
                        audit.check_writable()
                        _write_atomic(path, {"active": sorted(active)})
                if pending is None and active == configured.keys():
                    return
                audit.check_writable()
                if pending is not None:
                    finish(pending)
                for name in sorted(active.symmetric_difference(configured)):
                    transition = {"device": name, "enabled": name in configured, "id": secrets.token_hex(16)}
                    _write_atomic(path, {"active": sorted(active), "pending": transition})
                    finish(transition)
        except OSError:
            raise Rejected(["the lab measurement transition could not be recorded durably"],
                           reason_codes=[STATE_UNREADABLE]) from None

    def _enrollment_path(self, device, oneshot):
        # Configured aliases start with a letter or digit.
        return self.enrollments / ((".oneshot." if oneshot else "") + device + ".json")

    def _legacy_enrollment(self, path, oneshot):
        from netops_admin.enrollment import ONESHOT_PROTOCOL

        certificate = self._document(path)
        if certificate is not None and (certificate.get("protocol") == ONESHOT_PROTOCOL) == oneshot:
            return certificate
        return None

    def enrollment(self, device: str, *, oneshot=False):
        path = self._enrollment_path(device, oneshot)
        with _atomic_lock(self.enrollments):
            if oneshot:
                certificate = self._document(path)
                if certificate is not None:
                    return certificate
                return self._legacy_enrollment(self._enrollment_path(device + ".oneshot", False), True)
            return self._legacy_enrollment(path, False)

    def save_enrollment(self, device: str, certificate, *, oneshot=False):
        path = self._enrollment_path(device, oneshot)
        with _atomic_lock(self.enrollments):
            if not oneshot and device.endswith(".oneshot"):
                # Preserve the old scoped record before reusing its filename for the regular alias.
                scoped = self._enrollment_path(device.removesuffix(".oneshot"), True)
                if self._document(scoped) is None:
                    legacy = self._legacy_enrollment(path, True)
                    if legacy is not None:
                        _write_atomic(scoped, legacy)
            _write_atomic(path, certificate)

    def clear_enrollment(self, device: str):
        with _atomic_lock(self.enrollments):
            legacy = self._enrollment_path(device + ".oneshot", False)
            if self._legacy_enrollment(legacy, True) is not None:
                self._removed(legacy)
            # Delete the fallback first so an interrupted clear cannot make it visible again.
            self._removed(self._enrollment_path(device, True))
            regular = self._enrollment_path(device, False)
            if self._legacy_enrollment(regular, False) is not None:
                self._removed(regular)

    def blocked(self, device: str):
        return self._document(self.blocks / ("%s.json" % device), valid=_block_valid)

    # The Switch Engine saved files that Admin itself saved on a device (exos-save): the SHA-256 of the file read back
    # over SFTP, the System MAC and System Type of show switch and the exact running build at the save.  exos-restore
    # passes without the admin gate only for such a file of the same switch and build (the saved file names only the
    # base release).  The newest RESTORE_POINTS entries are kept.
    RESTORE_POINTS = 64
    RESTORE_POINT_FIELDS = ("sha256", "file", "system_mac", "system_type", "build")

    def _restore_points_path(self, device: str) -> Path:
        if not isinstance(device, str) or DEVICE_NAME.fullmatch(device) is None:
            raise Rejected(["the device name cannot name a restore point record"], reason_codes=[VALUE_INVALID])
        return _directory(self.root / "restore-points") / ("%s.exos.json" % device)

    def exos_restore_points(self, device: str) -> list:
        path = self._restore_points_path(device)
        document = self._document(path, ("device",), lambda found: found["device"] == device and isinstance(
            found.get("points"), list) and all(isinstance(point, dict) and all(
                isinstance(point.get(name), str) for name in self.RESTORE_POINT_FIELDS) for point in found["points"]))
        return [] if document is None else document["points"]

    def record_exos_restore_point(self, device: str, point: dict) -> None:
        """Remember one saved file of the device; the caller holds the device lock."""
        if set(point) != set(self.RESTORE_POINT_FIELDS) or not all(isinstance(value, str) for value in point.values()):
            raise ValueError("invalid restore point")
        points = [item for item in self.exos_restore_points(device) if item["sha256"] != point["sha256"]]
        points = (points + [dict(point)])[-self.RESTORE_POINTS:]
        write_atomic(self._restore_points_path(device), {"device": device, "points": points})

    def block(self, device: str, change_id: str, reason: str) -> None:
        write_atomic(self.blocks / ("%s.json" % device), {"device": device, "change_id": change_id, "reason": reason})

    # Keep one preview record per device and kind. Taking it removes it unless the caller keeps it under the same lock.
    def _preview_path(self, device: str, kind: str) -> Path:
        if not isinstance(device, str) or DEVICE_NAME.fullmatch(device) is None or kind not in PREVIEW_KINDS:
            raise Rejected(["the device name or the preview kind cannot name a preview record"],
                           reason_codes=[VALUE_INVALID])
        return _directory(self.root / "previews") / ("%s.%s.json" % (device, kind))

    def issue_preview(self, device: str, kind: str, ticket: dict) -> None:
        write_atomic(self._preview_path(device, kind), dict(ticket, device=device, kind=kind))

    def withdraw_preview(self, device: str, kind: str) -> None:
        path = self._preview_path(device, kind)
        with _atomic_lock(path.parent):
            self._removed(path)

    def take_preview(self, device: str, kind: str, *, keep=None):
        path = self._preview_path(device, kind)
        with _atomic_lock(path.parent):
            fields = _ft.preview_fields(kind, PREVIEW_FIELDS) if kind in _ft.PREVIEW_KINDS else PREVIEW_FIELDS
            document = self._document(path, fields, lambda found: _number(found.get("issued_at")))
            if document is not None and (keep is None or not keep(document)):
                self._removed(path)
        return document

    def unblock(self, device: str, expected) -> bool:
        path = self.blocks / ("%s.json" % device)
        with _atomic_lock(self.blocks):
            current = self._document(path, valid=_block_valid)
            if current is None:
                return False
            if current != expected:
                raise Rejected(["the block of device %s changed while it was being lifted (now: %s, operation %s);"
                                " nothing was removed, a person must check the new block"
                                % (device, current.get("reason"), current.get("change_id") or "none")],
                               reason_codes=["device_blocked"])
            return self._removed(path)


class DeviceLock:
    def __init__(self, path: Path, held=None, name=None):
        self.path = path
        self.descriptor = None
        self.held, self.name = held, name

    def __enter__(self):
        self.descriptor = _lock_descriptor(self.path)
        try:
            fcntl.flock(self.descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.descriptor)
            self.descriptor = None
            raise DeviceBusy(["another operation holds the device lock"]) from None
        if self.held is not None:
            self.held.add(self.name)
        return self

    def __exit__(self, *exc_info):
        if self.held is not None:
            self.held.discard(self.name)
        if self.descriptor is not None:
            fcntl.flock(self.descriptor, fcntl.LOCK_UN)
            os.close(self.descriptor)
            self.descriptor = None
        return False


class AdmissionLock(DeviceLock):
    def __enter__(self):
        self.descriptor = _lock_descriptor(self.path)
        deadline = time.monotonic() + ADMISSION_WAIT_SECONDS
        while True:
            try:
                fcntl.flock(self.descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(self.descriptor)
                    self.descriptor = None
                    raise Rejected(["another operation holds the admission lock of the journal"],
                                   reason_codes=[OPERATION_RUNNING]) from None
            time.sleep(ADMISSION_POLL_SECONDS)
