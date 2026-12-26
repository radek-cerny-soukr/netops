"""Security modes of a NetOps instance: the single source of truth in Core.

``admin_gate`` selects ``enforce`` (the default) or ``warn`` for changes on unverified firmware.
``disclosure`` selects ``strict`` (the default) or ``standard`` for MCP responses. The operator file
``security-modes.json`` keeps one key per axis at the top level and in ``devices.<name>``.

The file lies in the private gateway directory with the owner and mode of the other private files
(0600). A missing file means the default of every axis. An unreadable or invalid file also means the
default (the strictest value) and is reported as ``config_error``; reads keep working.

Every change is recorded in the append-only ``security-modes.audit.jsonl`` beside the gateway audit
directory: ``source: cli`` for ``netops mode``, ``source: file`` when a reader finds content whose
SHA-256 has no record yet (a manual edit). A reader applies a new file only after its record is
written, so a relaxation never takes effect without a record. Each record carries the validated
document after the change, so the next record can state the difference without other state.
"""
from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import platforms

SCHEMA = "netops-security-modes-1"
CONFIG_NAME = "security-modes.json"
AUDIT_NAME = "security-modes.audit.jsonl"
EVENT = "security_mode_changed"
# Values of each axis, strictest first; the first value is the default.
AXES = {"admin_gate": ("enforce", "warn"), "disclosure": ("strict", "standard")}
# Client request headers that can only make an axis stricter (lower case, as ASGI delivers them).
HEADER_NAMES = {"admin_gate": "X-NetOps-Admin-Gate", "disclosure": "X-NetOps-Disclosure"}
HEADERS = {axis: name.lower() for axis, name in HEADER_NAMES.items()}
SOURCES = ("default", "config", "device", "header")
ACCEPT_KEY = "admin_gate_accept"
DOCUMENT_KEYS = frozenset({"schema", "devices", ACCEPT_KEY, *AXES})
ACCEPT_KEYS = frozenset({"platform", "firmware", "devices", "all_devices", "reason", "accepted"})
MAX_CONFIG_BYTES = 262144
AUDIT_TAIL_BYTES = 4 * MAX_CONFIG_BYTES
MAX_REASON = 512
MAX_NAME = 253
MAX_FIRMWARE = 128
PLATFORM = re.compile(r"[a-z][a-z0-9_]{0,63}")
ACCEPTED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?")
KEY_TEXT = re.compile(r"[A-Za-z0-9_.-]{1,64}")


class ConfigError(ValueError):
    """The security modes file or its audit cannot be used; the message holds no file values."""


class RequestError(ConfigError):
    """A refused client request to change a mode, with the name of its header or parameter."""

    def __init__(self, axis, field):
        self.field = field
        super().__init__(field + " accepts only " + AXES[axis][0] + "; relaxing it is operator-only: "
                         "docker compose exec netops netops mode set --" + axis.replace("_", "-") + " ... "
                         '--reason "..."')


@dataclass(frozen=True)
class Config:
    """One reading of the file: validated document (None when missing or invalid), SHA-256 of the raw
    bytes (None when missing or unreadable), the problem that makes it unusable, and whether it exists."""
    document: dict | None
    sha256: str | None
    error: str | None
    present: bool


MISSING = Config(None, None, None, False)


def now_text():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError("repeated key")
        result[key] = value
    return result


def _constant(value):
    raise ConfigError("non-finite number")


def _key_label(key):
    return key if isinstance(key, str) and KEY_TEXT.fullmatch(key) else "<key>"


def _text(where, value, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or value != value.strip():
        raise ConfigError(where + " must be non-empty text of at most %d characters without leading or "
                          "trailing spaces" % limit)
    if not value.isprintable():
        raise ConfigError(where + " must not contain control characters")
    return value


def check_name(value, where="device name"):
    _text(where, value, MAX_NAME)
    if any(char.isspace() for char in value):
        raise ConfigError(where + " must not contain spaces")
    return value


def check_reason(value, where="reason"):
    return _text(where, value, MAX_REASON)


def check_platform(value, where="platform"):
    if not isinstance(value, str) or not PLATFORM.fullmatch(value):
        raise ConfigError(where + " must be a platform identifier such as fortios (lower case letters, digits, _)")
    return value


def _check_new_acceptances(before, after):
    """A new acceptance names a platform as the Admin gate compares it (platforms.ADMIN_PROFILES); under another name it
    would accept nothing. The stored acceptances stay as they are and can be revoked."""
    stored = before.get(ACCEPT_KEY, ())
    if any(entry["platform"] not in platforms.ADMIN_PROFILES for entry in after.get(ACCEPT_KEY, ())
           if entry not in stored):
        raise ConfigError("--platform must be one of " + ", ".join(sorted(platforms.ADMIN_PROFILES)))


def check_firmware(value, where="firmware"):
    return _text(where, value, MAX_FIRMWARE)


def _axis_value(where, axis, value):
    if not isinstance(value, str) or value not in AXES[axis]:
        raise ConfigError(where + " must be one of " + ", ".join(AXES[axis]))
    return value


def _accept_entry(index, entry):
    where = ACCEPT_KEY + "[%d]" % index
    if not isinstance(entry, dict):
        raise ConfigError(where + " must be an object")
    unknown = sorted(_key_label(key) for key in set(entry) - ACCEPT_KEYS)
    if unknown:
        raise ConfigError(where + " has unknown keys: " + ", ".join(unknown))
    missing = [key for key in ("platform", "firmware", "reason", "accepted") if key not in entry]
    if missing:
        raise ConfigError(where + " is missing: " + ", ".join(missing))
    result = {"platform": check_platform(entry["platform"], where + ".platform"),
              "firmware": check_firmware(entry["firmware"], where + ".firmware"),
              "reason": check_reason(entry["reason"], where + ".reason")}
    if not isinstance(entry["accepted"], str) or not ACCEPTED.fullmatch(entry["accepted"]):
        raise ConfigError(where + ".accepted must be a date YYYY-MM-DD or a UTC time YYYY-MM-DDTHH:MM:SSZ")
    result["accepted"] = entry["accepted"]
    if ("devices" in entry) == ("all_devices" in entry):
        raise ConfigError(where + " needs exactly one of devices (a list of names) or all_devices (true)")
    if "all_devices" in entry:
        if entry["all_devices"] is not True:
            raise ConfigError(where + ".all_devices must be true")
        result["all_devices"] = True
    else:
        devices = entry["devices"]
        if not isinstance(devices, list) or not devices:
            raise ConfigError(where + ".devices must be a non-empty list of device names")
        names = [check_name(name, where + ".devices[]") for name in devices]
        if len(set(names)) != len(names):
            raise ConfigError(where + ".devices repeats a name")
        result["devices"] = names
    return result


def validate(document):
    """Validated copy of a security modes document; raises ConfigError."""
    if not isinstance(document, dict):
        raise ConfigError("the file must hold a JSON object")
    unknown = sorted(_key_label(key) for key in set(document) - DOCUMENT_KEYS)
    if unknown:
        raise ConfigError("unknown keys: " + ", ".join(unknown))
    if document.get("schema") != SCHEMA:
        raise ConfigError('schema must be "' + SCHEMA + '"')
    result = {"schema": SCHEMA}
    for axis in AXES:
        if axis in document:
            result[axis] = _axis_value(axis, axis, document[axis])
    if "devices" in document:
        devices = document["devices"]
        if not isinstance(devices, dict):
            raise ConfigError("devices must be an object keyed by device name")
        result["devices"] = {}
        for name, entry in devices.items():
            check_name(name, "devices key")
            where = "devices entry"
            if not isinstance(entry, dict):
                raise ConfigError(where + " must be an object")
            extra = sorted(_key_label(key) for key in set(entry) - set(AXES) - {"reason"})
            if extra:
                raise ConfigError(where + " has unknown keys: " + ", ".join(extra))
            if not set(entry) & set(AXES):
                raise ConfigError(where + " must set " + " or ".join(AXES))
            if "reason" not in entry:
                raise ConfigError(where + " needs a reason")
            item = {axis: _axis_value(where + "." + axis, axis, entry[axis]) for axis in AXES if axis in entry}
            item["reason"] = check_reason(entry["reason"], where + ".reason")
            result["devices"][name] = item
    if ACCEPT_KEY in document:
        entries = document[ACCEPT_KEY]
        if not isinstance(entries, list):
            raise ConfigError(ACCEPT_KEY + " must be a list")
        result[ACCEPT_KEY] = [_accept_entry(index, entry) for index, entry in enumerate(entries)]
    return result


def parse(raw):
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError("the file is larger than %d bytes" % MAX_CONFIG_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("the file is not UTF-8 text") from None
    try:
        document = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except ConfigError:
        raise
    except (ValueError, RecursionError):
        raise ConfigError("the file is not valid JSON") from None
    return validate(document)


def _read_private(path, owner, limit):
    """Bytes of a private regular file, None when it does not exist; ConfigError when it is unsafe."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise ConfigError("cannot be opened as a regular file (symbolic link or no access)") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ConfigError("is not a single regular file")
        if owner is not None and info.st_uid != owner:
            raise ConfigError("is not owned by the gateway user")
        if info.st_mode & 0o077:
            raise ConfigError("must have mode 0600")
        if info.st_size > limit:
            raise ConfigError("the file is larger than %d bytes" % limit)
        chunks, remaining = [], limit + 1
        while remaining:
            part = os.read(fd, min(remaining, 65536))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        return b"".join(chunks)
    finally:
        os.close(fd)


def load(directory, owner=None):
    """Read and validate security-modes.json in the private gateway directory."""
    path = Path(directory) / CONFIG_NAME
    try:
        raw = _read_private(path, owner, MAX_CONFIG_BYTES)
    except ConfigError as error:
        return Config(None, None, CONFIG_NAME + " " + str(error), True)
    if raw is None:
        return MISSING
    digest = hashlib.sha256(raw).hexdigest()
    try:
        return Config(parse(raw), digest, None, True)
    except ConfigError as error:
        return Config(None, digest, CONFIG_NAME + ": " + str(error), True)


def requested(headers):
    """Axis values requested by client headers ({axis: value}); ConfigError for a value other than the
    strictest one. ``headers`` are ASGI (name, value) byte pairs."""
    result = {}
    for axis, header in HEADERS.items():
        values = [value for name, value in headers if name.lower() == header.encode()]
        if not values:
            continue
        strictest = AXES[axis][0]
        if any(value.strip() != strictest.encode() for value in values):
            raise RequestError(axis, HEADER_NAMES[axis])
        result[axis] = strictest
    return result


def resolve(config, target=None, header=None):
    """Effective mode of every axis for one target (None: the instance-wide value).

    The configured value is ``devices[target]`` before the global value before the default; a client
    header can only make it stricter. Each value carries its source: default, config, device or header.
    An unusable file gives the default with ``config_error``.
    """
    header = header or {}
    document = config.document if config.document is not None else {}
    entry = document.get("devices", {}).get(target) if isinstance(target, str) else None
    result = {}
    for axis, values in AXES.items():
        value, source = values[0], "default"
        if entry is not None and axis in entry:
            value, source = entry[axis], "device"
        elif axis in document:
            value, source = document[axis], "config"
        asked = header.get(axis)
        if asked in values and values.index(asked) < values.index(value):
            value, source = asked, "header"
        result[axis] = value
        result[axis + "_source"] = source
    if config.error is not None:
        result["config_error"] = config.error
    return result


def accepted(config, platform, firmware, device):
    """The operator acceptance of exactly this build for the device, or None.

    The firmware string must match exactly, so an acceptance ends by itself when the device firmware
    changes. An entry with ``all_devices`` applies to every device of the platform. An unusable file
    accepts nothing.
    """
    if config.document is None:
        return None
    for entry in config.document.get(ACCEPT_KEY, ()):
        if entry["platform"] == platform and entry["firmware"] == firmware and (
                entry.get("all_devices") is True or device in entry.get("devices", ())):
            return dict(entry)
    return None


def names(config):
    """Device names that the document refers to (exceptions and acceptances)."""
    document = config.document or {}
    found = set(document.get("devices", {}))
    for entry in document.get(ACCEPT_KEY, ()):
        found.update(entry.get("devices", ()))
    return found


def _entry_text(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def difference(before, after):
    """Changes between two validated documents (None: no usable file) as audit items."""
    before = before or {}
    after = after or {}
    changes = []
    for axis in AXES:
        if before.get(axis) != after.get(axis):
            changes.append({"scope": "global", "axis": axis, "from": before.get(axis), "to": after.get(axis)})
    old_devices, new_devices = before.get("devices", {}), after.get("devices", {})
    for name in sorted(set(old_devices) | set(new_devices)):
        old, new = old_devices.get(name, {}), new_devices.get(name, {})
        for axis in AXES:
            if old.get(axis) != new.get(axis):
                changes.append({"scope": "device:" + name, "axis": axis, "from": old.get(axis), "to": new.get(axis)})
        if old.get("reason") != new.get("reason"):
            changes.append({"scope": "device:" + name, "field": "reason", "from": old.get("reason"),
                            "to": new.get("reason")})
    old_accept = [_entry_text(entry) for entry in before.get(ACCEPT_KEY, ())]
    new_accept = [_entry_text(entry) for entry in after.get(ACCEPT_KEY, ())]
    for text in old_accept:
        if text not in new_accept:
            changes.append({"scope": ACCEPT_KEY, "from": json.loads(text), "to": None})
    for text in new_accept:
        if text not in old_accept:
            changes.append({"scope": ACCEPT_KEY, "from": None, "to": json.loads(text)})
    return changes


@contextmanager
def directory_lock(directory):
    """Exclusive flock of the private gateway directory: the CLI holds it from reading the file to the
    audit record of its change, a reader while it records a manual edit."""
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def _sync_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _own(descriptor, owner):
    if owner is not None and os.fstat(descriptor).st_uid != owner:
        os.fchown(descriptor, owner, owner)


def records(directory, owner=None):
    """Complete records of the modes audit (oldest first), [] without an audit file."""
    path = Path(directory) / AUDIT_NAME
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return []
    except OSError:
        raise ConfigError(AUDIT_NAME + " cannot be opened as a regular file") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077 or (
                owner is not None and info.st_uid != owner):
            raise ConfigError(AUDIT_NAME + " must be a single regular file of the gateway user with mode 0600")
        start = max(0, info.st_size - AUDIT_TAIL_BYTES)
        data = os.pread(fd, info.st_size - start, start)
    finally:
        os.close(fd)
    lines = data.split(b"\n")
    lines.pop()  # an incomplete last record (or the empty rest after the final newline)
    if start:
        lines = lines[1:]
    found = []
    for line in lines:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("event") == EVENT:
            found.append(item)
    return found


def last_record(directory, owner=None):
    found = records(directory, owner)
    return found[-1] if found else None


def append_record(directory, owner, record):
    """Append one JSON line to the modes audit (created 0600 for the owner); the line is fsynced."""
    path = Path(directory) / AUDIT_NAME
    line = (json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()
    created = not os.path.lexists(path)
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ConfigError(AUDIT_NAME + " must be a single regular file with mode 0600")
        _own(fd, owner)
        if info.st_size and os.pread(fd, 1, info.st_size - 1) != b"\n":
            line = b"\n" + line  # never glue a record to an incomplete one
        view = memoryview(line)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("no progress writing " + AUDIT_NAME)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    if created:
        _sync_directory(directory)


def _recorded_sha(last):
    return last.get("config_sha256_after") if last is not None else None


def record_file_change(directory, owner, config, time=None):
    """Under the directory lock: record content that has no audit record yet (``source: file``).
    Returns the record or None when the content is already recorded or cannot be read."""
    if config.present and config.sha256 is None:
        return None
    last = last_record(directory, owner)
    if _recorded_sha(last) == config.sha256:
        return None
    record = {"event": EVENT, "source": "file", "time": time or now_text(),
              "changes": difference(last.get("config_after") if last else None, config.document),
              "config_sha256_before": _recorded_sha(last), "config_sha256_after": config.sha256,
              "config_after": config.document}
    if config.error is not None:
        record["config_error"] = config.error
    append_record(directory, owner, record)
    return record


def write_document(directory, owner, document):
    """Replace security-modes.json atomically (temporary file in the same directory, fsync, rename)
    with mode 0600 and the owner of the private gateway files. Returns the SHA-256 of the bytes."""
    directory = Path(directory)
    raw = (json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()
    descriptor, temporary = tempfile.mkstemp(prefix=".security-modes-", dir=directory)
    try:
        os.fchmod(descriptor, 0o600)
        _own(descriptor, owner)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("no progress writing " + CONFIG_NAME)
            view = view[written:]
        os.fsync(descriptor)
        os.replace(temporary, directory / CONFIG_NAME)
    finally:
        os.close(descriptor)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    _sync_directory(directory)
    return hashlib.sha256(raw).hexdigest()


def change(directory, owner, update, *, command, reason, actor, time=None):
    """Apply one operator change: ``update(document)`` returns the new document.

    Holds the directory lock from reading the file until the ``source: cli`` record is written; a
    manual edit found before the change is recorded first (``source: file``). Returns the record, or
    None when the document stays the same. An unusable file is refused: correct or remove it first.
    """
    check_reason(reason)
    with directory_lock(directory):
        config = load(directory, owner)
        if config.error is not None:
            raise ConfigError(config.error + "; correct or remove the file before using netops mode")
        record_file_change(directory, owner, config, time)
        before = config.document if config.document is not None else {"schema": SCHEMA}
        updated = update(copy.deepcopy(before))
        if command == "accept-firmware":
            _check_new_acceptances(before, updated)  # before validate, which refuses the form of a name without the list
        after = validate(updated)
        if config.present and after == before:
            return None
        sha = write_document(directory, owner, after)
        record = {"event": EVENT, "source": "cli", "time": time or now_text(), "command": command,
                  "reason": reason, "actor": actor, "changes": difference(config.document, after),
                  "config_sha256_before": config.sha256, "config_sha256_after": sha, "config_after": after}
        append_record(directory, owner, record)
        return record


class Store:
    """Per-request view of the file for a long-running reader (the MCP gateway).

    Every call checks the file metadata; changed metadata reads the file again and compares its
    SHA-256 with the last audit record under the CLI lock, so a change applies to the next request
    without a restart and every content change (also a return to earlier content) is recorded. New content is applied only
    after its audit record exists; when the record cannot be written the default (strictest) mode
    applies with ``config_error`` until a later request succeeds.
    """

    def __init__(self, directory, owner=None):
        self.directory = Path(directory)
        self.owner = owner
        self._lock = threading.Lock()
        self._key = None
        self._config = None

    def _metadata(self):
        try:
            info = os.stat(self.directory / CONFIG_NAME, follow_symlinks=False)
        except FileNotFoundError:
            return ("missing",)
        except OSError:
            return None
        return (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode, info.st_uid)

    def _refresh(self):
        # Changed metadata: compare with the last audit record under the CLI lock, never only with
        # the cached content (a return to earlier content after a CLI change needs its own record).
        if not os.path.isdir(self.directory):
            return load(self.directory, self.owner)  # no directory: no file and no audit to compare
        with directory_lock(self.directory):
            config = load(self.directory, self.owner)
            record_file_change(self.directory, self.owner, config)
        return config

    def current(self):
        key = self._metadata()
        with self._lock:
            if key is not None and key == self._key and self._config is not None:
                return self._config
            try:
                config = self._refresh()
            except (OSError, ValueError) as error:
                problem = str(error) if isinstance(error, ConfigError) else type(error).__name__
                self._key = self._config = None
                return Config(None, None, "the security modes change could not be recorded in " + AUDIT_NAME
                              + " (" + problem + "); the default mode applies", True)
            self._key, self._config = key, config
            return config

    def resolve(self, target=None, header=None):
        return resolve(self.current(), target, header)

    def accepted(self, platform, firmware, device):
        return accepted(self.current(), platform, firmware, device)
