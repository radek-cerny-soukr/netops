"""Read a bounded, credential-free audit projection as the instance's Admin user."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import time

from netops.files import MAX_MESSAGE, UIDS, read_private
from .audit import EVENT_FIELDS, MAX_EVENT_BYTES, SAFE_TEXT
from .config import CONFIG_MAX_BYTES, DEVICE_NAME, PIN
from .errors import Rejected
from .jsontext import loads

_MAX_SCAN = 64 * 1024 * 1024
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_PUBLIC_FIELDS = {"start": ("op",), "change": (), "step": ("step",), "result": ("status", "result"),
                  "administrative": ("action",), "certificate-import": ("status",), "delivery": (),
                  "exos-maintenance": ("action", "status"), "exos-restore": ("action", "status"),
                  "preview-rejected": ("platform", "table", "op", "reason_code"),
                  "poe-status": ("result", "reason_code"),
                  "changeset-preview": ("changeset_id", "phase", "result"),
                  "changeset-start": ("changeset_id", "phase", "run"),
                  "changeset-step": ("changeset_id", "phase", "run", "state"),
                  "changeset-result": ("changeset_id", "phase", "run", "result")}
_CHANGESET_WIDE = {"changeset-preview", "changeset-start", "changeset-result"}
# Admin-only events: the human approval of an MCP apply (netops_admin.approval) is no device operation and stays out
# of the projection; its line still counts in the size and the digest of the log.
_PRIVATE_EVENTS = {"approval"}


class _AdminDisabled(Exception):
    pass


@contextmanager
def _admin_directory(path, owner):
    path = Path(path).absolute()
    if ".." in path.parts or len(path.parts) < 2:
        raise ValueError("invalid Admin location")
    fd = os.open(path.anchor, _DIR_FLAGS)
    try:
        for depth, name in enumerate(path.parts[1:], 1):
            try:
                child = os.open(name, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if depth == len(path.parts) - 1:
                    raise _AdminDisabled from None
                raise
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if (info.st_uid not in (0, owner) or
                    (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
                raise ValueError("unsafe Admin ancestor")
        if info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("unsafe Admin directory")
        yield fd
    finally:
        os.close(fd)


def _revision(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _devices(raw, audit_path):
    data = loads(raw, "Admin configuration")
    if (type(data) is not dict or type(data.get("version")) is not int or data["version"] != 1
            or data.get("audit_file") != str(audit_path) or type(data.get("devices")) is not dict):
        raise ValueError("unrecognized Admin configuration")
    devices = {}
    for alias, entry in data["devices"].items():
        address, port, pin = (entry[name] for name in ("address", "port", "host_key_fingerprint"))
        if (not DEVICE_NAME.fullmatch(alias) or type(address) is not str or not address or len(address) > 253
                or any(ord(c) < 33 or ord(c) > 126 for c in address)
                or type(port) is not int or not 1 <= port <= 65535 or type(pin) is not str or not PIN.fullmatch(pin)):
            raise ValueError("invalid Admin identity")
        devices[alias] = [address, port, pin]
    return devices


def _project_event(line):
    event = loads(line, "Admin audit event")
    kind = event["event"]
    if set(event) - EVENT_FIELDS[kind] - {"event", "at"}:
        raise ValueError("unknown audit fields")
    if kind in _PRIVATE_EVENTS:
        return None
    at, alias, change = (event.get(name) for name in ("at", "device", "change_id"))
    if (type(at) is not str or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.strptime(at, "%Y-%m-%dT%H:%M:%SZ")) != at
            or (alias is not None if kind in _CHANGESET_WIDE else
                type(alias) is not str or not DEVICE_NAME.fullmatch(alias))
            or (change is not None and (type(change) is not str or not SAFE_TEXT.fullmatch(change) or not change))):
        raise ValueError("invalid audit event identity")
    projected = {"event": kind, "at": at, "device": alias, "change_id": change}
    for name in _PUBLIC_FIELDS[kind]:
        if name in event:
            value = event[name]
            if type(value) is not str or not SAFE_TEXT.fullmatch(value):
                raise ValueError("invalid public audit field")
            projected[name] = value
    if kind in ("start", "change", "step", "result") and change is None:
        raise ValueError("missing audit change ID")
    if kind == "step" and not projected.get("step"):
        raise ValueError("missing audit step")
    return projected


def _project_log(directory, previous_size, owner, clock):
    fd = os.open("operations.jsonl", _READ_FLAGS, dir_fd=directory)
    with os.fdopen(fd, "rb") as audit:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) not in (0o600, 0o640)):
            raise ValueError("invalid audit file")
        fcntl.flock(fd, fcntl.LOCK_SH)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) not in (0o600, 0o640) or info.st_size > _MAX_SCAN):
            raise ValueError("invalid audit file")
        cutoff_at = int(clock())
        digest, prefix = hashlib.sha256(), hashlib.sha256()
        size = projected_size = 0
        events = []
        while size < info.st_size:
            line = audit.readline(min(info.st_size - size, MAX_EVENT_BYTES + 1))
            if not line or len(line) > MAX_EVENT_BYTES:
                raise ValueError("audit line unavailable")
            if not line.endswith(b"\n"):
                return {"admin": "unavailable", "complete_tail": False}
            if size < previous_size:
                prefix.update(line[:previous_size - size])
            size += len(line)
            digest.update(line)
            event = _project_event(line)
            if event is None:
                continue
            projected_size += len(json.dumps(event, separators=(",", ":")).encode()) + 1
            if projected_size > MAX_MESSAGE:
                raise ValueError("audit projection limit exceeded")
            events.append(event)
        current = os.stat("operations.jsonl", dir_fd=directory, follow_symlinks=False)
        if _revision(current) != _revision(info):
            raise ValueError("audit file changed during projection")
    return {"admin": "enabled", "inode": [info.st_dev, info.st_ino], "size": size,
            "prefix_sha256": digest.hexdigest(), "previous_size": previous_size,
            "previous_prefix_sha256": prefix.hexdigest() if previous_size <= size else None,
            "cutoff_at": cutoff_at, "complete_tail": True, "events": events}


def read_projection(admin_dir, previous_size=0, *, clock=time.time, owner=UIDS["admin"]):
    """Return bounded JSON bytes for the operator pipe. Call under the demoted Admin UID."""
    if os.geteuid() != owner or type(previous_size) is not int or not 0 <= previous_size <= _MAX_SCAN:
        return b'{"admin":"unavailable"}'
    admin_dir = Path(admin_dir).absolute()
    try:
        with _admin_directory(admin_dir, owner) as fd:
            try:
                before = os.stat("config.json", dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return b'{"admin":"disabled"}'
            devices = _devices(read_private("config.json", CONFIG_MAX_BYTES, owner, dir_fd=fd),
                               admin_dir / "operations.jsonl")
            projection = _project_log(fd, previous_size, owner, clock)
            after = os.stat("config.json", dir_fd=fd, follow_symlinks=False)
            if _revision(before) != _revision(after):
                raise ValueError("Admin configuration changed during projection")
            if projection["admin"] == "enabled":
                projection.update(devices=devices, config_revision=_revision(after))
            raw = json.dumps(projection, separators=(",", ":")).encode()
            if len(raw) <= MAX_MESSAGE:
                return raw
    except _AdminDisabled:
        return b'{"admin":"disabled"}'
    except (OSError, KeyError, ValueError, TypeError, RuntimeError, Rejected):
        pass
    return b'{"admin":"unavailable"}'
