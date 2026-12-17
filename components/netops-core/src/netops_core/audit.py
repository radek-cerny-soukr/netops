from __future__ import annotations

import errno
import fcntl
import os
import re
import stat
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .audit_events import AuditPersistenceError, encode_record

COMPONENTS = ("helper", "auditor", "admin")
STATUSES = ("started", "ok", "failed")
SEGMENT_BYTES = 2_000_000
RETAINED_SEGMENTS = 5
LOCK_SUFFIX = ".lock"
OPERATION_ID = re.compile(r"op_[0-9a-f]{32}")
FIELDS = frozenset(
    {
        "operation_id",
        "device",
        "status",
        "channel",
        "request",
        "response_sha256",
        "response_bytes",
        "started_at",
        "finished_at",
        "legacy_ssh",
        "detail",
        "query",
        "platform",
        "port",
        "count",
        "recipe",
        "destination_address",
        "source_address",
        "source_port",
        "destination_port",
        "protocol",
        "since",
        "until",
        "timeout",
        "item_count",
        "offset",
        "max_bytes",
        "total_bytes",
        "returned_bytes",
        "path_sha256",
        "result_sha256",
        "use_tls",
        "plaintext_acknowledged",
        "pagination_source",
        "transport",
        "rc",
        "virtual_server",
    }
)


class AuditFieldError(ValueError):
    pass


def separated_record(descriptor: int, start: int, encoded: bytes) -> bytes:
    """Keep an interrupted Core or Admin line separate from the next record."""
    if start and os.pread(descriptor, 1, start - 1) != b"\n":
        return b"\n" + encoded
    return encoded


def _write_all(descriptor: int, data: bytes | memoryview, failure: str) -> None:
    while data:
        count = os.write(descriptor, data)
        if count <= 0:
            raise OSError(failure)
        data = data[count:]
    os.fsync(descriptor)


def append_record(descriptor: int, start: int, encoded: bytes) -> None:
    """Under the caller's exclusive lock, undo a failed Core or Admin append."""
    try:
        _write_all(descriptor, encoded, "short write to the audit log")
    except BaseException:
        os.ftruncate(descriptor, start)
        raise


def append_gateway_record(descriptor: int, encoded: bytes) -> None:
    """Gateway holds the lock and requires operator recovery of incomplete tails."""
    _write_all(descriptor, memoryview(encoded), "No audit write progress")


def _checked_count(name, value, smallest) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < smallest:
        raise AuditFieldError(
            "%s must be a whole number of at least %d, got %s" % (name, smallest, type(value).__name__)
        )
    return value


def _owned_descriptor(path, flags) -> int:
    try:
        descriptor = os.open(
            path,
            flags | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            0o600,
        )
    except OSError as error:
        if error.errno == errno.ELOOP and os.path.islink(path):
            raise AuditPersistenceError(
                "%s is a symbolic link; the audit log and its lock are never opened through"
                " a link" % (path,)
            ) from None
        raise
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            raise AuditPersistenceError("%s is not a regular file" % (path,))
        if status.st_uid != os.geteuid():
            raise AuditPersistenceError(
                "%s belongs to user %d, not to the user %d of this process"
                % (path, status.st_uid, os.geteuid())
            )
        if status.st_nlink != 1:
            raise AuditPersistenceError(
                "%s has %d hard links; the audit log and its lock must be the only name of"
                " their file" % (path, status.st_nlink)
            )
        os.fchmod(descriptor, 0o600)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


class Recorder:
    def __init__(
        self, path, component, segment_bytes=SEGMENT_BYTES, retained_segments=RETAINED_SEGMENTS
    ) -> None:
        if component not in COMPONENTS:
            raise AuditFieldError(
                "component must be one of %s, got %s" % (", ".join(COMPONENTS), type(component).__name__)
            )
        if not isinstance(path, (str, Path)) or not str(path).strip():
            raise AuditFieldError("path must be a file system path, got %s" % type(path).__name__)
        self._path = Path(path)
        self._component = component
        self._segment_bytes = _checked_count("segment_bytes", segment_bytes, 1)
        self._retained_segments = _checked_count("retained_segments", retained_segments, 1)
        self._lock = threading.Lock()
        self._lock_path = self._path.with_name(".%s%s" % (self._path.name, LOCK_SUFFIX))

    def path(self) -> Path:
        return self._path

    def lock_path(self) -> Path:
        return self._lock_path

    @contextmanager
    def _exclusive(self):
        descriptor = _owned_descriptor(self._lock_path, os.O_RDWR)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            os.close(descriptor)

    def component(self) -> str:
        return self._component

    def _segment(self, index) -> Path:
        return self._path if index == 0 else self._path.with_name(
            "%s.%d" % (self._path.name, index)
        )

    def _open_log(self, encoded) -> tuple[int, int, bytes]:
        descriptor = _owned_descriptor(self._path, os.O_RDWR | os.O_APPEND)
        try:
            current = os.fstat(descriptor).st_size
            encoded = separated_record(descriptor, current, encoded)
        except BaseException:
            os.close(descriptor)
            raise
        if current + len(encoded) <= self._segment_bytes:
            return descriptor, current, encoded
        os.close(descriptor)
        self._rotate()
        descriptor = _owned_descriptor(self._path, os.O_RDWR | os.O_APPEND)
        try:
            current = os.fstat(descriptor).st_size
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor, current, encoded.removeprefix(b"\n")

    _append = staticmethod(append_record)

    def _rotate(self) -> None:
        if self._retained_segments == 1:
            self._path.unlink(missing_ok=True)
            self._synced_directory()
            return
        oldest = self._retained_segments - 1
        free = next(
            (
                index
                for index in range(1, oldest + 1)
                if not os.path.lexists(self._segment(index))
            ),
            None,
        )
        if free is None:
            os.unlink(self._segment(oldest))
            free = oldest
        for index in range(free - 1, 0, -1):
            os.replace(self._segment(index), self._segment(index + 1))
        os.replace(self._path, self._segment(1))
        self._synced_directory()

    def _synced_directory(self) -> None:
        descriptor = os.open(self._path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _checked_fields(self, event, fields) -> dict:
        if not isinstance(event, str) or not event.strip():
            raise AuditFieldError("event must be a non-empty string, got %s" % type(event).__name__)
        unknown = sorted(name for name in fields if name not in FIELDS)
        if unknown:
            raise AuditFieldError(
                "audit record of %r carries unknown field(s) %s; the fields of a record are"
                " written down in this module, one of %s"
                % (event, ", ".join(unknown), ", ".join(sorted(FIELDS)))
            )
        status = fields.get("status")
        if "status" in fields and status not in STATUSES:
            raise AuditFieldError(
                "status must be one of %s, got %s" % (", ".join(STATUSES), type(status).__name__)
            )
        operation_id = fields.get("operation_id")
        if "operation_id" in fields and (
            not isinstance(operation_id, str)
            or OPERATION_ID.fullmatch(operation_id) is None
        ):
            raise AuditFieldError(
                "operation_id must look like op_ followed by 32 hexadecimal characters, got %s"
                % type(operation_id).__name__
            )
        return dict(fields)

    def record(self, event, **fields) -> None:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": self._component,
            "event": event,
            **self._checked_fields(event, fields),
        }
        try:
            encoded = encode_record(payload)
        except (TypeError, ValueError, RecursionError) as error:
            raise AuditFieldError(
                "audit record of %r is not serializable as json: %s" % (event, error)
            ) from None
        if len(encoded) > self._segment_bytes:
            raise AuditPersistenceError(
                "audit record of %r is %d bytes and exceeds the segment limit of %d bytes"
                % (event, len(encoded), self._segment_bytes)
            )
        try:
            with self._lock:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._exclusive():
                    descriptor, start, data = self._open_log(encoded)
                    try:
                        self._append(descriptor, start, data)
                    finally:
                        os.close(descriptor)
        except (OSError, ValueError) as error:
            raise AuditPersistenceError(
                "cannot write the audit record of %r to %s: %s" % (event, self._path, error)
            ) from None
