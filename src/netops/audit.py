import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import fcntl
import hashlib
from itertools import chain
import json
import os
import re
from pathlib import Path
import socket
import ssl
import stat
import time
import uuid
from .access_tokens import READ_SCOPE
from .files import MAX_MESSAGE, check_regular, read_private, sync_directory, write_private
from .redaction import redact
from .diagnostics import operation_error
from .syslog_parts import encode_messages, frame_message

def strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object keys are unsupported")
        result[key] = value
    return result

def invalid_constant(value):
    raise ValueError("Nonfinite JSON constants are unsupported")

class AuditUnavailable(Exception):
    pass

RECOVER_HINT = "stop the instance and run `docker compose run --rm netops audit recover`"
SEGMENT_READ_LIMIT = 33554432
SYSLOG_BATCH_RECORDS = 512
SYSLOG_BATCH_BYTES = 16777216
START_RECORD_OVERHEAD = 4096
SYSLOG_STALE_SECONDS = 300
SYSLOG_MIN_RATE = 65536
SMALL_AUDIT_MESSAGE = 65536
READ_CALLER = ContextVar("netops_read_caller", default=False)
READ_SEGMENT = re.compile(r"(?:current|[0-9]+)-read\.jsonl")
QUEUE_NAME = re.compile(r"[0-9]+-([0-9a-f]{32})(-read)?\.queue")
EVICTION_JOURNALS = ("segment-evictions.json", "read-segment-evictions.json")
EVICTION_HISTORY = 32


@contextmanager
def directory_lock(directory):
    """Interprocess writer lock of one audit directory.

    The running gateway and a second process of the same container (operator
    preflight/result records of ``docker compose exec netops netops auditor
    collect|run``, or preflight of a live Admin enrollment or status) append to
    the same directory. Every change of the directory set (local: retention,
    segment rotation, budget deletion and the segment
    append; syslog: queue append and removal after delivery; recovery) runs
    under an exclusive ``flock`` of the directory itself, so two processes
    cannot interleave changes of the stored files: a record is appended or a
    queue file is removed whole. The directory is locked instead of a separate
    lock file, so the audit file set stays unchanged. Delivery to the syslog
    receiver runs outside the lock: the lock does not make delivery
    exactly-once. A queue file is removed only after its hand-over, so a
    crash in between repeats the delivery, and two processes delivering the
    same queue could both send a record. The design assumes a single gateway
    forwarder as the only deliverer.
    """
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)

def queue_names(directory):
    return [path.name for path in Path(directory).glob("*.queue")
            if QUEUE_NAME.fullmatch(path.name) and not (path.is_symlink() and not path.exists())]

def oldest_queued_age(directory, now=None):
    names = queue_names(directory)
    if not names:
        return 0.0
    oldest = min(int(name.split("-", 1)[0]) for name in names)
    return max(0.0, (now if now is not None else time.time()) - oldest / 1e9)

def file_order(path):
    name = path.name
    if name in ("current.jsonl", "current-read.jsonl"):
        return (2, 0, name)
    stem, _, suffix = name.rpartition(".")
    prefix, dash, _ = stem.partition("-")
    if prefix.isascii() and prefix.isdigit():
        if suffix == "jsonl" and (not dash or name == prefix + "-read.jsonl"):
            return (1, int(prefix), name)
        if suffix == "queue" and dash:
            return (3, int(prefix), name)
    return (0, 0, name)

def incomplete_tail(path, owner=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = check_regular(fd, owner)
        if not info.st_mode & stat.S_IRUSR:
            raise operation_error("file-mode")
        size = os.fstat(fd).st_size
        return size > 0 and os.pread(fd, 1, size - 1) != b"\n"
    finally:
        os.close(fd)

def live_incomplete_tail(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    try:
        check_regular(fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        size = os.fstat(fd).st_size
        return size > 0 and os.pread(fd, 1, size - 1) != b"\n"
    finally:
        os.close(fd)

def queued_bytes(directory):
    total = 0
    for name in queue_names(directory):
        try:
            total += (Path(directory) / name).stat().st_size
        except FileNotFoundError:
            # A forwarder may remove a queued record after the listing.
            continue
    return total

def split_records(raw):
    cut = raw.rfind(b"\n") + 1
    return raw[:cut].splitlines(), raw[cut:]

def recover(directory):
    with directory_lock(directory):
        return _recover(directory)

def _recover(directory):
    directory = Path(directory)
    plan = []
    for path in sorted(directory.glob("*.jsonl")):
        raw = read_private(path, SEGMENT_READ_LIMIT, os.geteuid())
        lines, fragment = split_records(raw)
        for line in lines:
            try:
                json.loads(line)
            except ValueError:
                raise ValueError("A complete audit record in " + path.name + " is not valid JSON; nothing was changed; inspect the segment manually") from None
        if fragment:
            plan.append((path, len(raw), len(raw) - len(fragment), fragment))
    results = []
    for path, size, cut, fragment in plan:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            check_regular(fd, os.geteuid())
            if os.fstat(fd).st_size != size:
                raise ValueError("Audit segment " + path.name + " changed during recovery; it was not modified")
            quarantine = directory / ("incomplete-" + path.stem + "-" + str(time.time_ns()) + ".partial")
            write_private(quarantine, fragment, os.geteuid())
            os.ftruncate(fd, cut)
            os.fsync(fd)
        finally:
            os.close(fd)
        sync_directory(directory)
        results.append({"segment": path.name, "bytes": len(fragment), "sha256": hashlib.sha256(fragment).hexdigest(), "quarantine": quarantine.name})
    return results

def audit_limits(settings):
    budget = int(settings.get("budget_bytes", 268435456))
    segment_size = int(settings.get("segment_bytes", 16777216))
    retention_seconds = int(settings.get("retention_seconds", 604800))
    if budget < MAX_MESSAGE * 4 or not MAX_MESSAGE <= segment_size <= budget or retention_seconds <= 0:
        raise ValueError("Invalid audit disk budget or retention")
    return budget, segment_size, retention_seconds

def rejection_snapshot(directory, owner):
    counts = {"authentication_required": 0, "https_required": 0}
    try:
        data = read_private(Path(directory) / "rejections.json", 4096, owner)
    except FileNotFoundError:
        return counts, None, None
    prior = json.loads(data)
    for key in counts:
        value = prior["counts"][key]
        if type(value) is not int or not 0 <= value <= 9223372036854775807:
            raise ValueError("Invalid rejection summary")
        counts[key] = value
    return counts, prior.get("first"), prior.get("last")


def _eviction_journal(path, owner):
    try:
        state = json.loads(read_private(path, SEGMENT_READ_LIMIT, owner))
    except FileNotFoundError:
        return 0, [], []
    if (not isinstance(state, dict) or type(state.get("count")) is not int or state["count"] < 0
            or not isinstance(state.get("events"), list) or not isinstance(state.get("pending"), list)):
        raise ValueError("Invalid audit eviction journal")
    for event in chain(state["events"], state["pending"]):
        if (not isinstance(event, dict) or not isinstance(event.get("time"), str)
                or not isinstance(event.get("payload"), dict) or not isinstance(event["payload"].get("segment"), str)):
            raise ValueError("Invalid audit eviction event")
    # A deletion only counts once its uniquely named segment has disappeared.
    # This also handles a crash or a failed unlink partway through the batch;
    # an event whose segment still exists stays pending.
    removed, waiting = [], []
    for event in state["pending"]:
        (waiting if (path.parent / event["payload"]["segment"]).exists() else removed).append(event)
    return state["count"] + len(removed), (state["events"] + removed)[-EVICTION_HISTORY:], waiting


def eviction_snapshot(directory, owner=None):
    # No directory lock: the writer replaces each journal atomically, and
    # /healthz must not wait for an audit write with fsync.
    directory = Path(directory)
    count, events = 0, []
    if not directory.is_dir():
        return count, events
    for name in EVICTION_JOURNALS:
        removed, history, _ = _eviction_journal(directory / name, owner)
        count += removed
        events.extend(history)
    return count, sorted(events, key=lambda event: event["time"])


class Audit:
    def __init__(self, directory, settings, secrets=()):
        self.directory = Path(directory)
        self.settings = settings
        self.secrets = secrets
        self.lock = asyncio.Lock()
        self.heavy = asyncio.Semaphore(1)
        self.budget, self.segment_size, self.retention_seconds = audit_limits(settings)
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self.current = self.directory / "current.jsonl"
        self.read_current = self.directory / "current-read.jsonl"
        self.failed_scopes = set()
        self.syslog_delivery_errors = 0
        self.syslog_failing = False
        self.stop = asyncio.Event()
        self.rejections_path = self.directory / "rejections.json"
        self.rejections_due = 0.0
        self.rejections_task = None
        self.rejections, self.rejections_first, self.rejections_last = rejection_snapshot(self.directory, os.geteuid())

    @property
    def write_failed(self):
        return bool(self.failed_scopes)

    def _rejection_snapshot(self):
        return {"representation": "aggregated-rejections", "counts": dict(self.rejections), "first": self.rejections_first, "last": self.rejections_last, "body_read": False, "body_retained": False, "headers_retained": False, "flush_interval_seconds": 60, "crash_may_lose_latest_seconds": 60}

    async def _persist_rejections(self, snapshot):
        try:
            await asyncio.to_thread(write_private, self.rejections_path, json.dumps(snapshot, separators=(",", ":"), allow_nan=False).encode() + b"\n", os.geteuid(), True)
        except (OSError, ValueError):
            import sys
            sys.stderr.write("netops: rejection summary unavailable; denied requests cannot execute\n")

    async def reject(self, reason):
        self.rejections[reason] = min(self.rejections[reason] + 1, 9223372036854775807)
        now = datetime.now(timezone.utc).isoformat()
        self.rejections_first = self.rejections_first or now
        self.rejections_last = now
        if time.monotonic() >= self.rejections_due and (self.rejections_task is None or self.rejections_task.done()):
            self.rejections_due = time.monotonic() + 60
            self.rejections_task = asyncio.create_task(self._persist_rejections(self._rejection_snapshot()))
            await asyncio.shield(self.rejections_task)

    async def flush_rejections(self):
        if self.rejections_task is not None:
            await self.rejections_task
        if self.rejections_last is not None:
            await self._persist_rejections(self._rejection_snapshot())

    def _files(self):
        suffix = ".queue" if self.settings["mode"] == "syslog" else ".jsonl"
        return sorted(self.directory.glob("*" + suffix))

    def _append(self, event):
        encoded = json.dumps(event, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode() + b"\n"
        if len(encoded) > MAX_MESSAGE * 2:
            raise AuditUnavailable("Audit record exceeds the supported message size")
        with directory_lock(self.directory):
            self._append_locked(encoded)

    def _rotate(self, current, read):
        path = self.directory / (str(time.time_ns()) + ("-read.jsonl" if read else ".jsonl"))
        os.rename(current, path)
        sync_directory(self.directory)
        return path

    def _evict(self, segments, read):
        if not segments:
            return
        journal = self.directory / EVICTION_JOURNALS[read]
        count, history, pending = _eviction_journal(journal, os.geteuid())
        # A segment whose earlier removal failed keeps its first event.
        known = {event["payload"]["segment"] for event in pending}
        now = datetime.now(timezone.utc).isoformat()
        pending += [{"time": now, "direction": "audit_segment_evicted", "correlation": uuid.uuid4().hex,
                     "payload": {"segment": path.name, "bytes": size, "reason": reason,
                                 "scope": "read" if READ_SEGMENT.fullmatch(path.name) else "protected"}}
                    for path, size, reason in segments if path.name not in known]
        # The intent survives a partial deletion. Readers count the removals
        # against this durable list, and the next eviction folds them into count.
        data = json.dumps({"count": count, "events": history, "pending": pending}, separators=(",", ":")).encode()
        write_private(journal, data, os.geteuid(), replace=True)
        try:
            for path, _, _ in segments:
                path.unlink()
        finally:
            sync_directory(self.directory)

    def _append_local(self, encoded, read):
        # Separate budgets: the read token has a fixed reserve of half the budget,
        # owner, Admin and legacy records the rest. Each scope expires and reclaims
        # only its own segments, so neither can push out or starve the other.
        reserve = self.budget // 2
        limit = reserve if read else self.budget - reserve
        current = self.read_current if read else self.current
        if current.exists():
            if incomplete_tail(current):
                raise AuditUnavailable("Incomplete prior audit write requires operator recovery")
            # At most half of the scope per segment, so recent history of the scope survives a rotation.
            if current.stat().st_size + len(encoded) > min(self.segment_size, limit // 2):
                self._rotate(current, read)

        files = {path: path.stat() for path in self._files() if bool(READ_SEGMENT.fullmatch(path.name)) == read}
        now = time.time()
        removals = {path: "retention" for path in files
                    if path != current and now - files[path].st_mtime > self.retention_seconds}
        remaining = files.keys() - removals.keys()
        used = sum(files[path].st_size for path in remaining) + len(encoded)
        # Oldest rotated segments first. The active segment fits after rotation,
        # so it is never reached.
        for path in sorted(remaining, key=lambda path: (path == current, files[path].st_mtime_ns, file_order(path))):
            if used <= limit:
                break
            if path == current:
                raise AuditUnavailable("Audit budget exhausted")
            removals[path] = "budget"
            used -= files[path].st_size
        self._evict([(path, files[path].st_size, reason) for path, reason in removals.items()], read)

        fd = os.open(current, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            check_regular(fd, os.geteuid())
            fcntl.flock(fd, fcntl.LOCK_EX)
            view = memoryview(encoded)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise OSError("No audit write progress")
                view = view[count:]
            os.fsync(fd)
        finally:
            os.close(fd)
        sync_directory(self.directory)

    def _append_locked(self, encoded):
        read = READ_CALLER.get()
        if self.settings["mode"] == "local":
            self._append_local(encoded, read)
            return
        total, read_bytes = 0, 0
        for path in self._files():
            size = path.stat().st_size
            total += size
            if read and path.name.endswith("-read.queue"):
                read_bytes += size
        if read and (read_bytes + len(encoded) > self.budget // 2 or total + len(encoded) > self.budget):
            raise AuditUnavailable("Read syslog queue budget exhausted")
        if total + len(encoded) > self.budget:
            raise AuditUnavailable("Syslog queue budget exhausted")
        suffix = "-read.queue" if read else ".queue"
        write_private(self.directory / (str(time.time_ns()) + "-" + uuid.uuid4().hex + suffix), encoded)

    async def record(self, direction, payload, correlation, secret_values=(), pre_redacted_paths=(), decode=None, heavy=True, **metadata):
        secrets = (*self.secrets, *secret_values)
        read = READ_CALLER.get()
        fingerprint = decode == "sha256"
        if decode is not None:
            heavy = not fingerprint and len(payload) > SMALL_AUDIT_MESSAGE
        def prepare():
            if fingerprint:
                # The digest and byte length describe the exact bytes delivered to the client;
                # the body itself is neither decoded nor kept.
                sanitized, paths = redact({"metadata": metadata}, secrets)
                return {**sanitized, "payload": {"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}}, paths, False
            content = payload
            invalid_json = False
            if decode == "request":
                try:
                    content = json.loads(payload, object_pairs_hook=strict_pairs, parse_constant=invalid_constant) if payload else None
                except (ValueError, RecursionError):
                    invalid_json = True
                    content = {"redacted_invalid_json": True, "bytes": len(payload), "reason": "Unparseable input may contain credentials"}
            elif decode == "response":
                try:
                    content = json.loads(payload) if payload else None
                except ValueError:
                    content = {"body": payload.decode("utf-8", errors="strict")}
            sanitized, paths = redact({"payload": content, "metadata": metadata}, secrets)
            if invalid_json:
                paths.append(["payload"])
            return sanitized, paths, invalid_json
        async def prepare_and_append():
            try:
                sanitized, paths, invalid_json = await asyncio.to_thread(prepare)
            except RecursionError as error:
                raise AuditUnavailable("audit_unavailable: unsupported nesting depth") from error
            paths.extend(list(path) for path in pre_redacted_paths)
            event = {"time": datetime.now(timezone.utc).isoformat(), "direction": direction, "correlation": correlation, "payload": sanitized["payload"], "redaction": {"paths": paths, "complete_content": not fingerprint and not paths, "representation": "sha256" if fingerprint else "parsed-json", "byte_transcript": False}, **sanitized["metadata"]}
            if read:
                event["caller_kind"] = READ_SCOPE
            # A protected write (including a failed health check's audit)
            # says nothing about space in the read queue, and vice versa.
            scope = READ_SCOPE if read else "protected"
            async with self.lock:
                try:
                    await asyncio.to_thread(self._append, event)
                    self.failed_scopes.discard(scope)
                except (OSError, ValueError, RecursionError, AuditUnavailable) as error:
                    self.failed_scopes.add(scope)
                    raise AuditUnavailable("audit_unavailable") from error
            return invalid_json if decode == "request" else None
        async def commit():
            if heavy:
                async with self.heavy:
                    return await prepare_and_append()
            return await prepare_and_append()
        task = asyncio.create_task(commit())
        cancelled = False
        while not task.done():
            try:
                await asyncio.wait((task,))
            except asyncio.CancelledError:
                cancelled = True
        result = task.result()
        if cancelled:
            raise asyncio.CancelledError
        return result

    def _frames(self, path):
        match = QUEUE_NAME.fullmatch(path.name)
        if match is None:
            raise ValueError("Audit queue filename has no persistent record identity")
        data = read_private(path, MAX_MESSAGE * 2, os.geteuid())
        timestamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        return [frame_message(message) for message in encode_messages(data, match.group(1), timestamp)]

    def _deliver(self, paths):
        frames = [frame for path in paths for frame in self._frames(path)]
        timeout = 10 + sum(len(frame) for frame in frames) / SYSLOG_MIN_RATE
        host = self.settings["host"]
        port = int(self.settings.get("port", 6514))
        ca = self.settings.get("ca_file")
        context = ssl.create_default_context(cafile=ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as connection:
                connection.settimeout(timeout)
                for frame in frames:
                    connection.sendall(frame)
                try:
                    connection.unwrap()
                except ssl.SSLEOFError:
                    pass

    def _remove(self, paths):
        with directory_lock(self.directory):
            for path in paths:
                path.unlink()
            sync_directory(self.directory)

    def _send(self, path):
        self._deliver([path])
        self._remove([path])

    def _batch(self):
        batch, size = [], 0
        for path in self._files()[:SYSLOG_BATCH_RECORDS]:
            length = path.stat().st_size
            if batch and size + length > SYSLOG_BATCH_BYTES:
                break
            batch.append(path)
            size += length
        return batch

    def _drain_until(self, reserve):
        while sum(path.stat().st_size for path in self._files()) + reserve > self.budget:
            batch = self._batch()
            if not batch:
                return
            self._deliver(batch)
            self._remove(batch)

    async def make_room(self, payload):
        if self.settings["mode"] != "syslog":
            return
        reserve = len(json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()) + START_RECORD_OVERHEAD
        async with self.lock:
            try:
                await asyncio.to_thread(self._drain_until, reserve)
            except (OSError, ValueError) as error:
                raise AuditUnavailable("audit_unavailable: full syslog queue could not be delivered before start") from error

    async def forward(self):
        if self.settings["mode"] != "syslog":
            return
        import sys
        delay = 1.0
        failing = False
        while not self.stop.is_set():
            batch = []
            try:
                async with self.lock:
                    batch = await asyncio.to_thread(self._batch)
                if batch:
                    await asyncio.to_thread(self._deliver, batch)
                    async with self.lock:
                        await asyncio.to_thread(self._remove, batch)
                    if failing:
                        sys.stderr.write("netops: syslog delivery recovered\n")
                    failing = False
                    self.syslog_failing = False
                    delay = 1.0
                    continue
            except (OSError, ValueError) as error:
                self.syslog_delivery_errors += 1
                if not failing:
                    sys.stderr.write("netops: syslog delivery failed (" + type(error).__name__ + "); " + str(len(batch)) + " records stay queued and are retried\n")
                failing = True
                self.syslog_failing = True
                delay = min(delay * 2, 30.0)
            try:
                await asyncio.wait_for(self.stop.wait(), timeout=delay if failing else 1)
            except TimeoutError:
                pass
