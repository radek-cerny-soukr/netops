"""Private snapshot store of the Helper: normalized, redacted table rows per target, kind and managed switch.

Layout under the Helper state volume (``/var/lib/netops/helper/history``, mode 0700, owner the Helper UID)::

    store.json                     {"version": 1, "product_version": "<Helper version>"}
    .budget.lock                   global lock of this tree and of ``config-history`` (configuration captures)
    targets/<target id>/<kind>[@<serial>]/<UTC>-<snapshot id>-<status>.json.gz

The target ID binds the enrolled identity (alias, address, port, login, host key and credential kind, see
configuration._baseline_target): a re-enrollment, another host key or a reassigned alias starts a new directory.
The old directory is never read again and expires after RETENTION_SECONDS.

Every write holds the global lock, measures both trees (unreadable files and leftover staging files included),
plans the final state before deleting anything and refuses with ``history_capacity`` when the new file cannot be
stored without deleting a protected file: the latest complete snapshot and the latest attempt of every unit.
Every read is bounded (compressed, expanded, per request), re-authorized against the current target policy and
checked against the current secrets before any row leaves the store.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import errno
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import secrets as _secrets
import stat
import threading
import time
from typing import Any, Callable, Iterable, Iterator
import zlib

FORMAT_VERSION = 1
STORE_VERSION = 1
STORE_FILE = "store.json"
LOCK_FILE = ".budget.lock"
TARGETS = "targets"
STATUSES = ("ok", "empty", "partial", "failed")
COMPLETE = frozenset({"ok", "empty"})
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_EXPANDED_BYTES = 32 * 1024 * 1024
MAX_REQUEST_BYTES = 64 * 1024 * 1024
MAX_ROWS = 5000
MAX_STORE_FILE_BYTES = 4096
RETENTION_SECONDS = 90 * 86400
BUDGET_BYTES = 2 * 1024 ** 3
BUDGET_SHARE = 0.20
FREE_SHARE = 0.10
FREE_MINIMUM_BYTES = 256 * 1024 * 1024
# Allocation slack of one published file (filesystem blocks, directory entries).
ALLOCATION_SLACK_BYTES = 64 * 1024
REASONS = ("history_capacity", "history_store_incompatible", "history_unavailable", "store_unreadable",
           "output_limit", "policy_scope", "redaction_changed")
RECORD_KEYS = frozenset({"version", "snapshot_id", "alias", "platform", "kind", "unit", "captured_at", "started_at",
                         "status", "step", "source_scope", "reads", "missing", "rows", "row_count", "truncated"})
SOURCE_KEYS = frozenset({"profile", "query", "parameters"})
SOURCE_OPTIONAL_KEYS = frozenset({"data_scope", "transport"})
KIND = re.compile(r"[a-z0-9][a-z0-9_]{0,31}")
SERIAL = re.compile(r"S[A-Z0-9]{11,15}")
SNAPSHOT_ID = re.compile(r"hs_[0-9a-f]{32}")
_STAMP = re.compile(r"([0-9]{8})T([0-9]{6})([0-9]{6})Z")
_NAME = re.compile(r"([0-9]{8}T[0-9]{12}Z)-(hs_[0-9a-f]{32})-(ok|empty|partial|failed)\.json\.gz")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")
_STAGING_PREFIXES = (".netops-", ".tmp")


class StoreError(ValueError):
    """A refused store operation; `reason` is the public reason code."""

    def __init__(self, reason: str, message: str | None = None):
        if reason not in REASONS:
            raise AssertionError(reason)
        super().__init__(message or reason)
        self.reason = reason


@dataclass(frozen=True)
class Unit:
    kind: str
    managed_switch: str | None = None

    @property
    def name(self) -> str:
        return self.kind if self.managed_switch is None else f"{self.kind}@{self.managed_switch}"


@dataclass(frozen=True)
class Entry:
    """One stored snapshot file of a unit, known from its name only (nothing has been read)."""

    unit: Unit
    captured_at: str
    snapshot_id: str
    status: str
    path: Path
    size: int
    generation: tuple[int, ...] | None = None
    identity: tuple[int, ...] | None = None

    @property
    def complete(self) -> bool:
        return self.status in COMPLETE


def _env_path(name: str) -> Path | None:
    value = os.environ.get(name)
    return Path(value) if value else None


def history_root() -> Path | None:
    """The store directory; NETOPS_HISTORY_DIR exists for tests only. None without a Helper state location."""
    directory = _env_path("NETOPS_HISTORY_DIR")
    if directory is not None:
        return directory
    audit = _env_path("NETOPS_HELPER_AUDIT_PATH")
    return None if audit is None else audit.parent / "history"


def configuration_root() -> Path | None:
    """The configuration capture tree that shares this store's budget and lock (configuration.py)."""
    directory = _env_path("NETOPS_CONFIG_HISTORY_DIR")
    if directory is not None:
        return directory
    audit = _env_path("NETOPS_HELPER_AUDIT_PATH")
    return None if audit is None else audit.parent / "config-history"


_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# A system-owned directory on the way to the Helper state can be search-only for the Helper (the state top directory
# /var/lib/netops is 0711): it is passed with a path descriptor, which the same owner and mode check verifies.
_SEARCH_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_ROOTS = ContextVar("helper_history_roots", default={})


def _check_directory(descriptor: int, *, private: bool) -> None:
    info = os.fstat(descriptor)
    mode = stat.S_IMODE(info.st_mode)
    if private:
        acceptable = info.st_uid == os.getuid() and mode == 0o700
    else:
        # System-owned sticky directories (including /tmp) protect their owned children from replacement.
        acceptable = info.st_uid in (0, os.getuid()) and (
            not mode & 0o022 or bool(mode & stat.S_ISVTX))
    if not acceptable:
        raise StoreError("history_unavailable", "history storage is not private")


@contextmanager
def open_directory(path: Path, *, root: Path, create: bool = False) -> Iterator[int]:
    """Open and verify each component through its parent; the storage root and its descendants are private."""
    path, root = path.absolute(), root.absolute()
    relative = path.relative_to(root)
    if ".." in path.parts:
        raise StoreError("history_unavailable", "invalid history directory")
    pinned = _OPEN_ROOTS.get().get(root)
    if pinned is None:
        descriptor = os.open(path.anchor, _DIRECTORY_FLAGS)
        components = path.parts[1:]
        private_start = len(root.parts) - 2
    else:
        descriptor = os.open(".", _DIRECTORY_FLAGS, dir_fd=pinned)
        components = relative.parts
        private_start = 0
    try:
        _check_directory(descriptor, private=pinned is not None)
        for depth, part in enumerate(components):
            private = depth >= private_start
            if create and private:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=descriptor)
                    if not fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_PATH:
                        os.fsync(descriptor)
                except FileExistsError:
                    pass
            try:
                child = os.open(part, _DIRECTORY_FLAGS, dir_fd=descriptor)
            except PermissionError:
                if private:
                    raise
                # Only a non-private directory may be search-only; the private tree stays readable by its owner.
                child = os.open(part, _SEARCH_FLAGS, dir_fd=descriptor)
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise StoreError("history_unavailable", "invalid history directory") from None
                raise
            os.close(descriptor)
            descriptor = child
            _check_directory(descriptor, private=private)
        yield descriptor
    finally:
        os.close(descriptor)


@contextmanager
def pin_root(root: Path, *, create: bool = False) -> Iterator[int]:
    with open_directory(root, root=root, create=create) as directory:
        token = _OPEN_ROOTS.set({**_OPEN_ROOTS.get(), root.absolute(): directory})
        try:
            yield directory
        finally:
            _OPEN_ROOTS.reset(token)


def _root_path() -> Path:
    root = history_root()
    if root is None:
        raise StoreError("history_unavailable", "no Helper state location for history")
    return root


@contextmanager
def global_lock(*, create: bool = True, shared: bool = False) -> Iterator[Path]:
    """Lock both snapshot trees before any per-target lock."""
    root = _root_path()
    with pin_root(root, create=create) as directory:
        flags = os.O_RDONLY if shared else os.O_RDWR | (os.O_CREAT if create else 0)
        descriptor = os.open(LOCK_FILE, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                             0o600, dir_fd=directory)
        try:
            from netops.files import check_regular
            check_regular(descriptor, owner=os.getuid())
            fcntl.flock(descriptor, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            yield root
        finally:
            os.close(descriptor)


def _strict_json(raw: bytes) -> Any:
    def unique(pairs):
        document = dict(pairs)
        if len(document) != len(pairs):
            raise ValueError("duplicate JSON key")
        return document

    def invalid_constant(_):
        raise ValueError("non-finite JSON number")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)


def _product_version() -> str:
    from netops_helper import __version__
    return __version__


def _version_tuple(value: object) -> tuple[int, ...] | None:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}", value):
        return None
    return tuple(int(part) for part in value.split("."))


def _check_store(root: Path, *, create: bool) -> tuple[int, ...]:
    """Accept store.json of this format from this or an older product; create it under the global lock."""
    from netops.files import read_private, write_private

    current = _product_version()
    try:
        with open_directory(root, root=root) as directory:
            before = os.stat(STORE_FILE, dir_fd=directory, follow_symlinks=False)
            raw = read_private(STORE_FILE, MAX_STORE_FILE_BYTES, owner=os.getuid(), dir_fd=directory)
            after = os.stat(STORE_FILE, dir_fd=directory, follow_symlinks=False)
            if _identity(before) != _identity(after):
                raise ValueError("history description changed")
    except FileNotFoundError:
        if not create:
            raise StoreError("history_unavailable", "the history store has no snapshots yet") from None
        document = {"version": STORE_VERSION, "product_version": current}
        with open_directory(root, root=root) as directory:
            write_private(STORE_FILE, json.dumps(document, separators=(",", ":")).encode(), dir_fd=directory)
        return _version_tuple(current)
    except (OSError, ValueError) as error:
        raise StoreError("history_store_incompatible", "the history store description is unreadable") from error
    try:
        document = _strict_json(raw)
    except (ValueError, RecursionError):
        document = None
    stored = _version_tuple(document.get("product_version")) if isinstance(document, dict) else None
    ours = _version_tuple(current)
    if (not isinstance(document, dict) or set(document) != {"version", "product_version"}
            or type(document["version"]) is not int or document["version"] != STORE_VERSION or stored is None or ours is None or stored > ours):
        raise StoreError("history_store_incompatible",
                         "the history store belongs to another format or a newer product; nothing was changed")
    if create and stored < ours:
        # Record the newest writer, so an older product refuses the store after an upgrade.
        with open_directory(root, root=root) as directory:
            write_private(STORE_FILE, json.dumps({"version": STORE_VERSION, "product_version": current},
                                                 separators=(",", ":")).encode(), replace=True, dir_fd=directory)
        return ours
    return _identity(after)


def target_id(auth: Any, platform: str) -> str:
    """Directory name of the enrolled identity of `auth` (public identity only, never credentials)."""
    from netops_helper.configuration import _baseline_target
    return _baseline_target(auth, "history", platform)


def _unit(kind: str, managed_switch: str | None) -> Unit:
    if not isinstance(kind, str) or KIND.fullmatch(kind) is None:
        raise ValueError("invalid snapshot kind")
    if managed_switch is not None and (not isinstance(managed_switch, str) or SERIAL.fullmatch(managed_switch) is None):
        raise ValueError("invalid managed switch serial")
    return Unit(kind, managed_switch)


def _parse_unit(name: str) -> Unit | None:
    kind, _, serial = name.partition("@")
    try:
        return _unit(kind, serial or None) if "@" not in name or serial else None
    except ValueError:
        return None


def utc_text(moment: float) -> str:
    """RFC 3339 UTC with microseconds, as stored in records and returned by the history tools."""
    seconds = int(moment)
    micros = int(round((moment - seconds) * 1_000_000))
    if micros == 1_000_000:
        seconds, micros = seconds + 1, 0
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + ".%06dZ" % micros


def parse_utc(value: str) -> float:
    if not isinstance(value, str) or _UTC.fullmatch(value) is None:
        raise ValueError("invalid UTC time")
    whole, _, fraction = value[:-1].partition(".")
    base = time.strptime(whole, "%Y-%m-%dT%H:%M:%S")
    import calendar
    return calendar.timegm(base) + (int(fraction.ljust(6, "0")) / 1_000_000 if fraction else 0.0)


def _stamp(captured_at: str) -> str:
    """Sortable file-name form of an RFC 3339 UTC time: YYYYMMDDTHHMMSSffffffZ."""
    if not isinstance(captured_at, str) or _UTC.fullmatch(captured_at) is None:
        raise ValueError("invalid UTC time")
    parse_utc(captured_at)
    whole, _, fraction = captured_at[:-1].partition(".")
    day, clock = whole.split("T")
    return day.replace("-", "") + "T" + clock.replace(":", "") + fraction.ljust(6, "0") + "Z"


def _stamp_time(stamp: str) -> str:
    match = _STAMP.fullmatch(stamp)
    day, clock, micros = match.groups()
    return f"{day[:4]}-{day[4:6]}-{day[6:]}T{clock[:2]}:{clock[2:4]}:{clock[4:]}.{micros}Z"


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def step_key(step: dict[str, Any]) -> str:
    """Canonical form of one planned read: its ID, tool and arguments."""
    return _canonical({"id": step.get("id"), "tool": step.get("tool"), "arguments": step.get("arguments")})


def _check_redaction(record: dict[str, Any], auth: Any) -> None:
    from netops.redaction import redact
    from netops_helper.proxy_sanitize import sanitize_object
    from netops_helper.sanitize import redact_response

    secrets = tuple(auth.redaction_secrets)
    text = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if (redact_response(text, secrets) != text or sanitize_object(record, secrets) != record
            or redact(record, secrets)[0] != record):
        raise StoreError("redaction_changed", "stored snapshot contains material requiring redaction; capture again")


_METADATA_STRINGS = frozenset({"id", "kind", "managed_switch", "tool", "query", "transport", "profile",
                               "status", "reason", "target"})
_METADATA_COUNTS = frozenset({"duration_ms", "sessions", "reads", "retry_after_seconds"})


def _check_metadata(reads: object, missing: object) -> None:
    """The capture diagnostics contain protocol identifiers and counters."""
    for value in (reads, missing):
        if not isinstance(value, list) or not all(
            isinstance(item, (str, dict)) and (
                isinstance(item, str) and KIND.fullmatch(item) is not None
                or isinstance(item, dict) and all(
                    key in _METADATA_STRINGS and isinstance(field, str) and
                    re.fullmatch(r"[A-Za-z0-9_.:@/-]{1,128}", field) is not None
                    or key in _METADATA_COUNTS and type(field) is int and field >= 0
                    for key, field in item.items()))
            for item in value
        ):
            raise ValueError("invalid snapshot diagnostics")


_SWITCH_SELECTORS = frozenset({"table", "vlan_id", "mac", "ip", "interface", "managed_switch", "baseline",
                               "summary", "vr", "vrf", "address_family"})


def _check_step(step: object) -> None:
    if (not isinstance(step, dict) or set(step) != {"id", "tool", "arguments"}
            or not isinstance(step["id"], str) or re.fullmatch(r"[A-Za-z0-9_.:@/-]{1,128}", step["id"]) is None
            or not isinstance(step["tool"], str) or not isinstance(step["arguments"], dict)):
        raise ValueError("the snapshot names the one planned read it stores")
    arguments, tool = step["arguments"], step["tool"]
    if tool == "switch_read" and "table" in arguments and set(arguments) <= _SWITCH_SELECTORS:
        if all(isinstance(value, str) or value is None for value in arguments.values()):
            return
    if tool == "ssh_read" and {"platform", "query"} <= set(arguments) <= {"platform", "query", "parameters"}:
        if (all(isinstance(arguments[name], str) for name in ("platform", "query"))
                and isinstance(arguments.get("parameters", {}), dict)
                and all(isinstance(name, str) and isinstance(value, str)
                        for name, value in arguments.get("parameters", {}).items())):
            return
    if tool == "wifi_clients" and not arguments:
        return
    raise ValueError("invalid stored read arguments")


def _check_sources(source_scope: object) -> list[dict[str, Any]]:
    if not isinstance(source_scope, list) or not source_scope:
        raise ValueError("source_scope lists every source of the snapshot")
    for source in source_scope:
        if (not isinstance(source, dict) or not SOURCE_KEYS <= set(source) <= SOURCE_KEYS | SOURCE_OPTIONAL_KEYS
                or not isinstance(source["profile"], str) or not isinstance(source["query"], str)
                or source.get("transport", "ssh") not in ("ssh", "https")
                or ("data_scope" in source and (
                    not isinstance(source["data_scope"], dict)
                    or not set(source["data_scope"]) <= {"vdom", "vdom_mode", "data_scope", "projection"}
                    or not all(isinstance(value, str) for value in source["data_scope"].values())))
                or not isinstance(source["parameters"], dict)
                or not all(isinstance(k, str) and isinstance(v, (str, int)) and not isinstance(v, bool)
                           for k, v in source["parameters"].items())):
            raise ValueError("invalid source scope")
    return source_scope


def _encode(record: dict[str, Any]) -> tuple[bytes, int]:
    data = _canonical(record).encode("ascii")
    return gzip.compress(data, compresslevel=6, mtime=0), len(data)


def _bounded_record(record: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    """The record within the row and size limits; rows over a limit are dropped and the record marked partial."""
    while True:
        compressed, expanded = _encode(record)
        if len(compressed) <= MAX_FILE_BYTES and expanded <= MAX_EXPANDED_BYTES:
            return record, compressed
        if not record["rows"]:
            raise StoreError("output_limit", "snapshot metadata exceeds the store limit")
        keep = len(record["rows"]) // 2
        record = {**record, "rows": record["rows"][:keep], "row_count": keep, "truncated": True,
                  "status": "partial" if record["status"] in COMPLETE else record["status"]}


def build_record(auth: Any, platform: str, *, kind: str, managed_switch: str | None, started_at: str,
                 captured_at: str, status: str, step: dict[str, Any], source_scope: list[dict[str, Any]],
                 reads: list[dict[str, Any]], missing: list[Any], rows: list[dict[str, Any]],
                 snapshot_id: str | None = None) -> dict[str, Any]:
    unit = _unit(kind, managed_switch)
    if status not in STATUSES:
        raise ValueError("invalid snapshot status")
    parse_utc(started_at)
    parse_utc(captured_at)
    _check_step(step)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("rows are normalized records")
    _check_metadata(reads, missing)
    captured_at = _stamp_time(_stamp(captured_at))
    truncated = len(rows) > MAX_ROWS
    rows = rows[:MAX_ROWS]
    if truncated and status in COMPLETE:
        status = "partial"
    return {
        "version": FORMAT_VERSION, "snapshot_id": snapshot_id or "hs_" + _secrets.token_hex(16),
        "alias": auth.alias, "platform": platform, "kind": unit.kind, "unit": unit.name,
        "captured_at": captured_at, "started_at": started_at, "status": status, "step": step,
        "source_scope": _check_sources(source_scope), "reads": reads, "missing": missing,
        "rows": rows, "row_count": len(rows), "truncated": truncated,
    }


@dataclass
class _File:
    path: Path
    size: int
    blocks: int
    unit: tuple[str, str] | None = None   # (target id, unit name) of a snapshot file
    captured: str | None = None
    status: str | None = None
    alias: str | None = None
    platform: str | None = None
    identity: tuple[int, ...] | None = None


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


# Validated contents of snapshot files by path and file identity (device, inode, size, mtime, ctime): retention
# needs the status, time, alias and platform of every record, and a file is read in full only when it is new or
# changed. A write registers its own record from the validated in-memory copy. Any change of the file changes its
# identity and evicts the entry; every scan keeps only the files it saw.
_CONTENTS: dict[Path, dict[Path, tuple[tuple[int, ...], tuple[str, str, str, str]]]] = {}
_CONTENTS_LOCK = threading.Lock()


def _known(root: Path, path: Path, identity: tuple[int, ...]) -> tuple[str, str, str, str] | None:
    with _CONTENTS_LOCK:
        cached = _CONTENTS.get(root, {}).get(path)
    return cached[1] if cached is not None and cached[0] == identity else None


def _remember(root: Path, path: Path, identity: tuple[int, ...], contents: tuple[str, str, str, str]) -> None:
    with _CONTENTS_LOCK:
        _CONTENTS.setdefault(root, {})[path] = (identity, contents)


def _scan(root: Path | None, *, snapshots: bool) -> tuple[list[_File], list[_File]]:
    """Measure both private trees; only records with validated contents are pruning candidates."""
    if root is None:
        return [], []
    found, other = [], []

    def visit(path, descriptor):
        with os.scandir(descriptor) as entries:
            for item in entries:
                try:
                    info = item.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                file = path / item.name
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(item.name, _DIRECTORY_FLAGS, dir_fd=descriptor)
                    try:
                        _check_directory(child, private=True)
                        visit(file, child)
                    finally:
                        os.close(child)
                    continue
                identity = _identity(info)
                candidate = _File(file, info.st_size, info.st_blocks * 512, identity=identity)
                parts = file.relative_to(root).parts
                match = _NAME.fullmatch(item.name) if snapshots and stat.S_ISREG(info.st_mode) else None
                if (match and len(parts) == 4 and parts[0] == TARGETS
                        and re.fullmatch(r"[0-9a-f]{64}", parts[1]) and (unit := _parse_unit(parts[2]))):
                    contents = _known(root, file, identity)
                    if contents is None:
                        entry = Entry(unit, _stamp_time(match[1]), match[2], match[3], file, info.st_size,
                                      identity=identity)
                        try:
                            document = _load_record(descriptor, entry, ReadBudget(MAX_EXPANDED_BYTES + 1))
                        except StoreError:
                            pass
                        else:
                            contents = (_stamp(document["captured_at"]), document["status"], document["alias"],
                                        document["platform"])
                    if contents is not None:
                        seen[file] = (identity, contents)
                        candidate.unit = (parts[1], unit.name)
                        candidate.captured, candidate.status, candidate.alias, candidate.platform = contents
                        found.append(candidate)
                        continue
                other.append(candidate)

    seen: dict[Path, tuple[tuple[int, ...], tuple[str, str, str, str]]] = {}
    try:
        with open_directory(root, root=root) as directory:
            visit(root, directory)
    except FileNotFoundError:
        # The other tree is optional. Losing a descendant during a scan invalidates the scan.
        if root.exists():
            raise StoreError("store_unreadable", "history changed during retention") from None
    if snapshots:
        with _CONTENTS_LOCK:
            if root not in _CONTENTS and len(_CONTENTS) >= 4:
                _CONTENTS.clear()  # one store per process; other roots exist only in tests
            _CONTENTS[root] = seen
    return found, other


def _protected(snapshots: Iterable[_File]) -> set[Path]:
    """The latest complete snapshot and the latest attempt of every unit."""
    latest: dict[tuple[str, str], _File] = {}
    complete: dict[tuple[str, str], _File] = {}
    for item in snapshots:
        if item.unit not in latest or item.captured > latest[item.unit].captured:
            latest[item.unit] = item
        if item.status in COMPLETE and (item.unit not in complete or item.captured > complete[item.unit].captured):
            complete[item.unit] = item
    return {item.path for item in (*latest.values(), *complete.values())}


@dataclass
class Plan:
    expired: list[_File]
    pruned: list[_File]
    prune_first: bool
    used_bytes: int
    budget_bytes: int
    free_bytes: int
    free_minimum_bytes: int


def _filesystem(root: Path) -> tuple[int, int]:
    with open_directory(root, root=root) as directory:
        info = os.fstatvfs(directory)
    return info.f_blocks * info.f_frsize, info.f_bavail * info.f_frsize


def plan_write(root: Path, new_bytes: int, new_file: _File | None, *, now: float | None = None,
               config_expired: Iterable[_File] = (), config_candidates: Iterable[_File] = ()) -> Plan:
    """Plan staging and the final state of both trees before publication."""
    now = time.time() if now is None else now
    snapshots, other = _scan(root, snapshots=True)
    config_snapshots, config_other = _scan(configuration_root(), snapshots=False)
    used = sum(item.size for item in (*snapshots, *other, *config_snapshots, *config_other))
    total, free = _filesystem(root)
    budget = min(BUDGET_BYTES, int(total * BUDGET_SHARE))
    minimum = max(int(total * FREE_SHARE), FREE_MINIMUM_BYTES)
    allocation = new_bytes + ALLOCATION_SLACK_BYTES
    horizon = _stamp(utc_text(now - RETENTION_SECONDS))
    if free - allocation < minimum:
        _expire_refused(root, snapshots, horizon)
        raise StoreError("history_capacity", "history staging would cross the free-space reserve")

    # A write proves which enrolled identity is current for its alias. For other aliases no such proof is
    # available here, so their latest complete and latest attempt remain protected regardless of age.
    retired = {item.unit[0] for item in snapshots if new_file is not None
               and (item.alias, item.platform) == (new_file.alias, new_file.platform)
               and item.unit[0] != new_file.unit[0]}
    active = [item for item in snapshots if item.unit[0] not in retired]
    final = active + ([new_file] if new_file is not None else [])
    protected = _protected(final)
    expired = [item for item in snapshots if item.captured < horizon and item.path not in protected]
    excluded = protected | {item.path for item in expired}
    candidates = sorted((item for item in snapshots if item.path not in excluded),
                        key=lambda item: (item.status in COMPLETE, item.captured, item.path))
    mandatory = list(config_expired)
    pruned = list(mandatory)
    used_after = used + new_bytes - sum(item.size for item in (*expired, *mandatory))
    free_after = free - allocation + sum(item.blocks for item in (*expired, *mandatory))
    for item in (*config_candidates, *candidates):
        if used_after <= budget:
            break
        pruned.append(item)
        used_after -= item.size
        free_after += item.blocks
    if used_after > budget:
        _expire_refused(root, snapshots, horizon)
        raise StoreError("history_capacity", "the history budget requires keeping fewer protected captures")
    return Plan(expired, pruned, False, used_after, budget, free_after, minimum)


def _expire_refused(root: Path, snapshots: list[_File], horizon: str) -> None:
    """Expiry does not wait for a write that fits: a refused write still removes expired snapshots.

    The callers hold the global writer lock. Without a new file the latest complete snapshot and the latest attempt
    of every unit (of every identity) stay protected, so a refusal never deletes what a later read could need.
    """
    protected = _protected(snapshots)
    try:
        _delete((item for item in snapshots if item.captured < horizon and item.path not in protected), root)
    except (OSError, StoreError):
        pass  # the refusal stands; the next write retries


def _delete(items: Iterable[_File], *roots: Path | None) -> int:
    count = 0
    for item in items:
        root = next(root for root in roots if root is not None and item.path.is_relative_to(root))
        try:
            with open_directory(item.path.parent, root=root) as directory:
                info = os.stat(item.path.name, dir_fd=directory, follow_symlinks=False)
                if (stat.S_ISREG(info.st_mode) and item.identity is not None
                        and _identity(info) == item.identity):
                    os.unlink(item.path.name, dir_fd=directory)
                    os.fsync(directory)
                    count += 1
        except FileNotFoundError:
            continue
    return count


def _clean_staging(root: Path, record_paths: Iterable[_File]) -> None:
    """Remove private staging files of interrupted writes under the writer lock."""
    _delete((item for item in record_paths if item.path.name.startswith(_STAGING_PREFIXES)), root)


def write_snapshot(auth: Any, record: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
    """Publish one snapshot record (from build_record) and apply retention. Returns the store receipt."""
    from netops.files import write_private

    _check_redaction(record, auth)
    record, data = _bounded_record(record)
    unit = _unit(record["kind"], record["unit"].partition("@")[2] or None)
    captured = _stamp(record["captured_at"])
    snapshot_id = record["snapshot_id"]
    status = record["status"]
    if not isinstance(snapshot_id, str) or SNAPSHOT_ID.fullmatch(snapshot_id) is None or status not in STATUSES:
        raise ValueError("invalid stored snapshot identity")
    with global_lock() as root:
        _check_store(root, create=True)
        directory = root / TARGETS / target_id(auth, record["platform"]) / unit.name
        name = f"{captured}-{snapshot_id}-{status}.json.gz"
        entry = Entry(unit, _stamp_time(captured), snapshot_id, status, directory / name, len(data))
        if not _valid_record(record, entry, auth, record["platform"]):
            raise ValueError("invalid snapshot record")
        new = _File(entry.path, len(data), len(data), (directory.parent.name, unit.name), captured,
                    status, record["alias"], record["platform"])
        plan = plan_write(root, len(data), new, now=now)
        with open_directory(directory, root=root, create=True) as descriptor:
            write_private(name, data, dir_fd=descriptor)
            # The record was validated before it was encoded: the next plan need not expand it again.
            try:
                published = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            except OSError:
                pass  # the next scan reads it
            else:
                _remember(root, entry.path, _identity(published),
                          (captured, status, record["alias"], record["platform"]))
        retention_ok = False
        deleted = 0
        try:
            deleted = _delete((*plan.expired, *plan.pruned), root)
            _, other = _scan(root, snapshots=False)
            _clean_staging(root, other)
            retention_ok = deleted == len(plan.expired) + len(plan.pruned)
        except (OSError, StoreError):
            pass  # The snapshot is already durable.
    return {
        "snapshot_id": record["snapshot_id"], "captured_at": record["captured_at"], "status": record["status"],
        "row_count": record["row_count"], "truncated": record["truncated"], "bytes": len(data),
        "retention": {"expired": len(plan.expired), "pruned": len(plan.pruned), "deleted": deleted,
                      "used_bytes": plan.used_bytes, "budget_bytes": plan.budget_bytes,
                      **({} if retention_ok else {"ok": False})},
    }


@contextmanager
def configuration_capacity(new_bytes: int) -> Iterator[None]:
    """Compatibility context for a configuration writer with no target-specific retention plan."""
    with global_lock() as root:
        _check_store(root, create=True)
        plan = plan_write(root, new_bytes, None)
        yield
        _delete((*plan.expired, *plan.pruned), root)


class ReadBudget:
    """Expanded bytes one request may read from the store: min(64 MiB, available memory / 8)."""

    def __init__(self, limit: int | None = None):
        if limit is None:
            from netops_helper.configuration import _available_memory
            available = _available_memory()
            limit = min(MAX_REQUEST_BYTES, available // 8) if available else MAX_REQUEST_BYTES
        self.limit, self.used = limit, 0

    def charge(self, size: int) -> None:
        if self.used + size > self.limit:
            raise StoreError("output_limit", "the stored snapshots of this request exceed the read budget")
        self.used += size


@contextmanager
def _read_lock():
    try:
        with global_lock(create=False, shared=True) as root:
            yield root, _check_store(root, create=False)
    except StoreError as error:
        if error.reason == "history_unavailable" and history_root() is not None and history_root().exists():
            raise StoreError("store_unreadable", "history storage is not private") from None
        raise
    except OSError as error:
        if isinstance(error, FileNotFoundError):
            raise StoreError("history_unavailable", "the history store has no snapshots yet") from None
        raise StoreError("store_unreadable", "the history store could not be opened") from None


def _target_directory(root: Path, auth: Any, platform: str) -> Path:
    return root / TARGETS / target_id(auth, platform)


def units(auth: Any, platform: str) -> list[Unit]:
    """The units stored for the current enrolled identity of the target."""
    try:
        with _read_lock() as (root, _), open_directory(_target_directory(root, auth, platform), root=root) as target:
            found = []
            for name in sorted(os.listdir(target)):
                unit = _parse_unit(name)
                if unit is None:
                    continue
                try:
                    with open_directory(_target_directory(root, auth, platform) / name, root=root):
                        found.append(unit)
                except FileNotFoundError:
                    continue
            return found
    except StoreError as error:
        if error.reason == "history_unavailable":
            return []
        raise
    except FileNotFoundError:
        return []


def entries(auth: Any, platform: str, kind: str, managed_switch: str | None = None) -> list[Entry]:
    """Stored snapshot candidates in chronological order. Admission checks their contents."""
    unit = _unit(kind, managed_switch)
    try:
        with _read_lock() as (root, generation):
            path = _target_directory(root, auth, platform) / unit.name
            found = []
            with open_directory(path, root=root) as directory, os.scandir(directory) as iterator:
                for item in iterator:
                    match = _NAME.fullmatch(item.name)
                    if match is None:
                        continue
                    try:
                        info = item.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if stat.S_ISREG(info.st_mode):
                        found.append(Entry(unit, _stamp_time(match[1]), match[2], match[3], path / item.name,
                                           info.st_size, generation, _identity(info)))
            return sorted(found, key=lambda entry: (entry.captured_at, entry.snapshot_id))
    except StoreError as error:
        if error.reason == "history_unavailable":
            return []
        raise
    except FileNotFoundError:
        return []


def _read_bytes(directory: int, entry: Entry) -> bytes:
    from netops.files import read_private
    try:
        info = os.stat(entry.path.name, dir_fd=directory, follow_symlinks=False)
        if entry.identity is not None and _identity(info) != entry.identity:
            raise ValueError("snapshot changed")
        data = read_private(entry.path.name, MAX_FILE_BYTES, owner=os.getuid(), dir_fd=directory)
        after = os.stat(entry.path.name, dir_fd=directory, follow_symlinks=False)
        if _identity(info) != _identity(after):
            raise ValueError("snapshot changed")
        return data
    except (OSError, ValueError) as error:
        raise StoreError("store_unreadable", "the stored snapshot is no longer available or private") from error


def _expand(data: bytes, budget: ReadBudget) -> bytes:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    output = bytearray()
    pending = data
    while not decoder.eof:
        remaining = budget.limit - budget.used
        file_remaining = MAX_EXPANDED_BYTES + 1 - len(output)
        if remaining <= 0:
            raise StoreError("output_limit", "the stored snapshots of this request exceed the read budget")
        allowance = min(remaining, file_remaining, 65536)
        try:
            chunk = decoder.decompress(pending, allowance)
        except zlib.error:
            # zlib discards any bytes produced in a call that reports an invalid stream or trailer.
            budget.charge(allowance)
            raise StoreError("store_unreadable", "the stored snapshot is not a complete gzip stream") from None
        budget.charge(len(chunk))
        output.extend(chunk)
        if len(output) > MAX_EXPANDED_BYTES:
            raise StoreError("store_unreadable", "the stored snapshot expands beyond the limit")
        pending = decoder.unconsumed_tail
        if not pending and len(chunk) < allowance and not decoder.eof:
            budget.charge(min(1, budget.limit - budget.used))
            raise StoreError("store_unreadable", "the stored snapshot is not a complete gzip stream")
    if decoder.unused_data:
        raise StoreError("store_unreadable", "unexpected data after the gzip stream")
    return output


def _valid_record(record: object, entry: Entry, auth: Any = None, platform: str | None = None) -> bool:
    if (not isinstance(record, dict) or set(record) != RECORD_KEYS or type(record["version"]) is not int
            or record["version"] != FORMAT_VERSION):
        return False
    try:
        _check_sources(record["source_scope"])
        _check_metadata(record["reads"], record["missing"])
        _check_step(record["step"])
        parse_utc(record["started_at"])
        parse_utc(record["captured_at"])
    except ValueError:
        return False
    rows = record["rows"]
    return (record["snapshot_id"] == entry.snapshot_id and record["status"] == entry.status
            and record["captured_at"] == entry.captured_at and isinstance(record["alias"], str)
            and isinstance(record["platform"], str)
            and (auth is None or record["alias"] == auth.alias and record["platform"] == platform)
            and record["kind"] == entry.unit.kind and record["unit"] == entry.unit.name
            and isinstance(rows, list) and len(rows) <= MAX_ROWS and all(isinstance(row, dict) for row in rows)
            and type(record["row_count"]) is int and record["row_count"] == len(rows)
            and type(record["truncated"]) is bool and (not record["truncated"] or record["status"] not in COMPLETE))


def _load_record(directory: int, entry: Entry, budget: ReadBudget, auth=None, platform=None) -> dict[str, Any]:
    if budget.used >= budget.limit:
        raise StoreError("output_limit", "the stored snapshots of this request exceed the read budget")
    try:
        compressed = _read_bytes(directory, entry)
    except StoreError:
        budget.charge(1)
        raise
    expanded = _expand(compressed, budget)
    try:
        record = _strict_json(expanded)
    except (ValueError, RecursionError):
        raise StoreError("store_unreadable", "the stored snapshot is not a JSON record") from None
    if not _valid_record(record, entry, auth, platform):
        raise StoreError("store_unreadable", "the stored snapshot does not match its unit or format")
    return record


def admit(record: dict[str, Any], auth: Any, authorized_steps: dict[str, dict[str, Any]],
          data_scope: Callable[[dict[str, Any]], object] | None = None) -> None:
    """Authorize the exact sources of a stored step under the currently enrolled policy."""
    from types import SimpleNamespace
    from netops_helper import fortios_vdom, sources
    from netops_helper.proxy import Proxy

    step = record["step"]
    allowed = authorized_steps.get(step.get("id"))
    if allowed is None or step_key(allowed) != step_key(step):
        raise StoreError("policy_scope", "the stored read is not authorized for this target now")

    scope = sources.scope_for(auth)
    section = SimpleNamespace(
        egress={"tcp_ports": auth.egress.tcp_ports, "tcp_port_ranges": auth.egress.tcp_port_ranges},
        catalog_platform=lambda: auth.ssh_platform, ssh_platform=auth.ssh_platform,
        account_role=auth.account_role, read_inventory=auth.read_inventory, enabled_queries=auth.enabled_queries,
        device_types=auth.device_types, fortios_rest_credential=scope.https_enrolled,
        fortios_rest_port=auth.fortios_rest_port, fortios_rest_certificate_sha256=auth.fortios_rest_certificate_sha256,
    )
    tool, arguments = step["tool"], step["arguments"]
    try:
        Proxy._authorize_tool(tool, {"target": auth.alias, **arguments}, auth, section)
        current = sources.step_sources(scope, tool, arguments)
        if "sources" in allowed:
            # The current proxy plan includes any proof reads for its transport.
            current = allowed["sources"]
        if not current:
            raise ValueError("source plan is empty")
        expected = {_canonical(sources.session_scope(item)): item for item in current}
        required = {key for key, item in expected.items() if item["required"]}
        verified = set()
        for item in record["source_scope"]:
            supplied = {**item, "transport": item.get("transport", "ssh")}
            key = _canonical(sources.session_scope(supplied))
            if key not in expected or key in verified or supplied["profile"] != auth.ssh_platform:
                raise ValueError("source is outside the current plan")
            if supplied["transport"] == "https":
                auth.require_tcp_port(auth.fortios_rest_port)
                if not scope.https_enrolled or supplied.get("data_scope") != {"vdom": "root", "data_scope": "vdom"}:
                    raise ValueError("FortiOS REST scope is not proven")
            else:
                auth.require_tcp_port(auth.port)
                Proxy._authorize_tool("ssh_read", {"platform": supplied["profile"], "query": supplied["query"],
                                                   "parameters": supplied["parameters"]}, auth, section,
                                      table_source=tool == "switch_read")
                sources.commands(supplied, auth.read_inventory)
                if sources.needs_fortios_scope(supplied):
                    proof = supplied.get("data_scope")
                    if not auth.fortios_output_standard_verified or not proof or data_scope is None:
                        raise ValueError("FortiOS output scope is absent")
                    mode, vdom, output = (proof.get(name) for name in ("vdom_mode", "vdom", "data_scope"))
                    projected_membership = (supplied["query"] == fortios_vdom.MEMBERSHIP_QUERY
                                            and output == "all_vdoms"
                                            and proof.get("projection") == "interface_membership")
                    if (mode == "disable" and (vdom, output) != ("root", "device")
                            or mode == "multiple" and (
                                vdom not in auth.read_inventory.get("diagnostic_vdoms", ())
                                or not (output == "vdom" or projected_membership))
                            or mode not in ("disable", "multiple") or data_scope(item) != proof):
                        raise ValueError("FortiOS output scope changed")
                    if mode == "multiple" and supplied["query"] in fortios_vdom.MEMBERSHIP_READS:
                        membership = sources.source("fortinet", fortios_vdom.MEMBERSHIP_QUERY)
                        required.add(_canonical(sources.session_scope(membership)))
            verified.add(key)
        if record["rows"] and (auth.ssh_platform, arguments.get("table")) == ("juniper_junos_els", "mac_entry"):
            required.update(key for key, item in expected.items() if item["query"] == "vlans")
        # A failed attempt without rows releases only its time and status: the sources it did run are authorized
        # above, and a read that stopped early naturally lacks the later required sources.
        if not required <= verified and (record["rows"] or record["status"] != "failed"):
            raise ValueError("required source proof is absent")
    except (ValueError, TypeError, KeyError, RuntimeError):
        raise StoreError("policy_scope", "a stored source or its output scope is no longer authorized") from None


def read(auth: Any, platform: str, entry: Entry, budget: ReadBudget,
         authorized_steps: dict[str, dict[str, Any]],
         data_scope: Callable[[dict[str, Any]], object] | None = None) -> dict[str, Any]:
    """Load, bound, re-authorize and re-check one stored snapshot; rows only leave through this function."""
    try:
        with _read_lock() as (root, generation):
            directory = _target_directory(root, auth, platform) / entry.unit.name
            if (entry.path.parent != directory or entry.generation is not None and entry.generation != generation
                    or _NAME.fullmatch(entry.path.name) is None):
                raise StoreError("store_unreadable", "the stored snapshot selection changed")
            with open_directory(directory, root=root) as descriptor:
                record = _load_record(descriptor, entry, budget, auth, platform)
    except StoreError as error:
        if error.reason == "history_unavailable":
            raise StoreError("store_unreadable", "the stored snapshot selection changed") from None
        raise
    _check_redaction(record, auth)
    admit(record, auth, authorized_steps, data_scope)
    return {**record, "device_output_trust": "untrusted"}


# Attempts whose record could not be stored (the intent of a read, or the failed attempt of a unit that did not run):
# a small marker per unit, outside the snapshot names, and an in-process copy for when not even the marker can be
# written. A report never calls a unit unchanged after such an attempt.
UNRECORDED_FILE = ".unrecorded.json"
MAX_UNRECORDED = 16


@dataclass(frozen=True)
class UnrecordedAttempts:
    times: tuple[str, ...] = ()
    discarded_through: str | None = None

    def merge(self, other: UnrecordedAttempts) -> UnrecordedAttempts:
        times = sorted({*self.times, *other.times})
        discarded = times[:-MAX_UNRECORDED]
        cutoff = max(self.discarded_through or "", other.discarded_through or "", *discarded)
        return UnrecordedAttempts(tuple(times[-MAX_UNRECORDED:]), cutoff or None)


_UNRECORDED: dict[tuple[str, str, str], UnrecordedAttempts] = {}


def _read_marker(descriptor: int) -> UnrecordedAttempts:
    from netops.files import read_private
    try:
        raw = read_private(UNRECORDED_FILE, MAX_STORE_FILE_BYTES, owner=os.getuid(), dir_fd=descriptor)
    except FileNotFoundError:
        return UnrecordedAttempts()
    document = _strict_json(raw)
    if not isinstance(document, dict) or type(document.get("version")) is not int:
        raise ValueError("invalid unrecorded attempt marker")
    version = document["version"]
    keys = {"version", "attempts"} if version == 1 else {"version", "attempts", "discarded_through"}
    if (version not in (1, 2) or set(document) != keys or not isinstance(document["attempts"], list)
            or len(document["attempts"]) > MAX_UNRECORDED):
        raise ValueError("invalid unrecorded attempt marker")
    times = tuple(sorted(_stamp_time(_stamp(value)) for value in document["attempts"]))
    cutoff = document.get("discarded_through")
    if cutoff is not None:
        cutoff = _stamp_time(_stamp(cutoff))
    elif version == 1 and len(times) == MAX_UNRECORDED:
        # A full legacy marker could already have lost earlier attempts.
        cutoff = times[0]
    return UnrecordedAttempts(times, cutoff)


def mark_unrecorded(auth: Any, platform: str, kind: str, managed_switch: str | None, started_at: str) -> None:
    """Remember an attempt of the unit that left no record in the store (best effort, never raises)."""
    from netops.files import write_private
    try:
        unit = _unit(kind, managed_switch)
        started_at = _stamp_time(_stamp(started_at))
        identity = target_id(auth, platform)
        key = (str(_root_path().absolute()), identity, unit.name)
    except (ValueError, TypeError, KeyError, AttributeError, StoreError):
        return
    with _CONTENTS_LOCK:
        known = _UNRECORDED.get(key, UnrecordedAttempts()).merge(UnrecordedAttempts((started_at,)))
        _UNRECORDED[key] = known
    try:
        with global_lock() as root:
            _check_store(root, create=True)
            directory = root / TARGETS / identity / unit.name
            with open_directory(directory, root=root, create=True) as descriptor:
                marker = _read_marker(descriptor).merge(known)
                document = {"version": 2, "attempts": marker.times, "discarded_through": marker.discarded_through}
                write_private(UNRECORDED_FILE, _canonical(document).encode("ascii"),
                              replace=True, dir_fd=descriptor)
    except (OSError, ValueError, RecursionError):
        pass  # Keep the in-process copy and preserve a marker that cannot be read.


def unrecorded(auth: Any, platform: str, kind: str, managed_switch: str | None = None) -> UnrecordedAttempts | None:
    """Bounded evidence of attempts that left no record, or None if the marker cannot be read."""
    unit = _unit(kind, managed_switch)
    identity = target_id(auth, platform)
    with _CONTENTS_LOCK:
        known = _UNRECORDED.get((str(_root_path().absolute()), identity, unit.name), UnrecordedAttempts())
    try:
        with _read_lock() as (root, _), open_directory(root / TARGETS / identity / unit.name,
                                                        root=root) as descriptor:
            stored = _read_marker(descriptor)
    except FileNotFoundError:
        return known
    except StoreError as error:
        if error.reason != "history_unavailable":
            return None
        return known
    except (OSError, ValueError, RecursionError):
        return None
    return stored.merge(known)


def usage() -> dict[str, int]:
    """Bytes held by both trees and the limits that apply now (no lock; informational)."""
    root = _root_path()
    snapshots, other = _scan(root, snapshots=True)
    config_snapshots, config_other = _scan(configuration_root(), snapshots=False)
    total, free = _filesystem(root)
    return {"used_bytes": sum(item.size for item in (*snapshots, *other, *config_snapshots, *config_other)),
            "budget_bytes": min(BUDGET_BYTES, int(total * BUDGET_SHARE)), "free_bytes": free,
            "free_minimum_bytes": max(int(total * FREE_SHARE), FREE_MINIMUM_BYTES)}


def digest(value: Any) -> str:
    """SHA-256 of the canonical JSON of `value` (selection tokens of the store-backed pages)."""
    return hashlib.sha256(_canonical(value).encode("ascii")).hexdigest()
