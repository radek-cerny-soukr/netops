"""Publish and consult the private, read-only projection of Admin's audit coverage."""
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
import re

from netops.files import MAX_MESSAGE, read_private, write_private
from ..history import store

_NAME = "admin-ledger.json"
_MARGIN = 5
_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_PIN = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_CHANGE_ID = re.compile(r"[0-9a-f]{32}")
_FIELDS = {"start": {"op"}, "change": set(), "step": {"step"}, "result": {"status", "result"},
           "certificate-import": {"status"}, "administrative": {"action"}, "delivery": set(),
           "exos-maintenance": {"action", "status"}, "exos-restore": {"action", "status"},
           "poe-status": {"result", "reason_code"},
           "preview-rejected": {"platform", "table", "op", "reason_code"},
           "changeset-preview": {"changeset_id", "phase", "result"},
           "changeset-start": {"changeset_id", "phase", "run"},
           "changeset-step": {"changeset_id", "phase", "run", "state"},
           "changeset-result": {"changeset_id", "phase", "run", "result"}}
_CHANGESET_WIDE = {"changeset-preview", "changeset-start", "changeset-result"}
_EXOS_OPERATIONS = {"exos-maintenance", "exos-restore"}
_OPERATION_EVENTS = {"start", "change", "step", "result", "administrative", "certificate-import"} | _EXOS_OPERATIONS
_BASE_EVENT = {"event", "at", "device", "change_id"}


@dataclass(frozen=True)
class Cursor:
    revision: str | None
    size: int


def _hash(value):
    return hashlib.sha256(value).hexdigest()


def _timestamp(value):
    if type(value) is not str or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value) is None:
        raise ValueError("invalid ledger timestamp")
    return int(datetime.fromisoformat(value[:-1] + "+00:00").timestamp())


def _int(value):
    return type(value) is int and value >= 0


def _ident(value):
    return (type(value) is list and len(value) == 3 and type(value[0]) is str and 1 <= len(value[0]) <= 253
            and all(33 <= ord(c) <= 126 for c in value[0]) and type(value[1]) is int and 1 <= value[1] <= 65535
            and type(value[2]) is str and _PIN.fullmatch(value[2]) is not None)


def _event(event):
    if type(event) is not dict or not _BASE_EVENT <= set(event):
        raise ValueError("invalid ledger event")
    kind, alias, change = (event[name] for name in ("event", "device", "change_id"))
    if (kind not in _FIELDS or set(event) - _BASE_EVENT - _FIELDS[kind]
            or (alias is not None if kind in _CHANGESET_WIDE else
                type(alias) is not str or not _ALIAS.fullmatch(alias))
            or (change is not None and (type(change) is not str or not _CHANGE_ID.fullmatch(change)))
            or (kind in ("start", "change", "step", "result") and change is None)
            or (kind == "step" and not event.get("step"))):
        raise ValueError("invalid ledger event")
    _timestamp(event["at"])
    for name in set(event) - _BASE_EVENT:
        if type(event[name]) is not str or re.fullmatch(r"[\x20-\x7e]{0,200}", event[name]) is None:
            raise ValueError("invalid projected value")


def _validate(document, *, published):
    state = document.get("admin")
    if state in ("disabled", "unavailable"):
        if set(document) not in ({"admin"}, {"admin", "complete_tail"}) or document.get("complete_tail", False) is not False:
            raise ValueError("invalid unavailable ledger")
        return
    keys = {"admin", "inode", "size", "prefix_sha256", "cutoff_at", "complete_tail", "events", "config_revision"}
    keys |= {"devices"} if published else {"devices", "previous_size", "previous_prefix_sha256"}
    if (state != "enabled" or set(document) != keys or document["complete_tail"] is not True
            or type(document["inode"]) is not list or len(document["inode"]) != 2
            or not all(_int(i) for i in document["inode"]) or not _int(document["size"])
            or not _int(document["cutoff_at"]) or type(document["prefix_sha256"]) is not str
            or not _DIGEST.fullmatch(document["prefix_sha256"]) or type(document["config_revision"]) is not list
            or len(document["config_revision"]) != 5 or not all(_int(i) for i in document["config_revision"])
            or type(document["events"]) is not list or type(document["devices"]) is not dict):
        raise ValueError("invalid Admin ledger")
    for alias, value in document["devices"].items():
        if not _ALIAS.fullmatch(alias):
            raise ValueError("invalid device alias")
        if published:
            if type(value) is not dict or value.get("status") not in ("mapped", "identity_mismatch"):
                raise ValueError("invalid device mapping")
            if value["status"] == "mapped" and (set(value) != {"status", "identity", "covered_from"}
                    or not _ident(value.get("identity")) or not _int(value.get("covered_from"))
                    or value["covered_from"] > document["cutoff_at"]):
                raise ValueError("invalid mapping coverage")
            if value["status"] == "identity_mismatch" and set(value) != {"status"}:
                raise ValueError("invalid device mismatch")
        elif not _ident(value):
            raise ValueError("invalid Admin identity")
    for event in document["events"]:
        _event(event)
    if not published:
        prefix = document["previous_prefix_sha256"]
        if not _int(document["previous_size"]) or (prefix is not None and (type(prefix) is not str or not _DIGEST.fullmatch(prefix))):
            raise ValueError("invalid prefix checkpoint")


def _load(directory):
    try:
        raw = read_private(_NAME, MAX_MESSAGE, owner=os.getuid(), dir_fd=directory)
    except FileNotFoundError:
        return None, None
    revision = _hash(raw)
    try:
        document = store._strict_json(raw)
        _validate(document, published=True)
    except (ValueError, AttributeError, TypeError, KeyError, OverflowError, RecursionError):
        return revision, {"admin": "unavailable"}
    return revision, document


def read_cursor():
    """Read the publication revision and the audit prefix length as the Helper UID."""
    root = store.history_root()
    if root is not None:
        try:
            with store.open_directory(root, root=root) as directory:
                revision, document = _load(directory)
                return Cursor(revision, document.get("size", 0) if document else 0)
        except FileNotFoundError:
            pass
    return Cursor(None, 0)


def _prepare(projection, previous, helper_identities):
    if projection["admin"] != "enabled":
        return {"admin": projection["admin"]}, False
    cutoff = projection["cutoff_at"]
    previous_enabled = previous is not None and previous["admin"] == "enabled"
    if previous_enabled and cutoff < previous["cutoff_at"]:
        return None, False
    continuous = previous_enabled and (
        previous["inode"] == projection["inode"] and previous["size"] <= projection["size"]
        and previous["prefix_sha256"] == projection["previous_prefix_sha256"]
        and previous["size"] == projection["previous_size"]
        and previous["config_revision"] == projection["config_revision"]
    )
    devices = {}
    for alias, identity in projection["devices"].items():
        helper = helper_identities.get(alias)
        if helper is None:
            continue
        if list(helper) != identity:
            devices[alias] = {"status": "identity_mismatch"}
            continue
        old_mapping = previous["devices"].get(alias, {}) if continuous else {}
        start = old_mapping["covered_from"] if old_mapping.get("identity") == identity else cutoff
        devices[alias] = {"status": "mapped", "identity": identity, "covered_from": start}
    return {key: value for key, value in projection.items()
            if key not in ("devices", "previous_size", "previous_prefix_sha256")} | {"devices": devices}, continuous


def publish(raw, expected, helper_identities):
    """Publish as Helper UID with compare-and-swap against the revision used for projection."""
    if type(raw) is bytes and len(raw) <= MAX_MESSAGE:
        try:
            projection = store._strict_json(raw)
            _validate(projection, published=False)
        except (ValueError, AttributeError, TypeError, KeyError, OverflowError, RecursionError):
            projection = {"admin": "unavailable"}
    else:
        projection = {"admin": "unavailable"}
    with store.global_lock() as root, store.open_directory(root, root=root) as directory:
        revision, previous = _load(directory)
        if revision != expected.revision or (projection["admin"] == "enabled" and projection["previous_size"] != expected.size):
            return {"status": "superseded"}
        prepared, continuous = _prepare(projection, previous, helper_identities)
        if prepared is None:
            return {"status": "superseded"}
        data = json.dumps(prepared, separators=(",", ":")).encode()
        if len(data) > MAX_MESSAGE:
            data = b'{"admin":"unavailable"}'
            prepared = {"admin": "unavailable"}
        try:
            plan = store.plan_write(root, len(data), None)
            if plan.used_bytes + sum(item.size for item in (*plan.expired, *plan.pruned)) > plan.budget_bytes:
                raise store.StoreError("history_capacity")
        except store.StoreError as error:
            # The existing cursor must not be extended past covered_until when staging is refused.
            return {"status": "unavailable", "reason": error.reason}
        write_private(_NAME, data, replace=True, dir_fd=directory)
    return {"status": prepared["admin"], "continuity": continuous}


def _unavailable(reason):
    return {"status": "admin_correlation_unavailable", "reason": reason}


def _intervals(events, end):
    """Reconstruct each operation, including recoveries using an already closed change ID."""
    active, finished, boundaries = {}, [], []
    previous = None
    for event in events:
        if event["event"] not in _OPERATION_EVENTS:
            continue
        at = _timestamp(event["at"])
        if previous is not None and at < previous:
            return None, "time_ambiguous"
        previous = at
        boundaries.append(at)
        change, kind = event["change_id"], event["event"]
        if kind == "start":
            if change in active and at <= end:
                return None, "audit_unreadable"
            active[change] = at
        elif kind == "step" and event["step"] == "recovery_start":
            active.setdefault(change, at)
        elif kind == "step" and change not in active and at <= end:
            return None, "audit_unreadable"
        elif kind == "result":
            start = active.pop(change, None)
            if start is None:
                if at <= end:
                    return None, "audit_unreadable"
            else:
                finished.append((start, at, change))
        elif kind in ("administrative", "certificate-import"):
            finished.append((at, at, change))
        elif kind in _EXOS_OPERATIONS:
            action = event.get("action")
            status = event.get("status")
            if not action or status not in {"started", "confirmed", "restarting", "unknown", "refused", "incomplete"}:
                return None, "audit_unreadable"
            operation = (kind, action)
            if status == "started":
                active.setdefault(operation, at)
            else:
                finished.append((active.pop(operation, at), at, None))
    if any(start <= end for start in active.values()):
        return None, "operation_unfinished"
    return (finished, boundaries), None


def correlate(auth, base_started_at, other_at, *, base_captured_at=None):
    """Correlate the window (B.started_at - margin, E.captured_at + margin] with Admin's audit.

    The base backup B is read from the device over a period that ends at B.captured_at; a change
    Admin makes after B.started_at may be missing from B. A backup without a recorded start time
    cannot bound the window and is reported as time_ambiguous.
    """
    if base_started_at is None:
        return _unavailable("time_ambiguous")
    try:
        base, end = _timestamp(base_started_at), _timestamp(other_at)
        if base >= end or (base_captured_at is not None and not base <= _timestamp(base_captured_at) < end):
            return _unavailable("time_ambiguous")
        root = store.history_root()
        if root is None:
            return _unavailable("ledger_missing")
        with store.open_directory(root, root=root) as directory:
            _, document = _load(directory)
    except FileNotFoundError:
        return _unavailable("ledger_missing")
    except (OSError, ValueError, RuntimeError):
        return _unavailable("audit_unreadable")
    if document is None:
        return _unavailable("ledger_missing")
    if document["admin"] != "enabled":
        return _unavailable("admin_disabled" if document["admin"] == "disabled" else "audit_unreadable")
    mapping = document["devices"].get(auth.alias)
    if mapping is None:
        return _unavailable("unmapped")
    if mapping.get("identity") != [auth.host, auth.port, auth.host_key_fingerprint]:
        return _unavailable("identity_mismatch")
    if mapping["covered_from"] > base - _MARGIN:
        return _unavailable("coverage_after_base")
    if document["cutoff_at"] < end + _MARGIN:
        return _unavailable("ledger_stale")
    reconstructed, reason = _intervals((item for item in document["events"] if item["device"] == auth.alias), end)
    if reason:
        return _unavailable(reason)
    intervals, boundaries = reconstructed
    if any(abs(at - base) <= _MARGIN or abs(at - end) <= _MARGIN for at in boundaries):
        return _unavailable("time_ambiguous")
    overlap = [change for start, finish, change in intervals if start <= end and finish > base]
    if overlap:
        return {"status": "admin_operation_in_window",
                "admin_operation_in_window": sorted({change for change in overlap if change is not None})}
    return {"status": "no_admin_operation"}
