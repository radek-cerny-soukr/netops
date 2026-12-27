"""Shared tool registration, progress, page metadata and result handling."""

from __future__ import annotations

import inspect
import json
import re
from collections.abc import Mapping
from contextvars import ContextVar
from typing import Any, Awaitable, Callable

from .config import (
    INVENTORY_GROUP_PATTERN, MAX_INVENTORY_GROUPS, RESERVED_INVENTORY_GROUPS,
    target_inventory_groups, valid_inventory_group,
)
from .progress_tools import PROGRESS_TOOLS, TARGET_PROGRESS, TRIAGE_PROGRESS

# Multi-target device reads and the most device reads (rate-limit slots) one call reserves on one target.
MULTI_TARGET = {"network_overview": 30, "history_capture": 16, "topology": 10}
if set(MULTI_TARGET) != TARGET_PROGRESS:
    raise RuntimeError("the multi-target tools differ from netops_core.progress_tools")


def multi_target_command_cap(tool: str, *, overrides: Mapping[str, int] | None = None) -> int:
    """Apply the selected platform's command caps to the shared reservation limits."""
    if overrides is not None and tool in overrides:
        return overrides[tool]
    return MULTI_TARGET[tool]


# Tools that read only the snapshot store: they never charge a rate-limit slot and never contact a device.
DISK_TOOLS = frozenset({"history_changes", "config_drift", "client_inventory"})
# Single-target configuration tools and the existing tool whose authorization they reuse.
CONFIGURATION_TOOLS = {"config_backup": "config_read", "config_drift": "config_diff"}
SNMP_TOOLS = frozenset({"snmp_get", "snmp_walk"})
# The role supplies a mapping from tool names to packages with TOOLS and optional PLANNERS.
NEW_TOOLS = frozenset({"history_capture", "history_changes", "config_backup", "config_drift",
                       "topology", "client_inventory"})
# Store-backed multi-target tools: the proxy plans and authorizes every selected target, the server reads the store.
DISK_SELECTION_TOOLS = frozenset({"history_changes", "client_inventory"})
# Tools whose public input schema refuses undeclared properties in the proxy and in the gateway worker.
STRICT_SCHEMA_TOOLS = frozenset({"network_overview", "switch_read", "snmp_walk", *NEW_TOOLS})
# Tools that report progress per processed target or device read.
MULTI_TARGET_PROGRESS = TARGET_PROGRESS
# Calls that may run for minutes: device-wide configuration captures.
CONFIGURATION_CALL_SECONDS = 650
LONG_TOOLS = frozenset({"config_backup", "config_drift"})
TOPOLOGY_SOURCES = ("snapshot", "live")
STEP_TOOLS = frozenset({"switch_read", "ssh_read", "wifi_clients"})

KIND_PATTERN = r"^[a-z0-9][a-z0-9_]{0,31}$"
MAX_KINDS = 16
MAX_MANAGED_SWITCHES = 16
UTC_PATTERN = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$"
RELATIVE_PATTERN = r"^[1-9][0-9]{0,3}[mhd]$"
SINCE_PATTERN = "(?:" + UTC_PATTERN[1:-1] + ")|(?:" + RELATIVE_PATTERN[1:-1] + ")"
SINCE_PATTERN = "^(?:" + SINCE_PATTERN + ")$"
SHA256_PATTERN = r"^[0-9a-f]{64}$"
SNAPSHOT_ID_PATTERN = r"^cfg_[0-9a-f]{32}$"
MAX_TIMEOUT_SECONDS = 120
MIN_TIMEOUT_SECONDS = 5
DEFAULT_TIMEOUT_SECONDS = 45
MAX_AGE_SECONDS = 90 * 86400
MIN_AGE_SECONDS = 60
# Changes and client rows per page; a page of store results is at most this many records.
MAX_RECORDS = 500


class PlanArgumentError(ValueError):
    """A planner refuses an argument of the whole call (for example an unknown snapshot kind)."""

    def __init__(self, field: str, hint: str | None = None):
        super().__init__(field)
        self.field, self.hint = field, hint


def check_limits(arguments: Mapping[str, Any], limits) -> None:
    """Whole numbers in bounds, (name, default, low, high) each; the hint names the bounds."""
    for name, default, low, high in limits:
        value = arguments.get(name, default)
        if type(value) is not int or not low <= value <= high:
            raise PlanArgumentError(name, "%s must be an integer from %d to %d" % (name, low, high))


_KIND = re.compile(KIND_PATTERN)
_UTC = re.compile(UTC_PATTERN)
_SINCE = re.compile(SINCE_PATTERN)
_SHA256 = re.compile(SHA256_PATTERN)
_SNAPSHOT_ID = re.compile(SNAPSHOT_ID_PATTERN)


def _callback(package: Any, table: str, name: str, positional: int) -> tuple[Any, str | None]:
    """Check the dispatch call without executing a callback or exposing its value in diagnostics."""
    callbacks = getattr(package, table, None)
    if not isinstance(callbacks, Mapping):
        return None, f"missing {table} mapping for {name}"
    label = f"{table}[{name}]"
    if name not in callbacks:
        return None, f"missing {label}"
    function = callbacks[name]
    if not callable(function):
        return None, f"{label} is not callable"
    try:
        inspect.signature(function).bind(*([None] * positional))
    except (TypeError, ValueError):
        return None, f"{label} has no verifiable signature accepting {positional} positional arguments"
    return function, None


def _implementation(tool: str, packages: Mapping[str, Any]):
    return _callback(packages.get(tool), "TOOLS", tool, 2 if tool in CONFIGURATION_TOOLS else 4)


def implementation(tool: str, packages: Mapping[str, Any]) -> Any:
    """Return a handler that accepts the tool's positional arguments, or None."""
    return _implementation(tool, packages)[0]


# Changes share the capture planner. Inventory has its own planner for its source kinds.
SCOPE_PLANNERS = {"history_capture": "history_capture", "history_changes": "history_capture",
                  "client_inventory": "client_inventory", "topology": "topology"}


def _planner(tool: str, packages: Mapping[str, Any]):
    name = SCOPE_PLANNERS.get(tool)
    if name is None:
        return None, None
    return _callback(packages.get(name), "PLANNERS", name, 2)


def planner(tool: str, packages: Mapping[str, Any]) -> Any:
    """Return the scope planner only when it accepts (scope, arguments)."""
    return _planner(tool, packages)[0]


def registration_errors(packages: Mapping[str, Any]) -> dict[str, str]:
    """Explain each hidden tool, including every user of a shared planner."""
    errors = {}
    for tool in NEW_TOOLS:
        reason = _implementation(tool, packages)[1] or _planner(tool, packages)[1]
        if reason:
            errors[tool] = reason
    return errors


def published(packages: Mapping[str, Any]) -> frozenset[str]:
    """The new tools that this build serves: implemented, and planned where the tool selects targets."""
    return NEW_TOOLS - unpublished(packages)


def unpublished(packages: Mapping[str, Any]) -> frozenset[str]:
    return frozenset(registration_errors(packages))


def disk_mode(tool: str, arguments: dict[str, Any]) -> bool:
    """True when this call reads only the store: a disk tool or a topology from stored snapshots."""
    return tool in DISK_TOOLS or tool == "topology" and arguments.get("source", "snapshot") != "live"


def live_multi_target(tool: str, arguments: dict[str, Any]) -> bool:
    """True when this call reads several targets live: it needs a request ID, a deadline and a reservation."""
    return tool in MULTI_TARGET and not disk_mode(tool, arguments)


def selection_tool(tool: str) -> bool:
    """Tools whose targets come from targets, groups and inventory_groups (one shared selection)."""
    return tool in MULTI_TARGET or tool in DISK_SELECTION_TOOLS


def valid_kind(value: object) -> bool:
    return isinstance(value, str) and _KIND.fullmatch(value) is not None


def _calendar(value: str) -> bool:
    """The date and time of an RFC 3339 UTC text exist (2025-02-30 and the seconds 60 and 61 do not)."""
    import time as _time
    from .utc import valid_seconds
    if not valid_seconds(value):
        return False
    try:
        _time.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return False
    return True


def valid_utc(value: object) -> bool:
    return isinstance(value, str) and _UTC.fullmatch(value) is not None and _calendar(value)


def valid_since(value: object) -> bool:
    return (isinstance(value, str) and _SINCE.fullmatch(value) is not None
            and (value[-1] in "mhd" or _calendar(value)))


def valid_sha256(value: object) -> bool:
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def valid_snapshot_id(value: object) -> bool:
    return isinstance(value, str) and _SNAPSHOT_ID.fullmatch(value) is not None


# Upper bounds for triage progress and default reservations when there is no target-specific plan.
TRIAGE_READS = {"triage_health": 10, "triage_routing": 5, "triage_vpn": 6, "triage_slb": 21, "network_overview": 30,
                "history_capture": 16, "topology": 10}
if set(TRIAGE_READS) != PROGRESS_TOOLS:
    raise RuntimeError("the progress plans differ from netops_core.progress_tools")

Report = Callable[[int, int, str], None]
Sink = Callable[[int, int, str], Awaitable[Any]]

_REPORT: ContextVar[Report | None] = ContextVar("netops_triage_report", default=None)
_TRANSPORT: ContextVar[Sink | None] = ContextVar("netops_triage_transport", default=None)


def bind(report: Report) -> Any:
    return _REPORT.set(report)


def unbind(token: Any) -> None:
    _REPORT.reset(token)


def bind_transport(sink: Sink) -> Any:
    """The embedding worker supplies its own way to deliver progress (it has no MCP request context)."""
    return _TRANSPORT.set(sink)


def unbind_transport(token: Any) -> None:
    _TRANSPORT.reset(token)


def transport() -> Sink | None:
    return _TRANSPORT.get()


class Steps:
    def __init__(self, tool: str, *, total: int | None = None) -> None:
        self.tool = tool
        self.total = TRIAGE_READS[tool] if total is None else total
        self.done = 0
        self._report = _REPORT.get()
        self._send("started")

    def read(self, label: str) -> None:
        self.done = min(self.done + 1, self.total)
        self._send(label)

    def _send(self, label: str) -> None:
        if self._report is None:
            return
        try:
            self._report(self.done, self.total, "%s: %d of at most %d reads (%s)" % (
                self.tool, self.done, self.total, label))
        except Exception:
            pass  # a broken progress channel never stops the triage


def report(done: int, total: int, message: str) -> None:
    sink = _REPORT.get()
    if sink is not None:
        sink(done, total, message)


# Protocol metadata of a paged read (ssh_read, schema_read, config_read, config_diff). The engine
# computes these numbers, the flag and the SHA-256 over text that it has already redacted; they carry no device data, so
# they are kept out of response redaction, which would otherwise turn a byte count or a hash
# that happens to contain a known secret into a marker and break the continuation.
PAGED_TOOLS = frozenset(("ssh_read", "schema_read"))
PAGE_METADATA = ("total_bytes", "offset", "returned_bytes", "next_offset", "complete", "content_sha256")
# Configuration pages (the export an Auditor imports) carry the same numbers and hashes without
# `complete`; their snapshot and filter digests are engine-computed too.
CONFIGURATION_PAGED_TOOLS = frozenset(("config_read", "config_diff", "config_drift"))
CONFIGURATION_PAGE_METADATA = ("total_bytes", "offset", "returned_bytes", "next_offset", "content_sha256")
CONFIGURATION_DIGESTS = ("snapshot_sha256", "filter_sha256")
_PAGE_DIGEST = re.compile(r"[0-9a-f]{64}")
# Structured pages read from the Helper's own snapshot store (history_changes, client_inventory). The window
# bounds, the selection token and the counters are computed by the Helper from its store, not from device text; a
# continuation must send them back unchanged, so redaction may not turn them into markers. `since_at` is
# present on history_changes pages only.
HISTORY_PAGED_TOOLS = frozenset(("history_changes", "client_inventory"))
HISTORY_PAGE_METADATA = ("as_of", "selection_sha256", "offset", "next_offset", "returned", "total")
HISTORY_OPTIONAL_METADATA = ("since_at",)
_PAGE_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")
# switch_read interface_errors: `counter_baseline` is an engine-built token (base64url of compressed,
# already redacted integers and port names) that the client passes back unchanged as `baseline`.
# Response redaction of the opaque text would break the next delta, so it is kept out like a hash.
BASELINE_TOOLS = frozenset(("switch_read",))
BASELINE_METADATA = ("counter_baseline",)
BASELINE_PATTERN = r"nb1\.[A-Za-z0-9_-]{8,32000}"
_BASELINE = re.compile(BASELINE_PATTERN)


def _count(value: object) -> bool:
    return type(value) is int and value >= 0


def _digest(value: object) -> bool:
    return isinstance(value, str) and _PAGE_DIGEST.fullmatch(value) is not None


def _utc(value: object) -> bool:
    return isinstance(value, str) and _PAGE_UTC.fullmatch(value) is not None


def _history_metadata(structured: object) -> dict[str, Any] | None:
    if not isinstance(structured, dict) or structured.get("ok") is not True:
        return None
    if not all(name in structured for name in HISTORY_PAGE_METADATA):
        return None
    metadata = {name: structured[name] for name in HISTORY_PAGE_METADATA}
    metadata.update((name, structured[name]) for name in HISTORY_OPTIONAL_METADATA if name in structured)
    offset, next_offset = metadata["offset"], metadata["next_offset"]
    if not (
        _utc(metadata["as_of"]) and ("since_at" not in metadata or _utc(metadata["since_at"]))
        and _digest(metadata["selection_sha256"])
        and _count(offset) and _count(metadata["returned"]) and _count(metadata["total"])
        and (next_offset is None or (_count(next_offset) and next_offset > offset))
    ):
        return None
    return metadata


def page_metadata(structured: object, tool: str = "ssh_read") -> dict[str, Any] | None:
    """The typed metadata of a successful page of `tool`, or None when any field has another shape."""
    if tool in HISTORY_PAGED_TOOLS:
        return _history_metadata(structured)
    if tool in BASELINE_TOOLS:
        if not isinstance(structured, dict) or structured.get("ok") is not True:
            return None
        token = structured.get("counter_baseline")
        return {"counter_baseline": token} if isinstance(token, str) and _BASELINE.fullmatch(token) else None
    if tool in CONFIGURATION_PAGED_TOOLS:
        names = CONFIGURATION_PAGE_METADATA
    elif tool in PAGED_TOOLS:
        names = PAGE_METADATA
    else:
        return None
    if not isinstance(structured, dict) or structured.get("ok") is not True:
        return None
    if not all(name in structured for name in names):
        return None
    metadata = {name: structured[name] for name in names}
    next_offset = metadata["next_offset"]
    if not (
        _count(metadata["total_bytes"]) and _count(metadata["offset"])
        and _count(metadata["returned_bytes"])
        and (next_offset is None or (_count(next_offset) and next_offset > 0))
        and ("complete" not in metadata or type(metadata["complete"]) is bool)
        and _digest(metadata["content_sha256"])
    ):
        return None
    if tool in CONFIGURATION_PAGED_TOOLS:
        for name in CONFIGURATION_DIGESTS:
            if name in structured:
                if not _digest(structured[name]):
                    return None
                metadata[name] = structured[name]
    return metadata


def json_object(text: str) -> dict[str, Any] | None:
    """`text` decoded when it is one JSON object, else None."""
    try:
        decoded = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return decoded if isinstance(decoded, dict) else None


def _text_document(item: object) -> dict[str, Any] | None:
    if not isinstance(item, dict) or item.get("type") != "text" or not isinstance(item.get("text"), str):
        return None
    return json_object(item["text"])


def _with_metadata(document: dict[str, Any], order: list[str], metadata: dict[str, Any]) -> dict[str, Any]:
    restored = {name: metadata[name] if name in metadata else document[name]
                for name in order if name in metadata or name in document}
    restored.update((name, value) for name, value in document.items() if name not in restored)
    return restored


def strip_page_metadata(result: dict[str, Any], metadata: dict[str, Any], *, match=None):
    """Copy of an MCP tool result without the page metadata, and a function that puts it back.

    The metadata is removed from `structuredContent` and from every JSON text item, so no
    redaction layer sees it; `restore(result)` writes it back in place, at the original key
    positions. A text item that is no longer a JSON object after redaction stays without it.
    """
    stripped = dict(result)
    orders: dict[Any, list[str]] = {}
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        orders["structured"] = list(structured)
        stripped["structuredContent"] = {name: value for name, value in structured.items()
                                         if name not in metadata}
    content = result.get("content")
    if isinstance(content, list):
        stripped["content"] = list(content)
        for index, item in enumerate(content):
            document = _text_document(item)
            if document is None or (match and any(document.get(name) != value for name, value in match.items())):
                continue
            orders[index] = list(document)
            text = json.dumps({name: value for name, value in document.items() if name not in metadata},
                              separators=(",", ":"), ensure_ascii=item["text"].isascii())
            stripped["content"][index] = {**item, "text": text}

    def restore(cleaned: dict[str, Any]) -> dict[str, Any]:
        structured = cleaned.get("structuredContent")
        if "structured" in orders and isinstance(structured, dict):
            cleaned["structuredContent"] = _with_metadata(structured, orders["structured"], metadata)
        content = cleaned.get("content")
        for index, order in orders.items():
            if index == "structured" or not isinstance(content, list) or index >= len(content):
                continue
            document = _text_document(content[index])
            if document is None:
                continue
            text = json.dumps(_with_metadata(document, order, metadata), separators=(",", ":"),
                              ensure_ascii=content[index]["text"].isascii())
            content[index] = {**content[index], "text": text}
        return cleaned

    return stripped, restore


# Result handling for Admin changesets and vault-backed object removal.
ADMIN_CHANGESET_UNDO = "admin_changeset_undo"
ADMIN_CHANGESET_WRITES = frozenset({"admin_changeset_apply", ADMIN_CHANGESET_UNDO})
ADMIN_FAILED = frozenset({"rejected", "unknown", "reverted", "revert-failed"})


def tool_failed(role, name, result):
    if result.get("isError") is True:
        return True
    payload = result.get("structuredContent")
    if not isinstance(payload, dict):
        return role == "admin" and name == ADMIN_CHANGESET_UNDO
    if role == "helper":
        return payload.get("ok") is False
    if role == "admin":
        outcome = payload.get("result")
        if outcome == "unknown-operation":
            return True
        if name == "admin_status":
            return False
        if name == "admin_doctor":
            return (payload.get("local_ready") is False if payload.get("scope") == "local"
                    else payload.get("ready") is False) or outcome == "rejected"
        # a changeset whose record could not be persisted is unknown whatever its result says
        if name in ADMIN_CHANGESET_WRITES and payload.get("record_persisted") is False:
            return True
        if name == ADMIN_CHANGESET_UNDO:
            # the return of a changeset succeeds only with reverted
            return outcome != "reverted"
        if name == "admin_undo" and payload.get("kind") == "secret-remove":
            return outcome in ADMIN_FAILED or outcome == "not_removed"
        return outcome in ADMIN_FAILED
    return False
