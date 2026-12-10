"""Strict views of ``fortios_diagnostics``, ``schema_read`` and ``switch_read`` (disclosure mode ``strict``).

* ``fortios_diagnostics``: every recipe names its class with the values of the catalogue attribute ``visibility``
  (``RECIPE_VISIBILITY``). A ``facts`` recipe keeps the standard result; a ``log`` recipe is projected by the log
  grammar of the platform (hidden like ``opaque`` without one); for the other classes every line of the returned
  text becomes the opaque line marker. Only the result metadata stays besides the projected text. A recipe without a
  class is hidden the same way with coverage ``unclassified``.
* ``schema_read``: ``opaque`` until its content is verified. The projection runs over the whole standard document,
  so the strict pages have their own offsets and ``content_sha256`` and continue from their own view.
* ``switch_read``: the class of the catalogue queries the table was read from (``sources``). When every source is a
  ``facts`` query the standard result stays; otherwise the records, unparsed lines and other device values are left
  out and only the read metadata stays.

In the standard mode every tool returns its standard result unchanged.
"""
from __future__ import annotations

import hashlib
import time
from typing import Any, Callable, Mapping

from netops_core import disclosure_strict
from netops_core.platforms import normalize as core_platform

from . import disclosure, read_visibility
from .query_catalog.model import VISIBILITY_CLASSES

FACTS, CONFIG, LOG, OPAQUE = VISIBILITY_CLASSES
UNCLASSIFIED = read_visibility.UNCLASSIFIED

# The class of each diagnostic recipe per profile. Logs of a platform without a log grammar are opaque;
# a recipe whose output can carry free text (debug traces, packet decodes, HTTP answers, process lists,
# configuration) is opaque.
RECIPE_VISIBILITY = {
    "fortinet": {
        "ping": FACTS, "traceroute": FACTS, "speedtest": FACTS, "sessions": FACTS,
        "logs": LOG, "flow": OPAQUE, "sniffer": OPAQUE,
    },
    "fortiadc": {
        "ping": FACTS, "traceroute": FACTS, "nslookup": FACTS, "session_list": FACTS, "persistence_list": FACTS,
        "http_probe": OPAQUE, "health_check_verify": OPAQUE, "packet_capture": OPAQUE,
        "disk_usage": OPAQUE, "ntp_status": OPAQUE, "admin_sessions": OPAQUE,
        "system_event_logs": OPAQUE, "waf_attack_logs": OPAQUE, "health_check_event_logs": OPAQUE,
        "admin_event_logs": OPAQUE, "configuration_event_logs": OPAQUE, "slb_http_traffic_logs": OPAQUE,
        "slb_layer4_traffic_logs": OPAQUE,
    },
}
# Result fields of a diagnostic that carry no device text: states, counts, flags and the caller's own selectors.
DIAGNOSTIC_METADATA = read_visibility.RESULT_METADATA | {
    "recipe", "vdom", "state", "log_state", "trace_state", "cleanup", "deadline_reached", "termination_verified",
    "truncated", "more_pages", "start_line", "next_start_line", "count_applied", "count_requested", "count_truncated",
    "fixed_ping_packets", "line_count", "loaded_records", "returned_records", "found", "loaded", "matched",
    "returned", "searched_percent", "sessions_omitted", "packets_returned", "device_dropped", "device_received",
    "discarded_lines", "permission_denied", "header_only", "window", "virtual_server", "source_address",
    "interface",
}
SCHEMA_METADATA = frozenset({
    "ok", "target", "platform", "query", "error_code", "error", "reason", "schema_sha256", "pagination_source",
})
SWITCH_METADATA = frozenset({
    "ok", "target", "table", "status", "schema_version", "profile", "error_code", "error", "reason",
    "failed_step", "managed_switch", "firmware_support", "device_output_trust", "page", "has_more", "next",
})
SWITCH_COVERAGE = ("complete", "parsed_records", "unparsed_lines", "returned")
_SCHEMA_VIEW = "schema_read"


def _strict() -> dict[str, Any]:
    return {"strict_layer": disclosure_strict.strict_layer()}


def _kept(result: Mapping[str, Any], names) -> dict[str, Any]:
    return {key: value for key, value in result.items() if key in names}


def recipe_visibility(profile: str | None, recipe: str) -> str | None:
    """The class of a diagnostic recipe; None for a recipe without a valid class."""
    value = RECIPE_VISIBILITY.get(profile or "", {}).get(recipe)
    return value if value in VISIBILITY_CLASSES else None


def hidden_text(profile: str | None, kind: str | None, text: str):
    """The strict view of a text of a class other than facts: a log text is projected by the log grammar of the
    platform, every line of any other text is the opaque line marker."""
    platform = core_platform(profile or "")
    if kind == LOG:
        return read_visibility.project_log(platform, text)
    if kind in (CONFIG, OPAQUE):
        return read_visibility._hidden(platform, text, OPAQUE, kind)
    return read_visibility._hidden(platform, text, UNCLASSIFIED, UNCLASSIFIED)


def fortios_diagnostics(target: str, profile: str | None, recipe: str, result: dict[str, Any]) -> dict[str, Any]:
    """The diagnostic result in the effective disclosure mode of the target."""
    if disclosure.mode(target) != disclosure.STRICT:
        return result
    kind = recipe_visibility(profile, recipe)
    if kind == FACTS:
        return {**result, **_strict(), "strict_coverage": FACTS}
    projected = _kept(result, DIAGNOSTIC_METADATA)
    view = hidden_text(profile, kind, result.get("untrusted_device_output") or "")
    if isinstance(result.get("untrusted_device_output"), str):
        projected.update(
            untrusted_device_output=view.text, returned_bytes=len(view.text.encode("utf-8")),
            content_sha256=hashlib.sha256(view.text.encode("utf-8")).hexdigest(),
        )
    return {**projected, "strict_layer": view.strict_layer, "strict_coverage": view.coverage}


def schema_read(
    auth: Any, target: str, path: str, view: str, vdom: str | None, owners: list[str] | None, offset: int,
    max_bytes: int, content_sha256: str | None = None, *, read: Callable[..., dict] | None = None,
) -> dict[str, Any]:
    """``schema_read`` in the effective disclosure mode of the target (strict: opaque)."""
    from . import engine

    read = read or engine.schema_read
    if disclosure.mode(target) != disclosure.STRICT:
        return read(auth, path, view, vdom, owners, offset, max_bytes, content_sha256)
    offset, max_bytes = engine._validate_pagination(offset, max_bytes)
    arguments = {"path": path, "view": view, "vdom": vdom, "owners": owners}
    if offset:
        if not engine._named_snapshot(content_sha256):
            raise engine._pagination_refused(engine._SCHEMA_SNAPSHOT_UNNAMED)
        key = (_SCHEMA_VIEW, *engine._schema_continuation_key(auth, arguments), content_sha256)
        stored = read_visibility._load(key, auth.redaction_secrets)
        if stored is None:
            raise engine._pagination_refused(engine._SCHEMA_SNAPSHOT_EXPIRED)
        return read_visibility._page(stored, engine._page_text(stored.text, offset, max_bytes, whole_lines=True),
                                     "cached")
    result = read(auth, path, view, vdom, owners, 0, max_bytes, content_sha256)
    if "content_sha256" not in result:
        projection = hidden_text("fortinet", OPAQUE, "")
        return {**_kept(result, SCHEMA_METADATA), **read_visibility._strict_fields(projection)}
    text = result.get("untrusted_device_output", "")
    if result.get("next_offset") is not None:
        # The whole standard document from the engine snapshot of this first page.
        state = engine._schema_continuation_key(auth, arguments)
        cached = engine._load_continuation((*state, result["content_sha256"]), auth)
        if cached is None:
            raise engine._pagination_refused(engine._SCHEMA_SNAPSHOT_EXPIRED)
        text = cached[1]
    projection = hidden_text("fortinet", OPAQUE, text)
    metadata = {key: value for key, value in _kept(result, SCHEMA_METADATA).items()
                if key not in read_visibility.PAGE_FIELDS}
    stored = read_visibility._View(time.monotonic() + engine._SSH_CACHE_TTL_SECONDS, projection.text, metadata,
                                   read_visibility._strict_fields(projection), True,
                                   frozenset(auth.redaction_secrets))
    page = engine._page_text(projection.text, 0, max_bytes, whole_lines=True)
    if page["next_offset"] is not None:
        key = (_SCHEMA_VIEW, *engine._schema_continuation_key(auth, arguments), page["content_sha256"])
        read_visibility._store(key, stored)
    return read_visibility._page(stored, page, "fresh")


def switch_classes(profile: str | None, result: Mapping[str, Any]) -> list[str | None]:
    """The class of every source of a table result (None for a source that is no classified catalogue query)."""
    sources = result.get("sources")
    if not isinstance(sources, list):
        return []
    return [read_visibility.visibility(profile, source["query"])
            if profile and isinstance(source, dict) and isinstance(source.get("query"), str) else None
            for source in sources]


def switch_read(target: str, profile: str | None, result: dict[str, Any]) -> dict[str, Any]:
    """The table result in the effective disclosure mode of the target."""
    if disclosure.mode(target) != disclosure.STRICT:
        return result
    classes = switch_classes(profile, result)
    if classes and all(kind == FACTS for kind in classes):
        return {**result, **_strict(), "strict_coverage": FACTS}
    projected = _kept(result, SWITCH_METADATA)
    if isinstance(result.get("sources"), list):
        projected["sources"] = [
            {key: source[key] for key in ("query", "status") if isinstance(source.get(key), str)}
            for source in result["sources"] if isinstance(source, dict)]
    if isinstance(result.get("coverage"), dict):
        projected["coverage"] = {key: result["coverage"][key] for key in SWITCH_COVERAGE
                                 if isinstance(result["coverage"].get(key), (bool, int))}
    coverage = UNCLASSIFIED if None in classes else OPAQUE
    return {**projected, **_strict(), "strict_coverage": coverage}
