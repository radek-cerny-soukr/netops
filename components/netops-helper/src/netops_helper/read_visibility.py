"""Visibility classes of ``ssh_read`` in the strict disclosure mode.

Every catalogue query names its class (``Query.visibility``):

* ``facts``: the text is unchanged and the normalized values are limited to the delivered page;
* ``config``: the allowlist grammar of the platform (``netops_core.disclosure_strict``) projects the text as the
  ``config`` kind, or as the query name when the grammar has a kind of that name (Ruckus Unleashed
  ``config_settings``, Fabric Engine ``snapshot`` and ``snapshot_vlan``); a platform without a grammar for the kind
  is hidden line by line (coverage ``none``);
* ``log``: the log grammar of the platform projects the text as the ``log`` kind (record headers stay, a body only
  for a listed network state; coverage ``log``); a platform without a log grammar is hidden like ``opaque``;
* ``opaque``: every line becomes the opaque line marker.

A query without a valid class is hidden whole (coverage ``unclassified``). Outside ``facts`` the strict response keeps
only the result metadata: the structured fields are left out and ``normalized`` carries no sources or records.

The projection runs over the whole standard text, so the strict pages have their own offsets and ``content_sha256``;
a continuation page names the ``content_sha256`` of the strict view and is served from that view, which expires like
an SSH page snapshot and also when a session value learned later occurs in it. The standard text is not changed. In
the standard mode the response is the standard response.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
import json
import threading
import time
from typing import Any, Callable, Mapping

from netops_core import disclosure_strict
from netops_core.disclosure_strict import markers
from netops_core.disclosure_strict.projection import Projection, Provenance, split_lines
from netops_core.platforms import normalize as core_platform

from . import disclosure, plugin_host
from .query_catalog import READ_QUERIES
from .query_catalog.model import VISIBILITY_CLASSES
from netops_core.read.policy import normalize_platform

FACTS, CONFIG, LOG, OPAQUE = VISIBILITY_CLASSES
UNCLASSIFIED = "unclassified"
# Result fields that carry no device text; everything else of a projected result is left out.
RESULT_METADATA = frozenset({
    "ok", "target", "platform", "query", "transport", "rc", "status", "complete", "error_code", "error",
    "reason", "pagination_source", "device_output_trust", "redaction_version", "firmware_support",
})
PAGE_FIELDS = ("total_bytes", "offset", "returned_bytes", "next_offset", "complete", "content_sha256",
               "untrusted_device_output")
_PROBE_BYTES = 48_000


def visibility(profile: str, query: str) -> str | None:
    """The class of a catalogue query; None for a query without a valid class."""
    entry = READ_QUERIES.get(profile, {}).get(query)
    value = getattr(entry, "visibility", None)
    return value if value in VISIBILITY_CLASSES else None


def stated_flags(profile: str, query: str) -> Callable[[Mapping, str], Any] | None:
    """The rule that the plugin declares beside a query whose device prints a boolean in its own words."""
    return plugin_host.ru_layer("read.visibility_rules").stated_flags(profile, query)


def _hidden(platform: str, text: str, coverage: str, reason: str) -> Projection:
    """Every line becomes the opaque line marker; a line that is already a marker or a placeholder stays."""
    out, provenance = [], []
    for number, (body, ending) in enumerate(split_lines(text)):
        span = (number, number + 1)
        if markers.is_hidden_line(platform, body):
            out.append(body + ending)
            provenance.append(Provenance("marker", span, "v1-marker" if markers.is_v1_marker_line(platform, body)
                                         else "placeholder"))
        else:
            out.append(markers.OPAQUE_LINE + ending)
            provenance.append(Provenance("marker", span, reason))
    return Projection("".join(out), tuple(provenance), (), disclosure_strict.strict_layer(), coverage)


def grammar_kind(profile: str, query: str) -> str:
    """The kind a ``config`` query is projected as: its own name when the platform grammar has such a kind."""
    grammar = disclosure_strict.default_layer().grammars.get(core_platform(profile))
    return query if grammar is not None and query in grammar.kinds else CONFIG


def project(profile: str, query: str, text: str) -> Projection:
    """The strict view of the standard text of one query (not used for facts, whose view is the standard)."""
    platform = core_platform(profile)
    kind = visibility(profile, query)
    if kind == CONFIG:
        return disclosure_strict.project(platform, grammar_kind(profile, query), text)
    if kind == LOG:
        return project_log(platform, text)
    if kind == OPAQUE:
        return _hidden(platform, text, OPAQUE, kind)
    return _hidden(platform, text, UNCLASSIFIED, UNCLASSIFIED)


def project_log(platform: str, text: str) -> Projection:
    """The strict view of a log text: the log grammar of the platform, or hidden like opaque without one."""
    if disclosure_strict.default_layer().grammar(platform, LOG) is None:
        return _hidden(platform, text, OPAQUE, LOG)
    return disclosure_strict.project(platform, LOG, text)


def _strict_fields(projection: Projection) -> dict[str, Any]:
    fields = {"strict_layer": projection.strict_layer, "strict_coverage": projection.coverage}
    if projection.refused is not None:
        fields["strict_refused"] = projection.refused
    return fields


def _metadata(result: Mapping[str, Any]) -> dict[str, Any]:
    """The result without device text: metadata fields and an empty normalized envelope."""
    kept = {key: value for key, value in result.items() if key in RESULT_METADATA}
    if "normalized" in result:
        kept["normalized"] = {
            "identity": None, "sources": [], "coverage": {}, "warnings": [],
        }
    return kept


def _normalized_page(value: Any, text: str, stated: Callable[[Mapping, str], Any] | None = None, *,
                     row: bool = False) -> Any:
    """Keep the parsed values supported by this page of the delivered text.

    ``stated`` is the rule of a query whose device prints a boolean in its own words: it names the fields of a record
    whose value the page states. Without a rule a boolean is kept only as printed (true, false)."""
    if isinstance(value, dict):
        flags = stated(value, text) if row and stated is not None else ()
        found = {key: item if key in flags else _normalized_page(item, text, stated, row=key == "records")
                 for key, item in value.items()}
        return {key: child for key, child in found.items() if child is not None}
    if isinstance(value, (list, tuple)):
        return [child for item in value
                if (child := _normalized_page(item, text, stated, row=row)) is not None and child not in ({}, [])]
    if isinstance(value, str):
        return value if value and value in text else None
    if type(value) in (bool, int, float) and json.dumps(value) in text:
        return value
    return None


@dataclass(frozen=True)
class _View:
    expires: float
    text: str
    metadata: dict
    strict: dict
    complete: bool  # completeness of the whole standard result
    secrets: frozenset  # the session values known when the view was made


_VIEWS: dict[tuple, _View] = {}
_VIEWS_LOCK = threading.Lock()


def _store(key: tuple, view: _View) -> None:
    from . import engine

    with _VIEWS_LOCK:
        now = time.monotonic()
        for name in [name for name, item in _VIEWS.items() if item.expires <= now]:
            _VIEWS.pop(name, None)
        if len(_VIEWS) >= engine._SSH_CACHE_MAX_ENTRIES:
            _VIEWS.pop(min(_VIEWS, key=lambda name: _VIEWS[name].expires), None)
        _VIEWS[key] = view


def _load(key: tuple, secrets) -> _View | None:
    """The stored view while it is fresh and no session value learned since occurs in it."""
    with _VIEWS_LOCK:
        view = _VIEWS.get(key)
        if view is not None and view.expires <= time.monotonic():
            _VIEWS.pop(key, None)
            return None
    if view is not None and any(secret and secret not in view.secrets and secret in view.text for secret in secrets):
        return None
    return view


def _last_line_offset(text: str) -> int:
    raw = text.encode("utf-8")
    start = raw.rfind(b"\n", 0, len(raw) - 1) + 1
    return start or len(raw)


def _composed_reader(auth, read):
    """Bind the two verified reads to the audited page call, including DNS, pacing and VDOM navigation."""
    from netops_core.read.overview import Budget
    from . import engine

    page = plugin_host.family_layer("fortinet", "read.page_fortinet")
    deadline = time.monotonic() + page.CALL_SECONDS
    budget = Budget(deadline - page.CLEANUP_SECONDS, threading.Event())

    def invoke(*args):
        with ExitStack() as stack:
            stack.callback(engine._bind_read_context(engine._OVERVIEW_BUDGET, budget))
            stack.callback(engine._bind_read_context(page.CAPACITY_READER, capture))
            result = read(*args)
        if time.monotonic() >= deadline:
            return page._capacity_timeout(auth.alias)
        if not result.get("ok"):
            result.update(status="incomplete", complete=False)
        return result

    def capture(p):
        if p.auth is not auth:
            raise engine.PolicyScopeError("read outside the bound target")

        def verified(command, parse_time):
            # Keep only the clock sample from this command's existing, verified identity probe.
            sample = None

            def scope_of(status, identity):
                nonlocal sample
                scope = engine._session_scope(auth, status, identity)
                sample = parse_time(status)
                return scope

            profile = p.normalized
            rc, text = engine._ft_call(
                "scope.verified_read", auth, profile, platform=profile, command=command, prompt=False,
                operation=partial(engine._fortinet_operation, auth), scope_of=scope_of,
                check_identity=partial(engine._check_identity, auth, profile, engine.read_from_device),
                vdom_read=partial(engine._context_read, auth, profile),
                read=lambda prompt: engine.read_from_device(auth, profile, command),
                unverified_commands=engine._vdom_unverified_operational_commands())
            return rc, text, sample

        return page._capture_capacity(
            p, services=plugin_host.page_services(p), remaining=budget.remaining,
            operation=lambda: engine._fortinet_operation(auth, finish=True), verified=verified)

    return invoke


def ssh_read(
    auth: Any, target: str, platform: str, query: str, parameters: dict[str, str] | None,
    offset: int, max_bytes: int, content_sha256: str | None = None, *, read: Callable[..., dict] | None = None,
) -> dict[str, Any]:
    """``ssh_read`` in the effective disclosure mode of the target."""
    from . import engine

    read = read or engine.ssh_read
    if query == "dhcp_range_usage":
        read = _composed_reader(auth, read)
    if disclosure.mode(target) != disclosure.STRICT:
        return read(auth, platform, query, parameters, offset, max_bytes, content_sha256)
    profile = normalize_platform(platform)
    if visibility(profile, query) == FACTS:
        result = read(auth, platform, query, parameters, offset, max_bytes, content_sha256)
        response = {**result, "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": FACTS}
        if "normalized" in result:
            response["normalized"] = _normalized_page(
                result["normalized"], result.get("untrusted_device_output") or "", stated_flags(profile, query))
        return response
    offset, max_bytes = engine._validate_pagination(offset, max_bytes)
    if offset:
        if not engine._named_snapshot(content_sha256):
            raise engine._pagination_refused(engine._SSH_SNAPSHOT_UNNAMED)
        state = engine._ssh_read_state(auth, platform, query, parameters)[2]
        stored = _load((*state, content_sha256), auth.redaction_secrets)
        if stored is None:
            raise engine._pagination_refused(engine._SSH_SNAPSHOT_EXPIRED)
        return _page(stored, engine._page_text(stored.text, offset, max_bytes, whole_lines=True), "cached")
    result = read(auth, platform, query, parameters, 0, max_bytes, content_sha256)
    if "content_sha256" not in result:
        projected = _metadata(result)
        if isinstance(result.get("untrusted_device_output"), str):
            view = project(profile, query, result["untrusted_device_output"])
            projected["untrusted_device_output"] = view.text
            projected.update(_strict_fields(view))
        else:
            projected.update(_strict_fields(project(profile, query, "")))
        return projected
    complete = result.get("complete") is not False
    text = result.get("untrusted_device_output", "")
    if result.get("next_offset") is not None:
        # The whole standard text, then its last page for the completeness of the whole result. The engine drops
        # its snapshot after the last page; the snapshot is shared with a standard read of the same text that may
        # still be paging, so it is put back. The strict view keeps its own.
        text = engine.ssh_read_capture(auth, platform, query, parameters, result["content_sha256"])
        if text is None:
            raise engine._pagination_refused(engine._SSH_SNAPSHOT_EXPIRED)
        key = (*engine._ssh_read_state(auth, platform, query, parameters)[2], result["content_sha256"])
        with engine._SSH_CACHE_LOCK:
            shared = engine._SSH_PAGE_CACHE.get(key)
        try:
            last = read(auth, platform, query, parameters, _last_line_offset(text), _PROBE_BYTES,
                        result["content_sha256"])
        finally:
            if shared is not None:
                with engine._SSH_CACHE_LOCK:
                    engine._SSH_PAGE_CACHE.setdefault(key, shared)
        complete = last.get("complete") is True and last.get("next_offset") is None
    view = project(profile, query, text)
    metadata = {key: value for key, value in _metadata(result).items() if key not in PAGE_FIELDS}
    stored = _View(time.monotonic() + engine._SSH_CACHE_TTL_SECONDS, view.text, metadata, _strict_fields(view),
                   complete, frozenset(auth.redaction_secrets))
    page = engine._page_text(view.text, 0, max_bytes, whole_lines=True)
    if page["next_offset"] is not None:
        state = engine._ssh_read_state(auth, platform, query, parameters)[2]
        _store((*state, page["content_sha256"]), stored)
    return _page(stored, page, "fresh")


def _page(stored: _View, page: dict, source: str) -> dict[str, Any]:
    result = {**stored.metadata, **page, "complete": page["complete"] and stored.complete, **stored.strict}
    if "pagination_source" in stored.metadata:
        result["pagination_source"] = source
    return result
