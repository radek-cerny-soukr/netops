"""The common disclosure policy of the MCP channels of every role (security mode ``disclosure``).

A role answers an MCP client through its own envelope (tool result, structured content, error response, paged
text, stored view). Whatever the envelope, the value of a secret must not reach the client through any of them.
This module holds the policy the envelopes share; the envelopes, the tool lists and the catalogues stay in the
roles, and the parts of one operating system (recipe classes, field tables, firmware) are supplied by the role or
its plugin.

* **Mode of a call.** The gateway decides the mode (``security_modes``); the role receives the validated document,
  the client header and the stricter tool parameter with every worker message (``Input``, ``parse``) or only the
  resolved mode (``requested_mode``). Without that input the default (strict) mode applies; a call that can reach
  several targets takes the strictest mode among them (``strictest``).
* **Tools.** Every tool declares how its output is projected (``Handling``). A tool whose projection is
  ``pending``, and a tool without a declaration, is withheld in the strict mode: only the result metadata stays
  (``withheld``, ``strict_result``, ``tool_payload``).
* **Texts.** Outside ``facts`` a strict view hides every line it cannot classify (``hidden``, ``opaque``,
  ``replaced``), projects configuration and logs by the allowlist grammar of the platform and keeps only the
  result metadata (``metadata``, ``strict_fields``, ``page``); a stored strict view expires and is dropped when a
  session value learned later occurs in it (``Views``).
* **Values.** A session secret is matched in its plain and JSON-escaped forms (``secret_forms``); a structured
  field is a credential by its key (``sensitive_key``) in every channel.

Every function here is the 1.0.23 behaviour of the role function it was taken from (named in its docstring).
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import json
import re
import threading
import time
from typing import Any, Callable, Iterable, Mapping

from . import disclosure_strict, security_modes
from .disclosure_strict import markers
from .disclosure_strict.projection import Projection, Provenance, split_lines
from .platforms import normalize as core_platform

# ---------------------------------------------------------------------------------------------------------------
# Modes and classes
# ---------------------------------------------------------------------------------------------------------------

AXIS = "disclosure"
STRICT, STANDARD = security_modes.AXES[AXIS]
MODES = (STRICT, STANDARD)

# The visibility classes of a read or an evidence field (the catalogue attribute ``visibility``).
FACTS, CONFIG, LOG, OPAQUE = CLASSES = ("facts", "config", "log", "opaque")
UNCLASSIFIED = "unclassified"
# Coverage of a response: the weakest coverage of any projected part, weakest first.
COVERAGE_ORDER = (UNCLASSIFIED, "none", OPAQUE, LOG, "allowlist", FACTS)

MISSING = "the security modes were not passed to the Helper; the default mode applies"


@dataclass(frozen=True)
class Input:
    """The security modes input of one call: the validated document of security-modes.json (None when missing or
    unusable), the problem of an unusable file and the client header values (a stricter tool parameter is passed
    as the header value of its axis). From ``netops_helper.disclosure.Input``."""
    document: dict | None = None
    error: str | None = None
    header: dict = field(default_factory=dict)

    def config(self):
        return security_modes.Config(self.document, None, self.error,
                                     self.document is not None or self.error is not None)


DEFAULT = Input(error=MISSING)


def parse(value) -> Input:
    """The input of a worker message; a missing or unusable value is the default input.
    From ``netops_helper.disclosure.parse``."""
    if value is None:
        return DEFAULT
    try:
        if not isinstance(value, dict) or set(value) - {"document", "error", "header"}:
            raise security_modes.ConfigError("the security modes input is malformed")
        document = value.get("document")
        if document is not None:
            document = security_modes.validate(document)
        error = value.get("error")
        if error is not None and not isinstance(error, str):
            raise security_modes.ConfigError("the security modes input is malformed")
        header = value.get("header") or {}
        if (not isinstance(header, dict) or set(header) - set(security_modes.AXES)
                or any(header.get(axis) not in (None, values[0]) for axis, values in security_modes.AXES.items())):
            raise security_modes.ConfigError("the security modes header is malformed")
        return Input(document, error[:512] if error else None, dict(header))
    except security_modes.ConfigError as problem:
        return Input(error=str(problem))


def mode(value: Input, target: str | None = None) -> str:
    """Effective disclosure mode of the input for the target (strict or standard).
    From ``netops_helper.disclosure.mode``."""
    return security_modes.resolve(value.config(), target if isinstance(target, str) else None, value.header)[AXIS]


def strictest(value: Input, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Resolve the strictest disclosure mode among the targets the call can select.
    From ``netops_helper.strict_tools.disclosure_modes``."""
    config = value.config()
    target = arguments.get("target")
    if isinstance(target, str):
        return security_modes.resolve(config, target, value.header)
    plan = arguments.get("overview_plan")
    rows = plan.get("rows") if isinstance(plan, dict) else None
    named = [name for name in arguments.get("targets") or () if isinstance(name, str)]
    if isinstance(rows, list) and rows and all(isinstance(row, dict) and isinstance(row.get("target"), str)
                                               for row in rows):
        # The proxy plan names every target the call reads.
        candidates = [row["target"] for row in rows]
    elif named and not arguments.get("groups") and not arguments.get("inventory_groups"):
        candidates = named
    else:
        # A selection by group or of the whole inventory can reach any device with its own mode.
        candidates = [None, *named, *security_modes.names(config)]
    resolved = (security_modes.resolve(config, name, value.header) for name in candidates)
    first = next(resolved)
    if first[AXIS] == STRICT:
        return first
    return next((modes for modes in resolved if modes[AXIS] == STRICT), first)


def requested_mode(security_modes: Mapping[str, Any] | None) -> str:
    """The disclosure mode of a worker message that carries the resolved modes: standard only when it says so,
    strict otherwise. From ``netops_auditor.disclosure.requested_mode``."""
    if not isinstance(security_modes, Mapping):
        return STRICT
    return STANDARD if security_modes.get(AXIS) == STANDARD else STRICT


class Scope:
    """The value of one call in a role process (a context variable with a default).
    From the context variables of ``netops_helper.disclosure`` and ``netops_auditor.disclosure``."""

    def __init__(self, name: str, default: Any = None):
        self._default = default
        self._value: ContextVar[Any] = ContextVar(name, default=None)

    def current(self) -> Any:
        value = self._value.get()
        return self._default if value is None else value

    @contextmanager
    def use(self, value: Any):
        """Run one call with this value."""
        token = self._value.set(value)
        try:
            yield value
        finally:
            self._value.reset(token)


# ---------------------------------------------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------------------------------------------

NO_DEVICE_TEXT = "no-device-text"
DERIVED = "derived"
IMPLEMENTED, PENDING = "implemented", "pending"
STATUSES = (IMPLEMENTED, PENDING)
PROJECTED_SOURCES = ("facts", "config", "log", "opaque", "query", "recipe", "kind")
# Fields of a withheld result: outcome and engine refusal text, never device text.
WITHHELD_METADATA = frozenset({"ok", "target", "status", "error_code", "error", "reason"})


@dataclass(frozen=True)
class Handling:
    """How one tool projects its output in the strict mode. From ``netops_helper.strict_tools.Handling``."""
    projection: str  # projected:<class>, derived or no-device-text
    status: str = PENDING

    def valid(self) -> bool:
        kind, _, source = self.projection.partition(":")
        return self.status in STATUSES and (
            kind == "projected" and source in PROJECTED_SOURCES
            or self.projection in (DERIVED, NO_DEVICE_TEXT) and not source)


UNDECLARED = Handling("")


def tools(projection: str, *names: str, status: str = PENDING) -> dict[str, Handling]:
    """The same handling for several tools. From ``netops_helper.strict_tools._tools``."""
    return {name: Handling(projection, status) for name in names}


def withheld(result: Any) -> dict[str, Any]:
    """The fail-closed strict view of a tool without a projection: the result metadata only.
    From ``netops_helper.strict_tools.withheld``."""
    kept = {key: value for key, value in result.items() if key in WITHHELD_METADATA} if isinstance(
        result, dict) else {}
    return {**kept, "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "none"}


def strict_result(handling: Handling, value: Input, arguments: Mapping[str, Any], result: Any) -> Any:
    """The structured result of a tool call in the strict mode; None when the tool handles the mode itself or the
    call is not strict. A tool without a declaration (``UNDECLARED``) is withheld like a pending one.
    From ``netops_helper.strict_tools.strict_result``."""
    if handling.status == IMPLEMENTED:
        if handling.projection != NO_DEVICE_TEXT:
            return None
        # No device is selected: the global mode applies, not the exceptions of single devices.
        if mode(value) != STRICT:
            return None
        return {**result, "strict_layer": NO_DEVICE_TEXT} if isinstance(result, dict) else None
    if strictest(value, arguments)[AXIS] != STRICT:
        return None
    return withheld(result)


def tool_payload(declared: Mapping[str, Handling], name: str, arguments: Mapping[str, Any] | None,
                 structured: Any, error: bool, value: Input) -> Any:
    """The structured content that replaces a tool response in the strict mode, or None to keep the response.
    An error response of a declared tool is kept; the error response of a tool without a declaration is withheld
    like its result. The decision of the ``StrictTools`` middleware of ``netops_helper.strict_tools``."""
    if error and name in declared:
        return None
    if structured is None and declared.get(name, UNDECLARED).status == PENDING:  # also undeclared
        structured = {}
    return strict_result(declared.get(name, UNDECLARED), value, arguments or {}, structured)


# ---------------------------------------------------------------------------------------------------------------
# Texts
# ---------------------------------------------------------------------------------------------------------------

# Result fields of a read that carry no device text; everything else of a projected result is left out.
RESULT_METADATA = frozenset({
    "ok", "target", "platform", "query", "transport", "rc", "status", "complete", "error_code", "error",
    "reason", "pagination_source", "device_output_trust", "redaction_version", "firmware_support",
})
PAGE_FIELDS = ("total_bytes", "offset", "returned_bytes", "next_offset", "complete", "content_sha256",
               "untrusted_device_output")
# Fields of a table result that carry no device text, and its coverage counters.
TABLE_METADATA = frozenset({
    "ok", "target", "table", "status", "schema_version", "profile", "error_code", "error", "reason",
    "failed_step", "managed_switch", "firmware_support", "device_output_trust", "page", "has_more", "next",
})
TABLE_COVERAGE = ("complete", "parsed_records", "unparsed_lines", "returned")


def strict_layer_fields() -> dict[str, Any]:
    """From ``netops_helper.tool_visibility._strict``."""
    return {"strict_layer": disclosure_strict.strict_layer()}


def annotate(result: dict, coverage: str = FACTS) -> dict:
    """The strict layer markers of a strict response. From ``netops_auditor.disclosure.annotate``."""
    return {**result, "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": coverage}


def weakest(coverages) -> str:
    """The weakest coverage of the parts of a response. From ``netops_auditor.disclosure._weakest``."""
    present = set(coverages)
    return next((name for name in COVERAGE_ORDER if name in present), FACTS)


def kept(result: Mapping[str, Any], names) -> dict[str, Any]:
    """From ``netops_helper.tool_visibility._kept``."""
    return {key: value for key, value in result.items() if key in names}


def hidden(platform: str, text: str, coverage: str, reason: str) -> Projection:
    """Every line becomes the opaque line marker; a line that is already a marker or a placeholder of the platform
    stays. From ``netops_helper.read_visibility._hidden``."""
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


def same(text: str, coverage: str, reason: str) -> Projection:
    """The text unchanged. From ``netops_auditor.disclosure._same``."""
    lines = split_lines(text)
    return Projection(text, tuple(Provenance("same", (number, number + 1), reason) for number in range(len(lines))),
                      (), disclosure_strict.strict_layer(), coverage)


def opaque(text: str, coverage: str) -> Projection:
    """Every non-blank line of a value becomes the opaque line marker; a line that is already hidden stays.
    From ``netops_auditor.disclosure._opaque``."""
    out, provenance = [], []
    for number, (body, ending) in enumerate(split_lines(text)):
        hidden_line = markers.is_placeholder_line(body) or body in markers.CLASS_MARKERS
        out.append((body if hidden_line or not body.strip() else markers.OPAQUE_LINE) + ending)
        provenance.append(Provenance("same", (number, number + 1), "blank") if not body.strip() and not hidden_line
                          else Provenance("marker", (number, number + 1), "placeholder" if hidden_line else coverage))
    return Projection("".join(out), tuple(provenance), (), disclosure_strict.strict_layer(), coverage)


def replaced(value: str, marker: str) -> Projection:
    """Every line of the value becomes the marker; a line that is only a placeholder stays.
    From ``netops_auditor.disclosure._replaced``."""
    out, provenance = [], []
    for number, (body, ending) in enumerate(split_lines(value)):
        hidden_line = markers.is_placeholder_line(body)
        out.append((body if hidden_line or not body.strip() else marker) + ending)
        provenance.append(Provenance("same", (number, number + 1), "blank") if not body.strip() and not hidden_line
                          else Provenance("marker", (number, number + 1),
                                          "placeholder" if hidden_line else "not-allowlisted"))
    return Projection("".join(out), tuple(provenance), (), disclosure_strict.strict_layer(), "allowlist")


def project_log(platform: str, text: str) -> Projection:
    """The strict view of a log text: the log grammar of the platform, or hidden like opaque without one.
    From ``netops_helper.read_visibility.project_log``."""
    if disclosure_strict.default_layer().grammar(platform, LOG) is None:
        return hidden(platform, text, OPAQUE, LOG)
    return disclosure_strict.project(platform, LOG, text)


def grammar_kind(profile: str, query: str) -> str:
    """The kind a ``config`` query is projected as: its own name when the platform grammar has such a kind.
    From ``netops_helper.read_visibility.grammar_kind``."""
    grammar = disclosure_strict.default_layer().grammars.get(core_platform(profile))
    return query if grammar is not None and query in grammar.kinds else CONFIG


def project_read(profile: str, query: str, kind: str | None, text: str) -> Projection:
    """The strict view of the standard text of one catalogue query of class ``kind`` (not used for facts, whose
    view is the standard). The role supplies the class from its catalogue.
    From ``netops_helper.read_visibility.project``."""
    platform = core_platform(profile)
    if kind == CONFIG:
        return disclosure_strict.project(platform, grammar_kind(profile, query), text)
    if kind == LOG:
        return project_log(platform, text)
    if kind == OPAQUE:
        return hidden(platform, text, OPAQUE, kind)
    return hidden(platform, text, UNCLASSIFIED, UNCLASSIFIED)


def hidden_text(profile: str | None, kind: str | None, text: str) -> Projection:
    """The strict view of a text of a class other than facts: a log text is projected by the log grammar of the
    platform, every line of any other text is the opaque line marker.
    From ``netops_helper.tool_visibility.hidden_text``."""
    platform = core_platform(profile or "")
    if kind == LOG:
        return project_log(platform, text)
    if kind in (CONFIG, OPAQUE):
        return hidden(platform, text, OPAQUE, kind)
    return hidden(platform, text, UNCLASSIFIED, UNCLASSIFIED)


def strict_fields(projection: Projection) -> dict[str, Any]:
    """From ``netops_helper.read_visibility._strict_fields``."""
    fields = {"strict_layer": projection.strict_layer, "strict_coverage": projection.coverage}
    if projection.refused is not None:
        fields["strict_refused"] = projection.refused
    return fields


def metadata(result: Mapping[str, Any]) -> dict[str, Any]:
    """The result without device text: metadata fields and an empty normalized envelope.
    From ``netops_helper.read_visibility._metadata``."""
    kept_fields = {key: value for key, value in result.items() if key in RESULT_METADATA}
    if "normalized" in result:
        kept_fields["normalized"] = {
            "identity": None, "sources": [], "coverage": {}, "warnings": [],
        }
    return kept_fields


def normalized_page(value: Any, text: str, stated: Callable[[Mapping, str], Any] | None = None, *,
                    row: bool = False) -> Any:
    """Keep the parsed values supported by this page of the delivered text.

    ``stated`` is the rule of a query whose device prints a boolean in its own words: it names the fields of a record
    whose value the page states. Without a rule a boolean is kept only as printed (true, false).
    From ``netops_helper.read_visibility._normalized_page``."""
    if isinstance(value, dict):
        flags = stated(value, text) if row and stated is not None else ()
        found = {key: item if key in flags else normalized_page(item, text, stated, row=key == "records")
                 for key, item in value.items()}
        return {key: child for key, child in found.items() if child is not None}
    if isinstance(value, (list, tuple)):
        return [child for item in value
                if (child := normalized_page(item, text, stated, row=row)) is not None and child not in ({}, [])]
    if isinstance(value, str):
        return value if value and value in text else None
    if type(value) in (bool, int, float) and json.dumps(value) in text:
        return value
    return None


def table_result(classes: list[str | None], result: dict[str, Any]) -> dict[str, Any]:
    """The strict view of a table result whose sources have these classes: the standard result when every source
    is a ``facts`` query, otherwise only the read metadata. From ``netops_helper.tool_visibility.switch_read``."""
    if classes and all(kind == FACTS for kind in classes):
        return {**result, **strict_layer_fields(), "strict_coverage": FACTS}
    projected = kept(result, TABLE_METADATA)
    if isinstance(result.get("sources"), list):
        projected["sources"] = [
            {key: source[key] for key in ("query", "status") if isinstance(source.get(key), str)}
            for source in result["sources"] if isinstance(source, dict)]
    if isinstance(result.get("coverage"), dict):
        projected["coverage"] = {key: result["coverage"][key] for key in TABLE_COVERAGE
                                 if isinstance(result["coverage"].get(key), (bool, int))}
    coverage = UNCLASSIFIED if None in classes else OPAQUE
    return {**projected, **strict_layer_fields(), "strict_coverage": coverage}


@dataclass(frozen=True)
class View:
    """A stored strict view of a paged text. From ``netops_helper.read_visibility._View``.

    Only the expiry and completeness appear in ``repr`` and ``str``."""
    expires: float
    text: str = field(repr=False)
    metadata: dict = field(repr=False)
    strict: dict = field(repr=False)
    complete: bool  # completeness of the whole standard result
    secrets: frozenset = field(repr=False)  # the session values known when the view was made


class Views:
    """The stored strict views of one role process. From ``_store`` and ``_load`` of
    ``netops_helper.read_visibility``; the role passes the bound of its page cache."""

    def __init__(self, max_entries: Callable[[], int]):
        self._max_entries = max_entries
        self.items: dict[tuple, View] = {}
        self.lock = threading.Lock()

    def store(self, key: tuple, view: View) -> None:
        with self.lock:
            now = time.monotonic()
            for name in [name for name, item in self.items.items() if item.expires <= now]:
                self.items.pop(name, None)
            if len(self.items) >= self._max_entries():
                self.items.pop(min(self.items, key=lambda name: self.items[name].expires), None)
            self.items[key] = view

    def load(self, key: tuple, secrets) -> View | None:
        """The stored view while it is fresh and no session value learned since occurs in it."""
        with self.lock:
            view = self.items.get(key)
            if view is not None and view.expires <= time.monotonic():
                self.items.pop(key, None)
                return None
        if view is not None and any(secret and secret not in view.secrets and secret in view.text
                                    for secret in secrets):
            return None
        return view


def last_line_offset(text: str) -> int:
    """From ``netops_helper.read_visibility._last_line_offset``."""
    raw = text.encode("utf-8")
    start = raw.rfind(b"\n", 0, len(raw) - 1) + 1
    return start or len(raw)


def page(stored: View, page: dict, source: str) -> dict[str, Any]:
    """One page of a stored strict view. From ``netops_helper.read_visibility._page``."""
    result = {**stored.metadata, **page, "complete": page["complete"] and stored.complete, **stored.strict}
    if "pagination_source" in stored.metadata:
        result["pagination_source"] = source
    return result


# ---------------------------------------------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------------------------------------------

SENSITIVE_KEYS = frozenset({
    "password", "passwd", "secret", "token", "api_token", "access_token", "private_key", "auth_context",
})
# The key `community` (also `*_community`, `community_*`) names an SNMP credential only in an SNMP object: an object
# or an enclosing object with SNMP fields or a protocol discriminator. A BGP path keeps it.
# Keys that are SNMP words themselves are always credentials.
SNMP_COMMUNITY_KEY = re.compile(r"(?:.*snmp.*community.*|.*community.*snmp.*|r[ow]_?community6?|"
                                r"(?:read|write|read_only|read_write|readonly|readwrite|trap)_community|"
                                r"community_string)")


def json_forms(value: str) -> tuple[str, ...]:
    """One secret value and its two JSON-escaped forms (ASCII-escaped and UTF-8): the shared generator of the JSON
    variants. The caller decides which values qualify (`secret_forms` takes those of at least three bytes, the
    schema report every non-empty one)."""
    return (value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1])


def secret_forms(secrets: Iterable[object], *, line_endings: bool = False) -> tuple[str, ...]:
    """The forms of the session secrets that a text is searched for, longest first. Each value is of at least three
    bytes. The one definition of both variants the roles use:

    * by default (the proxy responses): the value and its JSON-escaped forms. From
      ``netops_helper.proxy_sanitize._normalize_secrets``.
    * ``line_endings`` (the canonical SSH text of the engine, a text and not JSON): the value and its forms with
      CRLF turned into LF and without CR, longest first, equal lengths by value. The values are strings. From
      ``netops_helper.engine._redaction_secret_forms``."""
    if line_endings:
        forms = {
            form
            for value in secrets
            for form in (value, value.replace("\r\n", "\n"), value.replace("\r", ""))
            if len(form.encode("utf-8")) >= 3  # same floor as sanitize.redact
        }
        return tuple(sorted(forms, key=lambda value: (-len(value), value)))
    values = {str(value) for value in secrets if len(str(value).encode("utf-8")) >= 3}
    forms = {form for value in values for form in json_forms(value)}
    return tuple(sorted(forms, key=len, reverse=True))


def community_key(name: str) -> bool:
    """From ``netops_helper.proxy_sanitize._community_key``."""
    return name == "community" or name.endswith("_community") or name.startswith("community_")


def snmp_object(item: dict) -> bool | None:
    """True for an SNMP record, false for a routing record, or inherit the parent context.
    From ``netops_helper.proxy_sanitize._snmp_object``."""
    fields = {str(key).lower().replace("-", "_"): value for key, value in item.items()}
    protocols = {str(fields.get(key, "")).lower() for key in ("type", "protocol", "name")}
    if "bgp" in protocols or fields.keys() & {"bgp", "as_path", "local_pref", "route_target", "nlri"}:
        return False
    version = fields.get("version")
    if ("snmp" in protocols or any(key == "snmp" or key.startswith("snmp_") for key in fields)
            or (isinstance(version, (str, int)) and str(version).lower() in {"1", "v1", "2c", "v2c", "v3"})):
        return True
    if "prefix" in fields and "next_hop" in fields:
        return False
    return None


def sensitive_key(key: object, snmp_context: bool) -> bool:
    """A structured field whose value is a credential by its key.
    From ``sensitive_key`` inside ``netops_helper.proxy_sanitize._sanitize_object``."""
    name = str(key).lower().replace("-", "_")
    if SNMP_COMMUNITY_KEY.fullmatch(name) or (snmp_context and community_key(name)):
        return True
    return (
        name in SENSITIVE_KEYS
        or name.endswith(("_password", "_secret", "_token", "_private_key"))
        or name.startswith(("password_", "secret_", "token_", "private_key_"))
    )
