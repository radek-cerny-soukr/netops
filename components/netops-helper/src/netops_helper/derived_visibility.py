"""Strict views of the probes and derived Helper tools.

For ``triage_*`` and ``network_overview``, the tool computes its result from the standard text of the device reads it makes; the verdict, the findings
and every other diagnosis are computed from the standard text as in the standard mode. In the strict mode the
result is then projected by the class of the read each value comes from:

* every device text of the call is collected while the tool runs (``collecting``): each catalogue read with the
  visibility class of its query (``record``), a configuration read with the class ``config``, a table read by the
  classes of its source queries (``record_table``) and, as a fail-closed net, every text the standard redaction
  cleans (``record_redacted``) without a class. The caller's own values (the arguments of the call and the
  parameters of its reads) are known to the caller (``known``);
* a ``facts`` read is visible as its standard text; a read of another class is visible as its strict view (the
  allowlist grammar for ``config``, the log grammar for ``log``, markers for ``opaque``); a text without a class
  is not visible;
* the device text a piece of evidence quotes (``untrusted_device_output`` next to the ``query`` of its read, also
  a read result inside a derived result) is shown by the class of that read: a ``facts`` read keeps it, a ``log``
  read shows it by the log grammar of the platform, a read of any other class, or a query the call did not read,
  shows the opaque line marker. A quote without a query keeps only a line of a ``facts`` read of the call;
* every other string of the result is projected one line at a time by an allowlist: a line stays when it occurs
  in a visible text as whole tokens, or when each of its words is a whole token of a visible text (not a part of
  one) and the line neither occurs in nor holds a line of a text that is not visible (a name the Helper composed
  of visible values; a version or build number and its ``v`` or ``build`` prefix the device prints count apart).
  Otherwise it becomes the opaque line marker, or the projected line of a whole record line of a log read
  (header kept, body by the log grammar);
* text the Helper writes itself (message templates, the vantage of a triage, enumerations and the names of its
  reads) is the value of a field of ``PRODUCT_TEXT_FIELDS``, directly or as an item of its list: there a line
  stays unless it occurs in or holds a line of a text that is not visible, so the diagnosis reads the same in
  both modes. The rule is not inherited by a mapping below such a field: its values (an identity or a version the
  device reported) are projected by their own fields; only the string values of a mapping of
  ``PRODUCT_MAPPINGS`` (the data scope of each read) are text the Helper wrote;
* structured fields stay: numbers, booleans and nulls, the keys of the result and the identifier values of the
  fields of ``DIAGNOSIS_FIELDS`` (verdict, finding and rule identifiers, read states and queries, normalized
  states). The identifier value of a field of ``IDENTIFIER_FIELDS`` (interfaces, addresses, prefixes, VLANs,
  VRFs, VDOMs, virtual servers) stays only when it is a whole token of a visible text, or when it is the name the
  Helper writes when the device names none (``DEFAULT_IDENTIFIERS``); its format alone does not keep it. Only
  text that no visible text shows is replaced, so the diagnosis is the same in both modes.

A refusal the tool raises (its message becomes the error response) is projected as text the Helper wrote: a quoted
fragment or line of a text that is not visible becomes the marker.

A result whose strings all stay is the standard result. The strict result names ``strict_layer`` and
``strict_coverage`` (``facts`` when nothing was replaced, ``log`` when only log record bodies were, otherwise
``opaque``). In the standard mode the result is the standard result.

For the probes and other derived tools:

The structured fields these tools return are typed values of the Helper parsers and REST field lists (addresses,
ports, states, counters, names); they stay in the strict view. Free text a device wrote and a Helper text that
quotes it become a marker:

* the probes (``dns_probe``, ``tcp_probe``, ``icmp_probe``, ``tls_probe``, ``sftp_stat``, ``ftp_list``) and the
  REST reads (``firewall_policy_hits``, ``fortiswitch_overview``, ``wifi_clients``, ``wifi_aps_live``,
  ``wifi_rogue``) keep the standard result (coverage ``facts``); the error of ``ftp_list`` that carries the reply
  of the FTP server keeps only its exception type;
* ``snmp_get`` and ``snmp_walk``: every returned value is the opaque line marker, the OIDs stay (coverage
  ``opaque``);
* ``wifi_triage``: the message and the user of a log event become the log body marker, the last failure an access
  point reports and a WLAN description the opaque line marker, and a finding, hypothesis or detail text that
  quotes one of them (also the hypothesis on the last failure of the access point) is replaced as a whole;
* ``vpc_compare``: the local and peer values of the consistency parameters (an ``opaque`` query) become the
  opaque line marker; the parameter names, the vPC table (a ``facts`` query) and the comparison stay;
* ``locate_endpoint``, ``topology`` and ``client_inventory``: the correlated records stay; when a catalogue query
  the result cites is not a ``facts`` query of its platform, free text fields (``FREE_TEXT``, such as interface
  descriptions) become the opaque line marker.

Verdicts, states, counts and comparisons are computed from the standard reads and are the same in both modes.
A strict view in which a value was replaced reports coverage ``opaque`` (``log`` when only log bodies were
replaced), otherwise ``facts``. In the standard mode every tool returns its standard result unchanged.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import re
from typing import Any, Callable, Iterable, Iterator, Mapping

from netops_core import disclosure_strict
from netops_core.disclosure_strict import markers
from netops_core.disclosure_strict.projection import Projection, Provenance, split_lines
from netops_core.platforms import normalize as core_platform

from . import disclosure, read_visibility, strict_tools
from .query_catalog.model import VISIBILITY_CLASSES
from .read_policy import normalize_platform

FACTS, CONFIG, LOG, OPAQUE = VISIBILITY_CLASSES
# Fields whose identifier values the Helper writes itself and that stay in the strict view: the diagnosis and the
# read bookkeeping of a derived result and the normalized states and enumerations a triage correlates. A value with
# spaces or longer than an identifier is free text and is projected like any other string.
DIAGNOSIS_FIELDS = frozenset({
    # diagnosis and bookkeeping
    "verdict", "ok", "status", "state", "reason", "error_code", "failed_step", "step", "query", "queries", "call",
    "check", "checked", "rule", "id", "code", "severity", "field", "fields", "read_id", "read_ids", "kind",
    "content_sha256", "captured_at", "started_at", "finished_at", "observed_at", "data_scope", "scope",
    "packet_disposition", "tool", "transport", "monitor", "platform", "target", "firmware_support", "table", "recipe",
    # normalized states and enumerations
    "role", "link_type", "protocol", "action", "sequence", "admin_state", "oper_state", "link_state",
    "reported_state", "speed", "duplex", "mode", "proto", "admin_status", "hc_state", "availability",
    "local_status", "remote_status",
})
# Fields that name network objects of the device (interfaces, addresses, prefixes, VLANs, VRFs, VDOMs, virtual
# servers): an identifier value stays only when it is a whole token of a visible text (a ``facts`` read, a visible
# view, a structured ``facts`` read or a value of the caller); otherwise it is projected like any other string.
IDENTIFIER_FIELDS = frozenset({
    "interface", "interfaces", "port", "ports", "egress_interfaces", "member", "members", "vlan", "vlan_id",
    "vlans", "instance", "prefix", "next_hop", "address", "ip", "mac", "vrf", "vdom", "current_vdom",
    "virtual_server",
})
STRUCTURED_FIELDS = DIAGNOSIS_FIELDS | IDENTIFIER_FIELDS
# The names the Helper writes itself when the device names none: the single VDOM of a FortiOS device without VDOMs
# and the default routing table.
DEFAULT_IDENTIFIERS = {"vdom": "root", "current_vdom": "root", "vrf": "default"}
# The field of a piece of evidence (or of a read result in a derived result) that quotes the device text of the read
# its ``query`` names.
QUOTE = "untrusted_device_output"
_IDENTIFIER = re.compile(r"[A-Za-z0-9_.:/+\[\]-]{1,96}")
# Fields whose strings the Helper writes itself (message templates, enumerations, the names of its reads): a string
# that is the value of one of them, directly or as an item of its list, keeps the rule of text the Helper wrote (it
# stays unless it occurs in or holds a line of a text that is not visible) instead of the allowlist. The rule is not
# inherited: the values of a mapping below one of them (an identity or a version read from the device) are
# projected by their own field.
PRODUCT_TEXT_FIELDS = frozenset({
    # what the triage covers and the support matrix of the Helper
    "vantage", "sees", "does_not_see", "scope", "assumptions", "not_simulated", "tested_versions", "platform",
    # advice and explanations
    "next_steps", "hypotheses", "why", "text", "note", "detail", "message", "error", "fact", "object", "subject",
    "based_on", "ingress_inferred_from",
    # enumerations of the Helper and the names of the reads, tables and metrics it reports
    "missing", "missing_fields", "unavailable", "unavailable_metrics", "source", "profile", "reachability",
    "pagination_source", "counter_kind", "layer", "cpu_sample", "address_family", "nat", "arp", "selection",
    "distribution", "offset_status", "relation", "type", "rib_status", "band",
})
# Mappings whose string values the Helper writes itself (the data scope of each read it names).
PRODUCT_MAPPINGS = frozenset({"data_scopes"})
# A word of a line: what stays between spaces and punctuation that separates values. A word or an identifier is
# visible only as a whole token of a visible text (the characters around it separate values), not as a part of one.
_SEPARATORS = r"\s\0,;:()\[\]{}<>'\"=|"
_SEPARATOR = re.compile(f"[{_SEPARATORS}]")
_WORD = re.compile(f"[^{_SEPARATORS}]+")
# A token that keeps the colons of an address (an IPv6 or MAC address, a port with a breakout lane).
_ADDRESS = re.compile(r"[^\s\0,;()\[\]{}<>'\"=|]+")
# A version or build number the device prints with a prefix (v7.6.8, build3744): the number and the prefix are
# tokens too (the Helper writes 7.6.8 build 3744).
_NUMBERED = re.compile(r"(v|build)(\d[\w.-]*)", re.IGNORECASE)
# A hidden line shorter than this is not looked for inside the text the Helper wrote (a word of its own may match).
QUOTED_LINE_MIN = 6


@dataclass(frozen=True)
class Source:
    platform: str
    kind: str | None  # a visibility class; None: a cleaned text whose read is not known
    text: str
    view: str  # what the strict mode shows of the text
    lines: dict = field(default_factory=dict)  # standard log line -> its projected line and provenance
    query: str | None = None  # the catalogue query of the read


_SOURCES: ContextVar[list[Source] | None] = ContextVar("netops_helper_derived_sources", default=None)


@contextmanager
def collecting() -> Iterator[list[Source]]:
    """Collect the device texts of the reads made in this context."""
    sources: list[Source] = []
    token = _SOURCES.set(sources)
    try:
        yield sources
    finally:
        _SOURCES.reset(token)


def active() -> bool:
    return _SOURCES.get() is not None


def strict_view(platform: str, kind: str | None, text: str, query: str | None = None) -> Projection | None:
    """The strict view of a read text by its class; None for facts (the standard text) and for a text without a
    class (nothing of it is visible)."""
    if kind == FACTS or kind not in VISIBILITY_CLASSES:
        return None
    if kind == CONFIG:
        if query is not None:
            return read_visibility.project(platform, query, text)
        return disclosure_strict.project(core_platform(platform), CONFIG, text)
    if kind == LOG:
        return read_visibility.project_log(core_platform(platform), text)
    return read_visibility._hidden(core_platform(platform), text, OPAQUE, kind)


def _source(platform: str, kind: str | None, text: str, view: Projection | None, query: str | None = None) -> Source:
    lines = {}
    if kind == LOG and view is not None:
        standard = split_lines(text)
        for (body, _), item in zip(split_lines(view.text), view.provenance):
            start, end = item.source
            if end - start == 1 and item.kind != "same":
                lines.setdefault(standard[start][0], (body, item))
    shown = text if kind == FACTS else view.text if view is not None else ""
    return Source(platform, kind, text, shown, lines, query)


def record(profile: str | None, query: str | None, text: Any, *, kind: str | None = "",
           parameters: Any = None) -> None:
    """Collect the standard text of one read of the call: by the class of its catalogue query, or by ``kind``
    (a recipe or configuration read). A read whose query has no valid class is collected without a class."""
    sources = _SOURCES.get()
    if sources is None:
        return
    if isinstance(parameters, dict):
        known(parameters.values())
    if not isinstance(text, str) or not text:
        return
    profile = profile or ""
    if kind == "":
        kind = read_visibility.visibility(profile, query) if query else None
    try:
        view = strict_view(profile, kind, text, query if kind == CONFIG else None)
    except Exception:  # a projection that fails hides the text
        kind, view = None, None
    sources.append(_source(profile, kind, text, view, query))


def record_values(profile: str | None, query: str | None, value: Any, *, kind: str | None = "") -> None:
    """Collect the strings of a structured read result (a parsed table or document) as the text of its read."""
    strings: list[str] = []
    _strings(value, strings)
    record(profile, query, "\n".join(strings), kind=kind)


def record_table(profile: str, result: Any, query: str | None = None) -> Any:
    """Collect a table read (``switch_read`` or a normalized query) by the class of its source queries: visible when
    every source is a ``facts`` query. Returns the result."""
    if not active() or not isinstance(result, dict):
        return result
    if query is not None:
        kind = read_visibility.visibility(profile, query)
    else:
        sources = result.get("sources")
        classes = [read_visibility.visibility(profile, source["query"])
                   if isinstance(source, dict) and isinstance(source.get("query"), str) else None
                   for source in sources] if isinstance(sources, list) else []
        kind = FACTS if classes and all(item == FACTS for item in classes) else None
    record_values(profile, query, result, kind=kind)
    return result


def record_redacted(text: Any) -> None:
    """Collect a text cleaned by the standard redaction. Its read is not known, so it is not visible unless a read
    of the call collected the same text with a visible class."""
    sources = _SOURCES.get()
    if sources is not None and isinstance(text, str) and text.strip():
        sources.append(Source("", None, text, ""))


def known(values: Iterable[Any]) -> None:
    """Collect values the caller supplied (arguments, read parameters): they are visible."""
    sources = _SOURCES.get()
    if sources is None:
        return
    for value in values:
        if isinstance(value, str) and value:
            sources.append(Source("", FACTS, value, value))
        elif isinstance(value, (list, tuple)):
            known(value)


def _strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                out.append(key)
            _strings(item, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _strings(item, out)


class _Index:
    """The visible and the hidden texts of one call."""

    def __init__(self, sources: list[Source]):
        facts = {source.text for source in sources if source.kind == FACTS}
        hidden = [source for source in sources if source.kind != FACTS and source.text not in facts]
        self.visible = "\0".join(source.view for source in sources if source.view)
        self.tokens = set(_WORD.findall(self.visible)) | set(_ADDRESS.findall(self.visible))
        self.tokens |= {part for token in self.tokens
                        if (match := _NUMBERED.fullmatch(token)) for part in match.groups()}
        self._found: dict[str, bool] = {}
        self.hidden = "\0".join(source.text for source in hidden)
        self.logs = [source for source in hidden if source.lines]
        lines = {line.strip() for source in hidden for line in source.text.splitlines()}
        self.quoted = [line for line in lines if len(line) >= QUOTED_LINE_MIN and line not in self.visible]
        self.facts_lines = {line for source in sources if source.kind == FACTS for line in source.text.splitlines()}
        self.reads: dict[str, list[Source]] = {}
        for source in sources:
            if source.query is not None:
                self.reads.setdefault(source.query, []).append(source)
        self.replaced: set[str] = set()

    def token(self, value: str) -> bool:
        """Whether a value is a whole token (or a run of whole tokens) of a visible text: the characters around it
        separate values."""
        if value in self.tokens or _WORD.fullmatch(value):
            return value in self.tokens
        if value not in self._found:
            self._found[value] = self._bounded(value)
        return self._found[value]

    def _bounded(self, value: str) -> bool:
        """Whether a value occurs in a visible text with a separator (or the end of the text) on each side."""
        visible, size = self.visible, len(value)
        open_start, open_end = _SEPARATOR.match(value[0]), _SEPARATOR.match(value[-1])
        start = visible.find(value)
        while start != -1:
            end = start + size
            if ((open_start or start == 0 or _SEPARATOR.match(visible[start - 1]))
                    and (open_end or end == len(visible) or _SEPARATOR.match(visible[end]))):
                return True
            start = visible.find(value, start + 1)
        return False

    def shown(self, line: str, product: bool = False) -> bool:
        """Whether a line of a derived result stays: a line or whole tokens of a visible text, a line whose words are
        each a whole token of a visible text, or (``product``: text the Helper wrote) any line that a visible text
        shows or that neither occurs in nor holds a line of a text that is not visible."""
        if not line.strip() or self._bounded(line) or product and line in self.visible:
            return True
        if line in self.hidden or any(quoted in line for quoted in self.quoted):
            return False
        if product:
            return True
        words = _WORD.findall(line)
        return bool(words) and all(word in self.tokens for word in words)

    def replacement(self, line: str) -> tuple[str, Provenance]:
        for source in self.logs:
            if line in source.lines:
                projected, item = source.lines[line]
                self.replaced.add(LOG)
                return projected, Provenance(item.kind, (0, 1), item.reason)
        self.replaced.add(OPAQUE)
        return markers.OPAQUE_LINE, Provenance("marker", (0, 1), "derived-" + OPAQUE)

    def quote(self, query: Any, text: str) -> str:
        """The strict view of the device text a piece of evidence quotes, by the class of the read it names in
        ``query``: a ``facts`` read keeps the text, a ``log`` read shows it by the log grammar of the platform, any
        other class (and a query the call did not read) shows the opaque line marker. Evidence without a query keeps
        a line only when it is a line of a ``facts`` read of the call."""
        reads = self.reads.get(query, []) if isinstance(query, str) else None
        kinds = {source.kind for source in reads} if reads else set()
        out = []
        for body, ending in split_lines(text):
            if not body.strip():
                projected = body
            elif reads is None:
                projected = body if body in self.facts_lines else self._marker()
            elif kinds == {FACTS}:
                projected = body
            elif kinds == {LOG}:
                projected = self._log_line(reads, body)
            else:
                projected = self._marker()
            out.append(projected + ending)
        return "".join(out)

    def _marker(self) -> str:
        self.replaced.add(OPAQUE)
        return markers.OPAQUE_LINE

    def _log_line(self, reads: list[Source], line: str) -> str:
        """One quoted line of a log read: the projected line of its record, or the line by the log grammar."""
        for source in reads:
            if line in source.lines:
                projected = source.lines[line][0]
                break
        else:
            if any(line in source.view.splitlines() for source in reads):
                return line  # a line the log view of the read shows unchanged
            try:
                view = read_visibility.project_log(core_platform(reads[0].platform), line)
            except Exception:  # a projection that fails hides the line
                return self._marker()
            lines = view.text.splitlines()
            projected = lines[0] if len(lines) == 1 else markers.OPAQUE_LINE
        if projected != line:
            self.replaced.add(OPAQUE if projected == markers.OPAQUE_LINE else LOG)
        return projected


def project_text(text: str, index: _Index, product: bool = False) -> Projection:
    """The strict view of one string of a derived result, line by line, with the provenance of every line."""
    out, provenance = [], []
    for number, (body, ending) in enumerate(split_lines(text)):
        if index.shown(body, product):
            projected, item = body, Provenance("same", (0, 1), "derived")
        else:
            projected, item = index.replacement(body)
        out.append(projected + ending)
        provenance.append(Provenance(item.kind, (number, number + 1), item.reason))
    return Projection("".join(out), tuple(provenance), (), disclosure_strict.strict_layer(), OPAQUE)


def _identifier(key: str | None, value: str, index: _Index) -> bool:
    """Whether a structured value stays: an identifier the Helper wrote, or a network identifier a visible text
    shows as a whole token (or the name the Helper writes when the device names none)."""
    if not _IDENTIFIER.fullmatch(value):
        return False
    if key in DIAGNOSIS_FIELDS:
        return True
    return key in IDENTIFIER_FIELDS and (DEFAULT_IDENTIFIERS.get(key) == value or index.token(value))


def _project(value: Any, index: _Index, key: str | None, product: bool = False) -> Any:
    if isinstance(value, str):
        if _identifier(key, value, index):
            return value
        return project_text(value, index, product or key in PRODUCT_TEXT_FIELDS).text
    if isinstance(value, dict):
        # A quoted device text (a piece of evidence or a read result) is shown by the class of its own read; every
        # other value by its own field (the field of a mapping above it does not apply, except the string values of
        # a mapping of PRODUCT_MAPPINGS).
        values = key in PRODUCT_MAPPINGS
        return {name: index.quote(value.get("query"), item) if name == QUOTE and isinstance(item, str)
                else _project(item, index, name if isinstance(name, str) else None, values)
                for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        # The items of a list (strings of a field of the Helper too) keep the field of the list.
        items = [_project(item, index, key, product) for item in value]
        return items if isinstance(value, list) else tuple(items)
    return value


def project(result: Any, sources: list[Source]) -> tuple[Any, str]:
    """The strict view of a derived result and its coverage."""
    found = _Index(sources)
    projected = _project(result, found, None)
    coverage = FACTS if not found.replaced else LOG if found.replaced == {LOG} else OPAQUE
    return projected, coverage


def strict_fields(coverage: str) -> dict[str, str]:
    return {"strict_layer": disclosure_strict.strict_layer(), "strict_coverage": coverage}


_QUOTED = re.compile(r"""(['"])([^'"\n]{1,512})\1""")


def error_text(message: str, sources: list[Source]) -> str:
    """The strict view of the message of a refusal raised during a derived call."""
    found = _Index(sources)

    def fragment(match: re.Match) -> str:
        value = match.group(2)
        hidden = value.strip() and value not in found.visible and value in found.hidden
        return match.group(1) + (markers.OPAQUE_LINE if hidden else value) + match.group(1)

    return project_text(_QUOTED.sub(fragment, message), found, product=True).text


def call(target: str, function: Callable[..., Any], *arguments: Any, **keywords: Any) -> Any:
    """Run a derived tool for one target in its effective disclosure mode."""
    if disclosure.mode(target) != disclosure.STRICT:
        return function(*arguments, **keywords)
    with collecting() as sources:
        known((target, *arguments, *keywords.values()))
        try:
            result = function(*arguments, **keywords)
        except ValueError as error:
            # The server turns the message into the error response of the tool.
            message = error_text(str(error), sources)
            if message != str(error):
                raise ValueError(message) from None
            raise
    if not isinstance(result, dict):
        return result
    projected, coverage = project(result, sources)
    return {**projected, **strict_fields(coverage)}


# Fields that carry free device text in any derived result.
FREE_TEXT = frozenset({"description", "message", "unparsed_lines_text", "untrusted_device_output"})
# Log event fields outside the record header (time, log ID, level, description of the log ID).
EVENT_BODY = frozenset({"message", "user"})
# Helper texts that can quote a device value.
QUOTING = frozenset({"text", "fact", "detail"})
# A shorter replaced value (a code or a number) is not looked for in the Helper texts.
QUOTED_MIN = 4
# Findings and hypotheses whose text quotes a free device text that the result does not carry as a field.
QUOTING_IDS = frozenset({"H-WIFI-AP-LAST-FAILURE"})
# Exceptions of ftplib that carry the reply line of the FTP server.
FTP_REPLY_ERRORS = frozenset({"error_reply", "error_temp", "error_perm", "error_proto"})


def _target_strict(target: str) -> bool:
    return disclosure.mode(target) == disclosure.STRICT


class _Masker:
    """Replaces free text values and remembers them, so a text quoting one is replaced too."""

    def __init__(self):
        self.hidden: set[str] = set()
        self.log = self.other = False

    def value(self, value: Any, marker: str = markers.OPAQUE_LINE) -> Any:
        if isinstance(value, str):
            if not value or markers.is_hidden_line("", value):
                return value
            self.hidden.add(value)
            if marker == markers.LOG_BODY:
                self.log = True
            else:
                self.other = True
            return marker
        if isinstance(value, list):
            return [self.value(item, marker) for item in value]
        if isinstance(value, dict):
            return {key: self.value(item, marker) for key, item in value.items()}
        return value

    def keys(self, value: Any, names: Iterable[str]) -> Any:
        """The value with every field of the given names replaced, at any depth."""
        names = frozenset(names)
        if isinstance(value, list):
            return [self.keys(item, names) for item in value]
        if not isinstance(value, dict):
            return value
        if "message" in value and EVENT_BODY & names:
            # A log event: the header stays, its free text body is the log body marker.
            value = {key: self.value(item, markers.LOG_BODY) if key in EVENT_BODY else item for key, item in value.items()}
        return {key: self.value(item) if key in names else self.keys(item, names) for key, item in value.items()}

    def quotes(self, value: Any) -> Any:
        """The value with every Helper text that quotes a replaced value replaced as a whole."""
        if isinstance(value, list):
            return [self.quotes(item) for item in value]
        if not isinstance(value, dict):
            return value
        result = {}
        for key, item in value.items():
            if key in QUOTING and isinstance(item, str) and (value.get("id") in QUOTING_IDS or any(
                    len(hidden) >= QUOTED_MIN and hidden in item for hidden in self.hidden)):
                self.other = True
                result[key] = markers.OPAQUE_LINE
            else:
                result[key] = self.quotes(item)
        return result

    def coverage(self) -> str:
        return "opaque" if self.other else "log" if self.log else "facts"


def facts(target: str, result: dict[str, Any]) -> dict[str, Any]:
    """A probe or REST read: the standard result is the strict view."""
    if not _target_strict(target) or not isinstance(result, dict):
        return result
    return {**result, **strict_fields("facts")}


def ftp_list(target: str, result: dict[str, Any]) -> dict[str, Any]:
    """``ftp_list``: the listing stays; an error that carries the FTP server reply keeps its exception type."""
    if not _target_strict(target) or not isinstance(result, dict):
        return result
    error_type = result.get("error_type")
    if isinstance(result.get("error"), str) and (error_type in FTP_REPLY_ERRORS or not isinstance(error_type, str)):
        prefix = f"{error_type}: " if isinstance(error_type, str) else ""
        return {**result, "error": prefix + markers.OPAQUE_LINE, **strict_fields("opaque")}
    return {**result, **strict_fields("facts")}


def snmp(target: str, result: dict[str, Any]) -> dict[str, Any]:
    """``snmp_get`` and ``snmp_walk``: the value of every OID is the opaque line marker."""
    if not _target_strict(target) or not isinstance(result, dict):
        return result
    projected = dict(result)
    if isinstance(result.get("values"), list):
        projected["values"] = [{**row, "value": markers.OPAQUE_LINE} if isinstance(row, dict) and "value" in row else row
                               for row in result["values"]]
    return {**projected, **strict_fields("opaque")}


def _masked(result: dict[str, Any], names: Iterable[str]) -> dict[str, Any]:
    masker = _Masker()
    projected = masker.quotes(masker.keys(result, names))
    return {**projected, **strict_fields(masker.coverage())}


def wifi_triage(target: str, result: dict[str, Any]) -> dict[str, Any]:
    """``wifi_triage``: log event bodies, access point failure text and WLAN descriptions are replaced."""
    if not _target_strict(target) or not isinstance(result, dict):
        return result
    return _masked(result, FREE_TEXT | EVENT_BODY | {"last_failure"})


def vpc_compare(targets: list[str], result: dict[str, Any]) -> dict[str, Any]:
    """``vpc_compare``: the values of the opaque consistency parameters are replaced, the comparison stays."""
    if not strict_tools.strict({"targets": targets}) or not isinstance(result, dict):
        return result
    masker = _Masker()
    projected = masker.keys(result, FREE_TEXT)
    peers = projected.get("peers")
    if isinstance(peers, list):
        projected["peers"] = [_consistency(peer, masker) for peer in peers]
    return {**masker.quotes(projected), **strict_fields(masker.coverage())}


def _consistency(peer: Any, masker: _Masker) -> Any:
    consistency = peer.get("consistency") if isinstance(peer, dict) else None
    parameters = consistency.get("parameters") if isinstance(consistency, dict) else None
    if not isinstance(parameters, dict):
        return peer
    rows = {name: {key: masker.value(value) if key in ("local", "peer") else value for key, value in row.items()}
            if isinstance(row, dict) else masker.value(row) for name, row in parameters.items()}
    return {**peer, "consistency": {**consistency, "parameters": rows}}


def _profile(value: Any) -> str | None:
    try:
        return normalize_platform(value) if isinstance(value, str) else None
    except ValueError:
        return None


def source_classes(result: Mapping[str, Any]) -> set[str | None]:
    """The class of every catalogue query the result cites (``{"query": ...}``), by the platform of the enclosing
    read (``profile`` or ``platform``) or of the topology node it names; None for a query without a known class."""
    nodes = {node.get("id"): node.get("platform") for node in result.get("nodes") or ()
             if isinstance(node, dict)} if isinstance(result.get("nodes"), list) else {}
    classes: set[str | None] = set()

    def walk(value: Any, profile: str | None) -> None:
        if isinstance(value, list):
            for item in value:
                walk(item, profile)
            return
        if not isinstance(value, dict):
            return
        for key in ("profile", "platform"):
            if isinstance(value.get(key), str):
                profile = _profile(value[key])
        if isinstance(value.get("node"), str) and value["node"] in nodes:
            profile = _profile(nodes[value["node"]])
        if isinstance(value.get("query"), str):
            classes.add(read_visibility.visibility(profile, value["query"]) if profile else None)
        for item in value.values():
            walk(item, profile)

    walk(result, None)
    return classes


def located(arguments: Mapping[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """``locate_endpoint``, ``topology`` and ``client_inventory``: free text fields of a result that cites a source
    other than a ``facts`` query are replaced."""
    if not strict_tools.strict(arguments) or not isinstance(result, dict):
        return result
    if source_classes(result) <= {read_visibility.FACTS}:
        return {**result, **strict_fields("facts")}
    return _masked(result, FREE_TEXT)
