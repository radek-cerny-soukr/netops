"""Strict views of derived Helper results: the pure part of ``netops_helper.derived_visibility`` (1.0.23).

The module holds the projection of a derived result (``triage_*``, ``network_overview``, the probes and the
other derived tools) by the visibility class of the reads it comes from.  It keeps no state: the role collects
the ``Source`` list of a call (ContextVar), decides the disclosure mode of the target and passes both in.  What the
role supplies as a function argument:

* ``visibility(profile, query)``: the class of a catalogue query (``None`` without a valid class);
* ``normalize(value)``: the Helper platform name (``read_policy.normalize_platform``; raises ``ValueError``).

Fortinet facts are not here; the ``vdom`` and ``virtual_server`` names are keys of the Helper's own normalized
result, not text of a device.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from .. import disclosure_strict
from ..disclosure_channels import FACTS, CONFIG, LOG, OPAQUE, CLASSES as VISIBILITY_CLASSES
from ..disclosure_channels import hidden, project_log, project_read
from ..disclosure_strict import markers
from ..disclosure_strict.projection import Projection, Provenance, split_lines
from ..platforms import HELPER_INVENTORY, normalize as core_platform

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
# The name the Helper writes itself when the device names none: the default routing table. A platform adds its own
# defaults through the ``defaults`` argument of ``project``/``strict_result`` (the FortiOS default VDOM comes from
# the Fortinet plugin, ``netops_core.plugins.ft.disclosure.identifiers``).
DEFAULT_IDENTIFIERS = {"vrf": "default"}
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
# The explanations that the product writes in the field ``meaning`` of a finding (`cumulative_errors_present` of the port
# triages). Only these whole texts stay; any other value of the field is projected like any other string.
PRODUCT_MEANINGS = frozenset({
    "Cumulative counters do not prove an ongoing fault; compare another measurement.",
})
# The codes that the Fabric Engine triages write in the field ``warnings``: the switch does not show its security mode,
# or the session was lost at the logout. Only these whole values stay; any other value of the field is projected like
# any other string.
PRODUCT_WARNINGS = frozenset({
    "security_mode_unverified", "logout_source_incomplete", "logout_source_timeout", "logout_source_transport_error",
    "logout_source_truncated",
})
# Mappings whose string values the Helper writes itself (the data scope of each read it names).
PRODUCT_MAPPINGS = frozenset({"data_scopes"})
# The Helper profile IDs (canonical, from the one platform table) are names the Helper writes: a short one such as exos
# also occurs inside device text, yet the profile field of a read stays like its platform field.
HELPER_PROFILES = frozenset((*HELPER_INVENTORY, "fortinet"))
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


def strict_view(platform: str, kind: str | None, text: str, query: str | None = None, *,
                visibility: Callable[[str, str], str | None]) -> Projection | None:
    """The strict view of a read text by its class; None for facts (the standard text) and for a text without a
    class (nothing of it is visible). ``visibility`` is the catalogue lookup of the role."""
    if kind == FACTS or kind not in VISIBILITY_CLASSES:
        return None
    if kind == CONFIG:
        if query is not None:
            return project_read(platform, query, visibility(platform, query), text)
        return disclosure_strict.project(core_platform(platform), CONFIG, text)
    if kind == LOG:
        return project_log(core_platform(platform), text)
    return hidden(core_platform(platform), text, OPAQUE, kind)


def make_source(platform: str, kind: str | None, text: str, view: Projection | None, query: str | None = None) -> Source:
    lines = {}
    if kind == LOG and view is not None:
        standard = split_lines(text)
        for (body, _), item in zip(split_lines(view.text), view.provenance):
            start, end = item.source
            if end - start == 1 and item.kind != "same":
                lines.setdefault(standard[start][0], (body, item))
    shown = text if kind == FACTS else view.text if view is not None else ""
    return Source(platform, kind, text, shown, lines, query)


def read_source(profile: str | None, query: str | None, text: Any, *, kind: str | None = "",
                visibility: Callable[[str, str], str | None]) -> Source | None:
    """The ``Source`` of one read of the call (the pure part of ``record``): by the class of its catalogue query, or
    by ``kind`` (a recipe or configuration read). A read whose query has no valid class is collected without a class.
    None for an empty or non-text read."""
    if not isinstance(text, str) or not text:
        return None
    profile = profile or ""
    if kind == "":
        kind = visibility(profile, query) if query else None
    try:
        view = strict_view(profile, kind, text, query if kind == CONFIG else None, visibility=visibility)
    except Exception:  # a projection that fails hides the text
        kind, view = None, None
    return make_source(profile, kind, text, view, query)


def values_text(value: Any) -> str:
    """The strings of a structured read result joined as the text of its read (``record_values``)."""
    strings: list[str] = []
    strings_of(value, strings)
    return "\n".join(strings)


def table_kind(profile: str, result: dict, query: str | None, *,
               visibility: Callable[[str, str], str | None]) -> str | None:
    """The class of a table read (``record_table``): the class of its query, or ``facts`` when every source query is
    a ``facts`` query."""
    if query is not None:
        return visibility(profile, query)
    sources = result.get("sources")
    classes = [visibility(profile, source["query"])
               if isinstance(source, dict) and isinstance(source.get("query"), str) else None
               for source in sources] if isinstance(sources, list) else []
    return FACTS if classes and all(item == FACTS for item in classes) else None


def redacted_source(text: Any) -> Source | None:
    """A text cleaned by the standard redaction (``record_redacted``): its read is not known, so it is not visible
    unless a read of the call collected the same text with a visible class."""
    return Source("", None, text, "") if isinstance(text, str) and text.strip() else None


def known_sources(values: Iterable[Any]) -> list[Source]:
    """The values the caller supplied (arguments, read parameters) as visible sources (``known``)."""
    sources: list[Source] = []
    for value in values:
        if isinstance(value, str) and value:
            sources.append(Source("", FACTS, value, value))
        elif isinstance(value, (list, tuple)):
            sources.extend(known_sources(value))
    return sources


def strings_of(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                out.append(key)
            strings_of(item, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            strings_of(item, out)


class Index:
    """The visible and the hidden texts of one call."""

    def __init__(self, sources: list[Source], defaults: Mapping[str, str] | None = None):
        self.defaults = {**DEFAULT_IDENTIFIERS, **(defaults or {})}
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
                view = project_log(core_platform(reads[0].platform), line)
            except Exception:  # a projection that fails hides the line
                return self._marker()
            lines = view.text.splitlines()
            projected = lines[0] if len(lines) == 1 else markers.OPAQUE_LINE
        if projected != line:
            self.replaced.add(OPAQUE if projected == markers.OPAQUE_LINE else LOG)
        return projected


def project_text(text: str, index: Index, product: bool = False) -> Projection:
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


def is_identifier(key: str | None, value: str, index: Index) -> bool:
    """Whether a structured value stays: an identifier the Helper wrote, or a network identifier a visible text
    shows as a whole token (or the name the Helper writes when the device names none)."""
    if not _IDENTIFIER.fullmatch(value):
        return False
    if key in DIAGNOSIS_FIELDS:
        return True
    return key in IDENTIFIER_FIELDS and (index.defaults.get(key) == value or index.token(value))


def project_value(value: Any, index: Index, key: str | None, product: bool = False) -> Any:
    if isinstance(value, str):
        if (is_identifier(key, value, index) or key == "profile" and value in HELPER_PROFILES
                or key == "meaning" and value in PRODUCT_MEANINGS or key == "warnings" and value in PRODUCT_WARNINGS):
            return value
        return project_text(value, index, product or key in PRODUCT_TEXT_FIELDS).text
    if isinstance(value, dict):
        # A quoted device text (a piece of evidence or a read result) is shown by the class of its own read; every
        # other value by its own field (the field of a mapping above it does not apply, except the string values of
        # a mapping of PRODUCT_MAPPINGS).
        values = key in PRODUCT_MAPPINGS
        return {name: index.quote(value.get("query"), item) if name == QUOTE and isinstance(item, str)
                else project_value(item, index, name if isinstance(name, str) else None, values)
                for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        # The items of a list (strings of a field of the Helper too) keep the field of the list.
        items = [project_value(item, index, key, product) for item in value]
        return items if isinstance(value, list) else tuple(items)
    return value


def project(result: Any, sources: list[Source], defaults: Mapping[str, str] | None = None) -> tuple[Any, str]:
    """The strict view of a derived result and its coverage. ``defaults`` (field → name) are the names the Helper
    writes itself for a platform when the device names none; they stay without a visible source."""
    found = Index(sources, defaults)
    projected = project_value(result, found, None)
    coverage = FACTS if not found.replaced else LOG if found.replaced == {LOG} else OPAQUE
    return projected, coverage


def coverage_fields(coverage: str) -> dict[str, str]:
    """``strict_fields`` of ``derived_visibility`` (the name differs from ``disclosure_channels.strict_fields``)."""
    return {"strict_layer": disclosure_strict.strict_layer(), "strict_coverage": coverage}


_QUOTED = re.compile(r"""(['"])([^'"\n]{1,512})\1""")


def error_text(message: str, sources: list[Source]) -> str:
    """The strict view of the message of a refusal raised during a derived call."""
    found = Index(sources)

    def fragment(match: re.Match) -> str:
        value = match.group(2)
        hidden = value.strip() and value not in found.visible and value in found.hidden
        return match.group(1) + (markers.OPAQUE_LINE if hidden else value) + match.group(1)

    return project_text(_QUOTED.sub(fragment, message), found, product=True).text


def strict_result(result: dict[str, Any], sources: list[Source],
                  defaults: Mapping[str, str] | None = None) -> dict[str, Any]:
    """The strict result of a derived call (the end of ``call``): the projected result and its strict fields."""
    projected, coverage = project(result, sources, defaults)
    return {**projected, **coverage_fields(coverage)}


# Fields that carry free device text in any derived result.
FREE_TEXT = frozenset({"description", "message", "unparsed_lines_text", "untrusted_device_output"})
# Log event fields outside the record header (time, log ID, level, description of the log ID).
EVENT_BODY = frozenset({"message", "user"})
# Helper texts that can quote a device value.
QUOTING = frozenset({"text", "fact", "detail"})
# A shorter replaced value (a code or a number) is not looked for inside the Helper texts as a substring (a part of
# another word would match); a short identifier (a user name) is looked for as a whole token instead.
QUOTED_MIN = 4
# Fields whose value is the identity of a user: a short number there is a login (a room number of a guest WiFi), so
# it is an identifier too; the same number from any other field (a counter, a VLAN) is not.
IDENTITY_FIELDS = frozenset({"user"})
SHORT_IDENTIFIER = re.compile(r"[\w.-]{2,%d}" % (QUOTED_MIN - 1))
# Findings and hypotheses whose text quotes a free device text that the result does not carry as a field.
QUOTING_IDS = frozenset({"H-WIFI-AP-LAST-FAILURE"})
# Exceptions of ftplib that carry the reply line of the FTP server.
FTP_REPLY_ERRORS = frozenset({"error_reply", "error_temp", "error_perm", "error_proto"})


class Masker:
    """Replaces free text values and remembers them, so a text quoting one is replaced too."""

    def __init__(self):
        self.hidden: set[str] = set()
        self.short: set[str] = set()  # replaced short identifiers, looked for as whole tokens
        self.log = self.other = False

    def value(self, value: Any, marker: str = markers.OPAQUE_LINE, field: str | None = None) -> Any:
        if isinstance(value, str):
            if not value or markers.is_hidden_line("", value):
                return value
            if len(value) >= QUOTED_MIN:
                self.hidden.add(value)
            elif SHORT_IDENTIFIER.fullmatch(value) and (
                    any(char.isalpha() for char in value) or (field in IDENTITY_FIELDS and value.isdigit())):
                self.short.add(value)
            if marker == markers.LOG_BODY:
                self.log = True
            else:
                self.other = True
            return marker
        if isinstance(value, list):
            return [self.value(item, marker, field) for item in value]
        if isinstance(value, dict):
            return {key: self.value(item, marker, key) for key, item in value.items()}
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
            value = {key: self.value(item, markers.LOG_BODY, key) if key in EVENT_BODY else item for key, item in value.items()}
        return {key: self.value(item, field=key) if key in names else self.keys(item, names) for key, item in value.items()}

    def quotes(self, value: Any) -> Any:
        """The value with every Helper text that quotes a replaced value replaced as a whole."""
        if isinstance(value, list):
            return [self.quotes(item) for item in value]
        if not isinstance(value, dict):
            return value
        result = {}
        for key, item in value.items():
            if key in QUOTING and isinstance(item, str) and (value.get("id") in QUOTING_IDS or self.quoted(item)):
                self.other = True
                result[key] = markers.OPAQUE_LINE
            else:
                result[key] = self.quotes(item)
        return result

    def quoted(self, text: str) -> bool:
        """Whether a text holds a replaced value: a longer one anywhere, a short identifier only as a whole word."""
        return any(hidden in text for hidden in self.hidden) or any(
            re.search(rf"(?<!\w){re.escape(short)}(?!\w)", text) for short in self.short)

    def coverage(self) -> str:
        return "opaque" if self.other else "log" if self.log else "facts"


def facts(result: dict[str, Any]) -> dict[str, Any]:
    """A probe or REST read: the standard result is the strict view (the role decides the mode)."""
    if not isinstance(result, dict):
        return result
    return {**result, **coverage_fields("facts")}


def ftp_list(result: dict[str, Any]) -> dict[str, Any]:
    """``ftp_list``: the listing stays; an error that carries the FTP server reply keeps its exception type."""
    if not isinstance(result, dict):
        return result
    error_type = result.get("error_type")
    if isinstance(result.get("error"), str) and (error_type in FTP_REPLY_ERRORS or not isinstance(error_type, str)):
        prefix = f"{error_type}: " if isinstance(error_type, str) else ""
        return {**result, "error": prefix + markers.OPAQUE_LINE, **coverage_fields("opaque")}
    return {**result, **coverage_fields("facts")}


def snmp(result: dict[str, Any]) -> dict[str, Any]:
    """``snmp_get`` and ``snmp_walk``: the value of every OID is the opaque line marker."""
    if not isinstance(result, dict):
        return result
    projected = dict(result)
    if isinstance(result.get("values"), list):
        projected["values"] = [{**row, "value": markers.OPAQUE_LINE} if isinstance(row, dict) and "value" in row else row
                               for row in result["values"]]
    return {**projected, **coverage_fields("opaque")}


def masked(result: dict[str, Any], names: Iterable[str]) -> dict[str, Any]:
    masker = Masker()
    projected = masker.quotes(masker.keys(result, names))
    return {**projected, **coverage_fields(masker.coverage())}


def wifi_triage(result: dict[str, Any]) -> dict[str, Any]:
    """``wifi_triage``: log event bodies, access point failure text and WLAN descriptions are replaced."""
    if not isinstance(result, dict):
        return result
    return masked(result, FREE_TEXT | EVENT_BODY | {"last_failure"})


def vpc_compare(result: dict[str, Any]) -> dict[str, Any]:
    """``vpc_compare``: the values of the opaque consistency parameters are replaced, the comparison stays."""
    if not isinstance(result, dict):
        return result
    masker = Masker()
    projected = masker.keys(result, FREE_TEXT)
    peers = projected.get("peers")
    if isinstance(peers, list):
        projected["peers"] = [consistency(peer, masker) for peer in peers]
    return {**masker.quotes(projected), **coverage_fields(masker.coverage())}


def consistency(peer: Any, masker: Masker) -> Any:
    consistency = peer.get("consistency") if isinstance(peer, dict) else None
    parameters = consistency.get("parameters") if isinstance(consistency, dict) else None
    if not isinstance(parameters, dict):
        return peer
    rows = {name: {key: masker.value(value) if key in ("local", "peer") else value for key, value in row.items()}
            if isinstance(row, dict) else masker.value(row) for name, row in parameters.items()}
    return {**peer, "consistency": {**consistency, "parameters": rows}}


def profile_of(value: Any, normalize: Callable[[str], str]) -> str | None:
    """``_profile``: the Helper platform name, None when it is not one (``normalize`` raises ``ValueError``)."""
    try:
        return normalize(value) if isinstance(value, str) else None
    except ValueError:
        return None


def source_classes(result: Mapping[str, Any], *, visibility: Callable[[str, str], str | None],
                   normalize: Callable[[str], str]) -> set[str | None]:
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
                profile = profile_of(value[key], normalize)
        if isinstance(value.get("node"), str) and value["node"] in nodes:
            profile = profile_of(nodes[value["node"]], normalize)
        if isinstance(value.get("query"), str):
            classes.add(visibility(profile, value["query"]) if profile else None)
        for item in value.values():
            walk(item, profile)

    walk(result, None)
    return classes


def located(result: dict[str, Any], *, visibility: Callable[[str, str], str | None],
            normalize: Callable[[str], str]) -> dict[str, Any]:
    """``locate_endpoint``, ``topology`` and ``client_inventory``: free text fields of a result that cites a source
    other than a ``facts`` query are replaced (the role decides the mode)."""
    if not isinstance(result, dict):
        return result
    if source_classes(result, visibility=visibility, normalize=normalize) <= {FACTS}:
        return {**result, **coverage_fields("facts")}
    return masked(result, FREE_TEXT)
