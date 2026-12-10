"""The strict projection S(platform, kind, standard text) with provenance.

The projection only replaces or drops content of the standard text; it never adds or unmasks anything.  A
platform grammar decides, line by line, what the 1.0.17 allowlist of the platform kept; this module applies
the decisions, enforces their contract and records for every output line which source lines it stands for
and why.  A platform without a grammar (or a kind its grammar does not cover) is hidden line by line.

Decisions a grammar may return (the 1.0.17 allowlist actions):

* ``keep``: the line passes unchanged;
* ``hide``: every line of the range becomes a marker line of the platform (by default the line marker, after
  one space for an indented line where the 1.0.17 projection did so);
* ``values``: one line with hidden values replaced by markers (FortiOS/FortiADC, Junos diff signs);
* ``withhold``: a range becomes one ``[section withheld] <name>`` line (Ruckus Unleashed);
* ``record``: one JSON Lines record of the standard becomes its projected record (Fabric Engine): every field
  equals the source field or is ``[redacted]``, an argument list may collapse into ``["[redacted]"]``, nothing is
  added, and the ``command`` is a verb of the grammar table ``verbs`` (also after a leading ``no``/``default``);
* ``drop``: a range is left out and counted as unparsed (Fabric Engine);
* a ``Refusal`` instead of decisions refuses the stream: every line becomes the line marker and the result
  names the reason; the standard text stays stored, so a refusal is not an error.

Rules applied over every grammar: a line that is already a marker line (stored 1.0.17 records) or a bare
placeholder of the standard redaction passes unchanged; a kept line that holds a placeholder among other text
is hidden whole.  A decision list that breaks the contract (gaps, overlaps, a values line that is not a
masked form of its source, a withheld name that is not the section header, a record that is not a projection of
its source record) refuses the stream (``grammar-contract``).  An exception raised by the grammar refuses the
stream as well (``grammar-error``); it never reaches the caller, so no caller can fall back to the standard text.

A grammar keeps the projection idempotent: applied to its own output (an already projected record, a masked
value, a withheld line) it decides the same text again.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import hashlib
import json
import re
from typing import Any, Iterable, Mapping, Protocol, Sequence

from . import markers

LAYER_SCHEMA = "strict-allowlist-1"
COVERAGE_ALLOWLIST = "allowlist"
COVERAGE_NONE = "none"
COVERAGES = ("allowlist", "facts", "log", "opaque", "none", "unclassified")
DECISION_ACTIONS = ("keep", "hide", "values", "withhold", "record", "drop")
PROVENANCE_KINDS = ("same", "marker", "values", "withheld", "record")
REFUSED_CONTRACT = "grammar-contract"
REFUSED_ERROR = "grammar-error"
RECORD_VERBS = "verbs"  # the grammar table that lists the public commands of records
_RECORD_PREFIXES = ("no", "default")


@dataclass(frozen=True)
class Decision:
    """What a grammar decided for the source lines ``start`` to ``end`` (half-open, 0-based)."""

    action: str
    start: int
    end: int
    reason: str
    text: str | None = None  # hide: the marker line; values: the masked line; withhold: the section name;
    # record: the record


def keep(line: int, reason: str = "allowlist") -> Decision:
    return Decision("keep", line, line + 1, reason)


def hide(start: int, end: int | None = None, reason: str = "not-allowlisted", marker: str | None = None) -> Decision:
    return Decision("hide", start, start + 1 if end is None else end, reason, marker)


def values(line: int, text: str, reason: str = "values") -> Decision:
    return Decision("values", line, line + 1, reason, text)


def withhold(start: int, end: int, name: str, reason: str = "section-not-allowlisted") -> Decision:
    return Decision("withhold", start, end, reason, name)


def record(start: int, end: int, text: str, reason: str = "record") -> Decision:
    return Decision("record", start, end, reason, text)


def drop(start: int, end: int | None = None, reason: str = "unparsed") -> Decision:
    return Decision("drop", start, start + 1 if end is None else end, reason)


@dataclass(frozen=True)
class Refusal:
    """The grammar refuses the whole stream (for example a required frame is missing)."""

    reason: str


class Grammar(Protocol):
    """A platform allowlist.  ``platforms``, ``kinds`` and ``tables`` (every datum the decisions depend on)
    identify the layer; a grammar that returns records lists their public commands in ``tables["verbs"]``.  A
    grammar may name the ``coverage`` it reports (default ``allowlist``; the log grammars report ``log``)."""

    name: str
    platforms: tuple[str, ...]
    kinds: frozenset[str]
    tables: Mapping[str, Any]

    def decide(self, lines: Sequence[str], kind: str, meta: Mapping[str, Any]) -> Sequence[Decision] | Refusal:
        """One decision per source range, covering every line in order; or a Refusal."""


@dataclass(frozen=True)
class Provenance:
    """Which source lines (half-open, 0-based) one output line stands for, how and why."""

    kind: str
    source: tuple[int, int]
    reason: str


@dataclass(frozen=True)
class Projection:
    text: str
    provenance: tuple[Provenance, ...]
    dropped: tuple[Provenance, ...]
    strict_layer: str
    coverage: str
    refused: str | None = None
    hidden: tuple[Provenance, ...] = field(init=False)

    def __post_init__(self):
        object.__setattr__(self, "hidden", tuple(item for item in self.provenance if item.kind != "same"))

    @property
    def unparsed_lines(self) -> int:
        return sum(end - start for start, end in (item.source for item in self.dropped))


def split_lines(text: str) -> list[tuple[str, str]]:
    """(body, ending) per physical line; the ending is "\\r\\n", "\\n" or "" for a last line without one."""
    lines = []
    position = 0
    while position < len(text):
        newline = text.find("\n", position)
        if newline < 0:
            lines.append((text[position:], ""))
            break
        body = text[position:newline]
        lines.append((body[:-1], "\r\n") if body.endswith("\r") else (body, "\n"))
        position = newline + 1
    return lines


def _canonical(value: Any) -> Any:
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("table keys must be strings")
        return {key: _canonical(item) for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted((_canonical(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError("a table value must be JSON data, a set or a tuple: " + type(value).__name__)


def layer_id(tables: Mapping[str, Any]) -> str:
    """``strict-allowlist-1:<12 hex>``: the SHA-256 of the canonical JSON of the marker registry and the
    grammars (``Layer`` passes the platforms, kinds and tables of each).  It is not a redaction version of the
    standard text."""
    document = {"markers": markers.MARKERS_1_0_17, "class_markers": markers.CLASS_MARKERS,
                "tables": _canonical(tables)}
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return LAYER_SCHEMA + ":" + hashlib.sha256(encoded).hexdigest()[:12]


class Layer:
    """A set of platform grammars with the strict_layer id of their tables.

    A platform may have one grammar per kind (the configuration allowlist and the log grammar); ``grammars`` maps a
    platform to the first grammar registered for it, ``grammar(platform, kind)`` finds the one that covers a kind."""

    def __init__(self, grammars: Iterable[Grammar] = ()):
        self.grammars: dict[str, Grammar] = {}
        self._by_kind: dict[tuple[str, str], Grammar] = {}
        tables = {}
        for grammar in grammars:
            if grammar.name in tables:
                raise ValueError("duplicate grammar: " + grammar.name)
            tables[grammar.name] = {"platforms": frozenset(grammar.platforms), "kinds": frozenset(grammar.kinds),
                                    "tables": grammar.tables}
            for platform in grammar.platforms:
                for kind in grammar.kinds:
                    if (platform, kind) in self._by_kind:
                        raise ValueError("two grammars for platform " + platform + " and kind " + kind)
                    self._by_kind[(platform, kind)] = grammar
                self.grammars.setdefault(platform, grammar)
        self.strict_layer = layer_id(tables)

    def grammar(self, platform: str, kind: str) -> Grammar | None:
        return self._by_kind.get((platform, kind))

    def project(self, platform: str, kind: str, text: str, meta: Mapping[str, Any] | None = None) -> Projection:
        sources = split_lines(text)
        bodies = [body for body, _ in sources]
        grammar = self.grammar(platform, kind)
        if grammar is None:
            return self._hidden(platform, sources, "no-allowlist", COVERAGE_NONE, None)
        coverage = getattr(grammar, "coverage", "log" if kind == "log" else COVERAGE_ALLOWLIST)
        try:
            decided = grammar.decide(bodies, kind, dict(meta or {}))
            if not isinstance(decided, Refusal):
                decided = list(decided)
        except Exception:
            return self._hidden(platform, sources, "refused", coverage, REFUSED_ERROR)
        if isinstance(decided, Refusal):
            return self._hidden(platform, sources, "refused", coverage, str(decided.reason))
        try:
            out, provenance, dropped = self._apply(platform, sources, decided, grammar.tables)
        except Exception:  # a broken decision (wrong types included) refuses the stream, it is never passed on
            return self._hidden(platform, sources, "refused", coverage, REFUSED_CONTRACT)
        return Projection("".join(out), tuple(provenance), tuple(dropped), self.strict_layer, coverage)

    def _hidden(self, platform, sources, reason, coverage, refused) -> Projection:
        out, provenance = [], []
        for number, (body, ending) in enumerate(sources):
            out.append(_marker_line(platform, body, ending, number, reason, provenance))
        return Projection("".join(out), tuple(provenance), (), self.strict_layer, coverage, refused)

    def _apply(self, platform, sources, decisions, tables):
        out, provenance, dropped = [], [], []
        expected = 0
        value_markers = re.compile("|".join(map(re.escape, sorted(markers.value_markers(platform), key=len,
                                                                     reverse=True))))
        for decision in decisions:
            if (not isinstance(decision, Decision) or decision.action not in DECISION_ACTIONS
                    or decision.start != expected or decision.end <= decision.start
                    or decision.end > len(sources)):
                raise _ContractError
            expected = decision.end
            span = (decision.start, decision.end)
            body, ending = sources[decision.start]
            if (decision.end - decision.start == 1 and decision.action != "drop"
                    and markers.is_hidden_line(platform, body)):
                out.append(body + ending)
                provenance.append(Provenance("marker", span, _hidden_reason(platform, body)))
            elif decision.action == "keep":
                if decision.end - decision.start != 1:
                    raise _ContractError
                if markers.contains_placeholder(body):
                    out.append(markers.marker_line(platform, body) + ending)
                    provenance.append(Provenance("marker", span, "placeholder"))
                else:
                    out.append(body + ending)
                    provenance.append(Provenance("same", span, decision.reason))
            elif decision.action == "hide":
                if decision.text is not None and decision.text not in markers.marker_lines(platform):
                    raise _ContractError
                for number in range(decision.start, decision.end):
                    line, line_ending = sources[number]
                    out.append(_marker_line(platform, line, line_ending, number, decision.reason, provenance,
                                            decision.text))
            elif decision.action == "values":
                if decision.end - decision.start != 1 or not _masked_form(value_markers, body, decision.text):
                    raise _ContractError
                out.append(decision.text + ending)
                provenance.append(Provenance("same" if decision.text == body else "values", span, decision.reason))
            elif decision.action == "withhold":
                name = decision.text or ""
                header = body.rstrip()
                if (not name or not header or header[0].isspace()
                        or name != (header[:-1] if header.endswith(":") else markers.RUCKUS_UNNAMED_SECTION)):
                    raise _ContractError
                out.append(markers.withheld_line(name) + sources[decision.end - 1][1])
                provenance.append(Provenance("withheld", span, decision.reason))
            elif decision.action == "record":
                text = decision.text or ""
                if (decision.end - decision.start != 1 or "\n" in text or "\r" in text
                        or markers.contains_placeholder(text) or not _projected_record(body, text, tables)):
                    raise _ContractError
                out.append(text + ending)
                provenance.append(Provenance("record", span, decision.reason))
            else:
                dropped.append(Provenance("dropped", span, decision.reason))
        if expected != len(sources):
            raise _ContractError
        return out, provenance, dropped


class _ContractError(Exception):
    pass


def _hidden_reason(platform: str, body: str) -> str:
    return "v1-marker" if markers.is_v1_marker_line(platform, body) else "placeholder"


def _marker_line(platform, body, ending, number, reason, provenance, marker=None) -> str:
    if markers.is_hidden_line(platform, body):
        provenance.append(Provenance("marker", (number, number + 1), _hidden_reason(platform, body)))
        return body + ending
    provenance.append(Provenance("marker", (number, number + 1), reason))
    return (marker if marker is not None else markers.marker_line(platform, body)) + ending


def _no_duplicate_keys(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _json_object(text: str) -> dict | None:
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _projected_record(source: str, text: str, tables: Mapping[str, Any]) -> bool:
    """True when text is a record projected from the source record: a public command equal to the source one and
    every other field equal to the source or redacted (see ``_within``)."""
    origin, projected = _json_object(source), _json_object(text)
    if origin is None or projected is None:
        return False
    command = projected.get("command")
    verbs = tables.get(RECORD_VERBS) or ()
    if isinstance(verbs, str):
        return False
    if not isinstance(command, str) or command != origin.get("command"):
        return False
    prefix, _, family = command.partition(" ")
    if command not in verbs and not (prefix in _RECORD_PREFIXES and family in verbs):
        return False
    return _within(origin, projected)


def _within(origin: Any, projected: Any) -> bool:
    """True when projected shows no more than origin: equal, a string redacted, an object with a subset of the
    keys, a list element by element or a non-empty list collapsed into one redacted argument."""
    if type(projected) is type(origin) and projected == origin:
        return True
    if isinstance(origin, str):
        return projected == markers.FABRIC_REDACTED
    if isinstance(origin, dict):
        return isinstance(projected, dict) and all(key in origin and _within(origin[key], value)
                                                   for key, value in projected.items())
    if isinstance(origin, list) and isinstance(projected, list):
        if len(projected) == len(origin):
            return all(_within(before, after) for before, after in zip(origin, projected))
        return bool(origin) and projected == [markers.FABRIC_REDACTED]
    return False


def _masked_form(pattern: re.Pattern, source: str, text: str | None) -> bool:
    """True when text is source with some parts replaced by markers: the fragments between the markers occur in
    source in the same order, the first as its prefix and the last as its suffix."""
    if text is None or "\n" in text or "\r" in text:
        return False
    if text == source:
        return True
    fragments = pattern.split(text)
    if len(fragments) < 2 or not source.startswith(fragments[0]) or not source.endswith(fragments[-1]):
        return False
    position = len(fragments[0])
    for fragment in fragments[1:-1]:
        found = source.find(fragment, position)
        if found < 0:
            return False
        position = found + len(fragment)
    return len(source) - len(fragments[-1]) >= position


# Platform grammars of the default layer (imported here: they build on the decisions above).
from .grammars import arista_eos, cisco_ios, cisco_nxos, exos, fabric_engine, forti, junos, ruckus  # noqa: E402
from .grammars import log_arista_eos, log_cisco_ios, log_cisco_nxos  # noqa: E402
from .grammars import log_exos, log_fortios, log_junos  # noqa: E402

GRAMMARS: tuple[Grammar, ...] = (
    cisco_ios.GRAMMAR,
    cisco_nxos.GRAMMAR,
    arista_eos.GRAMMAR,
    exos.GRAMMAR,
    junos.JUNOS,
    *forti.GRAMMARS,
    ruckus.GRAMMAR,
    fabric_engine.GRAMMAR,
    log_cisco_ios.GRAMMAR,
    log_cisco_nxos.GRAMMAR,
    log_arista_eos.GRAMMAR,
    log_junos.GRAMMAR,
    log_exos.GRAMMAR,
    log_fortios.GRAMMAR,
)


@lru_cache(maxsize=1)
def default_layer() -> Layer:
    return Layer(GRAMMARS)


def project(platform: str, kind: str, text: str, meta: Mapping[str, Any] | None = None, *,
            layer: Layer | None = None) -> Projection:
    """S(platform, kind, text): the strict view of a standard text, with provenance."""
    return (layer or default_layer()).project(platform, kind, text, meta)


def strict_layer() -> str:
    """The strict_layer id of the default layer."""
    return default_layer().strict_layer
