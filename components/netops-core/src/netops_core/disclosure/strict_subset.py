"""Checks that prove the strict view is a subset of the standard text (strict ⊆ standard).

``assert_subset(std, strict, provenance, platform=...)`` checks every output line of a strict projection
against the standard text it came from and against the provenance the projection recorded for it:

* the source ranges are disjoint and monotonic and, with the dropped ranges, cover the standard text;
* ``same``: the line equals its source line;
* ``marker``: the line is exactly a marker line of the platform in the marker registry (a class marker or a placeholder
  line of the standard redaction), alone or after the indentation of its source line; a line that also holds
  a command or a field name (a 1.0.17 marker line) must have those fragments in its source line in the same
  order, like ``values``;
* ``values``: the fragments between the value markers occur in the source line in the same order, the first as
  its prefix and the last as its suffix, and at least one value is replaced;
* ``withheld``: ``[section withheld] <name>`` where the name comes from the header of the source block;
* ``record``: a JSON Lines record whose fields equal the source record or are ``[redacted]`` and whose
  ``command`` is one of the public ``verbs``;
* ``dropped``: the dropped ranges add up to the expected number of unparsed lines.

``same`` only proves the line equals its source line; whether the line may be disclosed at all is decided by
the grammar and checked by the grammar check, not here.

``assert_idempotent`` checks ``S(S(x)) == S(x)`` and ``assert_stored_v1`` checks ``S(x) == x`` for a stored
version 1 record.  ``assert_projection`` runs all of them for one standard text.  ``subset_violations`` returns
the findings as a list instead of raising, for scripts.  The marker registry and the layer are arguments: the
checks name no platform.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from . import strict_markers
from .strict_markers import UNNAMED_SECTION, MarkerRegistry
from .strict_projection import PROVENANCE_KINDS, RECORD_VERBS, Layer, Projection, Provenance, split_lines
from .strict_projection import _masked_form, _projected_record


class SubsetError(AssertionError):
    """The strict view shows something the standard text does not, or its provenance does not describe it."""


def _verbs(layer: Layer, platform: str, verbs: Sequence[str] | None) -> Sequence[str]:
    if verbs is not None:
        return verbs
    grammar = layer.grammars.get(platform)
    return (grammar.tables.get(RECORD_VERBS) or ()) if grammar is not None else ()


def subset_violations(std: str, strict: str, provenance: Projection | Sequence[Provenance], *, platform: str,
                      markers: MarkerRegistry, verbs: Sequence[str] | None = None,
                      dropped: Sequence[Provenance] | None = None, unparsed_lines: int | None = None) -> list[str]:
    """The violations of strict ⊆ std (empty when the strict view is a subset).

    ``provenance`` is a Projection or the provenance of the output lines in order; ``dropped`` are the dropped
    ranges (taken from a Projection).  ``markers`` is the marker registry of the layer.  ``verbs`` are the public
    record commands of the grammar and ``unparsed_lines`` the count the response reports; without it the dropped
    ranges are only checked for consistency."""
    if isinstance(provenance, Projection):
        dropped = provenance.dropped if dropped is None else dropped
        provenance = provenance.provenance
    dropped = tuple(dropped or ())
    if not isinstance(markers, MarkerRegistry):
        raise TypeError("the subset check needs a marker registry")
    sources = split_lines(std)
    outputs = split_lines(strict)
    problems: list[str] = []
    if len(outputs) != len(provenance):
        return [f"{len(outputs)} output lines but provenance for {len(provenance)}"]
    value_pattern = re.compile("|".join(map(re.escape, sorted(markers.value_markers(platform), key=len,
                                                                reverse=True))))
    registry = set(markers.marker_lines(platform)) | set(markers.markers(platform))
    tables = {RECORD_VERBS: tuple(verbs or ())}

    # Ranges: ordered by position in the standard text, disjoint, complete.  Dropped ranges interleave with
    # the output ranges, so the two lists are merged by start.
    covered = 0
    for item in sorted((*provenance, *dropped), key=lambda entry: entry.source):
        start, end = item.source
        if start != covered or end <= start or end > len(sources):
            problems.append(f"source range {item.source} of {item.kind} does not follow {covered}")
            covered = max(covered, end)
        else:
            covered = end
    if covered != len(sources):
        problems.append(f"source lines {covered}-{len(sources)} are not accounted for")
    previous = 0
    for number, item in enumerate(provenance):
        if item.source[0] < previous:
            problems.append(f"output line {number}: source range {item.source} goes backwards")
        previous = item.source[1]
    previous = 0
    for item in dropped:
        if item.kind != "dropped" or item.source[0] < previous:
            problems.append(f"dropped range {item.source} is not monotonic or has the kind {item.kind}")
        previous = item.source[1]
    counted = sum(end - start for start, end in (item.source for item in dropped))
    if unparsed_lines is not None and counted != unparsed_lines:
        problems.append(f"dropped lines {counted} differ from unparsed_lines {unparsed_lines}")
    if problems:
        return problems

    for number, (item, (body, ending)) in enumerate(zip(provenance, outputs)):
        where = f"output line {number} ({item.kind}, source {item.source})"
        start, end = item.source
        if item.kind not in PROVENANCE_KINDS:
            problems.append(f"{where}: unknown kind")
            continue
        source, source_ending = sources[start]
        if ending != sources[end - 1][1]:
            problems.append(f"{where}: line ending differs from the source")
        if item.kind != "withheld" and end - start != 1:
            problems.append(f"{where}: stands for several source lines")
            continue
        if item.kind == "same":
            if body != source:
                problems.append(f"{where}: differs from the source line")
        elif item.kind == "marker":
            whole = (body in registry or strict_markers.is_placeholder_line(body)
                     or body == markers.marker_line(platform, source))
            if not whole and not (markers.is_hidden_line(platform, body) and _masked_form(value_pattern, source, body)):
                problems.append(f"{where}: not a marker of the platform")
        elif item.kind == "values":
            if value_pattern.search(body) is None or not _masked_form(value_pattern, source, body):
                problems.append(f"{where}: not the source line with values replaced by markers")
        elif item.kind == "withheld":
            header = source.rstrip()
            name = header[:-1] if header.endswith(":") else UNNAMED_SECTION
            if not header or header[0].isspace() or body != strict_markers.withheld_line(name):
                problems.append(f"{where}: not the withheld line of the source header")
            elif any(line.strip() and not line[0].isspace() for line, _ in sources[start + 1:end]):
                problems.append(f"{where}: the block swallows another section header")
        elif item.kind == "record":
            if strict_markers.contains_placeholder(body) or not _projected_record(source, body, tables):
                problems.append(f"{where}: not a projection of the source record")
    return problems


def assert_subset(std: str, strict: str, provenance: Projection | Sequence[Provenance], *, platform: str,
                  markers: MarkerRegistry, verbs: Sequence[str] | None = None,
                  dropped: Sequence[Provenance] | None = None, unparsed_lines: int | None = None) -> None:
    """Raise SubsetError listing every violation of strict ⊆ std (see ``subset_violations``)."""
    problems = subset_violations(std, strict, provenance, platform=platform, markers=markers, verbs=verbs,
                                 dropped=dropped, unparsed_lines=unparsed_lines)
    if problems:
        raise SubsetError("; ".join(problems[:10]) + (f" (+{len(problems) - 10} more)" if len(problems) > 10 else ""))


def _project(layer: Layer, platform: str, kind: str, text: str, meta: Mapping[str, Any] | None):
    if not isinstance(layer, Layer):
        raise TypeError("the check needs a strict layer")
    return layer, layer.project(platform, kind, text, meta)


def assert_idempotent(platform: str, kind: str, std: str, *, layer: Layer,
                      meta: Mapping[str, Any] | None = None) -> Projection:
    """S(S(x)) == S(x), and the second pass is itself a subset of the first.  Returns S(x)."""
    layer, once = _project(layer, platform, kind, std, meta)
    twice = layer.project(platform, kind, once.text, meta)
    if twice.text != once.text:
        raise SubsetError("the projection is not idempotent")
    assert_subset(once.text, twice.text, twice, platform=platform, markers=layer.markers,
                  verbs=_verbs(layer, platform, None),
                  unparsed_lines=twice.unparsed_lines)
    return once


def assert_stored_v1(platform: str, kind: str, stored: str, *, layer: Layer,
                     meta: Mapping[str, Any] | None = None) -> Projection:
    """S(x) == x for a stored version 1 record, with a refusal-free projection that is a subset of it."""
    layer, result = _project(layer, platform, kind, stored, meta)
    if result.refused is not None or result.text != stored or result.dropped:
        raise SubsetError("a stored version 1 record does not project to itself")
    assert_subset(stored, result.text, result, platform=platform, markers=layer.markers,
                  verbs=_verbs(layer, platform, None))
    return result


def assert_projection(platform: str, kind: str, std: str, *, layer: Layer,
                      meta: Mapping[str, Any] | None = None, stored_v1: bool = False) -> Projection:
    """Project the standard text and check the subset, the idempotence and, for a stored version 1 record,
    that the projection returns the record unchanged.  Returns the projection."""
    layer, result = _project(layer, platform, kind, std, meta)
    assert_subset(std, result.text, result, platform=platform, markers=layer.markers,
                  verbs=_verbs(layer, platform, None),
                  unparsed_lines=result.unparsed_lines)
    assert_idempotent(platform, kind, std, layer=layer, meta=meta)
    if stored_v1:
        assert_stored_v1(platform, kind, std, layer=layer, meta=meta)
    return result
