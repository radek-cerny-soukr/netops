"""Original-offset floor of the response redaction (Core home, 1.0.24; the logic is that of H/sanitize of 1.0.23).

Pure functions over strings, ``Marked`` values and character ranges: the origin and floor kinds of tracked ranges, the
ranges a released chain hides, their union and difference, masking by original offset, the surviving floor groups and the
reduction of a floor of a JSON document to its string contents. No state, no role, no plugin: the chain that applies them
to the layers of a role is ``response_chain``.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re

from .spans import Marked, _JSON_STRING, _boundaries, mask
from .tracked_spans import Track, edits


def _unique_pairs(pairs):
    """object_pairs_hook of the single parse of a JSON document: a repeated key is refused (as the proxy parses it)."""
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("duplicate key")
    return document


class _Origin(Track):
    """Original offset of the first character of a range copied unchanged from the input.

    A run claims ``end - start`` consecutive original characters; an atom (one
    character before JSON decoding) claims only its own, however its decoded and
    re-encoded form is written later.
    """
    __slots__ = ("offset", "atom")

    def __init__(self, offset: int, atom: bool = False):
        self.offset, self.atom = offset, atom

    def shift(self, delta):
        return self if self.atom or not delta else _Origin(self.offset + delta)


class _Floor(Track):
    """A character a frozen released chain hides (original), or text a replacement
    inserted over one (derived). Each floor has its own pair of kinds (_FLOOR for the
    complete 1.0.8 chain of redact_response and redact, _PROXY_FLOOR for the proxy), so
    one layer never masks the floor another layer carries."""
    __slots__ = ("original", "_derived")

    def __init__(self, original: bool, derived=None):
        self.original, self._derived = original, derived or self

    def derived(self):
        return self._derived


_FLOOR_DERIVED = _Floor(False)


_FLOOR = _Floor(True, _FLOOR_DERIVED)


_PROXY_FLOOR_DERIVED = _Floor(False)


_PROXY_FLOOR = _Floor(True, _PROXY_FLOOR_DERIVED)


def _tracks(value) -> tuple:
    if not isinstance(value, Marked):
        return ()
    return tuple(span for span in value.spans if isinstance(span[2], Track))


def _atomize(value):
    """Split origin runs of a JSON document into atoms before it is decoded.

    JSON decoding maps each original character to its decoded character, and an
    escape changes the width, so only one-character ranges keep their offsets.
    """
    if not isinstance(value, Marked) or str.lstrip(value)[:1] not in ("{", "["):
        return value
    if not any(isinstance(kind, _Origin) and not kind.atom for _, _, kind in value.spans):
        return value
    spans = []
    for start, end, kind in value.spans:
        if isinstance(kind, _Origin) and not kind.atom:
            spans.extend((index, index + 1, _Origin(kind.offset + index - start, True))
                         for index in range(start, end))
        else:
            spans.append((start, end, kind))
    return Marked(str.__str__(value), spans)


def _hidden_ranges(value: str, chain) -> list:
    """Original (start, end) ranges that ``chain`` does not copy into its output.

    The input is one origin run; every character still claimed by an origin range
    in the result is visible, every other one is hidden (also when the result is a
    plain string, e.g. a withheld document).
    """
    plain = str.__str__(value)
    if not plain:
        return []
    return _unclaimed(plain, chain(_origin(plain)))


def _origin(plain: str):
    return Marked(plain, [(0, len(plain), _Origin(0))])


def _unclaimed(plain: str, result) -> list:
    """Ranges of ``plain`` that no origin range of ``result`` claims (sorted, disjoint)."""
    claimed = sorted(
        (kind.offset, kind.offset + (1 if kind.atom else end - start))
        for start, end, kind in (result.spans if isinstance(result, Marked) else ())
        if isinstance(kind, _Origin))
    hidden, cursor = [], 0
    for start, end in claimed:
        if start > cursor:
            hidden.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < len(plain):
        hidden.append((cursor, len(plain)))
    return hidden


def _subtract(ranges: list, removed: list) -> list:
    """Sorted, disjoint ``ranges`` without the sorted, disjoint ``removed`` ranges."""
    result, index = [], 0
    for start, end in ranges:
        while index < len(removed) and removed[index][1] <= start:
            index += 1
        cursor, scan = start, index
        while scan < len(removed) and removed[scan][0] < end:
            if removed[scan][0] > cursor:
                result.append((cursor, removed[scan][0]))
            cursor = max(cursor, removed[scan][1])
            scan += 1
        if cursor < end:
            result.append((cursor, end))
    return result


def _union(first: list, second: list) -> list:
    joined = []
    for start, end in sorted((*first, *second)):
        if joined and start <= joined[-1][1]:
            joined[-1] = (joined[-1][0], max(end, joined[-1][1]))
        else:
            joined.append((start, end))
    return joined


def _floored(value, floor: list, kind: _Floor):
    """``value`` with ``floor`` (original offsets of its text) as ranges of ``kind``."""
    spans = value.spans if isinstance(value, Marked) else ()
    return Marked(str.__str__(value), (*spans, *((start, end, kind) for start, end in floor)))


def _mask_origin(value, ranges: list):
    """``value`` with every character whose origin offset lies in the sorted, disjoint
    ``ranges`` replaced by `<REDACTED>` (touching characters as one token, as ``mask``
    joins ranges); a masked character loses its origin, so it counts as hidden."""
    if not ranges or not isinstance(value, Marked):
        return value
    starts, pieces = [start for start, _ in ranges], []
    for start, end, kind in value.spans:
        if not isinstance(kind, _Origin):
            continue
        low = kind.offset
        high = low + (1 if kind.atom else end - start)
        index = max(bisect.bisect_right(starts, low) - 1, 0)
        while index < len(ranges) and ranges[index][0] < high:
            a, b = max(low, ranges[index][0]), min(high, ranges[index][1])
            if a < b:
                pieces.append((start, end) if kind.atom else (start + a - low, start + b - low))
            index += 1
    joined = _union(pieces, [])
    return edits(value, [(start, end, "<REDACTED>") for start, end in joined]) if joined else value


def _covering_floor(plain: str, released: list, output, later):
    """The output of a layer, with origin ranges of ``plain``, such that ``later(output)``
    hides every range of ``released`` (verification): the structural guarantee of a layer
    whose output goes on to ``later`` layers before it reaches the AI client.

    ``released`` is what the frozen released chain hides of ``plain``; ``output`` is the
    current layer's output and ``later`` runs the layers after it. The union of both masks is
    hidden, found by original offsets (_unclaimed), not by a guess about later rules:
    - the current chain already hides all of ``released``: ``output`` itself (no change);
    - otherwise the missing characters are masked in the layer's output; a mask that removed
      an anchor of a later current rule is checked once more;
    - last, every character of ``released`` is masked in the layer's output: the output
      itself then hides what the frozen chain hides, whatever the later layers do.
    """
    missing = _subtract(released, _unclaimed(plain, later(output)))
    if not missing:
        return output
    masked = _mask_origin(output, missing)
    if not _subtract(released, _unclaimed(plain, later(masked))):
        return masked
    return _mask_origin(masked, released)


_REDACTION_TOKEN = re.compile(
    r"<REDACTED>|<PRIVATE-KEY-REDACTED>|<REDACTED:credential#[1-9][0-9]*>|\[REDACTED\]")


_TOKEN_TEXTS = ("<REDACTED>", "<PRIVATE-KEY-REDACTED>", "<REDACTED:credential#", "[REDACTED]")


def _surviving_floor(result, kind: _Floor = _FLOOR) -> tuple:
    """Floor groups (of ``kind`` and its derived kind) left in ``result``, joined as mask()
    joins ranges.

    A group with an original character is masked whole (like the 1.0.8 token over
    it); a group of derived (inserted) text only is kept when it is just redaction
    tokens or a piece of one (e.g. the `>` left by trimming `<REDACTED:credential#9>X`).
    """
    groups, kinds = [], (kind, kind.derived())
    floor = sorted((span for span in result.spans if span[2] in kinds), key=lambda span: span[:2])
    for start, end, found in floor:
        if groups and start <= groups[-1][1]:
            groups[-1][1] = max(end, groups[-1][1])
            groups[-1][2] = groups[-1][2] or found.original
        else:
            groups.append([start, end, found.original])
    return tuple((start, end, "community") for start, end, original in groups
                 if original or not _inserted_only(result[start:end]))


def _inserted_only(text: str) -> bool:
    for piece in _REDACTION_TOKEN.split(text):
        piece = piece.strip(" \t\r\n\"'")
        if piece and not _token_piece(piece):
            return False
    return True


def _token_piece(piece: str) -> bool:
    """A piece of a redaction token, also of a numbered credential token (`1>`,
    `REDACTED:credential#12>`) that SNMP masking renumbered in a later pass (verification)."""
    if any(piece in token for token in _TOKEN_TEXTS):
        return True
    number = re.search(r"[0-9]+", piece)
    return number is not None and piece in "<REDACTED:credential#%s>" % number.group()


def _mask_floor(value) -> str:
    """Mask the floor ranges left after the last layer (one pass)."""
    groups = _surviving_floor(value) if isinstance(value, Marked) else ()
    return mask(Marked(str.__str__(value), groups)) if groups else str.__str__(value)


def _mask_kept(value, kind: _Floor):
    """Mask the surviving floor groups of ``kind`` as ``mask`` masks them (`<REDACTED>`),
    keeping every other range of ``value`` (origin, other floors, SNMP credentials)."""
    if not isinstance(value, Marked):
        return value
    groups = _surviving_floor(value, kind)
    kinds = (kind, kind.derived())
    rest = Marked(str.__str__(value), tuple(span for span in value.spans if span[2] not in kinds))
    if groups:
        rest = edits(rest, [(start, end, "<REDACTED>") for start, end, _ in groups])
    return rest if rest.spans else str.__str__(rest)


def _cut(value, max_bytes: int):
    """The prefix of ``value`` (text or ``Marked``) within ``max_bytes`` UTF-8 bytes, cut as the
    diagnostics cut their output (``text.encode()[:max_bytes].decode(errors="ignore")``);
    ``value`` itself when it fits."""
    plain = str.__str__(value)
    kept = len(plain.encode("utf-8")[:max_bytes].decode("utf-8", "ignore"))
    if kept >= len(plain):
        return value
    return edits(value, [(kept, len(plain), "")]) if isinstance(value, Marked) else plain[:kept]


def _coverage(value) -> tuple:
    """Text and joined credential ranges per kind: all that later layers read."""
    ranges = {}
    for start, end, kind in sorted(value.spans if isinstance(value, Marked) else (), key=lambda span: span[:2]):
        joined = ranges.setdefault(kind, [])
        if joined and start <= joined[-1][1]:
            joined[-1][1] = max(end, joined[-1][1])
        else:
            joined.append([start, end])
    return str.__str__(value), sorted((repr(kind), joined) for kind, joined in ranges.items())


def _same_coverage(first, second) -> bool:
    """Two proxy results with the same structure and the same ``_coverage`` of every string."""
    if isinstance(first, str) or isinstance(second, str):
        return isinstance(first, str) and isinstance(second, str) and _coverage(first) == _coverage(second)
    if isinstance(first, dict) and isinstance(second, dict):
        return len(first) == len(second) and all(
            _same_coverage(key, other_key) and _same_coverage(child, other_child)
            for (key, child), (other_key, other_child) in zip(first.items(), second.items()))
    if isinstance(first, list) and isinstance(second, list):
        return len(first) == len(second) and all(map(_same_coverage, first, second))
    return type(first) is type(second) and first == second


def _same_shape(original, released) -> bool:
    if isinstance(original, dict):
        return (isinstance(released, dict) and len(original) == len(released)
                and all(_same_shape(a, b) for a, b in zip(original.values(), released.values())))
    if isinstance(original, list):
        return (isinstance(released, list) and len(original) == len(released)
                and all(_same_shape(a, b) for a, b in zip(original, released)))
    if isinstance(original, str):
        return isinstance(released, str)
    return type(original) is type(released) and original == released


def _json_value_floor(text: str, floor: list, released) -> list:
    """The floor of a JSON document reduced to string-token contents (verification).

    When the complete 1.0.8 chain re-serializes a document (e.g. the product
    rule replaces `set password x` inside a value that holds a CLI account
    line), every character it wrote anew counts as hidden: the document
    punctuation, whitespace, numbers, booleans and null. A floor range between
    string tokens cannot follow JSON decoding, so the current chain would
    withhold the whole output. Such a range hides nothing if the 1.0.8 result is
    still a JSON document of the same shape: the same containers and lengths,
    strings in place of strings and equal numbers, booleans and null. Then the
    characters outside string-token contents (including the token quotes) leave
    the floor; every character of a key or a string value that 1.0.8 hid stays
    in it. Otherwise (a legacy rule consumed a quote, a separator or a sibling
    value, or changed a number or a literal) the floor keeps only the contents of
    the string tokens of the original document (1.0.18): the document is not withheld,
    only the values the floor touches are masked.

    A string that holds a JSON document, which the proxy decodes and may
    re-serialize as well, is reduced the same way when the 1.0.8 result holds a
    document of the same shape at the same place (verification): only the contents
    of its own string tokens keep their floor, at any depth. Otherwise that string
    keeps its floor on all of its contents; a range on the nested document's
    punctuation is dropped by ``loads`` when the proxy decodes it.
    """
    if text.lstrip()[:1] not in ("{", "["):
        return floor
    tokens = [(match.start(), match.end()) for match in _JSON_STRING.finditer(text)]
    try:
        # Only a floor between tokens or on nested JSON needs reduction. Even a single
        # quoted fragment can contain invalid escapes when the input is not a document.
        if (not any(True for start, end in floor for _ in _outside(text, start, end, tokens))
                and not any(_json_container(json.loads(text[a:b])) is not None
                            for a, b in (tokens[index] for index in _touched(tokens, floor)))):
            return floor
        original = json.loads(text, object_pairs_hook=_unique_pairs)
    except (ValueError, RecursionError):
        return floor
    if not isinstance(original, (dict, list)):
        return floor
    contents = None
    if released is not None:
        try:
            result = json.loads(str.__str__(released), object_pairs_hook=_unique_pairs)
            if _same_shape(original, result):
                contents = _content_ranges(text, original, result)
        except (ValueError, RecursionError):
            pass
    if contents is None:
        # The released chain changed the shape (a legacy rule consumed a quote, a separator, a sibling value, a
        # number or a literal): only the contents of the string tokens it touched keep the floor. The document
        # structure is no secret value (secret classes), so the document is not withheld for it (1.0.18).
        contents = [(start + 1, end - 1) for start, end in tokens]
    reduced = []
    for start, end in floor:
        # Index iteration, no copy of the remaining list per floor range (verification).
        for index in range(max(bisect.bisect_right(contents, (start, len(text) + 1)) - 1, 0), len(contents)):
            content_start, content_end = contents[index]
            if content_start >= end:
                break
            a, b = max(start, content_start), min(end, content_end)
            if a < b:
                reduced.append((a, b))
    return reduced


def _json_container(text):
    """The JSON object or array a string holds, decoded as the proxy decodes it, else None."""
    if not isinstance(text, str) or str.lstrip(text)[:1] not in ("{", "["):
        return None
    try:
        value = json.loads(str.__str__(text), object_pairs_hook=_unique_pairs)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, (dict, list)) else None


def _string_pairs(original, released):
    """The strings of a document and of its same-shape 1.0.8 result in token order (key, then value)."""
    if isinstance(original, dict):
        for (key, value), (other_key, other) in zip(original.items(), released.items()):
            yield key, other_key
            yield from _string_pairs(value, other)
    elif isinstance(original, list):
        for value, other in zip(original, released):
            yield from _string_pairs(value, other)
    elif isinstance(original, str):
        yield original, released


def _content_ranges(text: str, original, released) -> list:
    """Sorted offsets of ``text`` that may keep a floor: string-token contents, and inside
    a string holding a JSON document of the same shape in both, only its string contents."""
    ranges = []
    for match, (value, other) in zip(_JSON_STRING.finditer(text), _string_pairs(original, released)):
        nested, other_nested = _json_container(value), _json_container(other)
        if nested is not None and other_nested is not None and _same_shape(nested, other_nested):
            bounds = _boundaries(match.group())
            ranges.extend((match.start() + bounds[a], match.start() + bounds[b])
                          for a, b in _content_ranges(value, nested, other_nested))
        else:
            ranges.append((match.start() + 1, match.end() - 1))
    return ranges


def _touched(spans: list, ranges: list) -> list:
    """Indexes of the sorted, disjoint ``spans`` that meet any of the sorted ``ranges``."""
    found = []
    for start, end in ranges:
        for index in range(max(bisect.bisect_right(spans, (start, float("inf"))) - 1, 0), len(spans)):
            if spans[index][0] >= end:
                break
            if spans[index][1] > start and (not found or found[-1] != index):
                found.append(index)
    return found


def _outside(text: str, start: int, end: int, spans: list):
    """Characters of text[start:end] outside the sorted, disjoint ``spans``."""
    position = start
    for index in range(max(bisect.bisect_right(spans, (start, len(text) + 1)) - 1, 0), len(spans)):
        span_start, span_end = spans[index]
        if span_start >= end:
            break
        if span_end <= position:
            continue
        yield from text[position:max(position, span_start)]
        position = max(position, span_end)
    if position < end:
        yield from text[position:end]


def digest_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
