"""Tracked span operations of the response chain (Core home, 1.0.24; the logic is that of H/sanitize of 1.0.23).

The same results as the generic operations of ``spans`` for credential ranges, in one windowed pass over the ranges,
plus the tracked kinds (``Track``): a range that only follows characters and never makes inserted text a credential.
A plain string takes the generic path of ``spans``.
"""
from __future__ import annotations

from .spans import Marked, _touching, edits as _plain_edits


class Track:
    """Span kind that only follows characters.

    A tracked range never makes inserted text a credential: a replacement that
    consumes it gets a range of ``derived()`` (no range for None) instead of the
    None/'community' range of the credential kinds. ``shift(delta)`` is the kind of
    a piece that starts ``delta`` characters into the range.
    """
    __slots__ = ()

    def shift(self, delta):
        return self

    def derived(self):
        return None



def edits(value, changes):
    """``redaction_plain_edits`` in one pass over the ranges, with tracked kinds."""
    if not isinstance(value, Marked):
        return _plain_edits(value, changes)
    source = value.spans
    touching = _touching(source)
    parts, spans, cursor, offset = [], [], 0, 0

    def copy(start, end):
        nonlocal offset
        parts.append(value[start:end])
        for index in touching(start, end):
            left, right, kind = source[index]
            a, b = max(start, left), min(end, right)
            if a < b:
                spans.append((offset + a - start, offset + b - start,
                              kind.shift(a - left) if isinstance(kind, Track) else kind))
        offset += end - start

    for start, end, replacement in changes:
        copy(cursor, start)
        original = value[start:end]
        prefix = 0
        while prefix < min(len(original), len(replacement)) and original[prefix] == replacement[prefix]:
            prefix += 1
        suffix = 0
        while (suffix < min(len(original), len(replacement)) - prefix
               and original[-suffix - 1] == replacement[-suffix - 1]):
            suffix += 1
        copy(start, start + prefix)
        changed = replacement[prefix:len(replacement) - suffix if suffix else len(replacement)]
        if changed:
            touched = [source[index][2] for index in touching(start, end)
                       if source[index][0] < end and source[index][1] > start]
            inherited = [kind for kind in touched if not isinstance(kind, Track)]
            if inherited:
                spans.append((offset, offset + len(changed), 'community' if 'community' in inherited else None))
            for kind in dict.fromkeys(kind.derived() for kind in touched if isinstance(kind, Track)):
                if kind is not None:
                    spans.append((offset, offset + len(changed), kind))
        parts.append(changed)
        offset += len(changed)
        copy(end - suffix, end)
        cursor = end
    copy(cursor, len(value))
    return Marked(''.join(parts), spans)


def sub(pattern, replacement, value):
    if not isinstance(value, Marked):
        return pattern.sub(replacement, value)
    changes = [(m.start(), m.end(), replacement(m) if callable(replacement) else m.expand(replacement))
               for m in pattern.finditer(value)]
    # Without a match the text and its ranges stay as they are (no copy of every range).
    return edits(value, changes) if changes else value


def replace(value, old, new):
    if not isinstance(value, Marked):
        return value.replace(old, new)
    if old not in value:
        return value
    def changes():
        cursor = 0
        while True:
            start = value.find(old, cursor)
            if start < 0:
                break
            yield start, start + len(old), new
            cursor = start + len(old)
    return edits(value, changes())
