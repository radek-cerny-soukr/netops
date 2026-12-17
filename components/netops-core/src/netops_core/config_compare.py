"""Configuration snapshot comparison and views: shared pure parts.

The line-diff edit script (Myers shortest edit script with fixed edit and work bounds and a charged memory
budget), the byte estimates it charges, snapshot metadata and capture-option checks, the content filter, the
filter fingerprint and the strict view record.  Nothing here holds a lock, a cache or a key: the role owns the
snapshot store and the memory budget and passes them in (``budget``, ``respond``, ``key``).  A refusal of the
budget is whatever ``budget`` raises; the role translates it into its own error.
"""

from __future__ import annotations

import hmac
import json
import re
import sys
from array import array
from collections import deque
from dataclasses import dataclass

from .formats import Content, ContentBuilder

LINE_DIFF_MAX_EDITS = 3000
LINE_DIFF_MAX_WORK = 20_000_000
DIFF_LIMIT_EXCEEDED = ('configuration diff exceeds its comparison limit (at most %d changed lines); output withheld'
                       % LINE_DIFF_MAX_EDITS)
DIFF_BUDGET_EXCEEDED = 'configuration diff exceeds its memory budget; output withheld'
LINE_ENTRY_BYTES = 120   # per distinct line: dict slot, key reference and list slot (conservative)
BUDGET_EVERY = 4096
# Measure object headers once.  Capacity estimates below include allocation/growth
# slack; list reservations also cover the old pointer buffer during a resize.
DIFF_ARRAY_HEADER = sys.getsizeof(array('i'))
DIFF_ITEM_BYTES = array('i').itemsize
DIFF_BYTES_HEADER = sys.getsizeof(b'')
DIFF_LIST_HEADER = sys.getsizeof([])
DIFF_LIST_SLOT = sys.getsizeof([None]) - DIFF_LIST_HEADER
DIFF_PAIR_BYTES = sys.getsizeof((None, None))
DIFF_RANGE_BYTES = sys.getsizeof(range(0))
CONFIGURATION_BYTE_BUDGET = 512 * 1024 * 1024


def diff_list_bytes(count):
    return DIFF_LIST_HEADER + (3 * count + 8) * DIFF_LIST_SLOT


def diff_array_bytes(count):
    # array.frombytes can reserve spare elements in addition to its payload.
    return DIFF_ARRAY_HEADER + (count + count // 8 + 8) * DIFF_ITEM_BYTES


def diff_hunk_bytes(edits, index_bytes):
    # At most one hunk per edit, two lists and one pair per hunk, and
    # `edits` integer indexes across all the deleted/inserted lists.
    return (diff_list_bytes(edits) + 2 * diff_list_bytes(0)
            + edits * (DIFF_PAIR_BYTES + 2 * diff_list_bytes(0))
            + edits * (3 * DIFF_LIST_SLOT + index_bytes))


class DiffLimitExceeded(ValueError):
    """The line diff would exceed its fixed edit or work bound or the memory budget; nothing was cached."""

    def __init__(self, message=DIFF_LIMIT_EXCEEDED):
        super().__init__(message)


def edit_script(a, b, charged, head=0, tail=0, *, budget):
    """Hunks [(deleted a indexes, inserted b indexes),...] of a shortest edit script from a to b, in order.

    Only a[head:len(a) - tail] and b[head:len(b) - tail] are compared, through offsets (no copies of the line
    tables, verification); the returned indexes are relative to ``head``.  The edit bound is checked first on
    every path, including a pure insertion or deletion (one side empty after the common head and tail).

    Greedy forward pass of Myers' O((N+M)D) algorithm.  After step d the furthest-reaching x of every
    diagonal k = -d, -d+2,..., d is kept (d + 1 values), so the trace of D steps holds (D+1)(D+2)/2 values;
    the backtrack takes, as the forward pass did, the diagonal k+1 (an insertion) when k == -d or when
    v[k-1] < v[k+1], otherwise k-1 (a deletion).  Equal lines are never listed.

    ``budget(bytes)`` is the role's memory budget check; ``charged`` is the one-element list of bytes charged.
    """
    n, m = len(a) - head - tail, len(b) - head - tail
    if n < 0 or m < 0:
        raise ValueError('invalid line diff range')
    if abs(n - m) > LINE_DIFF_MAX_EDITS:
        raise DiffLimitExceeded()   # at least |n - m| lines are added or removed
    if not n or not m:
        retained = diff_list_bytes(1) + DIFF_PAIR_BYTES + 2 * DIFF_RANGE_BYTES if n or m else diff_list_bytes(0)
        budget(charged[0] + retained)
        charged[0] += retained
        return [(range(n), range(m))] if n or m else []
    limit = min(n + m, LINE_DIFF_MAX_EDITS)
    offset = limit + 1
    v_count = 2 * limit + 3
    v_bytes = diff_array_bytes(v_count)
    budget(charged[0] + v_bytes + DIFF_BYTES_HEADER + DIFF_ITEM_BYTES * v_count + diff_list_bytes(0))
    v = array('i', bytes(DIFF_ITEM_BYTES * v_count))
    trace = []
    trace_bytes = 0
    work = 0
    found = None
    for d in range(limit + 1):
        row_bytes = diff_array_bytes(d + 1)
        # Check before allocating either the temporary bytes or the next row.
        budget(charged[0] + v_bytes + trace_bytes + row_bytes + diff_list_bytes(d + 1)
               + DIFF_BYTES_HEADER + DIFF_ITEM_BYTES * (d + 1))
        row = array('i', bytes(DIFF_ITEM_BYTES * (d + 1)))
        trace_bytes += row_bytes
        for k in range(-d, d + 1, 2):
            if k == -d or (k != d and v[offset + k - 1] < v[offset + k + 1]):
                x = v[offset + k + 1]
            else:
                x = v[offset + k - 1] + 1
            y = x - k
            start = x
            while x < n and y < m and a[head + x] == b[head + y]:
                x += 1
                y += 1
            work += 1 + x - start
            v[offset + k] = x
            row[(k + d) >> 1] = x
            if x >= n and y >= m:
                found = d
                break
        trace.append(row)
        if found is not None:
            break
        if work > LINE_DIFF_MAX_WORK:
            raise DiffLimitExceeded()
    if found is None:
        raise DiffLimitExceeded()
    index_bytes = sys.getsizeof(max(n, m))
    retained = diff_hunk_bytes(found, index_bytes)
    moves_bytes = diff_list_bytes(2 * found) + found * (DIFF_PAIR_BYTES + index_bytes)
    # Reserve both reconstruction phases before creating moves.  This is
    # conservative: hunks are built after releasing the trace, while moves live
    # through both phases.  The final row/previous aliases are covered as well.
    budget(charged[0] + v_bytes + trace_bytes + diff_list_bytes(found + 1) + moves_bytes + retained)
    moves = []     # backwards: ('-', a index) / ('+', b index); None separates hunks
    x, y = n, m
    for d in range(found, -1, -1):
        k = x - y
        if d == 0:
            prev_x = prev_y = 0
        else:
            previous = trace[d - 1]   # step d-1 values: diagonal j at index (j + d - 1) >> 1
            if k == -d or (k != d and previous[(k - 1 + d - 1) >> 1] < previous[(k + 1 + d - 1) >> 1]):
                prev_k = k + 1
            else:
                prev_k = k - 1
            prev_x = previous[(prev_k + d - 1) >> 1]
            prev_y = prev_x - prev_k
        snake = 0
        while x > prev_x and y > prev_y:
            x -= 1
            y -= 1
            snake += 1
        if d == 0:
            break
        if snake and moves and moves[-1] is not None:
            moves.append(None)
        if x == prev_x:
            moves.append(('+', prev_y))
        else:
            moves.append(('-', prev_x))
        x, y = prev_x, prev_y
    trace = v = None
    moves.reverse()
    hunks, deleted, inserted = [], [], []
    for move in moves:
        if move is None:
            hunks.append((deleted, inserted))
            deleted, inserted = [], []
        elif move[0] == '-':
            deleted.append(move[1])
        else:
            inserted.append(move[1])
    if deleted or inserted:
        hunks.append((deleted, inserted))
    charged[0] += retained   # the caller retains these lists while writing the diff
    return hunks


def line_ids(content, ids, lines, charged, originals=None, *, budget, key_for=None):
    """The lines of ``content`` as small integers; equal lines share one id (and one stored bytes object).

    Keep the original text at each position where the optional comparison key differs from the line.
    """
    sequence = array('i')
    for line in content.lines():
        key = line
        if originals is not None and key_for is not None:
            key = key_for(line)
            if key != line:
                originals[len(sequence)] = line
                charged[0] += sys.getsizeof(line) + LINE_ENTRY_BYTES
        identity = ids.get(key)
        if identity is None:
            identity = ids[key] = len(lines)
            lines.append(key)
            charged[0] += sys.getsizeof(key) + LINE_ENTRY_BYTES
        sequence.append(identity)
        if len(sequence) % BUDGET_EVERY == 0:
            budget(charged[0] + sys.getsizeof(sequence))   # the allocated size, growth headroom included
    charged[0] += sys.getsizeof(sequence)
    budget(charged[0])
    return sequence


def line_diff(left, right, out, changed, *, budget, key_for=None):
    """Write the removed ('-') and added ('+') lines of right against left, in order, after the diff header.

    The optional key affects only comparison. Output always uses the original lines.
    """
    ids, lines, charged = {}, [], [0]
    left_originals = right_originals = None
    if key_for is not None:
        left_originals, right_originals = {}, {}
    a = line_ids(left, ids, lines, charged, left_originals, budget=budget, key_for=key_for)
    b = line_ids(right, ids, lines, charged, right_originals, budget=budget, key_for=key_for)
    ids = None
    n, m = len(a), len(b)
    head = 0
    while head < n and head < m and a[head] == b[head]:
        head += 1
    tail = 0
    while tail < n - head and tail < m - head and a[n - 1 - tail] == b[m - 1 - tail]:
        tail += 1
    hunks = edit_script(a, b, charged, head, tail, budget=budget)
    out.add(b'--- base\n+++ other\n')
    written = 0
    for deleted, inserted in hunks:
        for sign, sequence, originals, indexes in ((b'-', a, left_originals, deleted),
                                                   (b'+', b, right_originals, inserted)):
            for index in indexes:
                line = originals.get(head + index) if originals else None
                if line is None:
                    line = lines[sequence[head + index]]
                out.add(sign + line if line.endswith(b'\n') else sign + line + b'\n')
                written += 1
                if written % 1024 == 0:
                    budget(charged[0] + out.memory_bytes + changed.memory_bytes)
    budget(charged[0] + out.memory_bytes + changed.memory_bytes)


# Shared vocabulary for snapshot metadata across platforms, including FortiADC visibility scopes.
VISIBILITY_LIMITATIONS = frozenset((
    'system', 'networking', 'load-balance', 'log', 'link-load-balance',
    'global-load-balance', 'security', 'share-resource', 'user',
    'access-profile-unverified', 'vdom-unverified', 'vdom-override-unverified', 'vdom-coverage-not-verified',
    'account-rights-not-verified', 'requested-section-only', 'schema-fields-unverified', 'formats-not-verified'))


def capture_metadata(metadata):
    if metadata is None:
        return ()
    allowed = {'config_scope', 'configuration_complete', 'identity_scope_verified', 'visibility_limitations',
               'credential_redactions', 'unverified_count', 'unsupported_format_count', 'unverified_fields',
               'unverified_truncated', 'comparison_view', 'section_matches'}
    limitations = VISIBILITY_LIMITATIONS
    if (type(metadata) is not dict or set(metadata) - allowed or
            not {'config_scope', 'configuration_complete', 'visibility_limitations'} <= set(metadata) or
            metadata['config_scope'] not in ('all', 'single-vdom-device', 'device-account-visible') or
            type(metadata['configuration_complete']) is not bool or
            type(metadata.get('identity_scope_verified', False)) is not bool or
            type(metadata['visibility_limitations']) is not list or
            any(type(value) is not str or value not in limitations for value in metadata['visibility_limitations']) or
            len(metadata['visibility_limitations']) > len(limitations) or
            (metadata['configuration_complete'] and metadata['visibility_limitations'])):
        raise ValueError('invalid configuration visibility metadata')
    for key in ('credential_redactions', 'unverified_count', 'unsupported_format_count', 'section_matches'):
        if key in metadata and (type(metadata[key]) is not int or not 0 <= metadata[key] <= 1073741824):
            raise ValueError('invalid configuration visibility metadata')
    if 'unverified_truncated' in metadata and type(metadata['unverified_truncated']) is not bool:
        raise ValueError('invalid configuration visibility metadata')
    if 'comparison_view' in metadata and metadata['comparison_view'] not in ('startup', 'running'):
        raise ValueError('invalid configuration capture view')
    if 'unverified_fields' in metadata:
        fields = metadata['unverified_fields']
        if (type(fields) is not list or len(fields) > 32 or
                any(type(value) is not str or len(value) > 768 or
                    any(ord(char) < 32 or ord(char) == 127 for char in value) for value in fields)):
            raise ValueError('invalid configuration visibility metadata')
    return tuple(sorted((key, tuple(value) if type(value) is list else value) for key, value in metadata.items()))


def check_store(hidden, include_defaults, metadata, *, minimal=False, normalize=capture_metadata, error=ValueError):
    """Only minimal captures can cache secret-derived records. They take no defaults or metadata."""
    if type(include_defaults) is not bool or (minimal and (include_defaults or metadata is not None)):
        raise error('invalid configuration capture options')
    metadata = normalize(metadata)
    if not minimal and len(hidden):
        raise error('full configuration cannot cache secret-derived records')
    return metadata


def snapshot_metadata(snapshot):
    return {key: list(value) if type(value) is tuple else value for key, value in snapshot.metadata}


def check_full_snapshot(value, include_defaults, minimal_profile):
    """The capture-option check of ``get_full_snapshot`` on a snapshot the role has already looked up and
    whose profile it has validated for the platform; ``minimal_profile`` is the minimal profile name."""
    if (value.profile == minimal_profile or not value.metadata or
            type(include_defaults) is not bool or value.include_defaults != include_defaults):
        raise ValueError('configuration snapshot capture options mismatch')
    return value


def filter_arguments(contains=None, context=0, content_sha256=None, filter_sha256=None):
    if contains is not None and (not isinstance(contains, str) or not 1 <= len(contains) <= 64 or
            any(not 32 <= ord(char) <= 126 for char in contains)):
        raise ValueError('invalid configuration filter')
    if type(context) is not int or not 0 <= context <= 10 or (contains is None and context):
        raise ValueError('invalid configuration filter context')
    for value in (content_sha256, filter_sha256):
        if value is not None and (not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value)):
            raise ValueError('invalid configuration filter fingerprint')


def filter_digest(key, snapshot_id, contains, context, view=None):
    """The filter fingerprint (HMAC under the role's ``key``); a filter of the strict view (``view``
    ``strict``) has its own."""
    value = json.dumps([snapshot_id, contains, context] + ([view] if view is not None else []),
                       separators=(',', ':')).encode()
    return hmac.digest(key, value, 'sha256').hex()


def filtered_content(text, contains, context, serialized_markers=True, secrets=(), *, profile=None,
                     budget, respond, byte_budget=CONFIGURATION_BYTE_BUDGET):
    """(content, total lines, matched lines) of ``text`` filtered to the lines holding ``contains`` and their
    context.  ``budget(bytes)`` is the role's memory budget check and ``respond(content, secrets, profile)``
    its response redaction of the finished content."""
    filter_arguments(contains, context)
    if contains is None:
        return text, 0, None
    needle = contains.encode('ascii')
    before = deque(maxlen=context)
    out = ContentBuilder(byte_budget, serialized_markers=serialized_markers)
    total = matched = 0
    last_written = -1
    through = -1
    checked = 0
    try:
        for index, line in enumerate(text.lines()):
            total += 1
            if needle in line:
                matched += 1
                for previous_index, previous in before:
                    if previous_index > last_written:
                        out.add(previous)
                        last_written = previous_index
                through = index + context
            if index <= through and index > last_written:
                out.add(line)
                last_written = index
            before.append((index, line))
            if index % 1024 == 0 or out.memory_bytes - checked >= 32768:
                budget(out.memory_bytes + len(line) * (context + 1))
                checked = out.memory_bytes
        budget(out.memory_bytes)
        return respond(out.finish(), secrets, profile), total, matched
    finally:
        out.close()


@dataclass(frozen=True)
class StrictView:
    """The strict view of one stored snapshot: the projection of its standard text (``source_sha256``) by the
    strict layer ``layer``, with the strict response fields of the projection and its last filtered view."""
    scope: tuple
    created: float
    source_sha256: str
    layer: str
    text: Content
    fields: tuple
    filtered: tuple | None = None

    @property
    def memory_bytes(self):
        return (self.text.memory_bytes + sys.getsizeof(self) + 1024 +
                (self.filtered[1].memory_bytes if self.filtered is not None else 0))


def strict_content(text):
    """The stored form of a strict view text."""
    builder = ContentBuilder(len(text.encode('ascii')) + 1, serialized_markers=False)
    try:
        builder.add(text)
        return builder.finish()
    finally:
        builder.close()
