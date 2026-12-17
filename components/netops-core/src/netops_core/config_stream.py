"""Pure parts of the full-configuration stream redaction: the bounded consumer, the one-shot redaction and the limits
of the line diff.

Faithful transfer of units of the Helper `configuration` module (1.0.23) that hold no state of the role. The stream
redactor itself (`StreamRedactor`) stays a service of the role; ``redact`` receives it as ``redactor`` (a callable
``redactor(forbidden, section, policy=policy)`` returning an object with ``feed``, ``finish`` and ``close``). Besides
the standard library only ``formats``, ``ssh`` and ``config_compare`` of Core are imported.
"""

from __future__ import annotations

import sys
from array import array

from . import ssh as core_ssh
from .config_compare import DIFF_LIMIT_EXCEEDED, LINE_DIFF_MAX_EDITS, LINE_DIFF_MAX_WORK  # noqa: F401
from .formats import ConfigurationRedactionError

INCOMPARABLE = 'configuration snapshot section, firmware or profile mismatch'

# Limits of the line diff (a shortest edit script, not a positional comparison): more than LINE_DIFF_MAX_EDITS changed
# lines between the common head and tail, or more than LINE_DIFF_MAX_WORK steps, refuses the diff. The diff itself is
# in ``config_compare``, which holds the one definition; the names stay importable from here.
_LINE_ENTRY_BYTES = 120   # per distinct line: dict slot, key reference and list slot (conservative)
_BUDGET_EVERY = 4096
# Object headers measured once. Capacity estimates include allocation/growth slack; list reservations also cover the
# old pointer buffer during a resize.
_DIFF_ARRAY_HEADER = sys.getsizeof(array('i'))
_DIFF_ITEM_BYTES = array('i').itemsize
_DIFF_BYTES_HEADER = sys.getsizeof(b'')
_DIFF_LIST_HEADER = sys.getsizeof([])
_DIFF_LIST_SLOT = sys.getsizeof([None]) - _DIFF_LIST_HEADER
_DIFF_PAIR_BYTES = sys.getsizeof((None, None))
_DIFF_RANGE_BYTES = sys.getsizeof(range(0))


def bounded_consumer(consumer):
    """Feed function over ``consumer``: the capture limit of the redactor becomes the output limit of the transport."""
    def feed(data):
        try:
            consumer(data)
        except ConfigurationRedactionError as exc:
            if exc.reason == 'capture-limit-exceeded':
                raise core_ssh.OutputLimitError() from None
            raise
    return feed


def redact(raw, forbidden, section, *, redactor, policy=None):
    """Redact a whole text in one pass with ``redactor`` (the role's stream redactor): (content, hidden, count)."""
    if not isinstance(raw, str):
        raise ValueError('redaction could not be verified; output withheld')
    capture = redactor(forbidden, section, policy=policy)
    try:
        capture.feed(raw.encode())
        return capture.finish()
    finally:
        capture.close()
