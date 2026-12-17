"""Shared identity fields, counters, terminal paging and read result envelopes."""
from __future__ import annotations

import re

IDENTITY_FIELDS = ("hostname", "model", "serial_number", "os_version", "uptime")


class IdentityError(ValueError):
    """Stable, non-output-bearing refusal reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _one(text: str, pattern: str) -> str | None:
    values = set(re.findall(pattern, text, re.MULTILINE | re.IGNORECASE))
    if len(values) > 1:
        raise IdentityError("identity_ambiguous")
    return next(iter(values)).strip() if values else None


def _optional(text: str, pattern: str, field: str, warnings: list[str] | None) -> str | None:
    """Descriptive field: an unreadable or conflicting value is a warning, never a refusal."""
    try:
        return _one(text, pattern)
    except IdentityError:
        if warnings is not None:
            warnings.append("identity_" + field + "_ambiguous")
        return None


def counter_delta(before: object, after: object) -> tuple[int | None, str]:
    """Increase of one cumulative counter between two reads of the same port.

    `ok` carries the increase (zero included). `absent` means either read lacks the
    counter. A lower second value is `reset_or_wrap`: a clear, a reload and a 32/64-bit
    wrap look the same in two samples, so no increase is invented for it.
    """
    if type(before) is not int or type(after) is not int or before < 0 or after < 0:
        return None, 'absent'
    if after < before:
        return None, 'reset_or_wrap'
    return after - before, 'ok'


RESULT_STATES = frozenset({
    'ok', 'empty', 'not_applicable', 'unsupported', 'permission_denied',
    'incomplete', 'unparsed', 'truncated', 'timeout', 'transport_error',
})


class TerminalPager:
    """Does a capture end in a pager prompt (the output was cut by the terminal, not complete)?

    The prompts are the grammar of the device families, so the core knows none: the caller passes `marker`, a
    regular expression of a prompt that stands alone or ends a line (`--More--`), and `press`, a regular expression of
    a prompt that is a whole line of its own and ends at a carriage return (`Press <SPACE> to continue`). Both are
    matched ignoring the case.
    """

    def __init__(self, marker: str, press: str):
        self._marker = re.compile('(?i)(?:' + marker + r')[ \t\r]*+\Z')
        self._press = re.compile('(?i)' + press)

    def __call__(self, output: str) -> bool:
        # Bound all searches to one line, including Press prompts with arbitrary
        # trailing words; repeated prefixes before later data remain linear.
        tail = output.rstrip(' \t\r\n')
        line = tail[tail.rfind('\n') + 1:]
        standalone = line.lstrip(' \t')
        if self._marker.fullmatch(standalone) or (self._press.match(standalone) and '\r' not in standalone):
            return True
        if '\n' in output[len(tail):]:
            return False
        # A carriage return is not a multiline anchor, but it ends the Press
        # grammar. Search only its final segment to avoid repeated-prefix scans.
        return self._marker.search(line) is not None or self._press.search(line[line.rfind('\r') + 1:]) is not None


def response_envelope(profile: str, status: str, sources: list[dict], *, identity: dict | None = None,
                      warnings: list[str] | None = None, identity_coverage: bool = True, captured_at: str) -> dict:
    """Identity coverage belongs to the `version` envelope only; other queries carry none."""
    if status not in RESULT_STATES:
        raise ValueError('unknown result status')
    parsed = [field for field in IDENTITY_FIELDS if identity and identity[field] is not None]
    if identity_coverage:
        coverage = {'complete': status == 'ok' and len(parsed) == len(IDENTITY_FIELDS),
                    'parsed_fields': parsed,
                    'missing_fields': [field for field in IDENTITY_FIELDS if field not in parsed]}
    else:
        coverage = {'complete': False, 'parsed_fields': [], 'missing_fields': []}
    return {
        'schema_version': 1, 'profile': profile,
        'captured_at': captured_at, 'status': status,
        'identity': identity, 'sources': sources,
        'coverage': coverage,
        'warnings': list(warnings or []),
    }


def source_record(query: str, output: str, status: str) -> dict:
    import hashlib
    return {'query': query, 'content_sha256': hashlib.sha256(output.encode('utf-8')).hexdigest(), 'status': status}
