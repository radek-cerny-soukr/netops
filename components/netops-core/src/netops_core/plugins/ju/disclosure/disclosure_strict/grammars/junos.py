"""Junos display-set and hierarchical comparison allowlists."""

from __future__ import annotations

import re

from netops_core.disclosure_strict import markers
from netops_core.disclosure_strict.projection import Refusal, hide, keep
from netops_core.disclosure_strict.tables.indented import TABLES as INDENTED_TABLES
from ..tables.junos import TABLES as JUNOS_TABLES

_TABLES = {
    **JUNOS_TABLES,
    **{key: INDENTED_TABLES[key] for key in ('secret_text', 'secret_tokens', 'token_split', 'crypt_hash', 'type7')},
    'serialized_markers': ('-----BEGIN', 'ENC '),
}
_TOKEN_SPLIT, _CRYPT_HASH, _TYPE7 = (
    re.compile(_TABLES[key]['pattern'], _TABLES[key]['flags']) for key in ('token_split', 'crypt_hash', 'type7')
)
_VERSION = re.compile(r'set version [A-Za-z0-9][A-Za-z0-9._:-]{0,63} *')
_CONTROL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufffd]')
_REFUSAL = re.compile(r'---\(more|/\* ACCESS-DENIED \*/|^[ \t]*error: ')
_SET_PAGER = re.compile(r'--\s*More\s*--', re.IGNORECASE)
_WORD = re.compile(r'"(?:[^"\\]|\\.)*"(?= |$)|[^ "]+(?= |$)')
_HEADER = re.compile(r'\[edit(?: ([^\]]*))?\]')
_DIFF = re.compile(r'([-+ ])( *)(\S.*)')
_STATEMENT_END = re.compile(r'(.*?)[ ]*([;{])[ ]*(?:' + re.escape(_TABLES['secret_data']) + r')? *')
_MARKER = markers.JUNOS_MARKER


def _words(text):
    """Split on spaces outside double quotes, retaining quotes and escapes."""
    result = []
    position = 0
    while position < len(text):
        if text[position] == ' ':
            position += 1
            continue
        match = _WORD.match(text, position)
        if match is None:
            return None
        result.append(match[0])
        position = match.end()
    return result


def _allowed(path):
    if not path:
        return False
    if path[0] == 'version':
        return len(path) == 2
    if path[0] in _TABLES['open_sections']:
        return len(path) >= 2
    if path[0] == 'system' and len(path) >= 3:
        return path[1] in _TABLES['system_open'] or (
            len(path) == 6 and path[1:3] == ['login', 'user'] and path[4] in _TABLES['login_user_fields']
        )
    return False


def _safe(line):
    lowered = line.lower()
    return not (
        _TABLES['secret_data'] in line
        or any(word in lowered for word in _TABLES['secret_text'])
        or any(word in _TABLES['secret_tokens'] for word in _TOKEN_SPLIT.split(lowered))
        or _CRYPT_HASH.search(line)
        or _TYPE7.search(line)
        or markers.contains_placeholder(line)
    )


def _set_safe(line):
    return _safe(line) and not any(marker in line for marker in _TABLES['serialized_markers'])


def _display_set(lines):
    decisions = []
    version = False
    for number, line in enumerate(lines):
        if not line.strip(' \t') or markers.is_hidden_line('juniper_junos', line):
            decisions.append(keep(number))
            continue
        if _SET_PAGER.search(line):
            return Refusal('unverified-format')
        if not version:
            if not _VERSION.fullmatch(line) or not _set_safe(line):
                return Refusal('missing-set-version')
            version = True
            decisions.append(keep(number))
            continue
        words = _words(line)
        if words is None:
            return Refusal('unverified-quoting')
        allowed = words[0] in _TABLES['statement_verbs'] and _allowed(words[1:])
        decisions.append(keep(number) if allowed and _set_safe(line) else hide(number))
    return decisions


def _statement(line):
    body = line.removeprefix('inactive: ').removeprefix('protect: ')
    if body.startswith(('/*', '#')):
        return None
    match = _STATEMENT_END.fullmatch(body)
    if match is None:
        return None
    content = match[1]
    if content.endswith(']') and '[' in content:
        content = content.replace('[ ', '').replace(' ]', '')
    words = _words(content)
    return (words, match[2] == '{') if words else None


def _comparison(lines):
    decisions = []
    header = None
    stack = []
    opaque = False
    for number, line in enumerate(lines):
        if not line.strip():
            decisions.append(keep(number))
            continue
        if markers.is_hidden_line('juniper_junos', line):
            opaque = True
            decisions.append(keep(number))
            continue
        heading = _HEADER.fullmatch(line.strip())
        if heading:
            header = _words(heading[1] or '') if _safe(line) else None
            stack.clear()
            opaque = False
            decisions.append(keep(number) if header is not None else hide(number))
            continue
        match = _DIFF.fullmatch(line)
        marker = match[1] + ' ' + _MARKER if match and match[1] in '+-' else _MARKER
        public = False
        if match and header is not None:
            indent, body = len(match[2]), match[3]
            if body.rstrip() == '}':
                # Indentation distinguishes closing a visible block from closing an opaque block.
                if stack and indent == stack[-1][0]:
                    stack.pop()
                elif stack and (indent < stack[-1][0] or not opaque):
                    header = None
                public = header is not None
            elif stack and indent <= stack[-1][0]:
                header = None
            elif parsed := _statement(body):
                words, opens = parsed
                path = header + [word for _, block, _ in stack for word in block]
                visible = header + [word for _, block, kept in stack if kept for word in block]
                # The next projection can only recover paths through visible block headers.
                public = _safe(line) and _allowed(path + words) and _allowed(visible + words)
                if opens:
                    stack.append((indent, words, public))
        decisions.append(keep(number) if public else hide(number, marker=marker))
    return decisions


class Junos:
    name = 'junos'
    platforms = ('juniper_junos', 'juniper_junos_els')
    kinds = frozenset({'config', 'diff'})
    tables = _TABLES

    def decide(self, lines, kind, meta):
        if any(_CONTROL.search(line) or _REFUSAL.search(line) for line in lines):
            return Refusal('unverified-format')
        return _display_set(lines) if kind == 'config' else _comparison(lines)


JUNOS = Junos()
