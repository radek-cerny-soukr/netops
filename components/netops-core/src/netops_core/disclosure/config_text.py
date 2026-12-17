"""Text rules of the configuration redaction that are not tied to one operating system.

Faithful transfer of units of the Helper `configuration` module: credential headers in free text, JSON secret members,
published URL userinfo and the stored form of a quoted value. Pure functions; the predicate that tells a credential
header (a service of the role, ``HelperConfiguration.credential_header``) is passed to ``credential_headers``.
"""

from __future__ import annotations

import json
import re

MARKER_TEXT = re.compile(r'<REDACTED:credential#[1-9][0-9]*>')
# Preserve markers already published by Helper or FortiOS Admin (fortios_redact.SECRET) when masking the text again.
PUBLISHED_MARKER = re.compile(MARKER_TEXT.pattern + '|<redacted-secret>')

# A header name at the start of its line or after a prefix (a diagnostic "Warning: Proxy-Authorization: Basic ..."):
# the name follows no character of a name (a blank, "=", ">", "|", a bracket or a quote). A name is
# an HTTP token without "'" and "|": no header name holds them, and in a text they quote a header or separate one.
HEADER_NAME_CHARS = "[!#$%&*+.^_`~0-9A-Za-z-]"
HEADER_NAME_AT = re.compile(r"(?<!" + HEADER_NAME_CHARS + ")(" + HEADER_NAME_CHARS + r"+)([ \t]*:[ \t]*)")
BRACKETS = {')': '(', ']': '[', '}': '{'}
CLOSING_BRACKET = re.compile(r'[)\]}][.,;:!?]*[ \t]*\Z')

JSON_SECRET_MEMBERS = ('password', 'passwd', 'secret', 'token', 'access_token', 'refresh_token', 'api_key', 'apikey',
                       'api-key', 'client_secret', 'routing_key', 'service_key')


def quote_open(text):
    """Whether a double quote is open at the end of ``text`` (a backslash escapes the next character)."""
    open_, escaped = False, False
    for char in text:
        if escaped:
            escaped = False
        elif char == '\\':
            escaped = True
        elif char == '"':
            open_ = not open_
    return open_


def closing_quote(line, quote, start):
    """The index of the first unescaped ``quote`` from ``start``, or -1."""
    index = start
    while index < len(line):
        if line[index] == '\\':
            index += 2
            continue
        if line[index] == quote:
            return index
        index += 1
    return -1


def credential_headers(line, credential_header):
    """``[(name start, name, separator, value start, value end, bounded)]`` of the credential headers of one line.

    A header is the whole line or follows a prefix that stays visible, such as the diagnostic
    "Warning: Proxy-Authorization: Basic <value>"; its name follows no token character (``hdr=Authorization:``,
    ``<b>Authorization:``). The value runs to the end of the line, except inside a quote opened before the name, where
    it ends at the closing quote (``"Authorization: Bearer x" "X-Site: branch-7"``), and before a final bracket that
    closes a bracket opened before the name (``(Authorization: x)``); such a value is ``bounded``. Trailing blanks are
    not part of the value. ``credential_header(name)`` tells whether a header name carries a credential."""
    found, position = [], 0
    while True:
        name = HEADER_NAME_AT.search(line, position)
        if name is None:
            return found
        start = name.end()
        end, bounded = len(line), False
        quote = "'" if line[name.start() - 1:name.start()] == "'" else '"' if quote_open(line[:name.start()]) else ''
        if quote:
            closing = closing_quote(line, quote, start)
            if closing >= 0:
                end, bounded = closing, True
        bracket = CLOSING_BRACKET.search(line, start, end)
        if bracket is not None:
            opener = BRACKETS[line[bracket.start()]]
            lead = line[:name.start()]
            if lead.count(opener) > lead.count(line[bracket.start()]):
                end, bounded = bracket.start(), True
        end = start + len(line[start:end].rstrip(' \t'))
        if credential_header(name.group(1)):
            found.append((name.start(), name.group(1), name.group(2), start, end, bounded))
            position = max(end, start)
        else:
            position = start
        if position >= len(line):
            return found


def json_secret(members):
    return re.compile(r'(?i)("(?:' + '|'.join(re.escape(member) for member in members) +
                      r')"[ \t]*:[ \t]*")((?:[^"\\]|\\.)+)(")')


JSON_SECRET = json_secret(JSON_SECRET_MEMBERS)


def mask_json_secrets(text, mask):
    return JSON_SECRET.sub(lambda match: match.group(1) + mask() + match.group(3), text)


def published_userinfo(userinfo):
    """URL userinfo that is already masked (whole, or the password of a record of 1.0.17): no second masking."""
    return bool(PUBLISHED_MARKER.fullmatch(userinfo) or PUBLISHED_MARKER.fullmatch(userinfo.partition(':')[2]))


def quoted_value(value):
    return value if re.fullmatch(r'[A-Za-z0-9_./:@%+*-]+', value) else json.dumps(value, ensure_ascii=True)
