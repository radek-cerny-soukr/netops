from array import array
from dataclasses import dataclass, replace
from collections import OrderedDict, deque
import codecs
import fcntl
import os
import stat
import sys
from pathlib import Path
from contextlib import contextmanager
from contextvars import ContextVar
from itertools import zip_longest
from .config_buffers import CHUNK, Content, ContentBuilder, HiddenRecords, ChangedRecords, ContentLimitError
import hashlib
import json
import hmac
import re
import secrets
import shlex
from netops_core import credential_attributes, prompt, ssh as core_ssh
from netops_core.secret_classes import (REDACTION_ALIASES, SECRET_CLASS_REDACTION_VERSION, _AUTHORIZATION_SCHEMES,
                                       mask_labeled_secret_values, mask_url_userinfo, mask_webhook_path_secrets)
from .config_limits import ConfigurationLimits, BASELINE_FILE_BYTES
from .ruckus_profile import LEGACY_PROFILE as LEGACY_RUCKUS_PROFILE, RUCKUS_PROFILE
import threading
import time

_KEY = secrets.token_bytes(32)
_LOCK = threading.RLock()
_SNAPSHOTS = OrderedDict()
_MAX_BYTES = 48000
_BYTE_BUDGET = 512 * 1024 * 1024
_ACTIVE_BUDGET = _BYTE_BUDGET
_ACTIVE_TARGET = None
_TARGET_BUDGET = _BYTE_BUDGET
_CAPTURE_LOCK = threading.Lock()
_HISTORY_STAGED_BYTES = ContextVar('configuration_history_staged_bytes', default=0)
# The texts a comparison diffs: None for the stored texts, or view(platform, identity, snapshot) -> Content.
_COMPARISON_VIEW = ContextVar('configuration_comparison_view', default=None)
_DIFFS = OrderedDict()
# Strict views (disclosure mode strict) of stored snapshots, by snapshot ID; held in the same budget.
_STRICT_VIEWS = OrderedDict()
_STRICT_VIEW_ENTRIES = 16
_TTL = 86400
PROFILE = 'fortios-minimal-4'
SECTIONS = frozenset(('system interface', 'firewall policy', 'firewall address',
                      'router static', 'vpn ipsec phase1-interface'))
_FORTIADC_REFUSAL = re.compile(
    r"Parsing error at '[A-Za-z0-9_.-]{1,64}'\. err=-?[0-9]{1,6}"
    r'|Command fail\. Return code is [+-]?[0-9]{1,6} \((?:[^()\r\n]{1,128}|\(null\))\)')
_HEADER = re.compile(r'^#(?:config-version|conf_file_ver|buildno|global_vdom)(?:[= :].*)?$')


@dataclass(frozen=True)
class FullConfigPolicy:
    platform: str
    public_fields: frozenset = frozenset()
    public_edit_sections: frozenset = frozenset()
    opaque_sections: frozenset = frozenset()
    header_keys: frozenset = frozenset()
    allow_vdom: bool = False
    secret_fields: frozenset = frozenset()
    unverified_fields: frozenset = frozenset()
    inline_header_fields: frozenset = frozenset()
    sibling_header_fields: frozenset = frozenset()
    # Names of fields that hold a secret wherever they occur; they classify a field that the policy does not list
    # (a newer firmware). An exact name, never a part of one (key-chain, public-key and rekey are no secrets).
    secret_names: frozenset = frozenset()
    # 1: the allowlist scheme up to 1.0.17 (only its identifier is still computed, to read old records);
    # 2: secret classes only (docs/security/secret-classes.md).
    redaction_version: int = SECRET_CLASS_REDACTION_VERSION
    # The value rules of the identifier (version 2): '' names the current _VALUE_RULES; RELEASED_VALUE_RULES computes
    # the identifier of a 1.0.18 record (project_released).
    value_rules: str = ''
    # Secret fields that 1.0.18 published (config_fortios.RELEASED_PUBLIC_FIELDS): an empty value of one stays visible
    # as 1.0.18 showed it (an empty value is no credential), so that a 1.0.18 record projects exactly. Not part of the
    # identifier: the value rules (_VALUE_RULES) name this rule.
    empty_public_fields: frozenset = frozenset()

    def __post_init__(self):
        if (self.platform not in ('fortios', 'fortiadc') or type(self.allow_vdom) is not bool or
                self.redaction_version not in (1, SECRET_CLASS_REDACTION_VERSION) or
                type(self.redaction_version) is not int or
                type(self.value_rules) is not str or self.value_rules not in ('', _VALUE_RULES, RELEASED_VALUE_RULES)):
            raise ValueError('invalid full configuration policy')
        groups = (self.public_fields, self.public_edit_sections, self.opaque_sections, self.header_keys, self.secret_fields, self.unverified_fields,
                  self.inline_header_fields, self.sibling_header_fields, self.secret_names, self.empty_public_fields)
        if any(type(group) is not frozenset or len(group) > 65536 for group in groups):
            raise ValueError('invalid full configuration policy')
        def path_ok(path):
            return (type(path) is tuple and 1 <= len(path) <= 32 and
                    all(type(part) is str and len(part) <= 256 and
                        all(re.fullmatch(self.grammar, word) for word in part.split(' ')) for part in path))
        if any(type(item) is not tuple or len(item) != 2 or not path_ok(item[0]) or
               type(item[1]) is not str or not re.fullmatch(self.grammar, item[1])
               for item in self.public_fields | self.secret_fields | self.unverified_fields | self.inline_header_fields |
               self.empty_public_fields):
            raise ValueError('invalid full configuration policy')
        if any(type(item) is not tuple or len(item) != 3 or not path_ok(item[0]) or
               any(type(field) is not str or not re.fullmatch(self.grammar, field) for field in item[1:]) or
               item[1] == item[2] for item in self.sibling_header_fields):
            raise ValueError('invalid full configuration policy')
        if len({item[0] for item in self.sibling_header_fields}) != len(self.sibling_header_fields):
            raise ValueError('invalid full configuration policy')
        if any(not path_ok(path) for group in (self.public_edit_sections, self.opaque_sections) for path in group):
            raise ValueError('invalid full configuration policy')
        if any(type(key) is not str or not re.fullmatch(self.grammar, key) for key in self.header_keys):
            raise ValueError('invalid full configuration policy')
        if any(type(name) is not str or not re.fullmatch(self.grammar, name) for name in self.secret_names):
            raise ValueError('invalid full configuration policy')

    @property
    def grammar(self):
        return r'[A-Za-z][A-Za-z0-9_+-]*' if self.platform == 'fortiadc' else r'[A-Za-z0-9][A-Za-z0-9_+().-]*'

    @property
    def identifier(self):
        material = (self.platform, sorted(self.public_fields), sorted(self.public_edit_sections),
                    sorted(self.opaque_sections), sorted(self.header_keys), self.allow_vdom, sorted(self.secret_fields), sorted(self.unverified_fields), "embedded-cli-6",
                    sorted(self.inline_header_fields), sorted(self.sibling_header_fields))
        if self.redaction_version == 1:
            # The identifier of the 1.0.17 allowlist scheme, unchanged, so that its records stay readable.
            digest = hashlib.sha256(json.dumps(material, separators=(',', ':')).encode()).hexdigest()
            return self.platform + '-full-2:' + digest
        material = (*material, sorted(self.secret_names), self.value_rules or _VALUE_RULES)
        digest = hashlib.sha256(json.dumps(material, separators=(',', ':')).encode()).hexdigest()
        return self.platform + '-full-3:' + digest

    def secret(self, item):
        """A field whose value is a secret: listed as one, or not listed at all and named like one."""
        return item in self.secret_fields or (
            item[1] in self.secret_names and item not in self.public_fields and item not in self.unverified_fields
            and item not in self.inline_header_fields)

    def opaque(self, path):
        return any(path[:len(prefix)] == prefix for prefix in self.opaque_sections)

    def header(self, line):
        found = re.fullmatch(r'#([a-z][a-z0-9_-]*)(?:[= :].*)?', line)
        return found is not None and found.group(1) in self.header_keys


_SNMP_COMMUNITY_PATHS = frozenset((('system snmp community',),
    ('switch-controller snmp-community',), ('switch-controller managed-switch', 'snmp-community'),
    ('wireless-controller snmp', 'community')))

def _snmp_credential(context, field):
    if context[:1] in (('global',), ('vdom',)):
        context = context[1:]
    return ((field == 'name' and context in _SNMP_COMMUNITY_PATHS) or
            (field == 'community' and context == ('system health-check',)))


_PRIVATE_PEM = re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----')
_CREDENTIAL_HASH = re.compile(r'^\$(?:[0-9]|apr1|2[aby])\$')
_HTTP_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_HTTP_HEADER = re.compile('(' + _HTTP_TOKEN + '):([ \t]*)([^\r\n]*)')
_HTTP_AUTH_SCHEME = re.compile('(' + _HTTP_TOKEN + '[ \t]+)[^ \t].*')
_HTTP_CREDENTIAL_HEADERS = ('authorization', 'proxy-authorization', 'x-api-key', 'cookie', 'set-cookie')
_HTTP_SCHEME_HEADERS = ('authorization', 'proxy-authorization')


_HEADER_NAME_FIELDS = frozenset(('key', 'name', 'header', 'header-name', 'http-header-name'))
_HEADER_VALUE_FIELDS = frozenset(('value', 'content', 'header-value', 'http-header-value'))


def _credential_header(name):
    """An HTTP header whose value is a credential (secret class http-credential): Authorization and
    Proxy-Authorization, Cookie and Set-Cookie, X-Api-Key and every *-token header."""
    name = name.lower()
    return name in _HTTP_CREDENTIAL_HEADERS or name.endswith('-token')


def _quote_open(text):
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


def _closing_quote(line, quote, start):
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


_BRACKETS = {')': '(', ']': '[', '}': '{'}
_CLOSING_BRACKET = re.compile(r'[)\]}][.,;:!?]*[ \t]*\Z')


def credential_headers(line):
    """``[(name start, name, separator, value start, value end, bounded)]`` of the credential headers of one line.

    A header is the whole line or follows a prefix that stays visible, such as the diagnostic
    "Warning: Proxy-Authorization: Basic <value>"; its name follows no token character (``hdr=Authorization:``,
    ``<b>Authorization:``). The value runs to the end of the line, except inside a quote opened before the name, where
    it ends at the closing quote (``"Authorization: Bearer x" "X-Site: branch-7"``), and before a final bracket that
    closes a bracket opened before the name (``(Authorization: x)``); such a value is ``bounded``. Trailing blanks are
    not part of the value."""
    found, position = [], 0
    while True:
        name = _HEADER_NAME_AT.search(line, position)
        if name is None:
            return found
        start = name.end()
        end, bounded = len(line), False
        quote = "'" if line[name.start() - 1:name.start()] == "'" else '"' if _quote_open(line[:name.start()]) else ''
        if quote:
            closing = _closing_quote(line, quote, start)
            if closing >= 0:
                end, bounded = closing, True
        bracket = _CLOSING_BRACKET.search(line, start, end)
        if bracket is not None:
            opener = _BRACKETS[line[bracket.start()]]
            lead = line[:name.start()]
            if lead.count(opener) > lead.count(line[bracket.start()]):
                end, bounded = bracket.start(), True
        end = start + len(line[start:end].rstrip(' \t'))
        if _credential_header(name.group(1)):
            found.append((name.start(), name.group(1), name.group(2), start, end, bounded))
            position = max(end, start)
        else:
            position = start
        if position >= len(line):
            return found


def header_value_continues(name, value):
    """Whether the value of a credential header is on the following lines: the line ends after the name or after an
    authentication scheme alone (a multi-line FortiOS description, a diagnostic, an obsolete line fold)."""
    return not value or (name.lower() in _HTTP_SCHEME_HEADERS and value.lower() in _AUTHORIZATION_SCHEMES)


def mask_credential_headers(lines, mask, *, folded=False):
    """``(lines, continues)``: the lines of one text with the value of every credential header replaced by
    ``mask(name, value)``; the lead, the name, the separator and the trailing blanks stay.

    A header whose value is empty or a scheme alone continues on the following lines, which ``mask`` replaces (their
    indentation stays): indented lines (an obs-fold) up to the first line without indentation, or lines without
    indentation up to the next header line or the end of the text (a FortiOS quoted value). The first of them after
    an empty value is the value of the header (``mask(name, text)`` keeps its scheme), any other one is masked whole
    (``mask(None, text)``). ``folded`` starts with the continuation of a header of a previous text (the line before),
    where only indented lines continue its value; ``continues`` tells whether the value of the last header may
    continue after the last line."""
    out = list(lines)
    mode = 'indented' if folded else None
    pending = None   # the name of a header whose value is empty: its scheme can start the next line
    for index, line in enumerate(lines):
        if mode is not None:
            content = line.strip(' \t')
            indented = line[:1] in (' ', '\t')
            if not content:
                if mode == 'indented':
                    mode = None
                continue
            if (indented and mode in ('first', 'indented')) or (
                    not indented and mode in ('first', 'lines') and not _HEADER_LINE.fullmatch(line)):
                start = len(line) - len(line.lstrip(' \t'))
                out[index] = line[:start] + mask(pending, content) + line[start + len(content):]
                mode, pending = 'indented' if indented else 'lines', None
                continue
            mode = pending = None
        headers = credential_headers(line)
        if headers:
            _, name, _, start, end, bounded = headers[-1]
            if not bounded and header_value_continues(name, line[start:end]):
                mode, pending = 'first', None if end > start else name
        for _, name, _, start, end, _ in reversed(headers):
            value = line[start:end]
            if not header_value_continues(name, value):
                line = line[:start] + mask(name, value) + line[end:]
        out[index] = line
    return out, mode is not None


# Value rules of the secret classes inside a published value (docs/security/secret-classes.md). Each masks the value
# only; the label, scheme, host, path and the other parameters stay. Part of the policy identifier.
# 3 (1.0.19): also the token in the path of an incoming webhook URL (netops_core.secret_classes.WEBHOOK_PATH_FORMS),
# the JSON members routing_key and service_key, the value after the labels routing_key, service_key and activation-code
# in any text (a comment; netops_core.secret_classes.mask_labeled_secret_values, as the Admin output and the gateway
# mask it) and the secret fields that 1.0.18 published
# (FullConfigPolicy.empty_public_fields, whose empty value stays visible); 2 was the value rules of 1.0.18
# (RELEASED_VALUE_RULES). A record of 1.0.18 is read through project_released.
_VALUE_RULES = 'secret-class-values-3'
RELEASED_VALUE_RULES = 'secret-class-values-2'
_PEM_BLOCK = re.compile(r'(-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----)(.*?)(-----END \2-----|\Z)', re.S)
_HASH_TOKEN = re.compile(r'(?<![^\s"\'=:,(\[{])\$(?:1|2[aby]?|5|6|8|9|apr1|y)\$[^\s"\',;)\]}]+')
_HEADER_LINE = re.compile(r'([ \t]*)(' + _HTTP_TOKEN + r')([ \t]*:[ \t]*)([^\r\n]*?)([ \t]*)')
# A header name at the start of its line or after a prefix (a diagnostic "Warning: Proxy-Authorization: Basic ..."):
# the name follows no character of a name (a blank, "=", ">", "|", a bracket or a quote). A name is
# an HTTP token without "'" and "|": no header name holds them, and in a text they quote a header or separate one.
_HEADER_NAME_CHARS = "[!#$%&*+.^_`~0-9A-Za-z-]"
_HEADER_NAME_AT = re.compile(r"(?<!" + _HEADER_NAME_CHARS + ")(" + _HEADER_NAME_CHARS + r"+)([ \t]*:[ \t]*)")
_URL_QUERY = re.compile(r'(?i)([?&](?:token|apikey|api_key|access_token|sig|signature|password)=)([^&#\s"\']+)')
_JSON_SECRET_MEMBERS = ('password', 'passwd', 'secret', 'token', 'access_token', 'refresh_token', 'api_key', 'apikey',
                        'api-key', 'client_secret', 'routing_key', 'service_key')
# The members that the value rules of 1.0.18 (RELEASED_VALUE_RULES) published.
_RELEASED_JSON_PUBLIC = ('routing_key', 'service_key')


def _json_secret(members):
    return re.compile(r'(?i)("(?:' + '|'.join(re.escape(member) for member in members) +
                      r')"[ \t]*:[ \t]*")((?:[^"\\]|\\.)+)(")')


_JSON_SECRET = _json_secret(_JSON_SECRET_MEMBERS)
_RELEASED_JSON_SECRET = _json_secret(tuple(member for member in _JSON_SECRET_MEMBERS
                                           if member not in _RELEASED_JSON_PUBLIC))
# A line of a free-format value: a line end, an escaped one (\r\n, \n) or %0a (the line end of a custom command).
_CLI_LINE_END = re.compile(r'(\r?\n|\\r\\n|\\n|%0[aA])')
_CLI_WORD = re.compile(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s"\']+')
_FILE_TRANSFER = frozenset(('ftp', 'sftp', 'scp', 'tftp'))


def _cli_secret_positions(words, secret_names):
    """Indexes of the credential values in one command of an embedded script or command list.

    The value after a secret name (``set password X``, ``execute ssh-options password X``; an ENC prefix stays) and
    the positional password of the FortiOS commands that take one: ``diagnose test authserver <kind> <server>
    <user> <password>``, ``execute backup|restore ... ftp|sftp|scp|tftp <file> <server> <user> <password>`` and
    ``diagnose debug black-box upload <kind> sftp|ftp|scp <server> <user> <password> ...``.
    """
    lower = [word.lower() for word in words]
    found = set()
    for index, word in enumerate(lower[:-1]):
        if word in secret_names:
            found.add(index + 2 if lower[index + 1] == 'enc' and index + 2 < len(words) else index + 1)
    verb = lower[0] if lower else ''
    if verb in ('diag', 'diagnose') and lower[1:3] == ['test', 'authserver'] and len(words) > 6:
        found.add(6)
    if verb in ('exec', 'execute') and len(lower) > 1 and lower[1] in ('backup', 'restore'):
        protocol = next((index for index, word in enumerate(lower) if word in _FILE_TRANSFER), None)
        if protocol is not None and protocol + 4 < len(words):
            found.add(protocol + 4)
    if verb in ('diag', 'diagnose') and lower[1:4] == ['debug', 'black-box', 'upload']:
        protocol = next((index for index, word in enumerate(lower) if word in _FILE_TRANSFER), None)
        if protocol is not None and protocol + 3 < len(words):
            found.add(protocol + 3)
    return found

_ENC_VALUE = re.compile(r'(?<![\w-])(ENC[ \t]+)("[^"\r\n]*"|[^\s"]+)')
_MARKER_TEXT = re.compile(r'<REDACTED:credential#[1-9][0-9]*>')
# Preserve markers already published by Helper or FortiOS Admin (fortios_redact.SECRET) when masking the text again.
_PUBLISHED_MARKER = re.compile(_MARKER_TEXT.pattern + '|<redacted-secret>')


def _published_userinfo(userinfo):
    """URL userinfo that is already masked (whole, or the password of a record of 1.0.17): no second masking."""
    return bool(_PUBLISHED_MARKER.fullmatch(userinfo) or _PUBLISHED_MARKER.fullmatch(userinfo.partition(':')[2]))


_SHELL_ARGUMENT = re.compile(r'[A-Za-z0-9_./+-]+|--?[A-Za-z0-9][A-Za-z0-9_-]*=[A-Za-z0-9_./+-]+')

def _public_value(values, forbidden):
    return (bool(values) and not (len(values) > 1 and values[0] == 'ENC') and
            all(not _PRIVATE_PEM.search(value) and not _CREDENTIAL_HASH.match(value) and
                not any(secret and secret in value for secret in forbidden) for value in values))


def _masked_value(values, credential):
    """The masked value of a secret field: an ENC prefix (FortiOS and FortiADC ciphertext) stays, the value does not."""
    if len(values) > 1 and values[0] == 'ENC':
        return 'ENC ' + credential()
    return credential()


def _credential_attribute(field, values):
    """Whether the value of a ``set`` line is masked by class credential-attribute (netops_core.credential_attributes):
    ``values`` the words without quotes; an ENC prefix is not part of the value, a placeholder never masked again."""
    if values and values[0] == 'ENC' and len(values) > 1:
        values = values[1:]
    if any(_MARKER_TEXT.fullmatch(value) for value in values):
        return False
    return credential_attributes.attribute_masked(field, list(values), fortinet=True)


def _mask_json_secrets(text, mask, *, masked=None, released=False):
    """``text`` with the value of every JSON secret member (_JSON_SECRET; with ``released`` those of the value rules of
    1.0.18) replaced by ``mask()``; a value that ``masked`` accepts (already a placeholder) stays."""
    def replace(match):
        if masked is not None and masked(match.group(2)):
            return match.group(0)
        return match.group(1) + mask() + match.group(3)

    return (_RELEASED_JSON_SECRET if released else _JSON_SECRET).sub(replace, text)


# The stored form of a FortiOS or FortiADC full record (StreamRedactor): `config`, `edit`, `next` and `end` lines
# unindented, `set` lines indented by four blanks; a value word is bare (_quoted_value), a JSON string or a
# placeholder of a masked secret field (_masked_value, also after ENC).
_STORED_SET = re.compile(r'    set ([^ \n]+) (.+)')
_STORED_WORD = re.compile(r'"(?:[^"\\]|\\.)*"|[^\s"]+')
# A placeholder added by project_released before the numbering (never a placeholder of a capture: no leading 0).
_PROJECTED_MARKER = '<REDACTED:credential#0%d>'
_ANY_MARKER = re.compile(r'<REDACTED:credential#(0?)([1-9][0-9]*)>')
_PROJECTED_TEXT = re.compile(r'<REDACTED:credential#0[0-9]*>')


def _stored_words(rest):
    """The words of the value of a stored `set` line, each (stored form, value; None for a placeholder of a masked
    secret field and its ENC prefix); None when the value is not in the stored form."""
    words, position = [], 0
    while True:
        match = _STORED_WORD.match(rest, position)
        if match is None:
            return None
        word = match.group(0)
        if word.startswith('"'):
            try:
                value = json.loads(word)
            except ValueError:
                return None
            if type(value) is not str or _quoted_value(value) != word:
                return None
        elif _MARKER_TEXT.fullmatch(word) or word == 'ENC':
            value = None
        elif _quoted_value(word) != word:
            return None
        else:
            value = word
        words.append((word, value))
        position = match.end()
        if position == len(rest):
            return words
        if rest[position] != ' ':
            return None
        position += 1


def project_released(text, platform, *, empty_public_fields=frozenset(), released=True):
    """The text that the current value rules (_VALUE_RULES) give for the capture that a record of 1.0.18
    (RELEASED_VALUE_RULES) stored as ``text``: (projected text, lines newly withheld, placeholders added).

    Every record of redaction version 2 also gets the class credential-attribute (1.0.19,
    netops_core.credential_attributes; docs/security/redaction-versions.md, read projection): the whole value of a
    ``set`` line whose attribute names a credential, as StreamRedactor._set masks it in a capture (_masked_value).
    ``released`` False reads a record of the current value rules: only that class is applied.

    Applies only what the value rules of 1.0.19 added, with the functions of the capture: the token in the path of an
    incoming webhook URL (mask_webhook_path_secrets), the JSON secret members (_mask_json_secrets; the members
    1.0.18 masked already hold a placeholder and stay) and the value after routing_key, service_key or activation-code
    (mask_labeled_secret_values) inside every published value, and the whole value of a secret
    field that 1.0.18 published (``empty_public_fields``, the FortiOS activation-code; _masked_value) unless it is
    empty or already masked.  The placeholders are numbered as a capture numbers them: an added one follows the
    placeholders before it in the text and every later placeholder moves up by one.  Idempotent: an existing
    placeholder and an empty value are never masked again, so the text of a record of the current rules is returned
    unchanged.  Raises ValueError when a line that the rules change is not in the stored form (the record is then not
    read)."""
    if platform not in ('fortios', 'fortiadc') or type(text) is not str or _PROJECTED_TEXT.search(text):
        raise ValueError('invalid configuration record')
    added = [0]

    def mask():
        added[0] += 1
        return _PROJECTED_MARKER % added[0]

    def placeholder(value):
        return bool(_MARKER_TEXT.fullmatch(value) or _PROJECTED_TEXT.fullmatch(value))

    lines = text.split('\n')
    contexts, withheld = [], 0
    for index, line in enumerate(lines):
        found = _STORED_SET.fullmatch(line)
        if found is None:
            # The configuration context of the field (StreamRedactor: a `config` opens one, `end` closes it).
            words = line.split(' ')
            if words[0] == 'config' and len(words) > 1:
                contexts.append(' '.join(words[1:]))
            elif words[0] == 'edit':
                contexts.append(None)
            elif words in (['next'], ['end']) and contexts:
                contexts.pop()
            continue
        field, rest = found.groups()
        words = _stored_words(rest)
        if words is None:
            if released and (mask_webhook_path_secrets(rest, lambda: '') != rest or
                             re.search(r'(?i)routing_key|service_key|activation-code', rest) or
                             field in {item[1] for item in empty_public_fields}):
                raise ValueError('invalid configuration record')
            continue
        values = [word if value is None else value for word, value in words]
        if released and (tuple(part for part in contexts if part is not None), field) in empty_public_fields:
            if all(value is None for _, value in words) or values == ['']:
                continue   # masked by 1.0.18 already (ENC, a known secret of the target) or empty
            changed = '    set ' + field + ' ' + _masked_value(values, mask)
        elif _credential_attribute(field, values):
            # Class credential-attribute: the capture masks the whole value before the value rules (StreamRedactor._set).
            changed = '    set ' + field + ' ' + _masked_value(values, mask)
        elif not released:
            continue
        else:
            rendered = []
            for word, value in words:
                if value is not None:
                    projected = mask_labeled_secret_values(
                        _mask_json_secrets(mask_webhook_path_secrets(value, mask), mask, masked=placeholder), mask)
                    if projected != value:
                        word = _quoted_value(projected)
                rendered.append(word)
            changed = '    set ' + field + ' ' + ' '.join(rendered)
        if changed != line:
            if not _ANY_MARKER.search(line):
                withheld += 1
            lines[index] = changed
    if not added[0]:
        return text, 0, 0
    projected = '\n'.join(lines)
    # Number the placeholders: an added one follows the highest placeholder before it in the text, every later one
    # moves up.
    found = list(_ANY_MARKER.finditer(projected))
    highest, order = 0, []
    for position, match in enumerate(found):
        if match.group(1):
            order.append((highest, 1, position))
        else:
            highest = max(highest, int(match.group(2)))
            order.append((int(match.group(2)), 0, position))
    numbers, offset = {}, 0
    for number, new, position in sorted(order):
        offset += new
        numbers[position] = number + offset
    pieces, start = [], 0
    for position, match in enumerate(found):
        pieces += [projected[start:match.start()], '<REDACTED:credential#%d>' % numbers[position]]
        start = match.end()
    pieces.append(projected[start:])
    return ''.join(pieces), withheld, added[0]

def response_content(content, secrets, *, profile=None):
    """The whole helper → proxy → worker chain, before and after terminal cleanup.

    content_sha256, total_bytes and the pages describe this text, so the same layers find nothing to
    change on a page; the worker still withholds a page that they change (page_changed_by_redaction).
    """
    if not isinstance(content, Content):
        raise ValueError('redaction could not be verified; output withheld')
    _budget(content.memory_bytes + 8*content.total)
    from .sanitize import redact_response
    secrets = tuple(secrets)
    original = content.page(0, content.total)[0]
    if profile == RUCKUS_PROFILE:
        from .sanitize_ruckus import ruckus_config_allowlist
        text = ruckus_config_allowlist(original, secrets)
    else:
        text = redact_response(original, secrets)
    if text == original:
        return content
    out = ContentBuilder(_BYTE_BUDGET, secrets, serialized_markers=False)
    try:
        for start in range(0, len(text), CHUNK):
            out.add(text[start:start + CHUNK])
        return out.finish()
    finally:
        out.close()


def _redaction_tag(response_secrets):
    return hmac.digest(_KEY, json.dumps(tuple(response_secrets)).encode(), 'sha256')


def snapshot_redaction_current(snapshot, response_secrets):
    # A cached capture already passed response_content with these exact inputs.
    # Recheck in full when the inputs change or the capture has no in-memory tag.
    return (snapshot.redaction_tag == _redaction_tag(response_secrets) or
            response_content(snapshot.text, response_secrets, profile=snapshot.profile) is snapshot.text)


def _quoted_value(value):
    return value if re.fullmatch(r'[A-Za-z0-9_./:@%+*-]+', value) else json.dumps(value, ensure_ascii=True)

def _snapshot_profile(profile, platform):
    if platform in ('cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos'):
        # A record of redaction version 1 (allowlist) is never compared with or paged as version 2
        # (docs/security/redaction-versions.md): config_snapshot_redaction_changed, take a fresh capture or backup.
        import importlib
        adapter = importlib.import_module('.config_%s_adapter' % platform, __package__)
        if type(profile) is str and profile in adapter.PREVIOUS_PROFILES:
            raise HistoryRedactionChanged(EARLIER_REDACTION_VERSION)
    if platform == 'extreme_exos':
        # Only the EXOS read profile (config_exos_adapter.PROFILE family); config_diff compares two of them.
        if type(profile) is not str or re.fullmatch(r'extreme_exos-full-1:[0-9a-f]{64}', profile) is None:
            raise ValueError('invalid configuration profile')
        return
    if platform == 'cisco_ios':
        # Only the exact reviewed IOS read profile (config_cisco_ios_adapter.PROFILE); no family pattern.
        from . import config_cisco_ios_adapter
        if type(profile) is not str or profile != config_cisco_ios_adapter.PROFILE:
            raise ValueError('invalid configuration profile')
        return
    if platform == 'cisco_xe':
        # Only the exact IOS XE read profile (config_cisco_xe_adapter.PROFILE); no family pattern.
        from . import config_cisco_xe_adapter
        if type(profile) is not str or profile != config_cisco_xe_adapter.PROFILE:
            raise ValueError('invalid configuration profile')
        return
    if platform == 'cisco_nxos':
        # Only the exact NX-OS read profile (config_cisco_nxos_adapter.PROFILE); no family pattern.
        from . import config_cisco_nxos_adapter
        if type(profile) is not str or profile != config_cisco_nxos_adapter.PROFILE:
            raise ValueError('invalid configuration profile')
        return
    if platform == 'arista_eos':
        # Only the exact Arista EOS read profile (config_arista_eos_adapter.PROFILE); no family pattern.
        from . import config_arista_eos_adapter
        if type(profile) is not str or profile != config_arista_eos_adapter.PROFILE:
            raise ValueError('invalid configuration profile')
        return
    if platform == 'ruckus_unleashed':
        if profile not in (RUCKUS_PROFILE, LEGACY_RUCKUS_PROFILE):
            raise ValueError('invalid configuration profile')
        return
    if platform in ('juniper_junos', 'juniper_junos_els'):
        # Only the exact Junos read profile (config_junos_adapter.PROFILE, junos config); no family pattern.
        from . import config_junos_adapter
        if type(profile) is not str or profile != config_junos_adapter.PROFILE:
            raise ValueError('invalid configuration profile')
        return
    if platform not in ('fortios', 'fortiadc'):
        raise ValueError('invalid configuration profile')
    if profile == PROFILE and platform == 'fortios':
        return
    if type(profile) is not str or re.fullmatch(re.escape(platform) + r'-full-[123]:[0-9a-f]{64}', profile) is None:
        raise ValueError('invalid configuration profile')


# The adapter (or, for ExtremeXOS, also the redactor) module that may name the redaction version of a platform's
# configuration read (REDACTION_VERSION); the first one that names it wins, a platform that names none writes
# version 1 (docs/security/redaction-versions.md).
_VERSION_MODULES = {
    'extreme_exos': ('config_exos_adapter', 'config_exos'),
    'cisco_ios': ('config_cisco_ios_adapter',),
    'cisco_xe': ('config_cisco_xe_adapter',),
    'cisco_nxos': ('config_cisco_nxos_adapter',),
    'arista_eos': ('config_arista_eos_adapter',),
    'juniper_junos': ('config_junos_adapter',),
    'juniper_junos_els': ('config_junos_adapter',),
    'fabric_engine': ('config_fabric_engine_adapter',),
    'ruckus_unleashed': ('ruckus_profile',),
}


def profile_redaction_version(platform, profile):
    """The redaction version of a capture of this platform and redaction profile.

    FortiOS and FortiADC: a full profile of the secret-class scheme ('<platform>-full-3:') is version 2; the minimal
    profile and the full profiles of 1.0.17 are version 1. The Ruckus Unleashed allowlisted profile is version 1.
    Other profiles use the REDACTION_VERSION of their adapter or redactor module, else 1.
    """
    if platform in ('fortios', 'fortiadc'):
        return SECRET_CLASS_REDACTION_VERSION if (
            type(profile) is str and profile.startswith(platform + '-full-3:')) else 1
    if platform == 'ruckus_unleashed' and profile == LEGACY_RUCKUS_PROFILE:
        return 1
    import importlib
    for name in _VERSION_MODULES.get(platform, ()):
        try:
            module = importlib.import_module('.' + name, __package__)
        except ModuleNotFoundError as exc:
            if exc.name != __package__ + '.' + name:
                raise
            continue  # An adapter that this build does not ship names no version.
        version = getattr(module, 'REDACTION_VERSION', None)
        if type(version) is int and version in (1, SECRET_CLASS_REDACTION_VERSION):
            return version
    return 1


REDACTION_VERSION_CHANGED = ('configuration snapshots were produced with different redaction versions; rebase: take '
                             'a fresh capture or backup and compare it with another fresh one, or approve a new '
                             'baseline')


class RedactionVersionChanged(ValueError):
    """Two records of different redaction versions; never compared (redaction-versions.md, rule 1)."""

    def __init__(self):
        super().__init__(REDACTION_VERSION_CHANGED)


def _prune():
    now = time.monotonic()
    for key in list(_SNAPSHOTS):
        if now - _SNAPSHOTS[key].created > _TTL:
            del _SNAPSHOTS[key]
    for pair in list(_DIFFS):
        if any(key not in _SNAPSHOTS for key in pair):
            del _DIFFS[pair]
    for key in list(_STRICT_VIEWS):
        if now - _STRICT_VIEWS[key].created > _TTL:
            del _STRICT_VIEWS[key]

class ConfigurationBudgetError(ValueError):
    pass


def _budget(staged=0):
    staged += _HISTORY_STAGED_BYTES.get()
    with _LOCK:
        # Strict views are derived from the stored standard text and are computed again when needed: they yield
        # their memory (least recently used first) before an operation is refused.
        while not _within_budget(staged):
            pass


def _within_budget(staged):
    """True within both budgets; otherwise drop the least recently used strict view that counts against the
    exhausted budget and return False, or refuse when none is left. Called with _LOCK held."""
    retained = sum(s.memory_bytes for s in _SNAPSHOTS.values())
    retained += sum(t.memory_bytes + c.memory_bytes for t,c,i in _DIFFS.values())
    views = sum(v.memory_bytes for v in _STRICT_VIEWS.values())
    if retained + views + staged > min(_BYTE_BUDGET, _ACTIVE_BUDGET):
        if not _STRICT_VIEWS:
            raise ConfigurationBudgetError('configuration memory budget exhausted; output withheld')
        _STRICT_VIEWS.popitem(last=False)
        return False
    if _ACTIVE_TARGET is not None:
        target_retained = sum(s.memory_bytes for s in _SNAPSHOTS.values()
                              if s.scope[:3] == _ACTIVE_TARGET[:3])
        target_retained += sum(t.memory_bytes + c.memory_bytes for pair, (t,c,i) in _DIFFS.items()
                               if pair[0] in _SNAPSHOTS and
                               _SNAPSHOTS[pair[0]].scope[:3] == _ACTIVE_TARGET[:3])
        target_views = [identity for identity, v in _STRICT_VIEWS.items() if v.scope[:3] == _ACTIVE_TARGET[:3]]
        target_retained += sum(_STRICT_VIEWS[identity].memory_bytes for identity in target_views)
        if target_retained + staged > _TARGET_BUDGET:
            if not target_views:
                raise ConfigurationBudgetError('configuration memory budget exhausted for target; output withheld')
            del _STRICT_VIEWS[target_views[0]]
            return False
    return True

def _available_memory():
    values = []
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemAvailable:'):
                values.append(int(line.split()[1])*1024)
        base = Path('/sys/fs/cgroup')
        limit = (base/'memory.max').read_text().strip()
        if limit != 'max':
            values.append(max(0, int(limit)-int((base/'memory.current').read_text())))
    except (OSError, ValueError):
        pass
    return min(values) if values else 0

class ConfigurationCaptureBusy(ValueError):
    pass


@contextmanager
def capture(limits=None, *, target=None):
    limits = ConfigurationLimits() if limits is None else limits
    if type(limits) is not ConfigurationLimits:
        raise ValueError("invalid configuration limits")
    global _ACTIVE_BUDGET, _ACTIVE_TARGET, _TARGET_BUDGET
    if not _CAPTURE_LOCK.acquire(blocking=False):
        raise ConfigurationCaptureBusy('another configuration capture or comparison is active')
    try:
        with _LOCK:
            if target is not None:
                for identity in list(_SNAPSHOTS):
                    if _SNAPSHOTS[identity].scope[:3] == target[:3] and _SNAPSHOTS[identity].scope != target:
                        del _SNAPSHOTS[identity]
                for identity in list(_STRICT_VIEWS):
                    if _STRICT_VIEWS[identity].scope[:3] == target[:3] and _STRICT_VIEWS[identity].scope != target:
                        del _STRICT_VIEWS[identity]
            _prune()
        available = _available_memory()
        if available < 64*1024*1024:
            raise ValueError('insufficient memory for configuration capture')
        with _LOCK:
            retained = sum(s.memory_bytes for s in _SNAPSHOTS.values())
            retained += sum(t.memory_bytes+c.memory_bytes for t,c,i in _DIFFS.values())
            retained += sum(v.memory_bytes for v in _STRICT_VIEWS.values())
        _ACTIVE_BUDGET = min(_BYTE_BUDGET, retained + available - 64*1024*1024)
        _ACTIVE_TARGET, _TARGET_BUDGET = target, limits.memory_bytes
        _budget()
        yield
    finally:
        _ACTIVE_BUDGET = _BYTE_BUDGET
        _ACTIVE_TARGET, _TARGET_BUDGET = None, _BYTE_BUDGET
        _CAPTURE_LOCK.release()

def content_digest(text):
    return text.sha256 if isinstance(text, Content) else hashlib.sha256(text.encode()).hexdigest()

def read_command(section, include_all=False):
    if type(include_all) is not bool or not isinstance(section, str):
        raise ValueError('invalid configuration section')
    if section == 'all' and include_all:
        return 'show'
    if section in SECTIONS and not include_all:
        return 'show ' + section
    raise ValueError('invalid configuration section')

@dataclass(frozen=True)
class Snapshot:
    scope: tuple
    text: str
    hidden: tuple
    created: float
    redacted_count: int
    section: str
    firmware: tuple
    profile: str
    include_defaults: bool = False
    metadata: tuple = ()
    filtered: tuple | None = None
    historical: bool = False
    redaction_tag: bytes | None = None
    origin: str = 'read'
    captured_at: str | None = None
    started_at: str | None = None
    # docs/security/redaction-versions.md: a record without the field is version 1.
    redaction_version: int = 1
    # Disclosure at capture for retained records. Only backups can supply it in a disclosure file.
    disclosure_at_capture: str | None = None

    @property
    def memory_bytes(self):
        return (self.text.memory_bytes + self.hidden.memory_bytes + sys.getsizeof(self) + 1024 +
                sum(sys.getsizeof(value) + (sum(sys.getsizeof(item) for item in value) if type(value) is tuple else 0)
                    for key, value in self.metadata) +
                (self.filtered[1].memory_bytes if self.filtered is not None else 0))

def require(auth, platform, permission):
    if platform == 'extreme_exos':
        # EXOS: read, and compare (config_diff of two stored snapshots, verification) only together with read.
        if permission not in ('read', 'compare'):
            raise ValueError('config_platform_not_supported')
        if auth.ssh_platform != 'extreme_exos':
            raise ValueError('configuration platform is outside target policy')
        rights = auth.read_inventory.get('config_access', ())
        if 'read' not in rights or permission not in rights:
            raise ValueError('config access is not enabled for this target')
        auth.require_tcp_port(auth.port)
        return
    if platform in ('cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos', 'ruckus_unleashed',
                    'juniper_junos', 'juniper_junos_els'):
        # Read and compare are allowed only for a target enrolled as exactly that platform.
        # Compare requires read access as well.
        if permission not in ('read', 'compare'):
            raise ValueError('config_platform_not_supported')
        if auth.ssh_platform != platform:
            raise ValueError('config_platform_not_supported: configuration platform is outside target policy')
        rights = auth.read_inventory.get('config_access', ())
        if 'read' not in rights or permission not in rights:
            raise ValueError('config access is not enabled for this target')
        auth.require_tcp_port(auth.port)
        return
    if platform not in ('fortios', 'fortinet', 'fortiadc'):
        raise ValueError('config_platform_not_supported')
    if auth.ssh_platform != ('fortiadc' if platform == 'fortiadc' else 'fortinet'):
        raise ValueError('configuration platform is outside target policy')
    rights = auth.read_inventory.get('config_access', ())
    if permission not in rights:
        raise ValueError('config access is not enabled for this target')
    auth.require_tcp_port(auth.port)

def require_single_vdom(status):
    from netops_core import platforms
    if (not isinstance(status, str) or len(status.encode()) > 65536 or
            any(ord(c) < 32 and c not in "\n\r\t" for c in status) or
            "\ufffd" in status):
        raise ValueError("configuration identity could not be verified")
    try:
        identity = platforms.version_record(status)
    except platforms.VersionRecordError:
        raise ValueError("configuration identity could not be verified") from None
    version_lines = [line for line in status.splitlines()
                     if line.lstrip().casefold().startswith("version:")]
    if (len(version_lines) != 1 or
            not re.fullmatch(r"(?:FortiGate|FortiWiFi)-[A-Za-z0-9_.+-]+", identity[0])):
        raise ValueError("configuration identity could not be verified")
    markers = [line for line in status.splitlines()
               if " ".join(line.split()).casefold().startswith("virtual domain configuration")]
    if markers != ["Virtual domain configuration: disable"]:
        raise ValueError("config_platform_not_supported: verified single-VDOM mode required")
    return identity

def scope(auth, platform='fortios'):
    if platform == 'extreme_exos':
        if auth.ssh_platform != 'extreme_exos':
            raise ValueError('configuration platform is outside target policy')
    elif platform in ('cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos', 'ruckus_unleashed',
                      'juniper_junos', 'juniper_junos_els'):
        if auth.ssh_platform != platform:
            raise ValueError('configuration platform is outside target policy')
    elif platform not in ('fortios', 'fortiadc') or auth.ssh_platform != ('fortinet' if platform == 'fortios' else 'fortiadc'):
        raise ValueError('configuration platform is outside target policy')
    material = '\0'.join((auth.alias, auth.host, str(auth.port), auth.login,
                          auth.host_key_fingerprint, auth.credential_kind, auth.secret))
    return (hmac.digest(_KEY, material.encode(), 'sha256'), platform, 'running', auth.configuration_limits.identity())


class UnsupportedConfigurationFirmware(ValueError):
    def __init__(self, message, *, detected=(), supported=()):
        def numeric(record):
            return (type(record) is tuple and len(record) == 2 and
                    all(type(value) is str and len(value) <= 32 for value in record) and
                    re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', record[0]) is not None and
                    re.fullmatch(r'[0-9]{4,6}', record[1]) is not None)
        if (type(detected) is not tuple or type(supported) is not tuple or len(supported) > 16 or
                bool(detected) != bool(supported) or
                (detected and (not numeric(detected) or not all(numeric(record) for record in supported)))):
            raise ValueError('invalid configuration firmware details')
        self.detected, self.supported = detected, supported
        super().__init__(message)


class ConfigurationRedactionError(ValueError):
    def __init__(self, reason, *, line=None, context=()):
        if reason not in ('stream-incomplete', 'redaction-unverifiable', 'capture-limit-exceeded'):
            raise ValueError('invalid configuration failure category')
        if line is not None and (type(line) is not int or not 1 <= line <= 2147483647):
            raise ValueError('invalid configuration failure location')
        if (type(context) is not tuple or len(context) > 32 or
                any(type(part) is not str or not re.fullmatch(r'[A-Za-z0-9_+(). -]{1,256}', part)
                    for part in context)):
            raise ValueError('invalid configuration failure context')
        self.reason, self.line, self.context = reason, line, context
        super().__init__('redaction could not be verified; output withheld')

    @property
    def location(self):
        return ((' at line ' + str(self.line)) if self.line is not None else '') + (
            (' in config ' + ' / '.join(self.context)) if self.context else '')


class ConfigurationRefusedError(ValueError):
    def __init__(self):
        super().__init__('configuration device-refused during capture; output withheld')


class StreamRedactor:
    def __init__(self, forbidden, section, *, policy=None, limits=None, released=False, _embedded_depth=0,
                 _script_mode=False):
        """``released``: the caller asks explicitly for the public text of 1.0.18 (Admin compares a plan of 1.0.18
        with it, netops_admin.fortios_redact); only then is a policy of the value rules of 1.0.18
        (RELEASED_VALUE_RULES) accepted, and only such a policy with it. A capture never passes it, so a policy of
        those rules (computed in the Helper only for its identifier) can never turn off a value rule of a capture."""
        self.limits = ConfigurationLimits() if limits is None else limits
        if type(self.limits) is not ConfigurationLimits:
            raise ValueError("invalid configuration limits")
        if policy is None:
            # Without a firmware identity the field policy of the newest tested FortiOS build applies.
            from . import config_fortios
            policy = config_fortios.default_policy()
        if type(policy) is not FullConfigPolicy or policy.redaction_version != SECRET_CLASS_REDACTION_VERSION:
            raise ValueError('invalid full configuration policy')
        if type(released) is not bool or (policy.value_rules == RELEASED_VALUE_RULES) is not released:
            raise ValueError('invalid full configuration policy')
        if type(_script_mode) is not bool:
            raise ValueError('invalid embedded script mode')
        self._released = released
        self._embedded_depth = _embedded_depth
        self._script_mode = _script_mode
        self._operational_seen = False
        self.budget_refusal = None
        self.line_number, self._error_line = 0, None
        self.policy, self.record_count, self.edit_index = policy, 0, 0
        self.credential_count, self.unverified_count, self.unsupported_format_count = 0, 0, 0
        self.unverified_fields = OrderedDict()
        self.unverified_truncated = False
        self.forbidden, self.section = tuple(forbidden), section
        self.decoder = codecs.getincrementaldecoder('utf-8')('strict')
        self.maximum = self.limits.all_bytes if section == 'all' else self.limits.section_bytes
        self.result = ContentBuilder(self.maximum, forbidden, serialized_markers=False)
        self.hidden, self.stack, self.path = HiddenRecords(), [], []
        self.logical_bytes = self.physical_bytes = 0
        self.configured = self.refused = False
        self.started = self.header = self.closed = False
        self.count = self.raw_bytes = 0
        self.physical, self.pending = [], []
        self.quote, self.escaped, self.after_cr = None, False, False
        self.frame_first, self.frame_ended, self.frame_prompt = True, False, None
        self._sibling_fields = {path: (name, value) for path, name, value in
                                (policy.sibling_header_fields if policy else ())}
        self._sibling_output = []
        self._sibling_bytes = 0
        self._sibling_name = None
        self._sibling_name_count = self._sibling_value_count = 0
        self._credential_header_at = None

    def _failure(self, reason):
        line = (self.line_number or None) if reason == 'stream-incomplete' else self._error_line
        context = tuple(part[7:].decode() for part in self.path if part.startswith(b'config\0'))
        if line is None or not context:
            context = ()
        else:
            known = (any(path[:len(context)] == context for path in self.policy.public_edit_sections) or
                     any(path[:len(context)] == context for group in
                         (self.policy.public_fields, self.policy.secret_fields, self.policy.unverified_fields)
                         for path, field in group))
            if not known:
                context = ()
        return ConfigurationRedactionError(reason, line=line, context=context)

    def _embedded_cli(self, values):
        if values == ['']:
            return ''
        if len(values) != 1 or self._embedded_depth >= 2:
            return None
        nested = StreamRedactor(self.forbidden, 'all', policy=self.policy, released=self._released,
                                limits=self.limits, _embedded_depth=self._embedded_depth + 1, _script_mode=True)
        nested.credential_count = self.credential_count
        nested.frame_first = False
        try:
            nested.feed(values[0].encode('utf-8'))
            content, hidden, count = nested.finish()
            if not (nested.configured or nested._operational_seen):
                return None
            text = ''.join(line.decode('ascii') for line in content.lines())
            self.credential_count = nested.credential_count
            self.count += count
            return text
        except ConfigurationBudgetError:
            raise
        except ConfigurationRedactionError as exc:
            if exc.reason == 'capture-limit-exceeded':
                raise
            return None
        except ValueError:
            return None
        finally:
            nested.close()

    def _operational_cli(self, words):
        fixed = (('get', 'system', 'status'), ('get', 'system', 'performance', 'status'),
                 ('get', 'system', 'arp'), ('get', 'system', 'ha', 'status'), ('diagnose', 'sys', 'session', 'stat'),
                 ('diagnose', 'sys', 'session6', 'stat'), ('diagnose', 'sys', 'vd', 'list'),
                 ('diagnose', 'sys', 'cmdb', 'info'), ('diagnose', 'hardware', 'sysinfo', 'memory'),
                 ('diagnose', 'hardware', 'sysinfo', 'slab'), ('fnsysctl', 'date'))
        counted = {'top': 3, 'mpstat': 2, 'top-mem': 1, 'top-fd': 1}
        profile = ('cpumask', 'module', 'report', 'show', 'start', 'stop', 'sysmap')
        shell = {'ps': (0, 0), 'df': (0, 1), 'du': (1, 4)}
        canonical = ('diagnose' if words[0] == 'diag' else words[0], *words[1:])
        if words[0] == 'get':
            matches = [shape for shape in fixed if shape[0] == 'get' and len(shape) == len(words) and
                       all(word and literal.startswith(word) for word, literal in zip(words, shape))]
            if len(matches) == 1:
                canonical = matches[0]
        prefix, raw = None, False
        if canonical in fixed:
            prefix = len(words)
        elif (canonical[:2] == ('diagnose', 'sys') and len(words) >= 3 and canonical[2] in counted and
              len(words) <= 3 + counted[canonical[2]]):
            if all(re.fullmatch(r'[0-9]{1,10}', word) for word in words[3:]):
                prefix = 3
        elif canonical[:3] == ('diagnose', 'sys', 'profile') and len(words) == 4 and canonical[3] in profile:
            prefix = 4
        elif canonical[:4] == ('diagnose', 'sys', 'process', 'pidof') and len(words) == 5:
            if re.fullmatch(r'[A-Za-z0-9_./+-]{1,128}', words[4]):
                prefix = 4
        elif (canonical[:2] == ('diagnose', 'test') and len(words) == 5 and canonical[2] in ('application', 'app') and
              canonical[3] == 'hasync'):
            if re.fullmatch(r'[0-9]{1,10}', words[4]):
                prefix = 4
        elif canonical[0] == 'fnsysctl' and len(words) >= 2 and words[1] in shell:
            low, high = shell[words[1]]
            if low <= len(words) - 2 <= high and all(
                    len(word) <= 1024 and _SHELL_ARGUMENT.fullmatch(word) for word in words[2:]):
                prefix, raw = 2, True
        if prefix is None:
            return None, False
        if not _public_value(words[:prefix], self.forbidden):
            return None, False
        rendered, withheld = list(words[:prefix]), False
        for word in words[prefix:]:
            if _public_value((word,), self.forbidden):
                rendered.append(word if raw else _quoted_value(word))
            else:
                rendered.append(self._credential())
                withheld = True
        return ' '.join(rendered), withheld

    def _inline_header(self, values):
        if values == ['']:
            return '', False
        found = _HTTP_HEADER.fullmatch(values[0]) if len(values) == 1 and '\\' not in values[0] else None
        if found is None:
            return None, False
        name, space, value = found.groups()
        if not _credential_header(name) or not value.strip():
            return values[0], False
        scheme = _HTTP_AUTH_SCHEME.fullmatch(value) if name.lower() in _HTTP_SCHEME_HEADERS else None
        return name + ':' + space + (scheme.group(1) if scheme else '') + self._credential(), True

    @property
    def _sibling_memory(self):
        return self._sibling_bytes + sys.getsizeof(self._sibling_output) + sys.getsizeof(self._sibling_name)

    def _sibling_add(self, item):
        size = sys.getsizeof(item)
        if isinstance(item, tuple):
            size += sum(sys.getsizeof(value) for value in item)
            size += sum(sys.getsizeof(value) for value in item[0])
            size += sum(sys.getsizeof(value) for value in item[2])
        self._sibling_bytes += size
        self._sibling_output.append(item)
        if self._sibling_memory > 1024*1024:
            raise ValueError('configuration header record exceeds safety cap')
        _budget(self.result.memory_bytes + self.hidden.memory_bytes + self._sibling_memory + 2*1024*1024)

    def _sibling_flush(self):
        for item in self._sibling_output:
            if isinstance(item, str):
                self.result.add(item)
                continue
            context, field, values = item
            header, withheld = None, False
            if values == ['']:
                header = ''
            elif (self._sibling_name_count == self._sibling_value_count == 1 and
                  self._sibling_name is not None and len(values) == 1):
                prefix = self._sibling_name + ':'
                header, withheld = self._inline_header([prefix + values[0]])
                if header is not None:
                    header = header[len(prefix):]
            if header is None and (
                    (self._sibling_name_count == self._sibling_value_count == 1 and self._sibling_name is not None
                     and not _credential_header(self._sibling_name))
                    or (self._sibling_name_count == 0 and (context, field) in self.policy.inline_header_fields)):
                # The policy also accepts complete headers here, or a known public header uses another format.
                value, withheld = self._free_text(values)
            elif header is None:
                # The header name is missing, repeated or itself masked, or it is a credential header whose value
                # the header rule cannot read: the value may be a credential and is masked.
                value, withheld = self._credential(), True
            else:
                text, changed = self._mask_text(header)
                value, withheld = _quoted_value(text), withheld or changed
            self.result.add('    set ' + field + ' ' + value + '\n')
            if withheld:
                self.count += 1
        self._sibling_output.clear()
        self._sibling_bytes = 0
        self._sibling_name = None
        self._sibling_name_count = self._sibling_value_count = 0

    def _credential(self):
        self.credential_count += 1
        return '<REDACTED:credential#' + str(self.credential_count) + '>'

    def _mask_text(self, text, *, cli=False, headers=True, enc=None):
        """The secret-class values inside one published value masked, everything else as the device printed it.

        Private key bodies, crypt hashes, credential HTTP header values, the whole URL userinfo, secret query
        parameters, JSON secret members and known secrets of the target; with ``cli`` also ENC values and the value
        of a secret field on a ``set`` line of an embedded script or command list.  The lines of such a text keep
        their configuration context (``config`` opens one, ``end`` closes it; ``edit``/``next`` do not change it).
        Global and VDOM wrappers balance an ``end`` without adding to the policy path, so ``set name`` in an SNMP community block and a secret field of the policy in its own table (``set key``
        of TACACS+, NTP or RADIUS) are masked too.  Returns (text, masked).
        """
        changed = [False]
        contexts = []

        def mask():
            changed[0] = True
            return self._credential()

        def pem(match):
            if not match.group(3).strip():
                return match.group(0)
            return match.group(1) + mask() + match.group(4)

        def header(name, value):
            # name None: a line that continues the value of the header before it, masked whole
            if _PUBLISHED_MARKER.search(value):
                return value
            scheme = (_HTTP_AUTH_SCHEME.fullmatch(value) if name is not None and name.lower() in _HTTP_SCHEME_HEADERS
                      else None)
            return (scheme.group(1) if scheme else '') + mask()

        def cli_line(line):
            spans = [match.span() for match in _CLI_WORD.finditer(line)]
            words = [line[start:end] for start, end in spans]
            positions = _cli_secret_positions(words, self.policy.secret_names)
            verb = words[0].lower() if words else ''
            if verb == 'config' and len(words) >= 2:
                context = ' '.join(word.lower() for word in words[1:])
                contexts.append(None if context in ('global', 'vdom') else context)
            elif verb == 'end' and len(words) == 1 and contexts:
                contexts.pop()
            elif verb == 'set' and len(words) >= 3 and re.fullmatch(self.policy.grammar, words[1]):
                item = (tuple(context for context in contexts if context is not None), words[1])
                if _snmp_credential(*item) or self.policy.secret(item):
                    # The whole value of a secret field of its context; an ENC prefix stays.
                    first = 3 if words[2].upper() == 'ENC' and len(words) > 3 else 2
                    if not all(_MARKER_TEXT.fullmatch(word) for word in words[first:]):
                        positions = {index for index in positions if index < first}
                        line = line[:spans[first][0]] + mask() + line[spans[-1][1]:]
                        spans, words = spans[:first], words[:first]
            for index in sorted(positions, reverse=True):
                if index < len(words) and not _MARKER_TEXT.fullmatch(words[index]):
                    start, end = spans[index]
                    line = line[:start] + mask() + line[end:]
            return line

        text = _PEM_BLOCK.sub(pem, text)
        text = _HASH_TOKEN.sub(lambda match: mask(), text)
        parts = _CLI_LINE_END.split(text)   # lines at even indexes, their line ends between them
        if cli:
            for index in range(0, len(parts), 2):
                parts[index] = cli_line(parts[index])
        if headers:
            parts[0::2] = mask_credential_headers(parts[0::2], header)[0]
        text = ''.join(parts)
        if cli if enc is None else enc:
            text = _ENC_VALUE.sub(lambda match: match.group(0) if _MARKER_TEXT.match(match.group(2))
                                  else match.group(1) + mask(), text)
        # A policy of the value rules of 1.0.18 (RELEASED_VALUE_RULES) gives the public text of 1.0.18: Admin compares a
        # plan of 1.0.18 with it (netops_admin.fortios_redact, released public text); a capture never uses it. Only
        # an explicit request accepts such a policy (__init__, ``released``).
        released = self._released
        text = mask_url_userinfo(text, mask, keep=_published_userinfo)
        if not released:
            text = mask_webhook_path_secrets(text, mask)
        text = _URL_QUERY.sub(lambda match: match.group(1) + mask(), text)
        text = _mask_json_secrets(text, mask, released=released)
        if not released:
            text = mask_labeled_secret_values(text, mask)
        for secret in sorted({secret for secret in self.forbidden if secret}, key=len, reverse=True):
            if secret in text:
                text = re.sub(re.escape(secret), lambda match: mask(), text)
        return text, changed[0]

    def _free_text(self, values):
        """A value of a free format (scripts, command lists, HTTP text) that no structured rule reads: published as
        printed, with the secret-class values inside it masked.  Returns (rendered value, masked)."""
        rendered, masked = [], False
        for word in values:
            text, changed = self._mask_text(word, cli=True)
            rendered.append(_quoted_value(text))
            masked = masked or changed
        return ' '.join(rendered), masked

    def _public_words(self, values, field=''):
        """An ordinary value: every word as printed, with the secret-class values inside it masked.  The header rule
        applies to header fields (headers, http-headers, header-value) and to multi-line values: a single-line value of
        another field is a pattern or a selector (a persistence keyword), not a request header."""
        rendered, masked = [], False
        for word in values:
            # A multi-line value can carry command lines (a pasted script): their secret values are masked too.
            # ENC values of such lines too, as in a free-format value.
            # Its lines are text, not a selector: a credential header among them is masked, also when its value
            # continues on the next line.
            multi_line = '\n' in word
            text, changed = self._mask_text(word, cli=multi_line, headers='header' in field or multi_line,
                                            enc=multi_line)
            rendered.append(_quoted_value(text))
            masked = masked or changed
        return ' '.join(rendered), masked

    def summary(self):
        return {'credential_redactions': self.credential_count,
                'unverified_count': self.unverified_count,
                'unsupported_format_count': self.unsupported_format_count,
                'unverified_fields': list(self.unverified_fields),
                'unverified_truncated': self.unverified_truncated}

    def close(self):
        self.closed = True
        self.physical.clear()
        self.pending.clear()
        self.result.close()
        self.hidden = None
        self.stack.clear()
        self.path.clear()
        self.forbidden = ()
        self.decoder = None
        self.frame_prompt = None
        self._sibling_output.clear()
        self._sibling_name = None
        self._sibling_bytes = 0
        self._sibling_name_count = self._sibling_value_count = 0

    def feed(self, data):
        try:
            if self.closed or not isinstance(data, bytes):
                raise ValueError()
            self.raw_bytes += len(data)
            if self.raw_bytes > self.maximum:
                raise self._failure('capture-limit-exceeded')
            text = self.decoder.decode(data, final=False)
            if not text:
                return
            if re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x85\u2028\u2029\ufffd]', text):
                raise ValueError()
            if self.after_cr and text.startswith('\n'):
                text = text[1:]
            self.after_cr = text.endswith('\r')
            text = text.replace('\r\n','\n').replace('\r','\n')
            parts = text.split('\n')
            for i,part in enumerate(parts):
                self.physical_bytes += len(part.encode())
                if self.physical_bytes > self.limits.physical_line_bytes:
                    raise self._failure('capture-limit-exceeded')
                self.physical.append(part)
                if i < len(parts)-1:
                    self._line()
                    self._error_line = None
        except ConfigurationBudgetError as exc:
            self.budget_refusal = str(exc)
            self.close()
            raise
        except ContentLimitError:
            failure = self._failure('capture-limit-exceeded')
            self.close()
            raise failure from None
        except ConfigurationRedactionError:
            self.close()
            raise
        except Exception:
            failure = self._failure('redaction-unverifiable')
            self.close()
            raise failure from None

    def _line(self):
        self.line_number += 1
        self._error_line = self.line_number
        line = ''.join(self.physical)
        self.physical.clear()
        self.physical_bytes = 0
        if self.frame_first:
            self.frame_first = False
            found = prompt.prefix(self.policy.platform).match(line)
            if found:
                self.frame_prompt = found.group(1).rstrip()
                line = line[len(found.group(1)):]
        if self.refused or (self.policy is not None and self.policy.platform == 'fortiadc' and not self.started and
                            not self.configured and not self.pending and self.quote is None and
                            _FORTIADC_REFUSAL.fullmatch(line.strip())):
            if self.frame_prompt and line.rstrip() == self.frame_prompt and not self.frame_ended:
                self.frame_ended = True
            elif line.strip() and (self.frame_ended or not _FORTIADC_REFUSAL.fullmatch(line.strip())):
                raise ValueError('redaction could not be verified; output withheld')
            self.refused = True
            return
        if self.quote is None and self.frame_prompt and line.rstrip() == self.frame_prompt:
            if self.stack or self.pending or not self.configured:
                raise ValueError('redaction could not be verified; output withheld')
            self.frame_ended = True
            return
        if self.frame_ended and line.strip():
            raise ValueError('redaction could not be verified; output withheld')
        if len(line.encode()) > self.limits.physical_line_bytes:
            raise self._failure('capture-limit-exceeded')
        self.logical_bytes += len(line.encode()) + 1
        if self.logical_bytes > self.limits.logical_record_bytes:
            raise self._failure('capture-limit-exceeded')
        self.pending.append(line)
        skip = -1
        for match in re.finditer(r"[\\'\"]", line):
            index, char = match.start(), match.group()
            if index == skip:
                skip = -1
                continue
            if char == chr(92) and self.quote != "'":
                skip = index+1
            elif self.quote:
                if char == self.quote:
                    self.quote = None
            elif char in ('"', "'"):
                self.quote = char
        if skip == len(line):
            raise ValueError()
        if self.quote is None:
            logical = '\n'.join(self.pending)
            self.pending.clear()
            self.logical_bytes = 0
            if '--More--' in logical:
                raise ValueError()
            self._record(logical)

    def _set(self, context, field, values, sibling):
        """One ``set`` line of the full profile: (rendered line, a value masked, deferred sibling header).

        Only the value of a secret class is masked (docs/security/secret-classes.md): a secret field of the policy,
        an SNMP community, an unlisted field named like a secret, ENC ciphertext, a crypt hash, a private key and a
        known secret of the target.  Every other field is published, also one the policy does not list (a newer
        firmware).  Embedded scripts and other free formats are published with the secret values inside masked.
        """
        item = (context, field)
        policy = self.policy
        if _snmp_credential(context, field) or policy.secret(item):
            if values == [''] and item in policy.empty_public_fields:
                # An empty value is no credential; 1.0.18 published this field (project_released).
                return 'set ' + field + ' ""', False, None
            return 'set ' + field + ' ' + _masked_value(values, self._credential), True, None
        if _credential_attribute(field, values):
            # Class credential-attribute (1.0.19): an attribute named like a credential that the policy publishes or
            # does not list; the same decision as project_released and the response chain.
            return 'set ' + field + ' ' + _masked_value(values, self._credential), True, None
        if values == ['']:
            return 'set ' + field + ' ""', False, None
        if (policy.platform == 'fortios' and field == 'script' and
                context in tuple(prefix + (name,) for prefix in ((), ('global',), ('vdom',))
                                 for name in ('system auto-script', 'system automation-action'))):
            # An embedded script masks its own secret values (also a known secret in place, not the whole script).
            script = self._embedded_cli(values)
            if script is not None:
                return 'set script ' + _quoted_value(script), False, None
            rendered, masked = self._free_text(values)
            return 'set script ' + rendered, masked, None
        if item in policy.unverified_fields and item not in policy.inline_header_fields and not (
                sibling and field == sibling[1]):
            # A field of a free or embedded format (custom-command, http-body, header values): a FortiOS command list
            # is redacted as configuration; any other text is published with the secret values inside masked.
            embedded = self._embedded_cli(values) if policy.platform == 'fortios' else None
            if embedded is not None:
                return 'set ' + field + ' ' + _quoted_value(embedded), False, None
            rendered, masked = self._free_text(values)
            return 'set ' + field + ' ' + rendered, masked, None
        if not _public_value(values, self.forbidden):
            return 'set ' + field + ' ' + _masked_value(values, self._credential), True, None
        if sibling and field == sibling[1]:
            return '', False, (context, field, values)
        # A header table the policy does not declare (a newer firmware): the value of an entry whose name is a
        # credential header (key "Authorization" before value) is masked.
        if field in _HEADER_NAME_FIELDS and len(values) == 1 and _credential_header(values[0]):
            self._credential_header_at = tuple(self.path)
        elif field in _HEADER_VALUE_FIELDS and self._credential_header_at == tuple(self.path):
            return 'set ' + field + ' ' + _masked_value(values, self._credential), True, None
        if item in policy.inline_header_fields:
            header, masked = self._inline_header(values)
            if header is not None:
                text, changed = self._mask_text(header)
                return 'set ' + field + ' ' + _quoted_value(text), masked or changed, None
            if len(values) > 1:
                # An unquoted header (Authorization: X) is one header split into words: judged as one text.
                text, masked = self._mask_text(' '.join(values))
                if masked:
                    return 'set ' + field + ' ' + _quoted_value(text), True, None
            rendered, masked = self._free_text(values)
            return 'set ' + field + ' ' + rendered, masked, None
        rendered, masked = self._public_words(values, field)
        return 'set ' + field + ' ' + rendered, masked, None

    def _record(self, line):
        result, hidden, stack, path = self.result, self.hidden, self.stack, self.path
        section = self.section
        if not line.strip():
            return
        if line.lstrip().startswith('#'):
            if self.started or '\n' in line or not self.policy.header(line.strip()):
                raise ValueError('redaction could not be verified; output withheld')
            result.add(line.strip() + '\n' if _public_value((line,), self.forbidden)
                       else '# ' + self._credential() + '\n')
            self.header = True
            return
        self.started = True
        try:
            words = shlex.split(line, comments=False, posix=True)
        except ValueError:
            raise ValueError('redaction could not be verified; output withheld') from None
        command = words[0]
        grammar = self.policy.grammar
        context = tuple(part[7:].decode() for part in path if part.startswith(b'config\0'))
        clean, withheld = None, False
        if command in ('config', 'edit', 'next', 'end'):
            self._sibling_flush()
        sibling = self._sibling_fields.get(context)
        deferred_header = None
        if sibling and command in ('set', 'unset') and len(words) >= 2:
            if words[1] == sibling[0]:
                self._sibling_name_count = min(2, self._sibling_name_count + 1)
                if (self._sibling_name_count == 1 and command == 'set' and len(words) == 3 and
                        not self.policy.secret((context, words[1])) and
                        _public_value(words[2:], self.forbidden) and re.fullmatch(_HTTP_TOKEN, words[2])):
                    self._sibling_name = words[2]
                else:
                    self._sibling_name = None
            elif words[1] == sibling[1]:
                self._sibling_value_count = min(2, self._sibling_value_count + 1)
        if (command == 'config' and self.policy.platform == 'fortios' and len(words) >= 4 and
                words[1:3] == ['rule', 'iotd']):
            if not (len(words) == 4 and context in ((), ('global',), ('vdom',)) and
                    0 < len(words[3]) <= 63 and words[3][0].isalnum() and
                    all(char.isalnum() or char in '_+().-' for char in words[3])):
                raise ValueError('redaction could not be verified; output withheld')
            if not stack and section not in ('all', 'rule iotd'):
                raise ValueError('configuration section scope mismatch; output withheld')
            self.configured = True
            stack.append('config')
            path.append(b'config\0rule iotd')
            if not _public_value(words[3:], self.forbidden):
                clean, withheld = 'config rule iotd ' + self._credential(), True
            else:
                clean = 'config rule iotd ' + _quoted_value(words[3])
        elif command == 'config' and len(words) >= 2 and all(
                re.fullmatch(grammar, w) for w in words[1:]):
            if words[1:] == ['vdom'] and not self.policy.allow_vdom:
                raise ValueError('config_platform_not_supported: VDOM configuration refused')
            if not stack and section != 'all' and ' '.join(words[1:]) != section:
                raise ValueError('configuration section scope mismatch; output withheld')
            self.configured = True
            stack.append('config')
            path.append(b'config\0' + ' '.join(words[1:]).encode())
            clean = ' '.join(words)
        elif command == 'edit' and len(words) == 2 and stack and stack[-1] == 'config':
            stack.append('edit')
            self.edit_index += 1
            path.append(b'edit\0' + str(self.edit_index).encode())
            # Object names are published in every table; the SNMP community is a field (set name), not the name.
            if not _public_value(words[1:], self.forbidden):
                clean, withheld = 'edit ' + self._credential(), True
            else:
                clean = 'edit ' + _quoted_value(words[1])
        elif command == 'next' and len(words) == 1 and stack and stack[-1] == 'edit':
            stack.pop()
            path.pop()
            clean = 'next'
        elif command == 'end' and len(words) == 1 and stack and stack[-1] == 'config':
            stack.pop()
            path.pop()
            clean = 'end'
        elif command in ('set', 'unset') and len(words) >= 2 and stack and re.fullmatch(
                grammar, words[1]):
            if command == 'unset' and len(words) == 2:
                clean = 'unset ' + words[1]
            elif command == 'set' and len(words) >= 3:
                clean, withheld, deferred_header = self._set(context, words[1], words[2:], sibling)

        if (clean is None and self._script_mode and self._embedded_depth > 0 and
                self.policy.platform == 'fortios' and not stack and not path):
            clean, withheld = self._operational_cli(words)
            if clean is not None:
                self._operational_seen = True
        if clean is None:
            raise ValueError('redaction could not be verified; output withheld')
        if withheld:
            self.count += 1
        output = ('    ' + clean if command in ('set', 'unset') else clean) + '\n'
        if deferred_header is not None:
            self._sibling_add(deferred_header)
        elif sibling and command in ('set', 'unset'):
            self._sibling_add(output)
        else:
            result.add(output)
        self.record_count += 1
        if self.record_count == 1 or self.record_count % 1024 == 0:
            _budget(result.memory_bytes + hidden.memory_bytes + self._sibling_memory + 2*1024*1024)
            if _available_memory() < 32*1024*1024:
                raise ValueError('configuration memory exhausted')

    def finish(self):
        try:
            if self.closed or not self.raw_bytes:
                raise self._failure('stream-incomplete')
            try:
                self.decoder.decode(b'', final=True)
            except UnicodeDecodeError:
                raise self._failure('stream-incomplete') from None
            if any(self.physical):
                self._line()
                self._error_line = None
            if self.pending or self.quote is not None or self.stack:
                raise self._failure('stream-incomplete')
            if self.refused:
                raise ConfigurationRefusedError()
            return self._finished()
        except (ConfigurationRedactionError, ConfigurationBudgetError, ConfigurationRefusedError):
            raise
        except ContentLimitError:
            raise self._failure('capture-limit-exceeded') from None
        except Exception:
            raise self._failure('redaction-unverifiable') from None
        finally:
            self.close()

    def _finished(self):
        if self.stack or not (self.configured or (self._script_mode and self._operational_seen)):
            raise ValueError('redaction could not be verified; output withheld')
        _budget(self.result.memory_bytes + self.hidden.memory_bytes)
        return self.result.finish(), self.hidden, self.count

def bounded_consumer(consumer):
    def feed(data):
        try:
            consumer(data)
        except ConfigurationRedactionError as exc:
            if exc.reason == 'capture-limit-exceeded':
                raise core_ssh.OutputLimitError() from None
            raise
    return feed


def redact(raw, forbidden, section, *, policy=None):
    if not isinstance(raw, str):
        raise ValueError('redaction could not be verified; output withheld')
    capture = StreamRedactor(forbidden, section, policy=policy)
    try:
        capture.feed(raw.encode())
        return capture.finish()
    finally:
        capture.close()

def store(auth, text, hidden, count, section, firmware, *, platform='fortios', profile=PROFILE,
          include_defaults=False, metadata=None, response_secrets=None):
    _snapshot_profile(profile, platform)
    version = profile_redaction_version(platform, profile)
    if type(include_defaults) is not bool or (profile == PROFILE and (include_defaults or metadata is not None)):
        raise ValueError('invalid configuration capture options')
    metadata = _capture_metadata(metadata)
    if profile != PROFILE and len(hidden):
        raise ValueError('full configuration cannot cache secret-derived records')
    now = time.monotonic()
    target = scope(auth, platform)
    with _LOCK:
        for key in list(_SNAPSHOTS):
            if now - _SNAPSHOTS[key].created > _TTL:
                del _SNAPSHOTS[key]
        same = [key for key, value in _SNAPSHOTS.items() if value.scope[:3] == target[:3]]
        while len(same) >= 4:
            del _SNAPSHOTS[same.pop(0)]
        while len(_SNAPSHOTS) >= 16:
            _SNAPSHOTS.popitem(last=False)
        identity = 'cfg_' + secrets.token_hex(16)
        while identity in _SNAPSHOTS:
            identity = 'cfg_' + secrets.token_hex(16)
        _prune()
        snapshot = Snapshot(target, text, hidden, now, count, section, tuple(firmware), profile, include_defaults,
                            metadata, redaction_tag=None if response_secrets is None else _redaction_tag(response_secrets),
                            redaction_version=version)
        _budget(snapshot.memory_bytes)
        _SNAPSHOTS[identity] = snapshot
    return identity

INCOMPARABLE = 'configuration snapshot section, firmware or profile mismatch'
FORTIADC_VISIBILITY_MISMATCH = 'configuration snapshot account visibility mismatch'

# config_diff of the ExtremeXOS, Cisco IOS, IOS XE, NX-OS, Arista EOS and FortiOS snapshots (minimal and full
# profiles), also used by FortiADC: a line diff along a
# shortest edit script (Myers 1986, greedy forward pass with a stored furthest-reaching trace), not a
# positional comparison, so one inserted line is one '+' line and a device-rewritten header line is one '-'/'+'
# pair without shifting the rest.  In the FortiOS minimal profile the hidden values stay outside the text
# (constant '<REDACTED>' markers; their changes are the secrets_changed records, computed apart from the text).
# In the FortiOS and FortiADC full profiles the hidden values are numbered '<REDACTED:credential#N>' markers (StreamRedactor
#._credential), and an added or removed hidden line renumbers every later marker; there (verification) the lines
# are matched with the marker number left out ('<REDACTED:credential>', only the marker is normalized, never a
# value) while the diff writes the real lines of each snapshot, numbers included.  So the full profile shows an
# added or removed hidden line, not a changed hidden value: it keeps no secrets_changed records (only the
# minimal profile reports a changed value).  The output builder keeps its serialized-marker check, so the
# redaction is unchanged.  The inputs are the stored
# snapshots (bounded by the configuration capture limits); the line tables and the trace are charged to the
# same configuration memory budget, and the edit script has fixed bounds: more than LINE_DIFF_MAX_EDITS
# changed lines between the common head and tail, or more than LINE_DIFF_MAX_WORK steps, refuses the diff
# with DiffLimitExceeded instead of running without bound.
LINE_DIFF_PLATFORMS = frozenset(('extreme_exos', 'cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos',
                                 'fortios', 'fortiadc', 'ruckus_unleashed', 'juniper_junos', 'juniper_junos_els'))
LINE_DIFF_MAX_EDITS = 3000
LINE_DIFF_MAX_WORK = 20_000_000
DIFF_LIMIT_EXCEEDED = ('configuration diff exceeds its comparison limit (at most %d changed lines); output withheld'
                       % LINE_DIFF_MAX_EDITS)
_LINE_ENTRY_BYTES = 120   # per distinct line: dict slot, key reference and list slot (conservative)
_BUDGET_EVERY = 4096
# Measure object headers once.  Capacity estimates below include allocation/growth
# slack; list reservations also cover the old pointer buffer during a resize.
_DIFF_ARRAY_HEADER = sys.getsizeof(array('i'))
_DIFF_ITEM_BYTES = array('i').itemsize
_DIFF_BYTES_HEADER = sys.getsizeof(b'')
_DIFF_LIST_HEADER = sys.getsizeof([])
_DIFF_LIST_SLOT = sys.getsizeof([None]) - _DIFF_LIST_HEADER
_DIFF_PAIR_BYTES = sys.getsizeof((None, None))
_DIFF_RANGE_BYTES = sys.getsizeof(range(0))


def _diff_list_bytes(count):
    return _DIFF_LIST_HEADER + (3 * count + 8) * _DIFF_LIST_SLOT


def _diff_array_bytes(count):
    # array.frombytes can reserve spare elements in addition to its payload.
    return _DIFF_ARRAY_HEADER + (count + count // 8 + 8) * _DIFF_ITEM_BYTES


def _diff_hunk_bytes(edits, index_bytes):
    # At most one hunk per edit, two lists and one pair per hunk, and
    # `edits` integer indexes across all the deleted/inserted lists.
    return (_diff_list_bytes(edits) + 2 * _diff_list_bytes(0)
            + edits * (_DIFF_PAIR_BYTES + 2 * _diff_list_bytes(0))
            + edits * (3 * _DIFF_LIST_SLOT + index_bytes))


DIFF_BUDGET_EXCEEDED = 'configuration diff exceeds its memory budget; output withheld'


class DiffLimitExceeded(ValueError):
    """The line diff would exceed its fixed edit or work bound or the memory budget; nothing was cached."""

    def __init__(self, message=DIFF_LIMIT_EXCEEDED):
        super().__init__(message)


# FortiOS full profile (verification): the number of a credential marker is its order in the snapshot, not
# configuration; the comparison key leaves it out.
_CREDENTIAL_NUMBER = re.compile(rb'<REDACTED:credential#[1-9][0-9]*>')
_CREDENTIAL_KEY = b'<REDACTED:credential>'


def _line_ids(content, ids, lines, charged, originals=None):
    """The lines of ``content`` as small integers; equal lines share one id (and one stored bytes object).

    With ``originals`` (a dict, FortiOS full profile) a line is identified with its credential marker numbers
    left out, and the real line of every such position of ``content`` is kept in ``originals`` for the output.
    """
    sequence = array('i')
    for line in content.lines():
        key = line
        if originals is not None and b'<REDACTED:credential#' in line:
            key = _CREDENTIAL_NUMBER.sub(_CREDENTIAL_KEY, line)
            if key != line:
                originals[len(sequence)] = line
                charged[0] += sys.getsizeof(line) + _LINE_ENTRY_BYTES
        identity = ids.get(key)
        if identity is None:
            identity = ids[key] = len(lines)
            lines.append(key)
            charged[0] += sys.getsizeof(key) + _LINE_ENTRY_BYTES
        sequence.append(identity)
        if len(sequence) % _BUDGET_EVERY == 0:
            _budget(charged[0] + sys.getsizeof(sequence))   # the allocated size, growth headroom included
    charged[0] += sys.getsizeof(sequence)
    _budget(charged[0])
    return sequence


def _edit_script(a, b, charged, head=0, tail=0):
    """Hunks [(deleted a indexes, inserted b indexes),...] of a shortest edit script from a to b, in order.

    Only a[head:len(a) - tail] and b[head:len(b) - tail] are compared, through offsets (no copies of the line
    tables, verification); the returned indexes are relative to ``head``.  The edit bound is checked first on
    every path, including a pure insertion or deletion (one side empty after the common head and tail).

    Greedy forward pass of Myers' O((N+M)D) algorithm.  After step d the furthest-reaching x of every
    diagonal k = -d, -d+2,..., d is kept (d + 1 values), so the trace of D steps holds (D+1)(D+2)/2 values;
    the backtrack takes, as the forward pass did, the diagonal k+1 (an insertion) when k == -d or when
    v[k-1] < v[k+1], otherwise k-1 (a deletion).  Equal lines are never listed.
    """
    n, m = len(a) - head - tail, len(b) - head - tail
    if n < 0 or m < 0:
        raise ValueError('invalid line diff range')
    if abs(n - m) > LINE_DIFF_MAX_EDITS:
        raise DiffLimitExceeded()   # at least |n - m| lines are added or removed
    if not n or not m:
        retained = _diff_list_bytes(1) + _DIFF_PAIR_BYTES + 2 * _DIFF_RANGE_BYTES if n or m else _diff_list_bytes(0)
        _budget(charged[0] + retained)
        charged[0] += retained
        return [(range(n), range(m))] if n or m else []
    limit = min(n + m, LINE_DIFF_MAX_EDITS)
    offset = limit + 1
    v_count = 2 * limit + 3
    v_bytes = _diff_array_bytes(v_count)
    _budget(charged[0] + v_bytes + _DIFF_BYTES_HEADER + _DIFF_ITEM_BYTES * v_count + _diff_list_bytes(0))
    v = array('i', bytes(_DIFF_ITEM_BYTES * v_count))
    trace = []
    trace_bytes = 0
    work = 0
    found = None
    for d in range(limit + 1):
        row_bytes = _diff_array_bytes(d + 1)
        # Check before allocating either the temporary bytes or the next row.
        _budget(charged[0] + v_bytes + trace_bytes + row_bytes + _diff_list_bytes(d + 1)
                + _DIFF_BYTES_HEADER + _DIFF_ITEM_BYTES * (d + 1))
        row = array('i', bytes(_DIFF_ITEM_BYTES * (d + 1)))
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
    retained = _diff_hunk_bytes(found, index_bytes)
    moves_bytes = _diff_list_bytes(2 * found) + found * (_DIFF_PAIR_BYTES + index_bytes)
    # Reserve both reconstruction phases before creating moves.  This is
    # conservative: hunks are built after releasing the trace, while moves live
    # through both phases.  The final row/previous aliases are covered as well.
    _budget(charged[0] + v_bytes + trace_bytes + _diff_list_bytes(found + 1) + moves_bytes + retained)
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


def _line_diff(left, right, out, changed, normalize_credentials=False):
    """Write the removed ('-') and added ('+') lines of right against left, in order, after the diff header.

    ``normalize_credentials`` (FortiOS full profile): lines are compared with their credential marker numbers
    left out; the written lines are the real lines of the side they come from.
    """
    ids, lines, charged = {}, [], [0]
    left_originals = right_originals = None
    if normalize_credentials:
        left_originals, right_originals = {}, {}
    a = _line_ids(left, ids, lines, charged, left_originals)
    b = _line_ids(right, ids, lines, charged, right_originals)
    ids = None
    n, m = len(a), len(b)
    head = 0
    while head < n and head < m and a[head] == b[head]:
        head += 1
    tail = 0
    while tail < n - head and tail < m - head and a[n - 1 - tail] == b[m - 1 - tail]:
        tail += 1
    hunks = _edit_script(a, b, charged, head, tail)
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
                    _budget(charged[0] + out.memory_bytes + changed.memory_bytes)
    _budget(charged[0] + out.memory_bytes + changed.memory_bytes)


# Comparability of two snapshots of the same scope (verification).  For the EXOS/IOS family the capture
# metadata also carries content summaries (unverified_count, credential_redactions, unsupported_format_count,
# unverified_fields, unverified_truncated, configuration_complete and the visibility_limitations they imply),
# which change with every added or removed hidden line; only the identity keys below take part, so such a
# change is a diff (a redacted marker line), not a false config_snapshot_incomparable.  Section, firmware,
# redaction profile (name and rule hash) and include_defaults still have to match. FortiADC also compares
# account visibility. FortiOS compares the whole metadata except that a full-profile pair ignores
# credential_redactions, which changes with every added or removed secret line (verification).
# The stored metadata itself is unchanged and is still
# returned per capture in base_capture/other_capture.
_IDENTITY_METADATA = frozenset(('config_scope', 'identity_scope_verified'))
_IDENTITY_METADATA_PLATFORMS = frozenset(('extreme_exos', 'cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos',
                                          'juniper_junos', 'juniper_junos_els'))
_FORTINET_FULL_CONTENT_METADATA = frozenset(('credential_redactions',))
_FORTIADC_NON_ACCOUNT_LIMITATIONS = frozenset(('requested-section-only', 'schema-fields-unverified',
                                             'formats-not-verified'))


def _comparable_identity(snapshot, platform):
    metadata = snapshot.metadata
    if platform == 'fortiadc' or platform in _IDENTITY_METADATA_PLATFORMS:
        metadata = tuple((key, value) for key, value in metadata if key in _IDENTITY_METADATA)
    elif platform == 'fortios' and snapshot.profile != PROFILE:
        metadata = tuple((key, value) for key, value in metadata if key not in _FORTINET_FULL_CONTENT_METADATA)
    identity = snapshot.section, snapshot.firmware, snapshot.profile, snapshot.include_defaults, metadata
    if platform == 'fortiadc':
        limitations = dict(snapshot.metadata).get('visibility_limitations', ())
        visibility = tuple(sorted(set(limitations) - _FORTIADC_NON_ACCOUNT_LIMITATIONS))
        return (*identity, visibility)
    if platform in ('arista_eos', 'cisco_nxos', 'cisco_ios', 'cisco_xe'):
        normalized_comparison = 'comparison_view' in dict(snapshot.metadata)
        return (*identity, normalized_comparison)
    return identity


@contextmanager
def comparison_view(view):
    """Within the block, comparisons diff ``view(platform, identity, snapshot)`` (the strict views) instead of the
    stored texts; such a diff compares no hidden records (no changed records, no record order) and is not cached."""
    token = _COMPARISON_VIEW.set(view)
    try:
        yield
    finally:
        _COMPARISON_VIEW.reset(token)


def compare(auth, base, other, *, platform='fortios', with_metadata=False, admit=None, disk_only=False):
    approved = None
    if base == 'baseline':
        base, approved = load_baseline(auth, other, platform=platform)
    if not all(isinstance(i, str) and re.fullmatch('cfg_[0-9a-f]{32}', i) for i in (base, other)):
        raise ValueError('configuration snapshot not found or expired')
    with _LOCK:
        _prune()
        left = _comparison_snapshot(auth, base, platform, disk_only=disk_only)
        staged = left.memory_bytes if left is not None and left.historical and (disk_only or base not in _SNAPSHOTS) else 0
        right = _comparison_snapshot(auth, other, platform, staged=staged, disk_only=disk_only)
        pair = (left, right)
        if any(s is None for s in pair):
            raise ValueError('configuration snapshot not found or expired')
        if any(s.scope != scope(auth, platform) for s in pair):
            raise ValueError('configuration snapshot scope mismatch')
        if right.historical and (disk_only or other not in _SNAPSHOTS):
            staged += right.memory_bytes
    mark = _HISTORY_STAGED_BYTES.set(staged)
    try:
        return _compare_pair(auth, base, other, pair, platform, approved, with_metadata, admit)
    finally:
        _HISTORY_STAGED_BYTES.reset(mark)


def _compare_pair(auth, base, other, pair, platform, approved, with_metadata, admit):
    left, right = pair
    if left.redaction_version != right.redaction_version:
        # A record of another redaction version would show every newly returned line as a change.
        raise RedactionVersionChanged()
    if any('section_matches' in dict(snapshot.metadata) for snapshot in pair):
        raise ValueError(INCOMPARABLE)
    if admit is not None:
        # Apply the same session redaction guard as config_read to each snapshot.
        # it runs before the diff cache, so a cached diff never bypasses it.
        for snapshot in pair:
            admit(snapshot)
    left_identity = _comparable_identity(left, platform)
    right_identity = _comparable_identity(right, platform)
    if left_identity != right_identity:
        if platform == 'fortiadc' and left_identity[-1] != right_identity[-1]:
            raise ValueError(FORTIADC_VISIBILITY_MISMATCH)
        raise ValueError(INCOMPARABLE)
    metadata = {}
    if with_metadata and left.profile != PROFILE:
        metadata = {name: {
            'capture_complete': True, 'section': snapshot.section,
            'firmware': dict(zip(('model', 'version', 'build'), snapshot.firmware)),
            'redaction_profile': snapshot.profile, 'redaction_version': snapshot.redaction_version,
            'include_defaults': snapshot.include_defaults, **snapshot_metadata(snapshot),
        } for name, snapshot in (('base_capture', left), ('other_capture', right))}
    if with_metadata:
        # Both records have this version (checked above); config_diff and config_drift name it.
        metadata['redaction_version'] = left.redaction_version
    view = _COMPARISON_VIEW.get()
    # A comparison of views compares only what the views show: the hidden records stay out of it.
    compare_hidden = approved is None and not (left.historical or right.historical) and view is None
    cached = compare_hidden
    if cached and (base,other) in _DIFFS:
        value = _DIFFS[base,other]
        return (*value, metadata) if with_metadata else value
    if approved is not None:
        metadata.update(baseline_snapshot=base, baseline_approved_at=approved)
    if not compare_hidden:
        metadata['hidden_lines_compared'] = False
    changed = ChangedRecords()
    left_hidden = left.hidden if compare_hidden else HiddenRecords()
    right_hidden = right.hidden if compare_hidden else HiddenRecords()
    for key, value in left_hidden.records():
        if right_hidden.get(key) != value:
            changed.add(key)
    for key, value in right_hidden.records():
        if left_hidden.get(key) is None:
            changed.add(key)
    left_text, right_text = ((left.text, right.text) if view is None else
                             (view(platform, base, left), view(platform, other, right)))
    out = ContentBuilder(512*1024*1024, serialized_markers=left.profile == PROFILE)
    equal = left_text == right_text
    order_changed = left_hidden.order.digest() != right_hidden.order.digest()
    if not equal and platform in LINE_DIFF_PLATFORMS:
        try:
            _line_diff(left_text, right_text, out, changed,
                       normalize_credentials=platform in ('fortios', 'fortiadc') and left.profile != PROFILE)
        except ConfigurationBudgetError:
            # The line tables, trace or output of the new diff path exceed the memory budget (verification):
            # the same controlled refusal code as the edit bound, not an internal error.
            out.close()
            raise DiffLimitExceeded(DIFF_BUDGET_EXCEEDED) from None
        except BaseException:
            out.close()
            raise
    elif not equal:
        wrote = False
        for before,after in zip_longest(left_text.lines(), right_text.lines()):
            if before == after:
                continue
            if not wrote:
                out.add(b'--- base\n+++ other\n')
                wrote = True
            if before is not None:
                out.add(b'-'+before)
            if after is not None:
                out.add(b'+'+after)
            _budget(out.memory_bytes + changed.memory_bytes)
    elif order_changed:
        out.add('record order changed\n')
    value = (response_content(out.finish(), auth.secrets, profile=left.profile), changed,
             equal and not len(changed) and not order_changed)
    _budget(value[0].memory_bytes + changed.memory_bytes)
    with _LOCK:
        if cached:
            _DIFFS[base,other] = value
    return (*value, metadata) if with_metadata else value

def page_arguments(offset, limit):
    if type(offset) is not int or not 0 <= offset <= 1073741824 or type(limit) is not int or not 1 <= limit <= 48000:
        raise ValueError('invalid configuration page')
    return offset, limit

def _capture_metadata(metadata):
    if metadata is None:
        return ()
    allowed = {'config_scope', 'configuration_complete', 'identity_scope_verified', 'visibility_limitations',
               'credential_redactions', 'unverified_count', 'unsupported_format_count', 'unverified_fields',
               'unverified_truncated', 'comparison_view', 'section_matches'}
    limitations = frozenset(('system', 'networking', 'load-balance', 'log', 'link-load-balance',
                             'global-load-balance', 'security', 'share-resource', 'user',
                             'access-profile-unverified', 'vdom-unverified', 'vdom-override-unverified', 'vdom-coverage-not-verified',
                             'account-rights-not-verified', 'requested-section-only', 'schema-fields-unverified', 'formats-not-verified'))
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


def snapshot_metadata(snapshot):
    return {key: list(value) if type(value) is tuple else value for key, value in snapshot.metadata}


def _scoped_snapshot(auth, identity, section, platform):
    if not isinstance(identity, str) or not re.fullmatch('cfg_[0-9a-f]{32}', identity):
        raise ValueError('configuration snapshot not found or expired')
    with _LOCK:
        value = _comparison_snapshot(auth, identity, platform)
        if value is None:
            raise ValueError('configuration snapshot not found or expired')
        if value.scope != scope(auth, platform) or value.section != section:
            raise ValueError('configuration snapshot scope mismatch')
        return value


def get_snapshot(auth, identity, section, *, platform='fortios', profile=PROFILE):
    _snapshot_profile(profile, platform)
    value = _scoped_snapshot(auth, identity, section, platform)
    if value.profile != profile:
        raise ValueError('configuration snapshot scope mismatch')
    return value


def get_minimal_record(auth, identity, section, *, include_defaults):
    """A retained FortiOS record of the 1.0.17 minimal profile (``PROFILE``, redaction version 1), or None when the
    snapshot has another profile.  Such a record is paged as stored under its own profile and version
    (docs/security/redaction-versions.md, rules 1 and 3) and compared only with records of its version."""
    value = _scoped_snapshot(auth, identity, section, 'fortios')
    if value.profile != PROFILE:
        return None
    if (not value.historical or value.redaction_version != 1 or type(include_defaults) is not bool or
            value.include_defaults != include_defaults):
        raise ValueError('configuration snapshot capture options mismatch')
    return value


def get_full_snapshot(auth, identity, section, *, platform, include_defaults):
    value = _scoped_snapshot(auth, identity, section, platform)
    _snapshot_profile(value.profile, platform)
    if (value.profile == PROFILE or not value.metadata or
            type(include_defaults) is not bool or value.include_defaults != include_defaults):
        raise ValueError('configuration snapshot capture options mismatch')
    return value

def payload(text, offset=0, limit=48000):
    """One page; a page that is not the last ends after its last line feed, if it has one.

    Response redaction judges whole lines, so a page cut inside a line could be rewritten after its
    hash was computed; whole-line pages keep content_sha256 and the sizes true for the joined pages.
    """
    page_arguments(offset, limit)
    if isinstance(text, Content):
        page, end = text.page(offset, limit)
        total, sha = text.total, text.sha256
        cut = page.rfind('\n') if end < total else -1
        if cut >= 0:
            page, end = page[:cut + 1], offset + cut + 1
    else:
        data = text.encode()
        if offset > len(data):
            raise ValueError('configuration page offset is beyond completed content')
        end = min(len(data), offset + limit)
        cut = data.rfind(b'\n', offset, end) if end < len(data) else -1
        if cut >= 0:
            end = cut + 1
        page = data[offset:end].decode('utf-8')
        total, sha = len(data), hashlib.sha256(data).hexdigest()
    return {'untrusted_device_output': page, 'content_sha256': sha,
            'total_bytes': total, 'returned_bytes': end-offset,
            'offset': offset, 'next_offset': end if end < total else None}


def filter_arguments(contains=None, context=0, content_sha256=None, filter_sha256=None):
    if contains is not None and (not isinstance(contains, str) or not 1 <= len(contains) <= 64 or
            any(not 32 <= ord(char) <= 126 for char in contains)):
        raise ValueError('invalid configuration filter')
    if type(context) is not int or not 0 <= context <= 10 or (contains is None and context):
        raise ValueError('invalid configuration filter context')
    for value in (content_sha256, filter_sha256):
        if value is not None and (not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value)):
            raise ValueError('invalid configuration filter fingerprint')


def filter_digest(snapshot_id, contains, context, view=None):
    """The filter fingerprint; a filter of the strict view (``view`` ``strict``) has its own."""
    value = json.dumps([snapshot_id, contains, context] + ([view] if view is not None else []),
                       separators=(',', ':')).encode()
    return hmac.digest(_KEY, value, 'sha256').hex()


def filtered_content(text, contains, context, serialized_markers=True, secrets=(), *, profile=None):
    filter_arguments(contains, context)
    if contains is None:
        return text, 0, None
    needle = contains.encode('ascii')
    before = deque(maxlen=context)
    out = ContentBuilder(_BYTE_BUDGET, serialized_markers=serialized_markers)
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
                _budget(out.memory_bytes + len(line) * (context + 1))
                checked = out.memory_bytes
        _budget(out.memory_bytes)
        return response_content(out.finish(), secrets, profile=profile), total, matched
    finally:
        out.close()


def filtered_snapshot(lookup, identity, contains, context, offset, secrets=()):
    with _LOCK:
        snapshot = lookup()
        if contains is None:
            return snapshot.text, 0, None
        fingerprint = filter_digest(identity, contains, context)
        if snapshot.filtered is not None and snapshot.filtered[0] == fingerprint:
            return snapshot.filtered[1:]
        if offset:
            raise ValueError('configuration filtered view expired; restart at offset 0')
        baseline = replace(snapshot, filtered=None)
        _SNAPSHOTS[identity] = baseline
    snapshot = None
    text, total, matched = filtered_content(baseline.text, contains, context, baseline.profile == PROFILE, secrets,
                                           profile=baseline.profile)
    with _LOCK:
        if _SNAPSHOTS.get(identity) is not baseline or time.monotonic() - baseline.created > _TTL:
            raise ValueError('configuration snapshot not found or expired')
        _budget(text.memory_bytes)
        _SNAPSHOTS[identity] = replace(baseline, filtered=(fingerprint, text, total, matched))
    return text, total, matched


def discard_snapshot(identity):
    with _LOCK:
        _SNAPSHOTS.pop(identity, None)
        _STRICT_VIEWS.pop(identity, None)
        _prune()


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


def get_strict_view(auth, identity, platform, source_sha256, layer):
    """The stored strict view of a snapshot of this target, while it is the view of that standard text."""
    with _LOCK:
        _prune()
        view = _STRICT_VIEWS.get(identity)
        if (view is None or view.scope != scope(auth, platform) or view.layer != layer or
                not hmac.compare_digest(view.source_sha256, source_sha256)):
            return None
        _STRICT_VIEWS.move_to_end(identity)
        return view


def put_strict_view(auth, identity, platform, source_sha256, layer, projected_text: str, fields):
    """Redact and store the projected text in the snapshot budget and return its strict view."""
    _budget(8 * len(projected_text))
    text = response_content(strict_content(projected_text), auth.redaction_secrets)
    view = StrictView(scope(auth, platform), time.monotonic(), source_sha256, layer, text,
                      tuple(sorted(fields.items())))
    with _LOCK:
        _STRICT_VIEWS.pop(identity, None)
        _prune()
        while len(_STRICT_VIEWS) >= _STRICT_VIEW_ENTRIES:
            _STRICT_VIEWS.popitem(last=False)
        _budget(view.memory_bytes)
        _STRICT_VIEWS[identity] = view
    return view


def filtered_strict_view(identity, view, contains, context, offset, secrets=()):
    """(text, total lines, matched lines) of the strict view filtered like ``filtered_snapshot``."""
    if contains is None:
        return view.text, 0, None
    fingerprint = filter_digest(identity, contains, context, 'strict')
    if view.filtered is not None and view.filtered[0] == fingerprint:
        return view.filtered[1:]
    if offset:
        raise ValueError('configuration filtered view expired; restart at offset 0')
    text, total, matched = filtered_content(view.text, contains, context, False, secrets)
    with _LOCK:
        if _STRICT_VIEWS.get(identity) is view:
            _budget(text.memory_bytes)
            if _STRICT_VIEWS.get(identity) is view:
                _STRICT_VIEWS[identity] = replace(view, filtered=(fingerprint, text, total, matched))
    return text, total, matched


class ConfigurationBaselineError(ValueError):
    """Fixed safe refusal of durable baseline storage or approval."""


class _RetentionBlocked(ConfigurationBaselineError):
    """The configuration archive is full of captures that retention must keep or cannot read."""

    def __init__(self, unavailable_count):
        super().__init__('archive capacity is occupied by protected or unreadable captures')
        self.unavailable_count = unavailable_count


def _baseline_directory():
    # The bootstrap sets the audit path inside the persistent, private Helper state volume.
    directory = Path(os.environ.get('NETOPS_CONFIG_BASELINE_DIR',
        str(Path(os.environ.get('NETOPS_HELPER_AUDIT_PATH', '/var/lib/netops-helper/audit.jsonl')).parent /
            'config-baselines')))
    return _private_directory(directory)


def _private_directory(directory, *, create=True):
    if create:
        directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ConfigurationBaselineError('configuration storage is not private')
    return directory


def _baseline_target(auth, platform, *capture_options):
    # Public identity only: password rotations retain the same approved baseline. Never persist credentials,
    # session keys, hidden-line HMACs or the process-local snapshot scope.
    material = (auth.alias, auth.host, auth.port, auth.login, auth.host_key_fingerprint,
                auth.credential_kind, platform, *capture_options)
    return hashlib.sha256(json.dumps(material, separators=(',', ':')).encode()).hexdigest()


class HistoryRedactionChanged(ConfigurationBaselineError):
    pass


# A Cisco/Arista record of redaction version 1 (_snapshot_profile). Its own name: REDACTION_VERSION_CHANGED is the
# text of RedactionVersionChanged (merge sanit-r3 + W6 defined both under one name, the later one won).
EARLIER_REDACTION_VERSION = ('configuration snapshot of an earlier redaction version '
                             '(config_snapshot_redaction_changed); take a fresh capture or backup')


def _baseline_safe(snapshot, auth):
    if response_content(snapshot.text, auth.redaction_secrets, profile=snapshot.profile) is not snapshot.text:
        raise HistoryRedactionChanged('configuration baseline redaction changed; fresh capture required')


_UTC_FORMAT = '%Y-%m-%dT%H:%M:%SZ'
_UTC_PATTERN = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
# Set by config_backup before the first device contact; retained with the backup record.
_BACKUP_STARTED = ContextVar('netops_backup_started_at', default=None)
_DISCLOSURE_MODES = ('strict', 'standard')
_STRICT_LAYER = re.compile(r'strict-allowlist-1:[0-9a-f]{12}')
# Disclosure files hold metadata outside the records, which keep the 1.0.19 format. A record without one uses standard.
_DISCLOSURE_SUFFIX = '.disclosure'
_DISCLOSURE_NAME = re.compile(r'(cfg_[0-9a-f]{32})' + re.escape(_DISCLOSURE_SUFFIX))
_DISCLOSURE_KEYS = frozenset(('disclosure_at_capture', 'strict_layer_at_capture'))
_BASELINE_APPROVAL_KEYS = frozenset(('approved_view', 'baseline_sha256'))
_DISCLOSURE_BYTES = 4096


def utc_now():
    return time.strftime(_UTC_FORMAT, time.gmtime())


@contextmanager
def backup_started():
    """Record when a backup capture starts, before the adapter opens a device session."""
    token = _BACKUP_STARTED.set(utc_now())
    try:
        yield
    finally:
        _BACKUP_STARTED.reset(token)


def _encode_saved_snapshot(snapshot, target, identity, approved, *, origin=None, started=None):
    # JSON encoding is bounded before constructing the serialized copy.
    _budget(8 * snapshot.text.total + 65536)
    record = dict(version=1, target=target, snapshot_id=identity, approved_at=approved,
                  section=snapshot.section, firmware=list(snapshot.firmware), profile=snapshot.profile,
                  include_defaults=snapshot.include_defaults, metadata=snapshot_metadata(snapshot),
                  redacted_count=snapshot.redacted_count, content_sha256=snapshot.text.sha256,
                  text=snapshot.text.page(0, snapshot.text.total)[0], redaction_version=snapshot.redaction_version)
    if origin is not None:
        record.update(version=2, origin=origin)
    if started is not None:
        # Only backups carry the start of the device read; it bounds the Admin correlation window.
        if origin != 'backup' or _UTC_PATTERN.fullmatch(started) is None or started > approved:
            raise ValueError('invalid capture start time')
        record['started_at'] = started
    data = json.dumps(record, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    if len(data) > BASELINE_FILE_BYTES:
        raise ConfigurationBaselineError('configuration baseline exceeds storage limit')
    return data


def _saved_snapshot_limit(auth):
    return min(BASELINE_FILE_BYTES, 2 * auth.configuration_limits.all_bytes + 65536)


@contextmanager
def _locked_baseline_directory(*, shared=False):
    directory = _baseline_directory()
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def _baseline_disclosure_stem(target, raw):
    return f'{target}-{hashlib.sha256(raw).hexdigest()}'


def _legacy_fortios_baseline_profile(profile, firmware, *, backup):
    from . import config_fortios

    # Redaction version 1 used separate profiles. The 1.0.19 baseline reader accepts the read profile.
    for identify in (config_fortios.legacy_identifier, config_fortios.predecessor_identifier):
        if profile == identify(firmware, backup=not backup):
            return identify(firmware, backup=backup)
    raise ValueError()


def _publish_baseline(target, data, approval):
    from netops.files import read_private, write_private

    stem = _baseline_disclosure_stem(target, data)
    disclosure_name = stem + _DISCLOSURE_SUFFIX
    name = target + '.json'
    with _locked_baseline_directory() as fd:
        names = os.listdir(fd)
        unchanged = False
        if disclosure_name in names:
            # A second approval in the same second can have the same record bytes. In that case the
            # disclosure file itself is the publication point.
            try:
                unchanged = read_private(name, BASELINE_FILE_BYTES, owner=os.getuid(), dir_fd=fd) == data
            except FileNotFoundError:
                pass
        _write_disclosure(stem, approval, fd, replace=True)
        if not unchanged:
            write_private(name, data, owner=os.getuid(), replace=True, dir_fd=fd)
        # A previous approval remains intact until its replacement has been published.
        for old in names:
            if old != disclosure_name and old.startswith(target + '-') and old.endswith(_DISCLOSURE_SUFFIX):
                try:
                    os.unlink(old, dir_fd=fd)
                except OSError:
                    pass


def approve_baseline(auth, identity, section, expected_sha256, *, platform='fortios', strict_view=None):
    """Explicit approval of an existing completed, unfiltered capture; no device writes.

    Latest approval replaces only this target/section/defaults baseline. The redacted text survives
    cache eviction, TTL and process restart. Hidden records deliberately never go to disk.
    """
    require(auth, platform, 'read')
    require(auth, platform, 'compare')
    with _LOCK:
        snapshot = _scoped_snapshot(auth, identity, section, platform)
        if 'section_matches' in dict(snapshot.metadata):
            raise ConfigurationBaselineError('configuration projections cannot be approved as baselines')
        if strict_view is None:
            approved_view = dict(disclosure='standard', strict_layer=None)
            digest = snapshot.text.sha256
        else:
            if strict_view.scope != snapshot.scope or strict_view.source_sha256 != snapshot.text.sha256:
                raise ConfigurationBaselineError('configuration content changed; restart at offset 0')
            approved_view = dict(disclosure='strict', strict_layer=strict_view.layer)
            digest = strict_view.text.sha256
        if type(expected_sha256) is not str or not hmac.compare_digest(digest, expected_sha256):
            raise ConfigurationBaselineError('configuration baseline content fingerprint mismatch')
        _baseline_safe(snapshot, auth)
        target = _baseline_target(auth, platform, section, snapshot.include_defaults)
        approved = utc_now()
        approval = dict(approved_view=approved_view, baseline_sha256=digest)
        saved = snapshot
        if platform == 'fortios' and snapshot.origin == 'backup' and snapshot.redaction_version == 1:
            profile = _legacy_fortios_baseline_profile(snapshot.profile, snapshot.firmware, backup=False)
            saved = replace(snapshot, profile=profile)
        data = _encode_saved_snapshot(saved, target, identity, approved)
        try:
            _publish_baseline(target, data, dict(origin=snapshot.origin, **approval))
        except (OSError, RuntimeError) as exc:
            raise ConfigurationBaselineError('configuration baseline could not be saved') from None
        return dict(baseline_approved=True, baseline_snapshot=identity, baseline_approved_at=approved,
                    hidden_lines_compared=False, **approval)


def _check_baseline_approval(approval, content_sha256):
    view = approval['approved_view']
    digest = approval['baseline_sha256']
    if (type(view) is not dict or set(view) != {'disclosure', 'strict_layer'} or
            type(digest) is not str or re.fullmatch('[0-9a-f]{64}', digest) is None):
        raise ValueError()
    mode, layer = view['disclosure'], view['strict_layer']
    if mode == 'standard' and layer is None and digest == content_sha256:
        return
    if mode == 'strict' and type(layer) is str and _STRICT_LAYER.fullmatch(layer) is not None:
        return
    raise ValueError()


def _read_saved_bytes(path, auth, staged, key, dir_fd):
    from netops.files import read_private

    # Bound allocation by this target's current limits, including JSON escaping.
    maximum = _saved_snapshot_limit(auth)
    maximum += _ADC_ARCHIVE_OVERHEAD if key is not None else 0
    name = path if dir_fd is None else path.name
    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    _budget(staged + 8 * min(info.st_size, maximum))
    return read_private(name, maximum, owner=os.getuid(), dir_fd=dir_fd)


def _decode_saved_snapshot(path, target, auth, platform, *, staged=0, key=None, dir_fd=None, history=False, raw=None):
    from .history.store import _strict_json

    if raw is None:
        raw = _read_saved_bytes(path, auth, staged, key, dir_fd)
    if key is not None:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        start = len(_ADC_ARCHIVE_MAGIC)
        if len(raw) < _ADC_ARCHIVE_OVERHEAD or not raw.startswith(_ADC_ARCHIVE_MAGIC):
            raise ValueError()
        try:
            raw = AESGCM(key).decrypt(raw[start:start + 12], raw[start + 12:], _ADC_ARCHIVE_MAGIC)
        except InvalidTag:
            raise ValueError() from None
    record = _strict_json(raw)
    version = record.get('version') if type(record) is dict else None
    origin = 'read'
    extra_keys = set()
    if type(version) is int and version == 2:
        extra_keys = {'origin'}
        if not history:
            # Older baseline writers included the approval in the record itself.
            extra_keys.update(_BASELINE_APPROVAL_KEYS)
        origin = record.get('origin')
        if origin not in ('read', 'backup'):
            raise ValueError()
        if 'started_at' in record:
            # Backups written before the start time was kept stay readable without it.
            started = record['started_at']
            if (not history or origin != 'backup' or type(started) is not str or _UTC_PATTERN.fullmatch(started) is None
                    or type(record.get('approved_at')) is not str or started > record['approved_at']):
                raise ValueError()
            time.strptime(started, _UTC_FORMAT)
            extra_keys.add('started_at')
    elif type(version) is not int or version != 1:
        raise ValueError()
    if type(record) is dict and 'redaction_version' in record:
        # docs/security/redaction-versions.md: records written from 1.0.18 on name their redaction version.
        extra_keys = extra_keys | {'redaction_version'}
        redaction_version = record['redaction_version']
        if type(redaction_version) is not int or redaction_version not in (1, SECRET_CLASS_REDACTION_VERSION):
            raise ValueError()
    else:
        redaction_version = 1
    if (type(record) is not dict or set(record) != {
            'version', 'target', 'snapshot_id', 'approved_at', 'section', 'firmware', 'profile',
            'include_defaults', 'metadata', 'redacted_count', 'content_sha256', 'text'} | extra_keys or
            record['target'] != target or type(record['section']) is not str or
            type(record['include_defaults']) is not bool or
            type(record['snapshot_id']) is not str or re.fullmatch('cfg_[0-9a-f]{32}', record['snapshot_id']) is None or
            type(record['approved_at']) is not str or
            re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', record['approved_at']) is None or
            type(record['firmware']) is not list or
            type(record['redacted_count']) is not int or record['redacted_count'] < 0 or
            type(record['text']) is not str):
        raise ValueError()
    if not history:
        if version == 2:
            _check_baseline_approval(record, record['content_sha256'])
        else:
            approval = _read_disclosure(path, _baseline_disclosure_stem(target, raw),
                                        _BASELINE_APPROVAL_KEYS | {'origin'}, dir_fd)
            if approval is None:
                record.update(approved_view=dict(disclosure='standard', strict_layer=None),
                              baseline_sha256=record['content_sha256'])
            else:
                origin = approval['origin']
                if origin not in ('read', 'backup'):
                    raise ValueError()
                _check_baseline_approval(approval, record['content_sha256'])
                record.update((field, approval[field]) for field in _BASELINE_APPROVAL_KEYS)
    _snapshot_profile(record['profile'], platform)
    if history:
        time.strptime(record['approved_at'], '%Y-%m-%dT%H:%M:%SZ')
    if platform == 'extreme_exos' and origin == 'backup':
        from . import config_exos_adapter

        if record['profile'] != config_exos_adapter.PROFILE or not config_exos_adapter.firmware_record(tuple(record['firmware'])):
            raise ValueError()
    if platform in ('cisco_ios', 'cisco_xe'):
        # startup stores image family (and XE train) in addition to the public firmware fields.
        # Validate with the same authority as cached config_read; optional fields may be None.
        from . import config_cisco_ios_adapter, config_cisco_xe_adapter
        adapter = config_cisco_ios_adapter if platform == 'cisco_ios' else config_cisco_xe_adapter
        if not adapter.firmware_record(tuple(record['firmware'])):
            raise ValueError()
    elif (not 2 <= len(record['firmware']) <= 3 or
          any(type(v) is not str or len(v) > 256 for v in record['firmware'])):
        raise ValueError()
    profile = record['profile']
    if (platform in ('fortios', 'fortiadc', 'ruckus_unleashed') and
            profile_redaction_version(platform, profile) != redaction_version):
        # The profile names the scheme that wrote the text; a record whose version field says otherwise is not read.
        raise ValueError()
    predecessor = released = False
    if platform == 'fortios' and record['profile'] != PROFILE:
        from . import config_fortios
        # An older full policy may have saved credentials in otherwise valid records. Only the current policy, the
        # 1.0.17 policy of the same firmware (version 1, config_fortios.legacy_identifier) and its listed
        # predecessor (config_fortios.predecessor_identifier, the LLDP TLV fields) are read.  A version 1 record is
        # paged as stored in standard mode and compared only with version 1 records.
        firmware, backup = tuple(record['firmware']), origin == 'backup'
        if redaction_version == SECRET_CLASS_REDACTION_VERSION:
            policy = config_fortios.policy_for(firmware, backup=backup)
            current = policy.identifier
            if record['profile'] != current:
                # A record of the 1.0.18 value rules is read through the projection of the current value rules
                # (project_released, below): the text the current policy gives for the same capture.
                if record['profile'] != config_fortios.released_identifier(firmware, backup=backup):
                    raise ValueError()
                profile, released = current, policy.empty_public_fields
        else:
            current = config_fortios.legacy_identifier(firmware, backup=backup)
            if not history and version == 1 and backup:
                profile = _legacy_fortios_baseline_profile(profile, firmware, backup=True)
            if profile != current:
                if profile != config_fortios.predecessor_identifier(firmware, backup=backup):
                    raise ValueError()
                predecessor = current
    if key is not None:
        from . import config_fortiadc

        if (record['section'] != 'all' or not record['include_defaults'] or
                len(record['firmware']) != 3):
            raise ValueError()
        if record['profile'] not in config_fortiadc.readable_identifiers(tuple(record['firmware'])):
            # A 1.0.18 archive is read through the projection of the current value rules (project_released).
            if record['profile'] != config_fortiadc.released_identifier(tuple(record['firmware'])):
                raise ValueError()
            policy = config_fortiadc.policy_for(tuple(record['firmware']))
            profile, released = policy.identifier, policy.empty_public_fields
    metadata = _capture_metadata(record['metadata'] if record['profile'] != PROFILE else None)
    if origin == 'backup' and (record['section'] != 'all' or record['profile'] == PROFILE or not metadata or
                               record['include_defaults'] != (platform == 'fortiadc') or
                               dict(metadata).get('comparison_view', 'running') != 'running'):
        raise ValueError()
    maximum = auth.configuration_limits.all_bytes if record['section'] == 'all' else auth.configuration_limits.section_bytes
    builder = ContentBuilder(maximum, serialized_markers=False)
    try:
        builder.add(record['text'])
        content = builder.finish()
    finally:
        builder.close()
    if content.sha256 != record['content_sha256']:
        raise ValueError()
    redacted_count = record['redacted_count']
    projection = None
    if released is not False:
        # docs/security/redaction-versions.md, rule 1: a record of 1.0.18 is read as the record the current value rules
        # give for the same capture; the file stays as stored. Its content hash, placeholder count and withheld lines
        # are those of the projected text. Nothing else derives from a hidden value: a full record keeps no digest of
        # one (store refuses hidden records for a full profile, _capture_metadata has a closed set of keys) and a
        # retained record is never compared by hidden records, also for an account with full visibility.
        projection = lambda text: project_released(text, platform, empty_public_fields=released)
    elif (platform in ('fortios', 'fortiadc') and redaction_version == SECRET_CLASS_REDACTION_VERSION and
          record['profile'] != PROFILE):
        # Read projection of class credential-attribute (1.0.19) for every record of redaction version 2: the same
        # identifier, the text the current capture gives (docs/security/redaction-versions.md).
        projection = lambda text: project_released(text, platform, released=False)
    elif platform in ('juniper_junos', 'juniper_junos_els'):
        from . import config_junos_adapter
        if record['profile'] == config_junos_adapter.PROFILE:
            projection = config_junos_adapter.project_credential_attributes
    if projection is not None:
        text, withheld, masks = projection(record['text'])
        if masks:
            builder = ContentBuilder(maximum, serialized_markers=False)
            try:
                builder.add(text)
                content = builder.finish()
            finally:
                builder.close()
            redacted_count += withheld
            counted = {key: list(value) if type(value) is tuple else value for key, value in metadata}
            if 'credential_redactions' in counted:
                counted['credential_redactions'] += masks
                metadata = _capture_metadata(counted)
    if predecessor and config_fortios.predecessor_equivalent(content.lines(), record['metadata']):
        # The stored text and metadata are what the current policy gives for the same capture: the record is
        # compared and paged as one of the current policy. Otherwise it keeps its own identifier: readable and
        # comparable with records of that identifier only.
        profile = predecessor
    loaded = Snapshot(scope(auth, platform), content, HiddenRecords(), time.monotonic(),
                      redacted_count, record['section'], tuple(record['firmware']),
                      profile, record['include_defaults'], metadata, historical=True,
                      origin=origin, captured_at=record['approved_at'], started_at=record.get('started_at'),
                      redaction_version=redaction_version,
                      disclosure_at_capture=_read_capture_disclosure(path, record['snapshot_id'], dir_fd)
                      if history and origin == 'backup' else 'standard' if history else None)
    _baseline_safe(loaded, auth)
    return record, loaded


def load_baseline(auth, other, *, platform='fortios'):
    """Load the latest approval into the bounded cache, bound to today's authenticated target.

    The original capture ID is returned; no cached diff can bypass a newly loaded approval.
    """
    require(auth, platform, 'read')
    require(auth, platform, 'compare')
    with _LOCK:
        if type(other) is not str or re.fullmatch('cfg_[0-9a-f]{32}', other) is None:
            raise ValueError('configuration snapshot not found or expired')
        current = _SNAPSHOTS.get(other)
        if current is None:
            raise ValueError('configuration snapshot not found or expired')
        current = _scoped_snapshot(auth, other, current.section, platform)
        target = _baseline_target(auth, platform, current.section, current.include_defaults)
        try:
            with _locked_baseline_directory(shared=True) as fd:
                path = Path(target + '.json')
                record, loaded = _decode_saved_snapshot(path, target, auth, platform, dir_fd=fd)
            if (loaded.section, loaded.include_defaults) != (current.section, current.include_defaults):
                raise ValueError()
        except FileNotFoundError:
            raise ConfigurationBaselineError('configuration baseline not found; approve a completed snapshot first') from None
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, UnicodeError):
            raise ConfigurationBaselineError('configuration baseline is invalid or unavailable; output withheld') from None
        identity = record['snapshot_id']
        existing = _SNAPSHOTS.get(identity)
        if existing is not None and (existing.scope != loaded.scope or existing.text != loaded.text):
            raise ConfigurationBaselineError('configuration baseline snapshot collision')
        if existing is None:
            _prune()
            while len(_SNAPSHOTS) >= 16:
                key = next(key for key in _SNAPSHOTS if key != other)
                del _SNAPSHOTS[key]
            _budget(loaded.memory_bytes)
            _SNAPSHOTS[identity] = loaded
        return identity, record['approved_at']


_HISTORY_STEM = r'(cfg_[0-9a-f]{32})-([0-9a-f]{64})'
_HISTORY_NAME = re.compile(_HISTORY_STEM + r'\.json')
_ADC_HISTORY_NAME = re.compile(_HISTORY_STEM + r'\.aesgcm')
_ADC_ARCHIVE_MAGIC = b'NETOPS-FORTIADC-HISTORY\x00\x01'
_ADC_ARCHIVE_OVERHEAD = len(_ADC_ARCHIVE_MAGIC) + 12 + 16
_ADC_KEY_FILE = 'NETOPS_FORTIADC_BACKUP_KEY_FILE'
_HISTORY_COUNT = 16
# Backups have their own record limit: one per UTC day for 30 days plus the latest three.
# Ordinary reads and unreadable archives keep _HISTORY_COUNT; bytes and the shared budget are common.
_BACKUP_DAYS = 30
_BACKUP_COUNT = _BACKUP_DAYS + 3
_HISTORY_BYTES = 128 * 1024 * 1024


def fortiadc_history_enabled(auth):
    rights = auth.read_inventory.get('config_access', ())
    return bool(os.environ.get(_ADC_KEY_FILE)) and 'read' in rights and 'compare' in rights


def _fortiadc_archive_key():
    from netops.files import read_private

    key = read_private(os.environ[_ADC_KEY_FILE], 32, owner=os.getuid())
    if len(key) != 32:
        raise ConfigurationBaselineError('invalid FortiADC archive key size')
    return key


def _history_directory(auth, platform):
    from .history import store

    directory = store.configuration_root()
    if directory is None:
        return None
    # A persisted capture follows the same configuration-limit scope as a cached capture.
    target = _baseline_target(auth, platform, auth.configuration_limits.identity())
    if platform == 'fortiadc':
        for path in (directory.absolute(), directory.resolve()):
            if any((parent / '.git').exists() for parent in (path, *path.parents)):
                raise ConfigurationBaselineError('FortiADC archive directory must be outside a Git worktree')
    return directory / target


def _history_shape(snapshot, *, legacy_fortiadc=False, profile=None):
    platform = snapshot.scope[1]
    identity = _comparable_identity(snapshot, platform)
    if profile is not None:
        identity = (*identity[:2], profile, *identity[3:])
    if platform == 'fortiadc':
        # Preserve existing filename hashes. Pair archives using their authenticated capture metadata.
        identity = identity[:-1]
    if legacy_fortiadc:
        # Authenticate filenames of existing FortiADC archives written before the identity fix.
        metadata = tuple((key, value) for key, value in snapshot.metadata
                         if key not in _FORTINET_FULL_CONTENT_METADATA)
        identity = (*identity[:-1], metadata)
    material = json.dumps(identity, separators=(',', ':'))
    return hashlib.sha256(material.encode()).hexdigest()


def retain_history(auth, identity, section, *, platform='fortios', origin='read'):
    """Retain completed redacted text and return IDs for comparisons of the same capture scope."""
    from .history import store

    failure = {'history_retained': False}
    if 'compare' not in auth.read_inventory.get('config_access', ()):
        return failure
    if platform == 'fortiadc' and not fortiadc_history_enabled(auth):
        return {**failure, 'error_code': 'fortiadc_backup_key_missing'} if origin == 'backup' else {}
    snapshot = _scoped_snapshot(auth, identity, section, platform)
    try:
        key = _fortiadc_archive_key() if platform == 'fortiadc' else None
    except (OSError, ValueError, RuntimeError, KeyError):
        return {**failure, 'error_code': 'fortiadc_backup_key_missing'} if origin == 'backup' else failure
    try:
        directory = _history_directory(auth, platform)
        if directory is None:
            return failure
        if key is not None:
            from .config_fortiadc import full_capture_complete

            if not full_capture_complete(snapshot.text):
                return {**failure, 'error_code': 'incomplete_output'} if origin == 'backup' else failure
        _baseline_safe(snapshot, auth)
        captured = utc_now()
        started = _BACKUP_STARTED.get() if origin == 'backup' else None
        if origin == 'backup' and started is None:
            raise ValueError('backup capture start time missing')
        if started is not None and started > captured:
            # A wall clock stepped back during the read: keep the backup, leave the window unbounded
            # so that the Admin correlation reports time_ambiguous instead of a narrowed window.
            started = None
        data = _encode_saved_snapshot(snapshot, directory.name, identity, captured, origin=origin, started=started)
        disclosure = _capture_disclosure(auth) if origin == 'backup' else None
        if len(data) > _saved_snapshot_limit(auth):
            raise store.StoreError('history_capacity', 'configuration history record limit exceeded')
        if key is not None:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            nonce = os.urandom(12)
            data = _ADC_ARCHIVE_MAGIC + nonce + AESGCM(key).encrypt(nonce, data, _ADC_ARCHIVE_MAGIC)
        if len(data) > _HISTORY_BYTES:
            raise store.StoreError('history_capacity', 'configuration history target limit exceeded')

        # Lock order: the shared budget lock, then the private target directory.
        with (_shared_capacity() as root,
              store.pin_root(directory.parent, create=True),
              store.open_directory(directory, root=directory.parent, create=True) as fd):
            fcntl.flock(fd, fcntl.LOCK_EX)
            return _publish_history(auth, platform, directory, fd, identity, snapshot, captured, data, key, root, origin,
                                    disclosure)
    except _RetentionBlocked as blocked:
        return {**failure, 'history_reason': 'history_retention_blocked',
                'history_unavailable_count': blocked.unavailable_count,
                **({'error_code': 'history_capacity'} if origin == 'backup' else {})}
    except HistoryRedactionChanged:
        return {**failure, 'error_code': 'redaction_changed'} if origin == 'backup' else failure
    except store.StoreError as exc:
        return {**failure, 'error_code' if origin == 'backup' else 'history_reason': exc.reason}
    except (OSError, ValueError, RuntimeError, KeyError):
        return failure


def _capture_disclosure(auth):
    """The metadata of a backup captured in strict mode; None in standard mode."""
    from netops_core import disclosure_strict
    from . import disclosure

    mode, layer = disclosure.mode(auth.alias), disclosure_strict.strict_layer()
    if mode == 'standard':
        return None
    if mode not in _DISCLOSURE_MODES or _STRICT_LAYER.fullmatch(layer) is None:
        raise ValueError('invalid capture disclosure')
    return {'disclosure_at_capture': mode, 'strict_layer_at_capture': layer}


def _disclosure_path(path, stem, dir_fd):
    name = stem + _DISCLOSURE_SUFFIX
    return name if dir_fd is not None else Path(path).parent / name


def _write_disclosure(stem, record, dir_fd, *, replace=False):
    from netops.files import write_private

    data = json.dumps(record, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    owner = os.getuid() if replace else None
    write_private(stem + _DISCLOSURE_SUFFIX, data, owner=owner, replace=replace, dir_fd=dir_fd)


def _read_disclosure(path, stem, keys, dir_fd):
    from netops.files import read_private
    from .history.store import _strict_json

    try:
        raw = read_private(_disclosure_path(path, stem, dir_fd), _DISCLOSURE_BYTES,
                           owner=os.getuid(), dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    record = _strict_json(raw)
    if type(record) is not dict or record.keys() != keys:
        raise ValueError()
    return record


def _read_capture_disclosure(path, identity, dir_fd):
    record = _read_disclosure(path, identity, _DISCLOSURE_KEYS, dir_fd)
    if record is None:
        return 'standard'
    if (record['disclosure_at_capture'] not in _DISCLOSURE_MODES or
            type(record['strict_layer_at_capture']) is not str or
            _STRICT_LAYER.fullmatch(record['strict_layer_at_capture']) is None):
        raise ValueError()
    return record['disclosure_at_capture']


def retain_backup(auth, identity, section, *, platform):
    try:
        return retain_history(auth, identity, section, platform=platform, origin='backup')
    finally:
        discard_snapshot(identity)


@contextmanager
def _shared_capacity():
    """Hold the budget lock while measuring, staging, and pruning either tree."""
    from .history import store

    if store.history_root() is None:
        yield None
        return
    with store.global_lock() as root:
        store._check_store(root, create=True)
        yield root


@dataclass(frozen=True)
class _RetentionInfo:
    captured: str
    origin: str
    comparison: bytes
    complete_content: tuple | None


# Only publication uses these summaries. Readers always authenticate and decode the archive.
# Keep neither the text nor credentials, and bound the cache across targets.
_RETENTION_INFO = OrderedDict()


def _retention_comparison(snapshot, platform):
    identity = (_comparable_identity(snapshot, platform), snapshot.redaction_version)
    return hashlib.sha256(json.dumps(identity, separators=(',', ':')).encode()).digest()


def _retention_info(auth, platform, directory, fd, path, match, key, context, *, data=None):
    if data is None:
        # Check private file permissions and the exact bytes even when timestamps are unchanged.
        data = _read_saved_bytes(path, auth, 0, key, fd)
    else:
        _budget(8 * len(data))
    cache_key = context, path.name, hashlib.sha256(data).digest()
    with _LOCK:
        info = _RETENTION_INFO.get(cache_key)
        if info is not None:
            _RETENTION_INFO.move_to_end(cache_key)
    if info is not None:
        # The disclosure record can change independently of the archive.
        if info.origin == 'backup':
            _read_capture_disclosure(path, match[1], fd)
        return info

    loaded = _verify_history_file(auth, platform, directory, path, match, key=key, dir_fd=fd, raw=data)
    complete = dict(loaded.metadata).get('configuration_complete') is True
    info = _RetentionInfo(loaded.captured_at, loaded.origin, _retention_comparison(loaded, platform),
                          (loaded.text.total, loaded.text.sha256) if complete else None)
    with _LOCK:
        _RETENTION_INFO[cache_key] = info
        if len(_RETENTION_INFO) > 256:
            _RETENTION_INFO.popitem(last=False)
    return info


def _publish_history(auth, platform, directory, fd, identity, snapshot, captured, data, key, root, origin,
                     disclosure=None):
    from netops.files import write_private
    from .history import store

    shape = _history_shape(snapshot)
    require(auth, platform, 'read')
    # A rotated archive key or a newly protected value requires fresh verification.
    context = (directory.name, scope(auth, platform),
               hmac.digest(_KEY, json.dumps(auth.redaction_secrets).encode(), 'sha256'),
               hmac.digest(_KEY, key, 'sha256') if key is not None else None)
    comparison = _retention_comparison(snapshot, platform)
    pattern, suffix = (_ADC_HISTORY_NAME, '.aesgcm') if key is not None else (_HISTORY_NAME, '.json')
    entries, unavailable_count, unavailable_bytes = [], 0, 0
    with os.scandir(fd) as files:
        for item in files:
            match = pattern.fullmatch(item.name)
            if match is None:
                if item.name.startswith('cfg_') and item.name.endswith(suffix):
                    unavailable_count += 1
                    unavailable_bytes += item.stat(follow_symlinks=False).st_size
                continue
            info = item.stat(follow_symlinks=False)
            previous = directory / item.name
            try:
                summary = _retention_info(auth, platform, directory, fd, previous, match, key, context)
            except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                unavailable_count += 1
                unavailable_bytes += info.st_size
                continue
            comparable = summary.comparison == comparison
            file = store._File(previous, info.st_size, info.st_blocks * 512, identity=store._identity(info))
            entries.append((summary.captured, info.st_mtime_ns, file, match[1], comparable, summary.origin,
                            comparable and summary.complete_content == (snapshot.text.total, snapshot.text.sha256)))
    entries.sort(key=lambda entry: (entry[0], entry[1], entry[3]), reverse=True)
    backups = [item for item in entries if item[5] == 'backup']
    reads = [item for item in entries if item[5] == 'read']
    protected = {item[2].path for item in backups[:3 - (origin == 'backup')]}
    if origin == 'backup' and reads:
        protected.add(reads[0][2].path)
    if not backups and origin == 'read':
        # Preserve the previous minimum for a target with only ordinary reads.
        protected.update(item[2].path for item in reads[:min(3, _HISTORY_COUNT) - 1])
    horizon = time.strftime('%Y-%m-%d', time.gmtime(time.time() - (_BACKUP_DAYS - 1) * 86400))
    days = {captured[:10]} if origin == 'backup' else set()
    expired = []
    for approved, _, file, _, _, _, _ in backups:
        day = approved[:10]
        if file.path not in protected and (day in days or day < horizon):
            expired.append(file)
        days.add(day)
    excluded = protected | {file.path for file in expired}
    candidates = [(item[5], item[2]) for item in (*reversed(reads), *reversed(backups)) if item[2].path not in excluded]
    retained_bytes = unavailable_bytes + len(data) + sum(entry[2].size for entry in entries)
    retained_bytes -= sum(file.size for file in expired)
    # Unreadable archives have no verified origin; they count with the ordinary reads.
    counts = {'read': len(reads) + unavailable_count + (origin == 'read'),
              'backup': len(backups) + (origin == 'backup') - len(expired)}
    limits = {'read': _HISTORY_COUNT, 'backup': _BACKUP_COUNT}

    def within(kind):
        return counts[kind] <= limits[kind]

    for kind, item in candidates:
        if retained_bytes <= _HISTORY_BYTES and within('read') and within('backup'):
            break
        if retained_bytes <= _HISTORY_BYTES and within(kind):
            continue
        expired.append(item)
        counts[kind] -= 1
        retained_bytes -= item.size
    if retained_bytes > _HISTORY_BYTES or not within('read') or not within('backup'):
        raise _RetentionBlocked(unavailable_count)
    if root is not None:
        plan = store.plan_write(root, len(data), None, config_expired=expired,
                                config_candidates=[file for _, file in candidates if file not in expired])
        pruned = (*plan.expired, *plan.pruned)
    else:
        pruned = expired

    record_name = f'{identity}-{shape}{suffix}'
    _retention_info(auth, platform, directory, fd, directory / record_name, pattern.fullmatch(record_name),
                    key, context, data=data)
    from .engine import _active_read_budget
    if (budget := _active_read_budget()) is not None:
        budget.remaining()
    if disclosure is not None:
        # Before the record: a published backup of the strict mode always names its mode.
        _write_disclosure(identity, disclosure, fd)
    write_private(record_name, data, dir_fd=fd)
    try:
        retention_ok = store._delete(pruned, directory.parent, root) == len(pruned)
    except OSError:
        retention_ok = False
    _remove_orphan_disclosures(fd, pattern)
    recent = [{'snapshot_id': identity, 'captured_at': captured}]
    removed = {file.path for file in pruned}
    recent.extend({'snapshot_id': previous, 'captured_at': approved}
                  for approved, _, file, previous, comparable, _, _ in entries
                  if comparable and file.path not in removed)
    result = {'history_retained': True, 'recent_snapshots': recent}
    if not retention_ok:
        result['history_retention_ok'] = False
    if unavailable_count:
        result['history_unavailable_count'] = unavailable_count
    if origin == 'backup':
        result.update(snapshot_id=identity, captured_at=captured, bytes=len(data),
                      retention={'daily_days': _BACKUP_DAYS, 'minimum_backups': 3, 'max_backups': _BACKUP_COUNT,
                                 'max_reads': _HISTORY_COUNT, 'max_bytes': _HISTORY_BYTES,
                                 'pruned': len(pruned), 'ok': retention_ok})
        result['configuration_complete'] = dict(snapshot.metadata).get('configuration_complete') is True
        if result['configuration_complete']:
            previous = next((entry[3] for entry in backups if entry[6] and entry[2].path not in removed), None)
            if previous is not None:
                result['identical_to'] = previous
    return result


def _remove_orphan_disclosures(fd, pattern):
    """Remove the disclosure files of records that are gone (pruned here, by the shared budget or by 1.0.19)."""
    # The backup is published already; a file left here is removed by the next backup of the target.
    try:
        names = os.listdir(fd)
        present = {match[1] for name in names if (match := pattern.fullmatch(name)) is not None}
        for name in names:
            match = _DISCLOSURE_NAME.fullmatch(name)
            if match is not None and match[1] not in present:
                os.unlink(name, dir_fd=fd)
    except OSError:
        pass


def _verify_history_file(auth, platform, directory, path, match, *, staged=0, key=None, dir_fd=None, raw=None):
    from . import config_fortiadc

    require(auth, platform, 'read')
    record, loaded = _decode_saved_snapshot(path, directory.name, auth, platform,
                                            staged=staged, key=key, dir_fd=dir_fd, history=True, raw=raw)
    if record['snapshot_id'] != match[1]:
        raise ValueError()
    # The file name carries the shape under the stored profile (a FortiOS predecessor record is loaded with the
    # current identifier when its text is the same under both policies).
    if (match[2] != _history_shape(loaded, profile=record['profile'])
            and (key is None or match[2] != _history_shape(loaded, legacy_fortiadc=True))):
        raise ValueError()
    if key is not None and not config_fortiadc.full_capture_complete(loaded.text):
        raise ValueError()
    return loaded


def _read_history_snapshot(auth, platform, directory, identity, *, staged=0, key=None):
    from .history import store

    pattern, suffix = (_ADC_HISTORY_NAME, '.aesgcm') if key is not None else (_HISTORY_NAME, '.json')
    try:
        with store.open_directory(directory, root=directory.parent) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH)
            names = [name for name in os.listdir(fd) if name.startswith(identity + '-') and name.endswith(suffix)]
            if not names:
                return None
            name, *duplicates = names
            if duplicates or not (match := pattern.fullmatch(name)):
                raise ValueError()
            loaded = _verify_history_file(auth, platform, directory, directory / name, match,
                                          staged=staged, key=key, dir_fd=fd)
    except FileNotFoundError:
        return None
    return loaded


def saved_snapshot_names(auth, platform):
    """The configuration history of the target from disk, newest file first: (target id, [(snapshot id, name)]).

    Only the directory is listed (no file is read, no device is contacted). Without config read access, a history
    location or a saved snapshot the list is empty; FortiADC archives are not listed.
    """
    from .history import store

    require(auth, platform, 'read')
    directory = _history_directory(auth, platform) if platform != 'fortiadc' else None
    if directory is None:
        return None, []
    entries = []
    try:
        with store.open_directory(directory, root=directory.parent) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH)
            for name in os.listdir(fd):
                match = _HISTORY_NAME.fullmatch(name)
                if match is not None:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    entries.append((info.st_mtime_ns, match[1], name))
    except FileNotFoundError:
        return directory.name, []
    entries.sort(reverse=True)
    return directory.name, [(identity, name) for _, identity, name in entries]


def saved_snapshot_text(auth, platform, name):
    """(section, text) of one verified saved configuration snapshot of the target (``saved_snapshot_names``)."""
    from .history import store

    match = _HISTORY_NAME.fullmatch(name)
    directory = _history_directory(auth, platform) if match is not None and platform != 'fortiadc' else None
    if directory is None:
        raise ValueError('configuration history is unavailable')
    with store.open_directory(directory, root=directory.parent) as fd:
        fcntl.flock(fd, fcntl.LOCK_SH)
        loaded = _verify_history_file(auth, platform, directory, directory / name, match, dir_fd=fd)
    return loaded.section, b''.join(loaded.text.chunks).decode('utf-8', 'replace')


@dataclass(frozen=True)
class BackupInfo:
    snapshot_id: str
    captured_at: str
    identity: tuple
    redaction_version: int = 1


def recent_backups(auth, platform):
    """Read and authorize backup headers without holding multiple snapshots in memory.

    A file that fails verification is never used. It is reported in the third value with the
    reason, so that one unreadable archive does not block drift over the remaining backups.
    """
    from .history import store

    require(auth, platform, 'read')
    directory = _history_directory(auth, platform)
    if directory is None:
        return [], 'history_unavailable', []
    key = _fortiadc_archive_key() if platform == 'fortiadc' else None
    pattern = _ADC_HISTORY_NAME if key is not None else _HISTORY_NAME
    suffix = '.aesgcm' if key is not None else '.json'
    entries, unreadable = [], []
    try:
        with store.open_directory(directory, root=directory.parent) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH)
            for name in os.listdir(fd):
                if not name.startswith('cfg_') or not name.endswith(suffix):
                    continue
                match = pattern.fullmatch(name)
                try:
                    if match is None:
                        raise ValueError()
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    loaded = _verify_history_file(auth, platform, directory, directory / name, match, key=key, dir_fd=fd)
                    if loaded.origin == 'backup':
                        item = BackupInfo(match[1], loaded.captured_at, _comparable_identity(loaded, platform),
                                          loaded.redaction_version)
                        entries.append((item.captured_at, info.st_mtime_ns, item.snapshot_id, item))
                    del loaded
                except HistoryRedactionChanged:
                    unreadable.append((match[1] if match else None, 'redaction_changed'))
                except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                    unreadable.append((match[1] if match else None, 'store_unreadable'))
    except FileNotFoundError:
        pass
    entries.sort(reverse=True)
    unreadable.sort(key=lambda item: (item[0] is None, item[0] or '', item[1]))
    return ([item for _, _, _, item in entries], None,
            [{'snapshot_id': identity, 'reason': reason} for identity, reason in unreadable])


def _comparison_snapshot(auth, identity, platform, *, staged=0, disk_only=False):
    current = None if disk_only else _SNAPSHOTS.get(identity)
    if current is not None and time.monotonic() - current.created <= _TTL:
        return current
    if 'read' not in auth.read_inventory.get('config_access', ()):
        return None
    if platform == 'fortiadc' and not os.environ.get(_ADC_KEY_FILE):
        return None
    try:
        directory = _history_directory(auth, platform)
        if directory is not None:
            key = _fortiadc_archive_key() if platform == 'fortiadc' else None
            return _read_history_snapshot(auth, platform, directory, identity, staged=staged, key=key)
    except HistoryRedactionChanged:
        raise
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise ValueError('configuration history is invalid or unavailable; output withheld') from None
