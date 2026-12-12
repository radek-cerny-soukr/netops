"""Secret redaction for MCP responses and persistent audit metadata."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Iterable
import bisect
from netops.redaction import (COMMON_CANDIDATE, COMMON_SECRET_FORMS, FORMAT_CONTROL, PASSPHRASE_ASSIGNMENT, PVE_TOKEN,
                              common_secret_form_redaction_spans, json_envelope)
from netops.redaction_spans import Marked, mask, dumps
from netops import redaction_spans as _spans
from netops_core import credential_attributes
from netops_core.secret_classes import (
    AUTHORIZATION_SECRET_PARAMETER, FORTINET_SNMP_SECTION, SNMP_HOST_COMMUNITY, SNMP_LABELED_COMMUNITY,
    WEBHOOK_PATH_FORMS, WEBHOOK_PATH_SECRETS, junos_snmp_communities, labeled_redaction_spans,
)


# Span operations of the response chain (verification). The same results as the
# generic ``netops.redaction_spans`` operations for credential ranges, in one
# windowed pass over the ranges, plus tracked kinds (``Track``). The proxy uses
# them too; the product layer gets them in ``_tracked_product``.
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


def _touching(spans):
    """Indexes of ``spans`` meeting each window, for windows whose starts and ends
    never decrease, in the order of ``spans``; every range enters and leaves once."""
    order = sorted(range(len(spans)), key=lambda index: spans[index][0])
    active, following = [], 0

    def touching(start, end):
        nonlocal active, following
        while following < len(order) and spans[order[following]][0] < end:
            active.append(order[following])
            following += 1
        active = [index for index in active if spans[index][1] > start]
        return sorted(active) if len(active) > 1 else active

    return touching


def edits(value, changes):
    """``redaction_spans.edits`` in one pass over the ranges, with tracked kinds."""
    if not isinstance(value, Marked):
        return _spans.edits(value, changes)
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


def loads(text, **kwargs):
    """``redaction_spans.loads`` in one pass over the ranges (tokens come in document order).

    Only string tokens carry ranges after decoding. A floor range on JSON punctuation, a number, true/false/null or
    whitespace between tokens is dropped: those characters are document structure, not a secret value (secret
    classes, docs/security/secret-classes.md), and a value under a secret key or equal to a known secret is masked
    by the key and known-secret rules of the proxy and the product. The output is no longer withheld for it; only
    the floor parts inside string tokens follow their characters.
    """
    value = json.loads(text, **kwargs)
    if not isinstance(text, Marked):
        return value
    tokens = iter(_spans._JSON_STRING.finditer(text))
    touching = _touching(text.spans)

    def walk(item):
        if isinstance(item, str):
            token = next(tokens)
            bounds = _spans._boundaries(token.group())
            spans = []
            for index in touching(token.start() + 1, token.end() - 1):
                start, end, kind = text.spans[index]
                a, b = max(start, token.start() + 1), min(end, token.end() - 1)
                if a < b:
                    spans.append((max(0, bisect.bisect_right(bounds, a - token.start()) - 1),
                                  bisect.bisect_left(bounds, b - token.start()), kind))
            return Marked(item, spans) if spans else item
        if isinstance(item, dict):
            return {walk(key): walk(child) for key, child in item.items()}
        if isinstance(item, list):
            return [walk(child) for child in item]
        return item
    return walk(value)


# `community` is a label of a secret only for SNMP (secret classes, docs/security/secret-classes.md): `snmp community`,
# `snmp_community`, Ruckus `RO Community=`/`RW Community=`. A BGP community or route target (`Community: 65000:100`,
# `Extcommunity: RT:2:20`) is a routing fact and stays.
_SECRET_LABELS = (
    r"(?:api|access)[_ -]?token|bearer|token|api[_ -]?key|password|passwd|secret|snmp[_ -]?community|r[ow][_ -]?community"
)
# Escape-aware quoted values; an unclosed quote redacts to the end of the line.
_DOUBLE_QUOTED = r'"(?:\\[^\r\n]|[^"\\\r\n])*(?:"|[^\r\n]*)'
_SINGLE_QUOTED = r"'(?:\\[^\r\n]|[^'\\\r\n])*(?:'|[^\r\n]*)"
_URL_TOKEN_PREFIX = r"(?<=[?&])(?:api[_-]?|access[_-]?)?token="
_URL_TOKEN_VALUE = r"""[^&#\s"']+"""
ASSIGNED_QUOTED_SECRET = re.compile(
    rf"""(?ix)
    (?P<prefix>(?<![\w-])["']?(?:{_SECRET_LABELS})["']?\s*[:=]\s*)
    (?:{_DOUBLE_QUOTED}|{_SINGLE_QUOTED})
    """
)
ASSIGNED_BARE_SECRET = re.compile(
    rf"""(?ix)
    (?P<prefix>(?P<url_token>{_URL_TOKEN_PREFIX})|(?<![\w-])["']?(?:{_SECRET_LABELS})["']?\s*[:=]\s*)
    (?(url_token){_URL_TOKEN_VALUE}|[^\s,}}\]\r\n]+)
    """
)
BEARER_SECRET = re.compile(r"(?i)(\bbearer[ \t]+)\S+")
SECRET_LABEL = re.compile(_SECRET_LABELS, re.I)
LABEL_CHUNK = 262144
LABEL_OVERLAP = 64
CISCO_ENABLE_SECRET = re.compile(
    r"(?im)(?<!\S)(enable[ \t]+(?:secret|password)(?:[ \t]+\d+)?[ \t]+)\S+"
)
# One credential value on its own line: quoted (escape-aware, an unclosed quote
# runs to the end of the line) or bare with backslash-escaped characters.
_LINE_CREDENTIAL = (r"(?:" + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED
                    + r"|(?:\\[^\r\n]?|[^\s\\])+)")
# 1.0.8 rule, kept unchanged; it is used only by the 1.0.8 floor (_floor_1_0_8_ranges),
# which matches any whitespace (also NBSP, Unicode spaces and a line break) between tokens.
CISCO_USER_SECRET = re.compile(
    r"(?im)^([^\S\n]*username\s+\S+\s+(?:password|secret)(?:\s+\d+)?\s+)\S+"
)
_ACCOUNT_VALUE = re.compile(_LINE_CREDENTIAL)
# Type of a Cisco IOS/IOS XE, NX-OS or Arista EOS secret/password (verification): a numeric
# type (IOS/XE 0/5/7/8/9, NX-OS 0/5, EOS 0/5/7), an algorithm name (EOS `sha512`, IOS XE
# `algorithm-type` names `md5`/`scrypt`/`sha256`, `pbkdf2`, `sha1`), or any other word directly
# followed by a crypt hash (`$...`). It is a type only when a value follows it.
_SECRET_WORD_TYPE = r"(?:sha512|sha256|sha1|scrypt|pbkdf2|md5)(?=[ \t]+\S)|[A-Za-z][\w-]*(?=[ \t]+\$)"
_SECRET_TYPE = r"\d+(?=[ \t]+\S)|" + _SECRET_WORD_TYPE
_WRAPPED_ACCOUNT_TYPE = re.compile(r"(?:" + _SECRET_TYPE + r")[ \t]+", re.I)
# `username NAME [privilege N] [role ROLE] [algorithm-type ALG] password|secret [TYPE] VALUE`.
# The type stays visible; the whole hash/value is the secret.
# Everything the 1.0.8 rule hid stays hidden through the 1.0.8 floor in _redact_credentials.
CISCO_USER_ACCOUNT_SECRET = re.compile(
    r"(?im)^([ \t]*username[ \t]+\S+(?:[ \t]+(?:privilege[ \t]+\d+|role[ \t]+\S+|algorithm-type[ \t]+\S+))*"
    r"[ \t]+(?:password|secret)(?:[ \t]+(?:" + _SECRET_TYPE + r"))?[ \t]+)" + _LINE_CREDENTIAL
)
# `enable [algorithm-type ALG] secret|password [level N] [TYPE] VALUE` (IOS/IOS XE, NX-OS, EOS),
# also after a prompt (`R1(config)#enable...`) and inside JSON string tokens (verification).
# A known type stays visible and the next token is the value. Without a known type, a first
# token followed by another one may be an unknown type word or a value followed by a keyword
# (ASA `enable password HASH encrypted`): both tokens are hidden. CISCO_ENABLE_SECRET (the
# 1.0.8 rule) still runs afterwards; the floor of the 1.0.8 chain keeps everything it hid
# hidden, also what a later rule of that chain took after an anchor in the value (verification).
CISCO_ENABLE_ACCOUNT_SECRET = re.compile(
    r"(?im)(?<![^\s#>])(enable[ \t]+(?:algorithm-type[ \t]+\S+[ \t]+)?(?:secret|password)"
    r"(?:[ \t]+level[ \t]+\d+)?(?:[ \t]+(" + _SECRET_TYPE + r"))?[ \t]+)"
    r"(?(2)|(?P<first>" + _LINE_CREDENTIAL + r"[ \t]+(?=\S))?)(?P<last>" + _LINE_CREDENTIAL + ")"
)
# Standalone global AAA shared keys only; host-scoped `key 7` stays with CISCO_TYPE7_SECRET.
# The type 0, 6 or 7 stays visible (IOS and NX-OS `radius-server key 6 <value>`); the value is the next token.
AAA_SERVER_KEY = re.compile(
    r"(?im)^([ \t]*(?:tacacs|radius)-server[ \t]+key(?:[ \t]+[067](?=[ \t]+\S))?[ \t]+)" + _LINE_CREDENTIAL
)
# EXOS local accounts with an encrypted password.
EXOS_ACCOUNT_SECRET = re.compile(
    r"(?im)^([ \t]*(?:configure[ \t]+account|create[ \t]+account[ \t]+(?:admin|user))[ \t]+\S+"
    r"[ \t]+encrypted[ \t]+)" + _LINE_CREDENTIAL
)
# NX-OS show snmp includes community credentials in the first table column.
NXOS_SNMP_COMMUNITY_TABLE = re.compile(
    r"(?im)^([ \t]*Community[ \t]+(?:Group|<REDACTED>)[ \t]*/[ \t]*Access\b[^\r\n]*\r?\n)"
    r"((?:[ \t]*[^ \t\r\n][^\r\n]*(?:\r?\n|$))+)"
)
_NXOS_SNMP_PAGER_SUFFIX = re.compile(r"(?i)--More--[ \t]*(?=\r?\n?\Z)")


def _mask_community_rows(match):
    return match[1] + "\n".join(_cisco_mgmt._mask_nxos_snmp_cell(line) for line in match[2].split("\n"))


_ACCOUNT_SECRETS = (CISCO_USER_ACCOUNT_SECRET, CISCO_ENABLE_ACCOUNT_SECRET, AAA_SERVER_KEY, EXOS_ACCOUNT_SECRET, NXOS_SNMP_COMMUNITY_TABLE)
_ACCOUNT_REPLACE = {NXOS_SNMP_COMMUNITY_TABLE: _mask_community_rows, CISCO_ENABLE_ACCOUNT_SECRET: lambda match: _replace_enable(match)}
_ACCOUNT_HINT = re.compile(r"(?i)username|enable|(?:tacacs|radius)-server|account|community|\\u")
SNMP_CLI_SECRET = re.compile(
    r"(?im)^([^\S\n]*(?:snmp-server\s+community|set\s+community)\s+)(?:" + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED + r"|\S+)"
)
# An unquoted `set community` value that is a BGP community list (IOS and VOSS route-map `set community 65000:100
# no-export`, `additive`, well-known communities) is a routing fact, not an SNMP credential. FortiOS and FortiADC quote
# the SNMP community of their tables (`set community "public"`); every other value stays masked.
_BGP_COMMUNITY_WORD = (r"(?:\d{1,10}(?::\d{1,10}){0,2}|(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}|no-export(?:-subconfed)?|"
                       r"no-advertise|no-peer|local-as|internet|none|additive|gshut|graceful-shutdown|blackhole|"
                       r"accept-own(?:-nexthop)?|llgr-stale|no-llgr|delete)")
BGP_COMMUNITY_LIST = re.compile(r"(?i)" + _BGP_COMMUNITY_WORD + r"(?:[ \t]+" + _BGP_COMMUNITY_WORD + r")*[ \t]*\r?")


def _bgp_set_community(value, *, snmp_context=False) -> bool:
    """Recognize unquoted route-map community lists outside an SNMP block."""
    return not snmp_context and BGP_COMMUNITY_LIST.fullmatch(value) is not None


def _replace_snmp_cli(match):
    if "snmp-server" not in match.group(1).lower():
        text, start = match.string, match.end(1)
        end = text.find("\n", start)
        if _bgp_set_community(text[start:] if end < 0 else text[start:end]):
            return match.group(0)
    return _replace_credential(match)


SNMP_STATUS_SECRET = re.compile(
    r"(?i)(\bSNMP\s+community\s+string\s+(?:configured|is)\s*[:=]\s*)\S+"
)
# Labels occasionally returned by management diagnostics; mask their complete value
# before the legacy community rule can consume just the word "name".
CISCO_MANAGEMENT_SECRET = re.compile(
    r"(?im)^([ \t]*(?:(?:SNMP[ \t]+)?community[ \t]+(?:name|string)|"
    r"(?:shared|encryption)[ \t]+(?:key|secret))[ \t]*[:=][ \t]*)"
    r"[^\r\n]*?\S(?=[ \t]*(?:--More--)?[ \t]*\r?$)"
)


# In log output, credential syntax must identify the value itself. Operational
# words such as community, authentication and token also occur in diagnostics.
_LOG_QUOTED = r"""(?:"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*')"""
_LOG_VALUE = rf"""(?:{_LOG_QUOTED}|[^\s,;"']+)"""
_LOG_CLI_VALUE = rf"""(?:{_LOG_QUOTED}|[^\s"'][^\s]*)"""
_LOG_TACACS_KEY = re.compile(
    rf"(?im)^[ \t]*tacacs-server[ \t]+key(?:[ \t]+[067](?=[ \t]+\S))?[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)
_LOG_COMMAND_END = r"[^\r\n]*?\S(?=[ \t]*$)"
_LOG_CREDENTIAL = re.compile(
    rf"(?i)(?<![\w?&-])(?<!http_qry=)(?<!http_qry=\")(?<!http_qry=')"
    rf"(?:password|passwd|passphrase|secret|psk(?:secret)?|(?:pre[-_]shared|private)[-_]key|"
    rf"(?:access|refresh|api|auth)[-_]token|api[-_]key|snmp[-_]community)[\"']?[ \t]*[:=][ \t]*"
    rf"(?P<value>{_LOG_VALUE})"
)
_LOG_BAD_COMMUNITY = re.compile(
    rf"(?i)\b(?:(?P<bare>bad[ \t]+(?:SNMP[ \t]+)?|SNMP\.[\w.]*AuthFail>[^\r\n]*?\b)"
    rf"|(?:incorrect|invalid|unknown)[ \t]+(?:SNMP[ \t]+)?)community"
    rf"(?:[ \t]+(?:name|string)\b)?(?![ \t]+(?:name|string)\b)"
    rf"(?:[ \t]*(?:\([ \t]*|[:=][ \t]*|(?=[\"']))|(?(bare)[ \t]+|(?!)))"
    rf"""(?P<value>{_LOG_QUOTED}|[^\s,;()"'=:][^\s,;()]*)"""
)
_LOG_AUTHFAIL_COMMUNITY = re.compile(
    r"(?im)\bSNMP\.[\w.]*AuthFail>[^\r\n]*?\bcommunity(?:[ \t]+(?:name|string))?"
    r"[ \t]*\([ \t]*(?:(?P<addressed>[^\r\n]*\S)(?=[ \t]*,[ \t]+(?:\d{1,3}(?:\.\d{1,3}){3}|"
    r"[\da-f]*:[\da-f:.]+(?:%[\w.-]+)?)[ \t]*\))|(?P<value>[^\r\n]*\S)(?=[ \t]*\)[ \t]*$))"
)
_LOG_HTTP_AUTHORIZATION = re.compile(
    r"(?i)\bAuthorization[ \t]*:[ \t]*(?:Basic|Bearer)[ \t]+(?P<value>[A-Za-z0-9._~+/=-]+)"
)
# The secret query parameters of class url-secret, and `secret` (the OTP seed of an otpauth:// URI).
_LOG_HTTP_QUERY = re.compile(
    r"""(?i)(?:[?&]|(?<![\w-])http_qry=["']?)(?:token|apikey|api_key|access_token|sig|signature|password|secret)="""
    r"""(?P<value>[^&#\s"'<>]+)"""
)
# The token in the path of an incoming webhook URL (class url-secret, netops_core.secret_classes.WEBHOOK_PATH_FORMS):
# a service logs the URL it posts to (journalctl, systemctl status, FortiOS automation logs).
_LOG_WEBHOOK_PATHS = tuple(re.compile(r"(?i)(?<![A-Za-z0-9.-])(?:" + prefix + r")(?P<value>" + token + ")")
                           for prefix, token in WEBHOOK_PATH_FORMS)
_LOG_HTTP_AUTH_PARAMETER = rf"""[\w-]+[ \t]*=[ \t]*(?:{_LOG_QUOTED}|[^\s,;"']+)"""
_LOG_HTTP_STRUCTURED_AUTH = re.compile(
    rf"""(?i)\bAuthorization["']?[ \t]*[:=][ \t]*(?:Digest|OAuth)[ \t]+"""
    rf"(?P<value>{_LOG_HTTP_AUTH_PARAMETER}(?:[ \t]*,[ \t]*{_LOG_HTTP_AUTH_PARAMETER})*)"
)
_LOG_COMMAND = re.compile(
    r"(?im)%PARSER-[0-7]-CFGLOG_LOGGEDCMD:[ \t]*(?P<body>[^\r\n]*)"
    r"|\b(?:CLI[ -]command|logged command|executed command|command (?:executed|entered|logged))"
    r"[ \t]*[:=][ \t]*(?P<explicit>[^\r\n]*)"
    r"|\bUI_CMDLINE_READ_LINE: [^\r\n]*?\bcommand '(?P<junos>[^\r\n]*)'"
    r"|\bUser ran:[ \t]*(?P<voss>[^\r\n]*)"
)
_LOG_JUNOS_CREDENTIAL = re.compile(
    rf"(?i)^[ \t]*set[ \t]+(?:snmp[ \t]+community"
    rf"|system[ \t]+(?:radius-server|tacplus-server)[ \t]+\S+[ \t]+secret"
    rf"|(?:{_LOG_CLI_VALUE}[ \t]+)+?(?:pre-shared-key[ \t]+(?:ascii-text|hexadecimal)"
    rf"|authentication[ \t]+md5[ \t]+\d+[ \t]+key|(?:hello-)?authentication-key|authentication-password"
    rf"|privacy-password|simple-password|encrypted-password|plain-text-password-value)"
    rf")[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)
# Sudo and systemd join argv with spaces and keep no shell quoting, so ;&|<> can
# be part of a value. An argv value therefore extends to the next blank.
_LOG_ARGV_VALUE = rf"(?:{_LOG_QUOTED}|\S)+"
_LOG_ARGV_TOKEN = re.compile(_LOG_ARGV_VALUE)
_LOG_LINUX_OPTIONS = re.compile(
    rf"(?i)(?<![^\s=])(?:--password=|(?:PGPASSWORD|MYSQL_PWD)=)(?P<value>{_LOG_ARGV_VALUE})"
)
_LOG_MYSQL_CLIENTS = frozenset({"mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump", "mariadb-admin"})
_LOG_ARGV_SEPARATORS = frozenset({";", "&", "&&", "|", "||"})
_LOG_ARGV_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
# systemctl status prints the process tree as "└─1465 argv..." (or "`-1465" in ASCII).
_LOG_PROCESS_TREE = re.compile(r"(?:[├└]─|[|`]-)\d+")
_LOG_CURL_USER_OPTIONS = ("--user", "--proxy-user", "-u", "-U")
_LOG_SSHPASS_ARGUMENT_OPTIONS = frozenset({"-f", "-d", "-P"})
_LOG_ENV_ARGUMENT_OPTIONS = frozenset({"-u", "-C", "--unset", "--chdir"})


def _log_value_edit(match, name="value"):
    start, end = match.span(name)
    value = match[name]
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        start, end = start + 1, end - 1
    return start, end, "<REDACTED>"


def _mask_log_values(text: str, *patterns: re.Pattern) -> str:
    for pattern in patterns:
        text = edits(text, [_log_value_edit(match, match.lastgroup) for match in pattern.finditer(text)])
    return text


def _argv_edit(start, value, *, userinfo=False):
    """Mask an argv value; with ``userinfo`` only the part after the first colon."""
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        start, value = start + 1, value[1:-1]
    if userinfo:
        user, colon, value = value.partition(":")
        if not colon:
            return None  # curl prompts for the password
        start += len(user) + 1
    return (start, start + len(value), "<REDACTED>") if value else None


class _ArgvSegment:
    """Parser state of one command in a logged argv line."""

    def __init__(self):
        self.command = True  # the next token is in command position
        self.env = self.mysql_command = self.mysql = self.curl = self.sshpass = False
        self.pending = None  # option whose value is the next token


def _linux_argv_edits(output: str) -> list:
    """Mask credential arguments in sudo COMMAND= and process listings token by token.

    A MySQL/MariaDB client is recognised as the command only in command position
    (line start, COMMAND=, a process-tree PID, after ; && | or after ``env`` and
    VAR=value). There a space-separated ``--password`` argument is the database
    name; elsewhere the generic ``--password <value>`` rule applies. An attached
    ``-p<value>`` is masked after a client name anywhere in the same command.
    """
    changes = []
    for line in re.finditer(r"[^\n]+", output):
        tokens = [(match.start() + line.start(), match[0]) for match in _LOG_ARGV_TOKEN.finditer(line[0])]
        state = _ArgvSegment()
        index = 0
        while index < len(tokens):
            start, text = tokens[index]
            index += 1
            if text in _LOG_ARGV_SEPARATORS:
                state = _ArgvSegment()
                continue
            pending, state.pending = state.pending, None
            if pending and not (pending == "password" and text.startswith("--")):
                if pending != "skip":
                    changes.append(_argv_edit(start, text, userinfo=pending == "userinfo"))
            else:
                if text.startswith("COMMAND="):
                    start, text, state = start + 8, text[8:], _ArgvSegment()
                    if not text:
                        continue
                if _LOG_PROCESS_TREE.fullmatch(text):
                    state = _ArgvSegment()
                    continue
                if state.sshpass and _sshpass_option(state, start, text, changes):
                    continue
                if state.command and _argv_command_prefix(state, text):
                    continue
                _argv_option(state, start, text, changes)
            if text.endswith((";", "&", "|")):
                state = _ArgvSegment()
    return [change for change in changes if change]


def _sshpass_option(state, start, text, changes):
    """Handle an sshpass option; return False at the command that sshpass runs."""
    if text == "-p":
        state.pending = "value"
    elif text.startswith("-p"):
        changes.append(_argv_edit(start + 2, text[2:]))
    elif text in _LOG_SSHPASS_ARGUMENT_OPTIONS:
        state.pending = "skip"
    elif not text.startswith("-") or text == "-":
        state.sshpass, state.command = False, True
        return False
    return True


def _argv_command_prefix(state, text):
    """Consume env and VAR=value before a command; classify the command itself."""
    if state.env and text.startswith("-"):
        state.pending = "skip" if text in _LOG_ENV_ARGUMENT_OPTIONS else None
        return True
    if _LOG_ARGV_ASSIGNMENT.match(text):
        return True
    name = text.rsplit("/", 1)[-1]
    state.env = name == "env"
    state.command = state.env
    state.mysql_command = name in _LOG_MYSQL_CLIENTS
    return state.env


def _argv_option(state, start, text, changes):
    name = text.rsplit("/", 1)[-1]
    if name in _LOG_MYSQL_CLIENTS:
        state.mysql = True
    elif name == "curl":
        state.curl = True
    elif name == "sshpass":
        state.sshpass = True
    elif state.curl and text in _LOG_CURL_USER_OPTIONS:
        state.pending = "userinfo"
    elif state.curl and text.startswith(("--user=", "--proxy-user=")):
        offset = text.index("=") + 1
        changes.append(_argv_edit(start + offset, text[offset:], userinfo=True))
    elif state.curl and text.startswith(("-u", "-U")) and len(text) > 2:
        changes.append(_argv_edit(start + 2, text[2:], userinfo=True))
    elif text == "--password" and not state.mysql_command:
        state.pending = "password"
    elif state.mysql and text.startswith("-p") and len(text) > 2:
        changes.append(_argv_edit(start + 2, text[2:]))


def redact_log_secrets(output: str, secrets: Iterable[str] = ()) -> str:
    """Mask enrolled secret values without applying configuration rules to log text."""
    from .proxy_sanitize import _normalize_secrets

    known = _normalize_secrets(secrets)
    if not known:
        return output
    markers = r"<(?:REDACTED|user-redacted)>"
    pattern = re.compile(markers + "|(?P<secret>" + "|".join(map(re.escape, known)) + ")")
    return edits(output, [(match.start(), match.end(), "<REDACTED>")
                          for match in pattern.finditer(output) if match["secret"]])


def _mask_logged_command(command: str, platform: str) -> str:
    prefix = _cisco._IOS_COMMAND_START.match(command)
    start = prefix.end() if prefix else 0
    body = command[start:]
    if platform in {"juniper_junos", "juniper_junos_els"}:
        body = _mask_log_values(body, _LOG_JUNOS_CREDENTIAL)
    if platform == "extreme_exos":
        body = _mask_log_values(body, _exos._LOG_EXOS_CREDENTIAL)
        if user := _exos._LOG_EXOS_SNMP_USER_START.match(body):
            body = body[:user.end()] + _mask_log_values(body[user.end():], _exos._LOG_EXOS_SNMP_USER)
    if user := _cisco._LOG_CISCO_SNMP_USER_START.match(body):
        body = body[:user.end()] + _mask_log_values(body[user.end():], _cisco._LOG_CISCO_SNMP_USER)
    return command[:start] + _mask_log_values(body, _cisco._LOG_COMMAND_TRAILING_CREDENTIAL,
                                             _cisco._LOG_CISCO_KEY_WRAP, _cisco._LOG_CISCO_KEY_WRAP_MAC,
                                             _cisco._LOG_CISCO_TRAILING_KEY, _cisco._LOG_COMMAND_CREDENTIAL)


def redact_device_log(output: str, secrets: Iterable[str] = (), *, platform: str = "") -> str:
    """Preserve captured log text except for credential values and terminal controls."""
    output = strip_terminal_controls(output.replace("\r\n", "\n").replace("\r", "\n"))
    output = LOG_PRIVATE_PEM.sub("<REDACTED>", output)

    def logged_command(match):
        name = match.lastgroup
        start = match.start(name) - match.start() if name else 0
        end = match.end(name) - match.start() if name else len(match[0])
        return match[0][:start] + _mask_logged_command(match[0][start:end], platform) + match[0][end:]

    output = _LOG_COMMAND.sub(logged_command, output)
    if platform == "cisco_nxos":
        def nxos_audit(match):
            start = match.start("body") - match.start()
            return match[0][:start] + _mask_log_values(_mask_logged_command(match["body"], platform),
                                                        _cisco._LOG_NXOS_CREDENTIAL)

        output = _cisco._LOG_NXOS_AUDIT.sub(nxos_audit, output)
    if platform == "extreme_exos":
        output = _exos._LOG_EXOS_COMMAND.sub(logged_command, output)
        output = _exos._LOG_EXOS_CONTINUATIONS.sub(
            lambda m: m[0][:m.start("body") - m.start()] + _mask_log_values(m["body"],
                                                                            _exos._LOG_EXOS_CONTINUATION_VALUE),
            output,
        )
    if platform in {"fortinet", "fortiadc"}:
        output = _mask_log_values(output, _forti._LOG_FORTINET_SET, _forti._LOG_FORTINET_QUOTED_SET,
                                  _LOG_TACACS_KEY)
    if platform == "fortiadc":
        output = _mask_log_values(output, _LOG_HTTP_STRUCTURED_AUTH, _forti._LOG_ADC_HTTP_FIELD,
                                  _forti._LOG_ADC_HTTP_HEADER)
    if platform == "linux":
        output = edits(output, _linux_argv_edits(output))
        output = _mask_log_values(output, _LOG_LINUX_OPTIONS)
    output = _mask_log_values(output, _LOG_AUTHFAIL_COMMUNITY, _LOG_BAD_COMMUNITY,
                              _LOG_HTTP_AUTHORIZATION, *_LOG_WEBHOOK_PATHS, _LOG_HTTP_QUERY, _LOG_CREDENTIAL)
    # `secret <value>`, the SNMP community in CLI syntax and tokens of a known shape (the rules of the product
    # redaction, which a device log bypasses: device_logs.strip_log_output), from the positions that the product
    # redaction computes (netops.redaction.common_secret_form_redaction_spans), applied as
    # netops.redaction.redact_common_secret_forms applies them (redaction_spans.edits, not the tracked edits of this
    # module).
    if COMMON_CANDIDATE.search(output) is not None:
        for pattern in COMMON_SECRET_FORMS:
            changes = [(start, end, output[start:end] if low is None
                        else output[start:low] + "<REDACTED>" + output[high:end])
                       for start, end, low, high in common_secret_form_redaction_spans(output, pattern)]
            if changes:
                output = _spans.edits(output, changes)
    return redact_log_secrets(output, secrets)


# The value after `community` only in SNMP syntax: `snmp community X` (Junos `set snmp community X`), `snmp-server
# community X` also inside a line (SNMP_CLI_SECRET takes it at a line start) and the net-snmp
# directives `rocommunity`, `rwcommunity`, `rocommunity6` and `rwcommunity6`. `community` alone is a BGP word
# (`Community: 65000:100`, `BGP community entries`, `community-list`) and stays.
COMMUNITY_VALUE_SECRET = re.compile(
    r"(?i)((?<![\w-])(?:snmp(?:-server)?[ \t]+community|r[ow]community6?)[ \t]+)"
    r"(?!string\b|add[ \t]+[^\r\n]*\bname[ \t]*=|create[ \t]+(?=\S))"
    r"(?:" + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED + r"""|(?:(?!snmp(?:-server)?[ \t]+community|\\[nrt"])[^\s"'])+)"""
)
# net-snmp `com2sec[6] [-Cn CONTEXT] NAME SOURCE COMMUNITY`.
NET_SNMP_COM2SEC = re.compile(
    r"(?im)((?<![\w-])com2sec6?(?:[ \t]+-Cn[ \t]+\S+)?[ \t]+\S+[ \t]+\S+[ \t]+)(?:" + _DOUBLE_QUOTED + "|"
    + _SINGLE_QUOTED + r"|\S+)"
)
# net-snmp `createUser [-e ENGINE] NAME (MD5|SHA…) AUTH [(DES|AES…) PRIV]`: both passphrases, the algorithms stay.
NET_SNMP_CREATE_USER = re.compile(
    r"(?im)((?<![\w-])createUser[ \t]+(?:-e[ \t]+\S+[ \t]+)?\S+[ \t]+(?:MD5|SHA[\w-]*)[ \t]+)(\S+)"
    r"(?:([ \t]+(?:DES|AES[\w-]*)[ \t]+)(\S+))?"
)
# An SNMP authentication failure that names the community: `bad community name (X)`, `bad community (X, 192.0.2.5)`.
SNMP_BAD_COMMUNITY = re.compile(
    rf"(?i)\bbad[ \t]+(?:SNMP[ \t]+)?community(?:[ \t]+(?:name|string))?[ \t]*\([ \t]*"
    rf"(?P<value>{_LOG_QUOTED}|[^\s,;()]+)"
)
CISCO_TYPE7_SECRET = re.compile(r"(?im)(\b(?:key|key-string|md5|password)[ \t]+7[ \t]+)\S+")
# The format words, the type and C9800 `set-key` after the label stay visible: Junos `pre-shared-key ascii-text|hexadecimal
# <value>` and MACsec `pre-shared-key cak <value>`, IOS `pre-shared-key local|remote <value>`, `wpa-psk ascii 0 <value>`,
# C9800 `security wpa psk set-key ascii|hex 0|8 <value>` and FortiOS `set psksecret ENC <value>`.
_PRESHARED_FORMAT = (r"(?:(?:ascii-text|hexadecimal|cak|local|remote|set-key|ascii|hex|ENC)[ \t]+(?=\S))*"
                     r"(?:[0-9][ \t]+(?=\S))?")
PRESHARED_SECRET = re.compile(
    r"(?im)(\b(?:pre-shared-key|psksecret|psk|wpa[-_]passphrase|bind-password)(?:[ \t]*[:=][ \t]*|[ \t]+)"
    + _PRESHARED_FORMAT + r")(?:" + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED + r"|\S+)"
)
_JUNOS_SA_KEY = re.compile(
    r"(?im)^([ \t]*(?:(?:authentication|auth|encryption|encrypt|integrity|session|inbound|outbound)"
    r"[ -]+)?(?:key(?:[ -]+(?:value|material))?|pre[ -]shared[ -]key|psk)[ \t]*[:=][ \t]*)[^\r\n]*"
)


def redact_junos_sa_keys(text: str) -> str:
    """Withhold any key-value labels before hashing or paging SRX SA output."""
    return _JUNOS_SA_KEY.sub(r"\g<1><REDACTED>", text)


# SA status normally prints algorithms, lifetimes and identifiers. Keep any unexpected
# labeled key material out of the raw output, hashes and subsequently derived records.
_CISCO_SA_SECRET = re.compile(
    r"(?i)(\b(?:(?:pre[- ]shared|auth(?:entication)?|enc(?:ryption)?|integrity|session|inbound|outbound)"
    r"[ -]+)?(?:key(?:[ -]+(?:value|material))?|psk(?:secret)?|SK_[A-Za-z]{1,4})[ \t]*[:=][ \t]*)"
    r"[^\r\n]*"
)
# A wrapped key can end immediately before a suffix, so consume the full hex run.
_CISCO_SA_HEX = r"(?:0x)?[0-9a-f]{2,}+"
_CISCO_SA_CONTINUATION = re.compile(rf"[ \t:\-]*+{_CISCO_SA_HEX}(?:[ \t:\-]++{_CISCO_SA_HEX})*+", re.I)


def redact_cisco_sa_keys(text: str) -> str:
    text = strip_terminal_controls(text.replace("\r\n", "\n"))

    def mask(match):
        pager = _NXOS_SNMP_PAGER_SUFFIX.search(match[0])
        return match[1] + "<REDACTED>" + ("\n" + pager[0].strip() if pager else "")

    lines = []
    in_key = False
    for line in text.split("\n"):
        if in_key and _NXOS_SNMP_PAGER_SUFFIX.fullmatch(line.strip()):
            lines.append(line)
            continue
        continuation = in_key and _CISCO_SA_CONTINUATION.match(line)
        if continuation:
            # Keep any public suffix on its own line so a terminal pager still counts after an LF.
            line = line[continuation.end():].lstrip(" \t")
            if not line:
                continue
        cleaned, labels = _CISCO_SA_SECRET.subn(mask, line)
        in_key = bool(labels or continuation)
        lines.append(cleaned)
    return "\n".join(lines)


DYNAMIC_PSK_STATE = re.compile(r"(?i)[ \t]*dynamic[ \t]+psk[ \t]*=[ \t]*(?:enabled|disabled)[ \t]*\r?")
RUCKUS_PASSPHRASE = re.compile(r"(?im)^([ \t]*passphrase[ \t]*=[ \t]*)[^\r\n]*")

CLI_OPTION_SECRET = re.compile(
    r"(?i)((?<!\S)--(?:password|passwd|secret|token|api-key|api-token|access-token)(?:=|[ \t]+))(?:"
    + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED + r"|\S+)"
)
# A shadow, passwd or htpasswd line `NAME:HASH[:…]`: NAME is an account name (no path, no blank). A crypt hash keeps
# its scheme, parameters and salt (`$apr1$salt$`, `$6$rounds=5000$salt$`) and only the hash value is hidden; a locked
# or empty marker (`!`, `*`, `!!`) is hidden whole as before. A grep listing `path:*.* @@192.0.2.50:514` is no hash.
SHADOW_HASH = re.compile(
    r"(?m)^([ \t]*[^\s:]+:(?:[!*]*(?:\$[^$:\s]*)+\$|(?=[!*])))(?:(?<=\$)[^$:\s]+(?=:|[ \t\r]*$)"
    r"|[!*][^:\s]*(?=:))"
)
# FortiOS and FortiADC `ENC <value>`. `ENC` is a value of its own on other platforms (Junos `set vlans ENC vlan-id 30`,
# `address ENC 192.0.2.5/32`, a description "ENC uplink"): the next token is a secret when it has the shape of the
# base64 text that FortiOS writes, or when it ends its line (FortiOS `set <attribute> ENC <value>`; in a raw JSON
# document an escaped line break or the closing quote ends it) and is neither an address nor the first word of a quoted
# free text (description, comment, alias, name). Only the value is replaced, what ends it stays.
FORTI_ENC = re.compile(r"\bENC(?:\s|\\[nrt])+\S+")
_FORTI_ENC_VALUE = re.compile(r"[\"']?[A-Za-z0-9+/]{12,}={0,2}[\"']?[,;}\]\\]?")
_FORTI_ENC_END = re.compile(r'\\[nrt]|"')
_FORTI_ENC_SEPARATOR = re.compile(r"(?:\s|\\[nrt])+")
_FORTI_ENC_FREE_TEXT = re.compile(r"(?i)\b(?:description|descr|comments?|alias|name|label|title|text)[ \t]+[\"']\Z")


def _json_text(text) -> bool:
    """A raw JSON document: its quotes and escaped line breaks end a value."""
    return str.lstrip(text)[:1] in ("{", "[")


def _forti_enc_value(match):
    """(separator, value, tail) of a FORTI_ENC match: in a raw JSON document the value ends at an escaped line break
    or a quote; elsewhere a quote is part of the token."""
    text = match.group(0)
    separator = _FORTI_ENC_SEPARATOR.match(text, 3).group()
    value = text[3 + len(separator):]
    end = _FORTI_ENC_END.search(value) if _json_text(match.string) else None
    return (separator, value, "") if end is None else (separator, value[:end.start()], value[end.start():])


_FORTI_ENC_LABEL = re.compile(r"(?i)(?:pass(?:word|wd|phrase)|secret|key|psk\w*|token|pwd)[\s:=]*\Z")


def _forti_enc(match) -> bool:
    """FORTI_ENC matched the ENC of a FortiOS or FortiADC secret."""
    separator, value, tail = _forti_enc_value(match)
    if not value:
        return False
    if _FORTI_ENC_VALUE.fullmatch(value) or _FORTI_ENC_VALUE.fullmatch(value + tail):
        return True
    if re.search(r"[\r\n]|\\[nr]", separator):
        return True  # ENC ends its line and the value follows the line break (as a value of 1.0.6 took it)
    text = match.string
    line_start = text.rfind("\n", 0, match.start()) + 1
    if _FORTI_ENC_LABEL.search(text, line_start, match.start()):
        return True  # `password ENC <value>`: the value of a secret label, whatever follows it
    end = text.find("\n", match.end())
    rest = text[match.end():len(text) if end < 0 else end]
    if not tail:
        cut = _FORTI_ENC_END.search(rest) if _json_text(text) else None
        if (rest[:cut.start()] if cut else rest).strip():
            return False  # more words on the line: ENC is a word, not a FortiOS attribute value
    if _FORTI_ENC_FREE_TEXT.search(text, line_start, match.start()):
        return False
    try:
        ipaddress.ip_network(value.strip("\"'"), strict=False)
    except ValueError:
        return True
    return False


def _replace_forti_enc(match):
    if not _forti_enc(match):
        return match.group(0)
    separator, _, tail = _forti_enc_value(match)
    return "ENC" + separator + "<REDACTED>" + tail


# HTTP credentials in free text (secret classes `http-credential` and `url-secret`): the value of Authorization and
# Proxy-Authorization after its scheme (a closed list, as in netops_core.secret_classes) or after a Proxmox
# `PVEAPIToken=<id>=`, the Digest/OAuth parameter list, cookie values, `X-Api-Key` and `*-token` headers, the
# password of URL userinfo and the query parameters of the class. Header names, schemes, cookie names, hosts, paths
# and other parameters stay.
_HTTP_SCHEMES = frozenset((
    "basic", "bearer", "digest", "negotiate", "ntlm", "token", "ssws", "aws4-hmac-sha256", "hoba", "mutual",
    "oauth", "dpop", "gnap", "privatetoken", "concealed", "vapid", "scram-sha-1", "scram-sha-256", "kerberos"))
# A word that names a setting, not a credential, after `Authorization:` without a scheme (AAA status lines).
_HTTP_NOT_CREDENTIAL = frozenset(("none", "unknown", "n/a", "-", "enabled", "enable", "disabled", "disable", "local",
                                  "required", "default", "exec", "commands", "console", "config-commands"))
_HTTP_AUTH_PARAM_VALUE = rf"""(?:{_LOG_QUOTED}|\\["'][^\r\n]*?\\["']|[^\s,"'=][^\s,"']*)"""
_HTTP_AUTH_PARAM = rf"""([\w-]+)[ \t]*=[ \t]*({_HTTP_AUTH_PARAM_VALUE})"""
_HTTP_AUTH_PARAMS = re.compile(rf"(?:^|,[ \t]*){_HTTP_AUTH_PARAM}")
_HTTP_SECRET_PARAM = re.compile(AUTHORIZATION_SECRET_PARAMETER, re.I)
HTTP_AUTHORIZATION = re.compile(
    rf"""(?i)((?<![\w-])(?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?)"""
    rf"""(?:(?!(?:basic|bearer|digest|oauth)\b)[\w.+-]+[ \t]+(?P<params>"""
    rf"""{_HTTP_AUTH_PARAM}(?:[ \t]*,[ \t]*{_HTTP_AUTH_PARAM})*)|(?P<opaque>[^\r\n"']*))""")
HTTP_COOKIE = re.compile(r"""(?i)((?<![\w-])(set-)?cookie["']?[ \t]*:[ \t]*["']?)([^\r\n"']*)""")
HTTP_TOKEN_HEADER = re.compile(
    r"""(?i)((?<![\w-])(?:x-api-key|[\w-]+-token)["']?[ \t]*:[ \t]*["']?)(?!<REDACTED)([^\s"',;]+)""")
URL_USERINFO = re.compile(r"""(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@"'<>]*:)(?!<REDACTED>@)([^@\s/"'<>]+)(?=@)""")
URL_QUERY_SECRET = re.compile(
    r"""(?i)([?&](?:token|apikey|api_key|access_token|sig|signature|password)=)(?!<REDACTED>)([^&#\s"'<>]+)""")
# WireGuard `PrivateKey = …` and `PresharedKey = …` (wg showconf, wg-quick files).
WIREGUARD_KEY = re.compile(r"(?im)^([ \t]*(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*)(\S+)")
# Linux `ip xfrm state`: `enc|auth|auth-trunc|aead <algorithm> 0x<key> [<bits>]`; the algorithm, 0x and the bits stay.
XFRM_KEY = re.compile(r"(?im)^([ \t]*(?:enc|auth|auth-trunc|aead)[ \t]+[\w.-]+(?:\(\S*\))?[ \t]+0x)([0-9a-f]+)")
# chrony and ntpd key files: `<id> <algorithm> [HEX:|ASCII:]<key>`.
NTP_KEY_FILE = re.compile(
    r"(?im)^([ \t]*\d{1,5}[ \t]+(?:M|MD5|SHA1?|SHA256|SHA384|SHA512|SHA3-\d+|AES\w*|RMD160)[ \t]+(?:HEX:|ASCII:)?)(\S+)")
# A RADIUS client record of a clients file (`<client prefix> <shared secret>`, aaa-shared-secret): a line of exactly
# a CIDR prefix and one more field. The format is Linux file syntax, so only a Linux read applies the rule
# (redact_linux_radius_clients, engine._ssh_read); the generic chain never does, because network devices print
# forwarding facts in the same shape (IOS `show ip cef` `224.0.0.0/4  drop`, `ipset list` `192.0.2.0/24 nomatch`).
# On the Linux read a second field that is a network fact stays too: an address, a bracketed or parenthesized state
# (IOS `[VALID]`, EXOS `(Tentative)`), a statement or block end (`;`, `,`, `{`, `}`) and route-filter, prefix-list
# and address keywords (Junos `203.0.113.1/32 exact`).
_RADIUS_CLIENT_FACT = (r"(?:exact|longer|orlonger|upto|through|prefix-length-range|address-mask|except|accept|reject|"
                       r"permit|deny|any|eui-64|anycast|secondary|primary|tentative|duplicate|deprecated|preferred|"
                       r"valid)[ \t]*\r?$")
_RADIUS_CLIENT_ADDRESS = r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]*)(?:/\d{1,3})?[ \t]*\r?$"
RADIUS_CLIENT_SECRET = re.compile(
    r"(?im)^([ \t]*(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]*)/\d{1,3}[ \t]+)"
    r"(?!" + _RADIUS_CLIENT_FACT + r"|" + _RADIUS_CLIENT_ADDRESS + r")"
    r"([^\s\[\](){};,][^\s;{}]*(?<=[^\s;,{}]))[ \t]*\r?$")


def _masked(value: str) -> str:
    """`<REDACTED>` for a value, keeping a value that is already a redaction token."""
    return value if _MARKERS_ONLY.fullmatch(value) else "<REDACTED>"


def _replace_authorization(match):
    rest = match["opaque"]
    token = re.match(r"(?i)(PVEAPIToken=[^=\s,;]+=|([A-Za-z][\w.+-]*)[ \t]+(?=\S))?([^\s,;]*)", rest)
    scheme = (token.group(2) or "").lower()
    if token.group(2) and scheme not in _HTTP_SCHEMES:
        # No scheme: the first word is the credential.
        head, value, tail = "", token.group(2), rest[token.start(2) + len(token.group(2)):]
        if value.lower() in _HTTP_NOT_CREDENTIAL:
            return match.group(0)
        return match.group(1) + _masked(value) + tail
    if scheme in ("digest", "oauth"):
        # The parameter list is the credential.
        body = rest[token.end(1):]
        stripped = body.rstrip(" \t")
        return match.group(1) + rest[:token.end(1)] + (_masked(stripped) if stripped else "") + body[len(stripped):]
    value = token.group(3)
    if not value or (not token.group(1) and value.lower() in _HTTP_NOT_CREDENTIAL):
        return match.group(0)
    return match.group(1) + rest[:token.start(3)] + _masked(value) + rest[token.end(3):]


def _replace_cookie(match):
    pairs = list(re.finditer(r"([^=;,\s]+=)([^;\r\n]*?)(?=[ \t]*(?:;|$))", match.group(3)))
    if match.group(2):  # Set-Cookie: only the cookie itself, its attributes (Path, Domain, Expires) stay
        pairs = pairs[:1]
    if not pairs:
        value = match.group(3).rstrip(" \t")
        return match.group(1) + (_masked(value) if value else "") + match.group(3)[len(value):]
    text, cursor, parts = match.group(3), 0, []
    for pair in pairs:
        if pair.group(2):
            parts.append(text[cursor:pair.start(2)] + _masked(pair.group(2)))
            cursor = pair.end(2)
    return match.group(1) + "".join(parts) + text[cursor:]


def _replace_value(match):
    """The value group (the last group) of ``match`` masked, the rest kept."""
    index = match.re.groups
    start, end = match.start(index) - match.start(), match.end(index) - match.start()
    return match.group(0)[:start] + _masked(match.group(index)) + match.group(0)[end:]


def _replace_snmp_user(match):
    """NET_SNMP_CREATE_USER: both passphrases, the algorithms stay."""
    result = match.group(1) + _masked(match.group(2))
    if match.group(3) is not None:
        result += match.group(3) + _masked(match.group(4))
    return result


def _http_credentials(value):
    changes = []
    for header in HTTP_AUTHORIZATION.finditer(value):
        if header["params"] is None:
            changes.append((*header.span(), _replace_authorization(header)))
            continue
        start = header.start("params")
        for field in _HTTP_AUTH_PARAMS.finditer(header["params"]):
            if _HTTP_SECRET_PARAM.fullmatch(field[1]):
                low, high = field.span(2)
                changes.append((start + low, start + high, _masked(field[2])))
    if changes:
        value = edits(value, changes)
    value = sub(PVE_TOKEN, _replace_value, value)
    value = sub(HTTP_COOKIE, _replace_cookie, value)
    value = sub(HTTP_TOKEN_HEADER, _replace_value, value)
    value = sub(URL_USERINFO, _replace_value, value)
    # The token in the path of an incoming webhook URL (url-secret, netops_core.secret_classes.WEBHOOK_PATH_FORMS).
    for pattern in WEBHOOK_PATH_SECRETS:
        value = sub(pattern, _replace_value, value)
    return sub(URL_QUERY_SECRET, _replace_value, value)


def redact_linux_radius_clients(text: str) -> str:
    """The shared secret of each RADIUS clients record of a Linux read (the prefix stays); only Linux reads call it."""
    return sub(RADIUS_CLIENT_SECRET, _replace_value, text)


def _linux_credentials(value):
    value = sub(WIREGUARD_KEY, _replace_value, value)
    value = sub(XFRM_KEY, _replace_value, value)
    value = sub(NTP_KEY_FILE, _replace_value, value)
    value = sub(NET_SNMP_COM2SEC, _replace_credential, value)
    return sub(NET_SNMP_CREATE_USER, _replace_snmp_user, value)
PRIVATE_PEM = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)
# Log text: any armor label that ends in PRIVATE KEY, also without a blank before PRIVATE (`RSAPRIVATE KEY`), as the
# product's KEY_BEGIN. The log paths keep their text from the product (device_logs.strip_log_output), so this rule is
# their only guard; the response chain keeps PRIVATE_PEM (an unclosed block there runs to the end of a raw JSON text).
LOG_PRIVATE_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)


def _replace_credential(match):
    value = match.group(0)[len(match.group(1)):]
    if _CREDENTIAL_MARKER.fullmatch(value) or _quoted_marker(value):
        return match.group(0)
    return match.group(1) + '<REDACTED>'


def _quoted_marker(value: str) -> bool:
    """A value that is already one redaction token in its quotes (`"<REDACTED>"`): the quotes stay."""
    return (len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]
            and _MARKERS_ONLY.fullmatch(value[1:-1]) is not None)


_MARKER = r"(?:<REDACTED>|<REDACTED:credential#[1-9][0-9]*>|\[REDACTED\]|<PRIVATE-KEY-REDACTED>)"
_MARKERS_ONLY = re.compile(_MARKER + r"(?:[ \t]+" + _MARKER + r")*")
_MARKER_FIRST = re.compile("(" + _MARKER + r"[ \t]+)(.+)", re.S)


def _replace_enable(match):
    """CISCO_ENABLE_ACCOUNT_SECRET: a marker taken as the first of two tokens stays (verification).

    A later pass (the fixed point of the response chain) sees `enable secret <REDACTED>
    <REDACTED>`; joining both markers would let the 1.0.8 rule take what follows the
    last one (for example the closing quote of a JSON string). Otherwise the value is
    hidden whole; what a later rule of the 1.0.8 chain hid after it stays hidden through
    the floor of that chain (verification, _redact_credentials, redact_response).
    """
    value = match.group(0)[len(match.group(1)):]
    if _MARKERS_ONLY.fullmatch(value):
        return match.group(0)
    first = _MARKER_FIRST.fullmatch(value)
    if first:
        return match.group(1) + first.group(1) + "<REDACTED>"
    return _replace_credential(match)


def _replace_preshared(match: re.Match[str]) -> str:
    text = match.string
    start = text.rfind("\n", 0, match.start()) + 1
    end = text.find("\n", match.end())
    if DYNAMIC_PSK_STATE.fullmatch(text, start, len(text) if end < 0 else end):
        return match.group(0)
    value = match.group(0)[len(match.group(1)):]
    if _CREDENTIAL_MARKER.fullmatch(value) or _quoted_marker(value):
        return match.group(0)
    return match.group(1) + "<REDACTED>"


def _replace_quoted(match: re.Match[str]) -> str:
    return match.group("prefix") + '"<REDACTED>"'


def _quoted_only(replace):
    def apply(match: re.Match[str]) -> str:
        if match.string.startswith(('"', "'"), match.end(1)):
            return replace(match)
        return match.group(0)
    return apply


def _wtp_128_length_password_capability(match: re.Match[str]) -> bool:
    value = match.string
    start = value.rfind("\n", 0, match.start()) + 1
    end = value.find("\n", match.end())
    line = value[start:len(value) if end < 0 else end]
    return re.fullmatch(r"[ \t]*128-length passwd[ \t]*:[ \t]*enabled[ \t]*\r?", line) is not None


def _replace_bare(match: re.Match[str]) -> str:
    if _wtp_128_length_password_capability(match):
        return match.group(0)
    return match.group("prefix") + "<REDACTED>"


def _next_label(value: str, position: int, chunk: int) -> re.Match[str] | None:
    while position < len(value):
        found = SECRET_LABEL.search(value, position, min(len(value), position + chunk + LABEL_OVERLAP))
        if found is not None:
            return found
        position += chunk
    return None


def _assigned(pattern: re.Pattern[str], replace, value: str, chunk: int = LABEL_CHUNK) -> str:
    value = value if isinstance(value, Marked) else str.__str__(value)
    changes = _assigned_changes(pattern, replace, value, chunk)
    return edits(value, changes) if changes or not isinstance(value, Marked) else value


def _assigned_changes(pattern: re.Pattern[str], replace, value: str, chunk: int = LABEL_CHUNK) -> list:
    changes, cursor, position = [], 0, 0
    while True:
        label = _next_label(value, position, chunk)
        if label is None:
            break
        start = label.start()
        match = None
        if start - 1 >= cursor and value[start - 1] in "\"'":
            match = pattern.match(value, start - 1)
        if match is None:
            match = pattern.match(value, start)
        if match is None:
            position = start + 1
            continue
        changes.append((match.start(), match.end(), replace(match)))
        cursor = position = match.end()
    return changes


# CSI and bounded, terminated ANSI strings on one line, then single ESC
# controls. An unfinished/overlong string loses only its ESC introducer.
ANSI_STRING_LIMIT = 4096
ANSI_CONTROL = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]"
    rf"|\][^\x07\x1b\r\n]{{0,{ANSI_STRING_LIMIT}}}(?:\x07|\x1b\\)"
    rf"|[PX^_][^\x1b\r\n]{{0,{ANSI_STRING_LIMIT}}}\x1b\\"
    r"|[ -/]*[0-~])"
)
C0_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f]")


def strip_terminal_controls(value: str) -> str:
    """Drop terminal escape sequences, C0 controls except newline and tab and the Unicode format characters
    (``netops.redaction.FORMAT_CONTROL``: bidi controls, zero-width characters), so none of them hides a label from a
    rule or reorders the text for a reader."""
    return sub(FORMAT_CONTROL, "", sub(C0_CONTROL, "", sub(ANSI_CONTROL, "", value)))



# FortiOS/FortiADC's SNMP `name` is the v1/v2c credential, not an object label.
_SNMP_CONTEXTS = {('system snmp community',), ('switch-controller snmp-community',),
    ('switch-controller managed-switch', 'snmp-community'), ('wireless-controller snmp', 'community')}
_SNMP_PREFIX = r'[ \t]*(?:\x1b\[[0-?]*[ -/]*[@-~][ \t]*)*'
_SNMP_VALUE = re.compile(r"(?:\"(?:\\[\s\S]|[^\"\\])*(?:\"|\Z)|'(?:[^'])*(?:'|\Z)|[^\r\n]*)[^\r\n]*")
_SNMP_LINE = re.compile(r'(?im)^(' + _SNMP_PREFIX +
                        r')(config[ \t]+[^\r\n]+|end[ \t]*|set[ \t]+(?:community|name)[ \t]+)')
_CREDENTIAL_MARKER = re.compile(r'<REDACTED:credential#[1-9][0-9]*>')
_EXOS_COMMUNITY = re.compile(r'(?im)^(' + _SNMP_PREFIX + r'configure[ \t]+(?:snmp[ \t]+(?:add|delete)[ \t]+community[ \t]+(?:readonly|readwrite|<REDACTED>|\[REDACTED\])|snmpv3[ \t]+(?:add|delete)[ \t]+community)[ \t]+)[^\r\n]+')


def _snmp_spans(value):
    stack, spans, cursor, snmp_depth = [], [], 0, 0
    # A same-length view gives CR line starts the fast multiline anchor while
    # every captured position still indexes the untouched original string.
    lines = value.replace("\r", "\n")
    contextual = [match.span("value") for match in SNMP_HOST_COMMUNITY.finditer(lines)]
    for match in SNMP_LABELED_COMMUNITY.finditer(lines):
        start, end = match.span("value")
        if pager := _NXOS_SNMP_PAGER_SUFFIX.search(lines, start, end):
            newline = lines.find("\n", end)
            if not lines[end:len(lines) if newline == -1 else newline].strip():
                end = pager.start()
        if start < end:
            contextual.append((start, end))
    contextual.extend((match.end(1), match.end()) for match in COMMUNITY_VALUE_SECRET.finditer(lines))
    contextual.extend(junos_snmp_communities(value))
    for start, end in contextual:
        credential = value[start:end]
        if not _MARKERS_ONLY.fullmatch(credential) and not _quoted_marker(credential):
            spans.append((start, end, 'community'))
    for match in _SNMP_LINE.finditer(lines):
        if match.start() < cursor:
            continue
        command = match.group(2).lower()
        if command.startswith('config'):
            section = ' '.join(command.split()[1:])
            stack.append(section)
            snmp_depth += bool(FORTINET_SNMP_SECTION.match(section))
        elif command.strip() == 'end':
            if stack:
                snmp_depth -= bool(FORTINET_SNMP_SECTION.match(stack.pop()))
        elif command.split()[1] == 'community':
            end = lines.find('\n', match.end())
            end = len(value) if end < 0 else end
            credential = value[match.end():end].strip()
            if (credential and not _bgp_set_community(credential, snmp_context=bool(snmp_depth))
                    and credential != '<REDACTED>' and not _CREDENTIAL_MARKER.fullmatch(credential)):
                spans.append((match.end(), end, 'community'))
        elif any(tuple(stack[-len(context):]) == context for context in _SNMP_CONTEXTS):
            found = _SNMP_VALUE.match(value, match.end())
            if found is not None:
                cursor = found.end()
                if not _CREDENTIAL_MARKER.fullmatch(found.group().strip()) and found.group().strip() != '<REDACTED>':
                    spans.append((match.end(), found.end(), None))
    for match in _EXOS_COMMUNITY.finditer(lines):
        credential = match.group()[len(match.group(1)):].strip()
        if credential != '<REDACTED>' and not _CREDENTIAL_MARKER.fullmatch(credential):
            spans.append((match.end(1), match.end(), 'community'))
    return spans


def _mark_snmp(value):
    if isinstance(value, str):
        if value.lstrip()[:1] in ('{', '['):
            try:
                from .proxy_sanitize import _unique_pairs
                decoded = loads(value, object_pairs_hook=_unique_pairs)
            except (ValueError, RecursionError):
                decoded = None
            if isinstance(decoded, (dict, list)):
                # Keep the original serialization: only translate string-token ranges.
                from netops.redaction_spans import _JSON_STRING, _boundaries
                spans = []
                for token in _JSON_STRING.finditer(value):
                    child = _mark_snmp(loads(token.group()))
                    if isinstance(child, Marked):
                        bounds = _boundaries(token.group())
                        spans.extend((token.start() + bounds[a], token.start() + bounds[b], kind)
                                     for a, b, kind in child.spans)
                return Marked(value, spans) if spans else value
        spans = _snmp_spans(value)
        return Marked(value, spans) if spans else value
    if isinstance(value, dict):
        return {_mark_snmp(key): _mark_snmp(child) for key, child in value.items()}
    if isinstance(value, list):
        return [_mark_snmp(child) for child in value]
    return value


def _mask_snmp(value):
    if isinstance(value, str):
        return mask(value)
    if isinstance(value, dict):
        return {_mask_snmp(key): _mask_snmp(child) for key, child in value.items()}
    if isinstance(value, list):
        return [_mask_snmp(child) for child in value]
    return value


def redact_snmp_credentials(value: str) -> str:
    return _mask_snmp(_mark_snmp(value))


def _account_edits(text: str, cache: dict) -> list:
    """Account-rule edits of one decoded string as (start, end, replacement).

    Every rule match stays its own edit in the string's own offsets, so text between
    two edits (and any original range in it) is kept exactly; a nested JSON document
    is edited inside its own string tokens only. Each distinct string is cleaned once.
    """
    if text not in cache:
        changes = []
        if _ACCOUNT_HINT.search(text):
            changes = _json_account_edits(text, cache)
            if changes is None:
                changes = _line_account_edits(text)
        cache[text] = sorted(changes)
    return cache[text]


def _line_account_edits(text: str) -> list:
    changes = []
    for pattern in _ACCOUNT_SECRETS:
        replace = _ACCOUNT_REPLACE.get(pattern, _replace_credential)
        for match in pattern.finditer(text):
            replacement = replace(match)
            if replacement != match.group(0):
                changes.append((match.start(), match.end(), replacement))
    # A decoded string can hold a username command wrapped at any separator.
    # The current line rules handle quoted values and types first.
    if "username" not in text.lower():
        return changes
    occupied = sorted((start, end) for start, end, _ in changes)
    window = 0
    for match in CISCO_USER_SECRET.finditer(text):
        start = match.end(1)
        if type_field := _WRAPPED_ACCOUNT_TYPE.match(text, start):
            start = type_field.end()
        credential = _ACCOUNT_VALUE.match(text, start)
        if not credential or _MARKERS_ONLY.fullmatch(credential[0]) or _quoted_marker(credential[0]):
            continue
        end = credential.end()
        while window < len(occupied) and occupied[window][1] <= start:
            window += 1
        if window == len(occupied) or occupied[window][0] >= end:
            changes.append((start, end, "<REDACTED>"))
    return changes


def _json_account_edits(text: str, cache: dict) -> list | None:
    """Translate the edits of each JSON string token into document offsets.

    None when ``text`` is not a JSON object or array. The line rules never run over
    the raw text of a document (verification): `enable` may follow a space inside a
    string, and its value would take the closing quote (`{"c": "  enable secret 5 x"}`).
    The rules anchored to a line start cannot match the raw text of a valid document.
    """
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        decoded = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(decoded, (dict, list)):
        return None
    from netops.redaction_spans import _JSON_STRING, _boundaries
    changes = []
    for token in _JSON_STRING.finditer(text):
        inner = _account_edits(json.loads(token.group()), cache)
        if inner:
            bounds, ascii_only = _boundaries(token.group()), token.group().isascii()
            changes.extend((token.start() + bounds[start], token.start() + bounds[end],
                            json.dumps(replacement, ensure_ascii=ascii_only)[1:-1])
                           for start, end, replacement in inner)
    return changes


def _account_credentials(value):
    """Account, `enable secret|password` and AAA credential lines, also inside JSON string tokens.

    The rules are anchored to a CLI line start (`enable` also after whitespace or a
    prompt), which a JSON-escaped newline or a string's opening quote is not. In a
    JSON object or array only the matched credential text inside a string token is
    re-encoded, so the rest of the document and its original ranges are kept.
    """
    if not _ACCOUNT_HINT.search(value):
        return value
    try:
        changes = _json_account_edits(value, {})
    except RecursionError:
        raise ValueError('redaction could not be verified; output withheld') from None
    if changes is None:
        for pattern in _ACCOUNT_SECRETS:
            value = sub(pattern, _ACCOUNT_REPLACE.get(pattern, _replace_credential), value)
        return value
    return edits(value, changes) if changes else value


def _known_in_document(value, normalized):
    """Leave known values in a JSON document to the structured proxy and worker rules."""
    if not normalized or not json_envelope(value):
        return False
    if not any(secret in value or json.dumps(secret)[1:-1] in value for secret in normalized):
        return False
    try:
        return isinstance(json.loads(value), (list, dict))
    except (ValueError, RecursionError):
        return False


def _replace_known(value, normalized):
    if not _known_in_document(value, normalized):
        for secret in normalized:
            value = replace(value, secret, "<REDACTED>")
    return value


def _redact_1_0_8(value: str, normalized: tuple[str, ...]) -> str:
    """The order and the replacements of the released 1.0.8 ``_redact_credentials``.

    Used only to compute the floor. Since 1.0.18 it reads today's shared expressions, which hide only
    secret-class values (`community` only in SNMP syntax, ENC only as a FortiOS value, an account line's
    hash value, labels outside words), so the floor keeps every secret-class value the 1.0.8 order hid
    and no network fact (docs/security/secret-classes.md). The frozen 1.0.8 copies of the tests
    (tests/release_1_0_8_chain.py) stay references for secret-class values only (tests/support/secret_floor.py)."""
    value = _replace_known(value, normalized)
    value = sub(PRIVATE_PEM, "<PRIVATE-KEY-REDACTED>", value)
    # Quoted values go first, so that an ENC or bearer token cannot consume their closing quote.
    value = sub(SNMP_CLI_SECRET, _quoted_only(lambda match: match.group(1) + "<REDACTED>"), value)
    value = sub(PRESHARED_SECRET, _quoted_only(_replace_preshared), value)
    value = sub(CLI_OPTION_SECRET, _quoted_only(lambda match: match.group(1) + "<REDACTED>"), value)
    value = _assigned(ASSIGNED_QUOTED_SECRET, _replace_quoted, value)
    value = sub(FORTI_ENC, _replace_forti_enc, value)
    value = sub(SHADOW_HASH, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(CISCO_ENABLE_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(CISCO_USER_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(SNMP_CLI_SECRET, _replace_snmp_cli, value)
    # A status label can be followed by a pasted SNMP command. Keep its explicit value in the floor.
    value = sub(COMMUNITY_VALUE_SECRET, _replace_credential, value)
    value = sub(SNMP_STATUS_SECRET, _replace_credential, value)
    value = sub(CISCO_TYPE7_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(PRESHARED_SECRET, _replace_preshared, value)
    value = sub(RUCKUS_PASSPHRASE, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(CLI_OPTION_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(BEARER_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = _assigned(ASSIGNED_BARE_SECRET, _replace_bare, value)
    return value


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
    joined = []
    for start, end in sorted(pieces):
        if joined and start <= joined[-1][1]:
            joined[-1] = (joined[-1][0], max(end, joined[-1][1]))
        else:
            joined.append((start, end))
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


def _floor_1_0_8_ranges(value: str, normalized: tuple[str, ...]) -> list:
    """Original-input ranges the released 1.0.8 credential rules hide."""
    return _hidden_ranges(value, lambda marked: _redact_1_0_8(marked, normalized))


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


def _later_layers(value, normalized: tuple[str, ...], typed: bool):
    """The layers after ``redact()`` on the way to the AI client: the proxy (released 1.0.8
    rules when ``typed`` is false) and the product, with tracked ranges."""
    from .proxy_sanitize import _sanitize_object
    proxied = _atomize(_sanitize_object(_atomize(value), normalized, typed=typed))
    return _tracked_product()(proxied, normalized)[0]


def _cut(value, max_bytes: int):
    """The prefix of ``value`` (text or ``Marked``) within ``max_bytes`` UTF-8 bytes, cut as the
    diagnostics cut their output (``text.encode()[:max_bytes].decode(errors="ignore")``);
    ``value`` itself when it fits."""
    plain = str.__str__(value)
    kept = len(plain.encode("utf-8")[:max_bytes].decode("utf-8", "ignore"))
    if kept >= len(plain):
        return value
    return edits(value, [(kept, len(plain), "")]) if isinstance(value, Marked) else plain[:kept]


def _redact_credentials(value: str, normalized: tuple[str, ...], cut_bytes: int | None = None) -> str:
    """Current credential rules for ``redact``, never weaker than the 1.0.8 chain (verification).

    The output of ``redact()`` goes on through the proxy and the product (e.g. a
    diagnostic's ``untrusted_device_output``). The released 1.0.8 chain of that path
    (Helper 1.0.8 rules, proxy 1.0.8, product) runs over the input with origin ranges;
    every character it hides is hidden on this path too (_covering_floor):
    - the floor of the Helper 1.0.8 rules alone is carried as before: the current rules
      run over the original input with it as floor ranges and the surviving ones are
      masked at the end, so no rule loses an anchor to an earlier mask;
    - a character that the 1.0.8 proxy or product hid and that the current chain
      (this output, the current proxy, the product) leaves visible joins that floor, so
      ``redact()`` masks it itself; if that is not enough, the whole 1.0.8 chain floor;
    - when the current rules give the text of the 1.0.8 Helper rules, nothing is computed:
      the later layers get the input they got in 1.0.8.
    In a JSON document whose 1.0.8 result keeps its shape, the floor of the later layers
    keeps only string contents (_json_value_floor), as in redact_response.

    ``cut_bytes`` (verification): the caller sends only the first ``cut_bytes`` UTF-8 bytes of
    the output on (a diagnostic's ``max_bytes``). A cut can remove context that a later layer
    needs (the END line of a private key), so the floor must not depend on the later layers
    seeing the whole output:
    - the floor also takes what the 1.0.8 chain hid with the same cut (the 1.0.8 Helper
      output cut to ``cut_bytes``, then the 1.0.8 proxy and the product);
    - when the output is longer than ``cut_bytes``, every floor character is masked in the
      output itself, so every prefix hides the whole floor, whatever the later layers do;
    - an output within ``cut_bytes`` is not cut and keeps the guarantee above.
    The fast path gives the 1.0.8 Helper text: the same cut gives the 1.0.8 prefix.
    """
    plain = str.__str__(value)
    current = _redact_current(plain, normalized)
    if not _ACCOUNT_HINT.search(plain) or current == _redact_1_0_8(plain, normalized):
        # The same text as the 1.0.8 rule order gives, or no account text: without an account rule the current
        # rules differ from that order only by the secret-class rules of 1.0.18, which replace values only; the proxy
        # keeps its own floor of the 1.0.8 proxy and the product (proxy_sanitize._sanitize_text).
        return current
    helper = _redact_1_0_8(_origin(plain), normalized)
    base = _unclaimed(plain, helper)
    released_result = _later_layers(helper, normalized, False)
    released = _json_value_floor(plain, _unclaimed(plain, released_result), released_result)
    released = _union(base, released)
    if cut_bytes is not None:
        cut = _cut(helper, cut_bytes)
        if cut is not helper:
            # What the 1.0.8 proxy and product hid of the cut 1.0.8 Helper output.
            released = _union(released, _subtract(_unclaimed(plain, _later_layers(cut, normalized, False)),
                                                   _unclaimed(plain, cut)))

    def layer(text):
        if not base:
            return _redact_current(text, normalized)
        return _mask_kept(_redact_current(_floored(text, base, _FLOOR), normalized), _FLOOR)

    if not _subtract(released, base):
        # The output itself hides the whole floor (base): every prefix does too.
        return str.__str__(layer(plain))
    covered = _covering_floor(plain, released, layer(_origin(plain)),
                              lambda text: _later_layers(text, normalized, True))
    if cut_bytes is not None and _cut(covered, cut_bytes) is not covered:
        # The output will be cut: it hides the whole floor itself, not through later layers.
        covered = _mask_origin(covered, released)
    return str.__str__(covered)


def _redact_current(value: str, normalized: tuple[str, ...]) -> str:
    value = _replace_known(value, normalized)
    value = sub(PRIVATE_PEM, "<PRIVATE-KEY-REDACTED>", value)
    # Quoted values go first, so that an ENC or bearer token cannot consume their closing quote.
    value = sub(PASSPHRASE_ASSIGNMENT, _quoted_only(_replace_value), value)
    value = sub(SNMP_CLI_SECRET, _quoted_only(lambda match: match.group(1) + "<REDACTED>"), value)
    value = sub(PRESHARED_SECRET, _quoted_only(_replace_preshared), value)
    value = sub(CLI_OPTION_SECRET, _quoted_only(lambda match: match.group(1) + "<REDACTED>"), value)
    # Before ENC/bearer/type-7 rules, which could split a quoted or escaped value.
    value = sub(CISCO_MANAGEMENT_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = _account_credentials(value)
    value = _http_credentials(value)
    value = _linux_credentials(value)
    value = _mask_log_values(value, SNMP_BAD_COMMUNITY)
    value = _assigned(ASSIGNED_QUOTED_SECRET, _replace_quoted, value)
    value = sub(FORTI_ENC, _replace_forti_enc, value)
    value = sub(SHADOW_HASH, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(CISCO_ENABLE_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(SNMP_CLI_SECRET, _replace_snmp_cli, value)
    # Before the status rule, which could take the `snmp-server` of an SNMP command as its value.
    value = sub(COMMUNITY_VALUE_SECRET, _replace_credential, value)
    value = sub(SNMP_STATUS_SECRET, _replace_credential, value)
    value = sub(PRESHARED_SECRET, _replace_preshared, value)
    value = sub(CISCO_TYPE7_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(PASSPHRASE_ASSIGNMENT, _replace_value, value)
    value = sub(RUCKUS_PASSPHRASE, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(CLI_OPTION_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(BEARER_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = _assigned(ASSIGNED_BARE_SECRET, _replace_bare, value)
    return _credential_attributes(_redact_labeled_values(value))


def _redact_labeled_values(value):
    """The value after routing_key, service_key or activation-code that Core classifies as a secret (1.0.19,
    netops_core.secret_classes.labeled_redaction_spans: plain and escaped JSON, free text), as the gateway and the
    FortiOS value rules mask it. Idempotent: a placeholder is never masked again."""
    spans = labeled_redaction_spans(str.__str__(value))
    return edits(value, [(start, end, "<REDACTED>") for start, end in spans]) if spans else value


def _credential_attributes(value):
    """The last step (class credential-attribute, netops_core.credential_attributes): the value of a ``set
    <attribute> <value>`` configuration line (FortiOS/FortiADC inside a ``config`` block, Junos display set) whose
    attribute names a credential. Idempotent: a placeholder of an earlier rule is never masked again."""
    plain = str.__str__(value)
    if "set" not in plain:
        return value
    forti = credential_attributes.forti_context(plain)
    rests = _private_key_rests(plain, forti)
    if rests:
        value = edits(value, rests)
    return sub(credential_attributes.SET_LINE,
               lambda match: credential_attributes.mask_set_line(match.group(0), lambda: "<REDACTED>",
                                                                 forti=forti)[0], value)


_PRIVATE_KEY_ARMOR = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")


def _private_key_rests(plain, forti):
    """(start, end, placeholder) for the rest of every private key block whose BEGIN armor lies in a ``set`` line value
    that class credential-attribute masks: the step masks the armor with the value, so the later layers (the proxy and
    the product, whose KEY_BEGIN also reads `RSAPRIVATE KEY`) no longer see where the block starts and would show its
    body on the next lines. The block (LOG_PRIVATE_PEM, up to its END armor or the end of the text) after the end of
    that line is hidden here; the step then only adds masks to what the later layers hide."""
    changes = []
    for block in LOG_PRIVATE_PEM.finditer(plain):
        line_start = plain.rfind("\n", 0, block.start()) + 1
        line = credential_attributes.SET_LINE.match(plain, line_start)
        if line is None or line.end() <= block.start():
            continue
        rest = plain.find("\n", line.end())
        if rest < 0 or rest + 1 >= block.end():
            continue   # the whole block lies on the masked line
        masked, count = credential_attributes.mask_set_line(line.group(0), lambda: "<REDACTED>", forti=forti)
        if count and not _PRIVATE_KEY_ARMOR.search(masked):
            changes.append((rest + 1, block.end(), "<PRIVATE-KEY-REDACTED>"))
    return changes


def redact(text: object, secrets: Iterable[str] = (), limit: int | None = None,
           cut_bytes: int | None = None) -> str:
    """Redact credentials; control-bearing diagnostics need the complete chain.

    ``cut_bytes``: the caller sends on only the first ``cut_bytes`` UTF-8 bytes of the result
    (verification); the result then keeps the 1.0.8 floor in every such prefix
    (``_redact_credentials``). The complete chain (``redact_response``) already masks its
    floor in its own output, after its last layer, so a prefix keeps it too.
    """
    normalized = tuple(sorted({str(item) for item in secrets if len(str(item).encode("utf-8")) >= 3}, key=len, reverse=True))
    value = str(text)
    from .proxy_sanitize import _contains_snmp
    if C0_CONTROL.search(value) or _contains_snmp(value) or _known_in_document(value, normalized):
        # The complete chain; see redact_response for its complete passes.
        value = redact_response(value, normalized)
    else:
        # Two passes, both used (verification): the 1.0.8 rules with origin ranges give
        # the floor, the current rules give the text (carrying that floor if any).
        value = _redact_credentials(value, normalized, cut_bytes)
    if limit is not None and len(value) > limit:
        raise ValueError("redacted output exceeds the explicit limit")
    return value


_TRACKED_PRODUCT = []


def _tracked_product():
    """The product redaction (``netops.redaction``) with this module's span operations.

    A private instance of the installed module file: the same code and expressions,
    only ``edits/sub/replace/loads/dumps`` carry tracked ranges in one pass. The
    imported product module itself is not changed.
    """
    if not _TRACKED_PRODUCT:
        import importlib.util
        from netops import redaction
        spec = importlib.util.spec_from_file_location("netops_helper._tracked_redaction", redaction.__file__)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.edits, module.sub, module.replace, module.loads, module.dumps = edits, sub, replace, loads, dumps
        _TRACKED_PRODUCT.append(module.redact)
    return _TRACKED_PRODUCT[0]


def _proxy_1_0_8(value, secrets):
    """The released 1.0.8 proxy rules: the current proxy without CISCO_TYPED_SECRET (since 1.0.18 with the
    secret-class community, ENC, shadow and label rules shared with the current proxy).

    Since 1.0.8 the proxy changed only by that rule (verification) and by the
    span operations, which give the same results. The 1.0.8 floor chain uses this, so a
    new proxy rule cannot weaken its own reference (verification).
    """
    from .proxy_sanitize import _sanitize_object
    return _sanitize_object(value, secrets, typed=False)


def _settle_response(value, secrets, *, helper=False, credentials=None, proxy=None):
    """Run the pre-SNMP layers to a fixed point on the same document."""
    from netops.redaction import redact as product_redact
    from .proxy_sanitize import _sanitize_object

    credentials = credentials or _redact_current
    proxy = proxy or _sanitize_object
    normalized = tuple(sorted({str(item) for item in secrets if len(str(item).encode("utf-8")) >= 3}, key=len, reverse=True))
    for _ in range(8):
        original = credentials(value, normalized) if helper else value
        proxied = _atomize(proxy(_atomize(original), secrets))
        product = _tracked_product() if _tracks(proxied) else product_redact
        cleaned = product(proxied, secrets)[0]
        if cleaned == value:
            return value
        value = cleaned
    raise ValueError('redaction could not be verified; output withheld')


_SIMPLE_SNMP_VALUE = re.compile(r"([\"']?)([A-Za-z0-9_-]+)\1")
_WORKER_ANCHOR_ENDS = ('password', 'passwd', 'secret', 'token', 'community',
                       'set', 'encrypted', 'passphrase', 'auth-pwd', 'priv-pwd')


def _needs_worker_before_mask(value, secrets):
    # A single alphanumeric CLI value cannot contain a worker rule's syntax or
    # remove a line boundary. Exclude even suffixes that could be an anchor for
    # a cross-line worker match; all complex values keep the complete raw floor.
    if secrets:
        return True
    if isinstance(value, Marked):
        for start, end, _ in value.spans:
            match = _SIMPLE_SNMP_VALUE.fullmatch(value[start:end])
            if match is None or match.group(2).lower().endswith(_WORKER_ANCHOR_ENDS):
                return True
    elif isinstance(value, dict):
        return any(_needs_worker_before_mask(key, secrets) or _needs_worker_before_mask(child, secrets)
                   for key, child in value.items())
    elif isinstance(value, list):
        return any(_needs_worker_before_mask(child, secrets) for child in value)
    return False


def _mark_tracked(value):
    """``_mark_snmp`` that keeps the tracked (floor/origin) ranges of a string."""
    tracks = _tracks(value)
    if not tracks:
        return _mark_snmp(value)
    plain = str.__str__(value)
    marked = _mark_snmp(plain)
    return Marked(plain, (marked.spans if isinstance(marked, Marked) else ()) + tracks)


def _mask_tracked(value):
    """``_mask_snmp`` that keeps the tracked ranges of a string: the same text, the
    credential ranges masked exactly as ``mask`` masks them."""
    tracks = _tracks(value)
    if not tracks:
        return _mask_snmp(value)
    plain = str.__str__(value)
    regular = [span for span in value.spans if not isinstance(span[2], Track)]
    merged = []
    for start, end, kind in sorted(regular, key=lambda span: span[:2]):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]),
                          'community' if 'community' in (kind, merged[-1][2]) else None)
        else:
            merged.append((start, end, kind))
    result = edits(Marked(plain, tracks), [
        (a, b, '<REDACTED>' if kind == 'community' else '<REDACTED:credential#%d>' % index)
        for index, (a, b, kind) in enumerate(merged, 1)])
    if str.__str__(result) != mask(Marked(plain, regular)):
        raise ValueError('redaction could not be verified; output withheld')
    return result


def _snmp_response(value, secrets, *, helper=False, credentials=None, proxy=None):
    # Context is captured before legacy rules can consume quotes or block headers.
    # Track only actual credential ranges through their unchanged legacy chain.
    from .proxy_sanitize import _contains_snmp
    original = _mark_tracked(value) if _contains_snmp(value, document=True) else value
    if not helper:
        from .proxy_sanitize import _sanitize_object
        cleaned = _sanitize_object(original, secrets)
        if (isinstance(original, Marked) and original.spans and cleaned == original
                and not _needs_worker_before_mask(cleaned, secrets)):
            return _mask_snmp(cleaned)
    settled = _settle_response(original, secrets, helper=helper, credentials=credentials, proxy=proxy)
    for _ in range(8):
        cleaned = _mask_tracked(settled)
        if cleaned == settled:
            return cleaned
        # Legacy matches can remove a CR/newline and extend a community's
        # remaining line. Recheck only after a change, after preserving its floor.
        settled = _mark_tracked(_settle_response(cleaned, secrets, helper=helper, credentials=credentials,
                                                 proxy=proxy))
    raise ValueError('redaction could not be verified; output withheld')


def _response_chain(text, secrets, credentials, proxy=None):
    """The complete response chain (Helper credential rules, proxy, product, SNMP mask)."""
    text = _snmp_response(text, secrets, helper=True, credentials=credentials, proxy=proxy)
    cleaned = strip_terminal_controls(text)
    return (_snmp_response(cleaned, secrets, helper=True, credentials=credentials, proxy=proxy)
            if cleaned != text else text)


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


def redact_response(text: str, secrets: Iterable[str] = ()) -> str:
    """Capture original SNMP ranges and preserve the secret-class floor of the 1.0.8 rule order.

    Preserve the raw-input floor before cleaning terminal controls; repeat the
    complete chain on the cleaned text so controls cannot disguise a label.

    The chain runs with the current credential and proxy rules. Where the 1.0.8 rule
    order gives the same text and ranges at every Helper step and every proxy step
    (verification: the proxy has a new rule too), the complete 1.0.8 chain reaches the
    same result. Otherwise the characters the complete 1.0.8 chain
    hides are found by original offset and masked after the last layer of the
    current chain, which itself runs unchanged (verification). Since 1.0.18 both chains
    share the secret-class expressions, so the floor holds secret-class values only.
    In a JSON document the floor keeps only string contents (``_json_value_floor``):
    the document is not withheld for a floor on its structure (1.0.18).
    """
    secrets = tuple(secrets)
    state = {}

    # Complete chains (verification): (1) the current chain; once the rules differ,
    # (2) the complete 1.0.8 chain with origin ranges, computed at the first
    # difference; (3) the current chain carrying the floor, only for a partial
    # floor. Until verification, (1) always ran to its end and, with a partial floor,
    # its text served only to be compared with the text of (3). (3) runs the same
    # functions on the same text: the span operations give the text of the plain
    # operations and a floor range never changes text (since 1.0.18 a floor part that
    # cannot follow a JSON string token is dropped by ``loads``). So
    # (1) now stops at the first difference when the floor is partial; the
    # differential test in test_response_json_account_floor.py compares both
    # algorithms. Without a floor or with a floor over the whole input, (1) is the
    # result and runs to its end as before. No other complete chain repeats work.
    #
    # The 1.0.8 chain uses the released Helper rules and the released proxy rules
    # (_proxy_1_0_8, verification): a new proxy rule that removes an anchor of a later
    # rule cannot weaken the reference. A difference at a proxy step starts it as a
    # difference at a Helper step does; the proxy is compared only after its new rule
    # changed text (otherwise both proxies give the same result). The masked result of
    # (3) runs through the current chain to its fixed point (_settle_floor_result).
    def reference():
        released = []

        def chain(marked):
            released.append(_response_chain(marked, secrets, _redact_1_0_8, _proxy_1_0_8))
            return released[0]

        floor = state["floor"] = _hidden_ranges(text, chain)
        if floor and floor != [(0, len(text))]:
            state["released"] = released[0] if released else None
            raise _PartialFloor

    def watched(value, normalized):
        result = _redact_current(value, normalized)
        if "floor" not in state and _coverage(_redact_1_0_8(value, normalized)) != _coverage(result):
            reference()
        return result

    def watched_proxy(value, proxy_secrets):
        from .proxy_sanitize import _sanitize_object
        changes = []
        result = _sanitize_object(value, proxy_secrets, typed_changes=changes)
        if changes and "floor" not in state and not _same_coverage(_proxy_1_0_8(value, proxy_secrets), result):
            reference()
        return result

    try:
        result = _response_chain(text, secrets, watched, watched_proxy)
    except _PartialFloor:
        return _floor_response(text, secrets, state["floor"], state["released"])
    if state.get("floor") == [(0, len(text))]:
        # The released chain withheld the complete input (e.g. a JSON key with
        # `set password`). Keep that decision before JSON decoding can discard
        # floor ranges on numbers, booleans, null or document punctuation.
        return dumps('[REDACTED]')
    return result


class _PartialFloor(Exception):
    """Internal: stop the plain current chain, the floor-tracking chain follows."""


def _floor_response(text, secrets, floor, released):
    """The current chain carrying the 1.0.8 floor, masked after its last layer."""
    plain = str.__str__(text)
    floor = _json_value_floor(plain, floor, released)
    tracked = _response_chain(Marked(plain, [(start, end, _FLOOR) for start, end in floor]), secrets, _redact_current)
    return _settle_floor_result(_mask_floor(tracked), secrets)


def _settle_floor_result(text, secrets):
    """The masked floor result, run through the current chain to its fixed point (verification).

    The floor is masked after the last layer, so a layer can still change the masked
    text (`set passwd <REDACTED>` for the product, a line joined by a masked line break
    for the proxy, a renumbered SNMP token). Each pass only replaces text with redaction
    tokens; a result that does not settle is withheld.
    """
    for _ in range(8):
        again = str.__str__(_response_chain(text, secrets, _redact_current))
        if again == text:
            return text
        text = again
    raise ValueError('redaction could not be verified; output withheld')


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
    tokens = [(match.start(), match.end()) for match in _spans._JSON_STRING.finditer(text)]
    # Only a floor between string tokens, or on a string that holds a JSON document, needs a reduction.
    if (not any(True for start, end in floor for _ in _outside(text, start, end, tokens))
            and not any(_json_container(json.loads(text[a:b])) is not None
                        for a, b in (tokens[index] for index in _touched(tokens, floor)))):
        return floor
    from .proxy_sanitize import _unique_pairs
    try:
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
    from .proxy_sanitize import _unique_pairs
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
    for match, (value, other) in zip(_spans._JSON_STRING.finditer(text), _string_pairs(original, released)):
        nested, other_nested = _json_container(value), _json_container(other)
        if nested is not None and other_nested is not None and _same_shape(nested, other_nested):
            bounds = _spans._boundaries(match.group())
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


# Platform parts of this module, each in its own file. They import the shared
# primitives above, so they are bound here as modules (an import in either order works); the chain above
# reads their rules as attributes when it runs. Every moved name stays importable from this module.
from . import (  # noqa: E402
    sanitize_cisco as _cisco, sanitize_cisco_mgmt as _cisco_mgmt, sanitize_eos as _eos,
    sanitize_exos as _exos, sanitize_forti as _forti, sanitize_ruckus as _ruckus,
)

_MOVED_PARTS = {
    _cisco: (
        '_IOS_COMMAND_START', '_LOG_CISCO_KEY_TYPE', '_LOG_CISCO_KEY_WRAP', '_LOG_CISCO_KEY_WRAP_MAC',
        '_LOG_CISCO_SNMP_USER', '_LOG_CISCO_SNMP_USER_START', '_LOG_CISCO_TRAILING_KEY', '_LOG_COMMAND_CREDENTIAL',
        '_LOG_COMMAND_TRAILING_CREDENTIAL', '_LOG_NXOS_AUDIT', '_LOG_NXOS_CREDENTIAL'
    ),
    _cisco_mgmt: (
        'NXOS_SNMP_COMMUNITY_NOTE', '_IOS_MGMT_ADDR', '_IOS_MGMT_DNS', '_IOS_MGMT_HEX_ID',
        '_IOS_MGMT_NAME', '_IOS_MGMT_PAGER', '_IOS_MGMT_PATTERNS', '_IOS_MGMT_REFUSAL', '_IOS_MGMT_REMOTE_HEADER',
        '_IOS_MGMT_REMOTE_ROW', '_IOS_MGMT_REQUIRED', '_IOS_MGMT_ROWS', '_IOS_MGMT_TIME', '_IOS_RADIUS_COUNTER',
        '_NXOS_SNMP_BLOCK_START', '_NXOS_SNMP_KNOWN_HEADER', '_NXOS_SNMP_LABELLED',
        '_NXOS_SNMP_NAME', '_NXOS_SNMP_ROLE_NOTICE', '_NXOS_SNMP_SECTION_HEADING', '_NXOS_SNMP_SECTION_RULE',
        '_NXOS_SNMP_STATUS_LINE', '_NXOS_SNMP_VALUE_LINE', '_NX_G95_AAA_COUNTER', '_NX_G95_AAA_GROUP',
        '_NX_G95_AAA_STATS', '_NX_G95_DATE', '_NX_G95_DNS_HEADER', '_NX_G95_DNS_VRF_HEADER',
        '_NX_G95_DNS_VRF_SERVER', '_NX_G95_HOST_ROW', '_NX_G95_IPS', '_NX_G95_LINE', '_NX_G95_LINES',
        '_NX_G95_NAME', '_NX_G95_PAGER', '_NX_G95_REQUIRED', '_NX_G95_SESSION_COUNT', '_NX_G95_SESSION_HEADER',
        '_NX_G95_SESSION_ROW', '_NX_G95_SNMP_COUNTER', '_NX_G95_SYNTAX',
        '_NX_G95_USERS_HEADER', '_NX_G95_USER_DATE', '_nxos_community_block_known',
        '_nxos_community_block_labelled', '_nxos_dns_addresses', 'nxos_management_output', 'redact_ios_management',
        'redact_nxos_snmp_communities', 'redact_short_nxos_community_values'
    ),
    _eos: ('eos_management_status',),
    _exos: (
        'EXOS_LOG_EMPTY', 'EXOS_LOG_ENTRY', 'EXOS_LOG_TOTAL', '_LOG_EXOS_COMMAND', '_LOG_EXOS_CONTINUATIONS',
        '_LOG_EXOS_CONTINUATION_VALUE', '_LOG_EXOS_CREDENTIAL', '_LOG_EXOS_PRIVACY_ALGORITHM',
        '_LOG_EXOS_SNMP_USER', '_LOG_EXOS_SNMP_USER_START', 'redact_exos_log_commands'
    ),
    _forti: (
        'FORTIOS_IPSEC_KEY_QUERIES', '_FORTIOS_LABELED_KEY', '_FORTIOS_SA_ALG_KEY', '_FORTIOS_SA_KEY',
        '_FORTIOS_SK_KEY', '_LOG_ADC_HTTP_FIELD', '_LOG_ADC_HTTP_HEADER', '_LOG_FORTINET_QUOTED_SET',
        '_LOG_FORTINET_SET', '_LOG_FORTINET_SET_FIELDS', '_LONG_HEX', 'redact_fortios_ipsec_keys'
    ),
    _ruckus: (
        'RUCKUS_CONFIG_SECTIONS', 'RUCKUS_CONFIG_WITHHELD', 'RUCKUS_SECRET_LINE', '_RUCKUS_C1_CONTROL',
        '_RUCKUS_SECRET_STATE', 'redact_ruckus_secrets', 'ruckus_config_allowlist'
    ),
}
_MOVED = {name: module for module, names in _MOVED_PARTS.items() for name in names}


def __getattr__(name):
    module = _MOVED.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(module, name)
