"""Secret redaction for MCP responses and persistent audit metadata."""

from __future__ import annotations

import bisect as bisect
import functools
import json as json
import re
from typing import Iterable
from netops.redaction import (COMMON_CANDIDATE, COMMON_SECRET_FORMS, PASSPHRASE_ASSIGNMENT,
                              common_secret_form_redaction_spans)
from netops.redaction_spans import Marked as Marked, dumps as dumps
from netops import redaction_spans as _spans
from netops_core.disclosure import credential_steps, response_chain as chain, sanitize_rules as rules
from netops_core.disclosure.redaction import FORMAT_CONTROL as FORMAT_CONTROL, PVE_TOKEN as PVE_TOKEN
from netops_core.secret_classes import (
    SNMP_HOST_COMMUNITY, SNMP_LABELED_COMMUNITY, junos_snmp_communities,
    WEBHOOK_PATH_SECRETS as WEBHOOK_PATH_SECRETS,
)


# Span operations of the response chain: the tracked kinds (`Track`) and the windowed passes are the Core's
# (`netops_core.disclosure.tracked_spans`), the same classes as in the product redaction and the Core chain.
from netops_core.disclosure.spans import _touching, loads  # noqa: E402,F401
from netops_core.disclosure.tracked_spans import Track, edits, replace, sub  # noqa: E402,F401
from netops_core.disclosure.response_floor import (  # noqa: E402,F401
    _Origin, _Floor, _FLOOR_DERIVED, _FLOOR,
    _PROXY_FLOOR_DERIVED, _PROXY_FLOOR, _tracks, _atomize,
    _hidden_ranges, _origin, _unclaimed, _subtract,
    _union, _floored, _mask_origin, _covering_floor,
    _REDACTION_TOKEN, _TOKEN_TEXTS, _surviving_floor, _inserted_only,
    _token_piece, _mask_floor, _mask_kept, _cut,
    _coverage, _same_coverage, _same_shape, _json_value_floor,
    _json_container, _string_pairs, _content_ranges, _touched,
    _outside, digest_text,
)
from netops_core.disclosure.sanitize_rules import (  # noqa: F401  (the rules of the Core, under the names this module has always had)
    ANSI_CONTROL, ANSI_STRING_LIMIT, ASSIGNED_BARE_SECRET, ASSIGNED_QUOTED_SECRET, BEARER_SECRET, BGP_COMMUNITY_LIST,
    C0_CONTROL, CLI_OPTION_SECRET, COMMUNITY_VALUE_SECRET, HTTP_AUTHORIZATION, HTTP_COOKIE, HTTP_TOKEN_HEADER,
    LABEL_CHUNK, LABEL_OVERLAP, LOG_PRIVATE_PEM, PRIVATE_PEM, SECRET_LABEL, SHADOW_HASH, SNMP_BAD_COMMUNITY,
    SNMP_CLI_SECRET, SNMP_STATUS_SECRET, URL_QUERY_SECRET, URL_USERINFO, _BEARER_END, _BGP_COMMUNITY_WORD,
    _CREDENTIAL_MARKER, _DOUBLE_QUOTED, _HTTP_BLANK, _HTTP_FIELD_END, _HTTP_JSON_STRING, _HTTP_JSON_VALUE,
    _HTTP_LABEL_START, _HTTP_LINE_END, _HTTP_LIST_ITEM, _HTTP_NOT_CREDENTIAL, _HTTP_QUOTE_OR_ESCAPE, _HTTP_SCHEME,
    _HTTP_SCHEMES, _HTTP_SET_COOKIE_ATTRIBUTES, _HTTP_TEXT_VALUE, _HTTP_TOKEN68, _HTTP_TRAILING_BLANKS,
    _HTTP_VALUE_QUOTE, _LOG_AUTHFAIL_COMMUNITY, _LOG_BAD_COMMUNITY, _LOG_CLI_VALUE, _LOG_COMMAND_END, _LOG_CREDENTIAL,
    _LOG_HTTP_AUTHORIZATION, _LOG_HTTP_AUTH_PARAMETER, _LOG_HTTP_QUERY, _LOG_HTTP_STRUCTURED_AUTH, _LOG_QUOTED,
    _LOG_TACACS_KEY, _LOG_VALUE, _LOG_WEBHOOK_PATHS, _MARKER, _MARKERS_ONLY, _MARKER_FIRST, _SECRET_LABELS,
    _SINGLE_QUOTED, _SNMP_PREFIX, _assigned, _assigned_changes, _authorization_value, _bgp_set_community,
    _cookie_value, _http_credentials, _http_header_edits, _http_json_strings, _http_open_field, _http_value,
    _json_text, _log_value_edit, _mask_http_headers, _masked, _next_label, _quoted_marker, _quoted_only,
    _replace_authorization, _replace_cookie, _replace_credential, _replace_headers, _replace_pve_token,
    _replace_quoted, _replace_snmp_cli, _replace_snmp_user, _replace_value, strip_terminal_controls,
)


_URL_TOKEN_PREFIX = r"(?<=[?&])(?:api[_-]?|access[_-]?)?token="
_URL_TOKEN_VALUE = r"""[^&#\s"']+"""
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


# Labels occasionally returned by management diagnostics; mask their complete value
# before the legacy community rule can consume just the word "name".
CISCO_MANAGEMENT_SECRET = re.compile(
    r"(?im)^([ \t]*(?:(?:SNMP[ \t]+)?community[ \t]+(?:name|string)|"
    r"(?:shared|encryption)[ \t]+(?:key|secret))[ \t]*[:=][ \t]*)"
    r"[^\r\n]*?\S(?=[ \t]*(?:--More--)?[ \t]*\r?$)"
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


@functools.cache
def _fortinet_log_patterns():
    """The patterns of the Fortinet log lines, built once by the plugin from this module's log masking."""
    from . import plugin_host
    return plugin_host.capability("log_patterns", "fortinet")


def _fortinet_log(output: str, platform: str) -> str:
    """The Fortinet branches of the device log redaction: the plugin's rules (FortiOS `set <secret>` lines, and the HTTP
    credentials of a FortiADC log message)."""
    from . import plugin_host
    return plugin_host.plugin_call("sanitize.redact_log", platform, dict(
        output=output, platform=platform, patterns=_fortinet_log_patterns()))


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
        output = _fortinet_log(output, platform)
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

# FortiOS and FortiADC `ENC <value>`: the rule (pattern, decision, replacement) is the Fortinet plugin's
# (`sanitize.FORTI_ENC`, `sanitize.replace_forti_enc`). The plugin is asked when the rule runs, not when this module is
# imported (the plugin host reaches the registry, which imports the engine and the proxy, which import this module).
# A failed lookup is an error of the call: the text is not returned unmasked.
@functools.cache
def _forti_rule(name):
    from . import plugin_host
    if "fortios" not in plugin_host.registry().systems:
        # These rules also protect text embedded in other platforms' responses.
        from netops_core.disclosure import embedded_credentials as shared
        return {"FORTI_ENC": shared.FORTI_ENC, "replace_forti_enc": shared._replace_forti_enc,
                "wtp_128_length_password_capability": shared._wtp_128_length_password_capability}[name]
    return plugin_host.capability("sanitize." + name, "fortios", services=_NO_HOST)


def _forti_enc_pattern():
    return _forti_rule("FORTI_ENC")


def _replace_forti_enc(match):
    return _forti_rule("replace_forti_enc")(match)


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


def redact_linux_radius_clients(text: str) -> str:
    """The shared secret of each RADIUS clients record of a Linux read (the prefix stays); only Linux reads call it."""
    return sub(RADIUS_CLIENT_SECRET, _replace_value, text)


def _linux_credentials(value):
    value = sub(WIREGUARD_KEY, _replace_value, value)
    value = sub(XFRM_KEY, _replace_value, value)
    value = sub(NTP_KEY_FILE, _replace_value, value)
    value = sub(NET_SNMP_COM2SEC, _replace_credential, value)
    return sub(NET_SNMP_CREATE_USER, _replace_snmp_user, value)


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


def _wtp_128_length_password_capability(match: re.Match[str]) -> bool:
    return _forti_rule("wtp_128_length_password_capability")(match)


def _replace_bare(match: re.Match[str]) -> str:
    if _wtp_128_length_password_capability(match):
        return match.group(0)
    return match.group("prefix") + "<REDACTED>"


_EXOS_COMMUNITY = re.compile(r'(?im)^(' + _SNMP_PREFIX + r'configure[ \t]+(?:snmp[ \t]+(?:add|delete)[ \t]+community[ \t]+(?:readonly|readwrite|<REDACTED>|\[REDACTED\])|snmpv3[ \t]+(?:add|delete)[ \t]+community)[ \t]+)[^\r\n]+')


def _fortinet_snmp_sections():
    """Always use a new section context. A registered plugin with a missing rule must still fail closed."""
    from . import plugin_host
    if "fortios" not in plugin_host.registry().systems:
        from netops_core.disclosure.embedded_credentials import SnmpSections
        return SnmpSections()
    return plugin_host.capability('sanitize.SnmpSections', 'fortios', services=_NO_HOST)()


_NO_HOST = type('NoHost', (), {'host': None})()


def _snmp_spans(value):
    spans = []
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
    # The `set community` lines and the sections of the Fortinet plugin, in line order (a new context per text).
    spans.extend(rules.snmp_line_spans(value, _fortinet_snmp_sections()))
    for match in _EXOS_COMMUNITY.finditer(lines):
        credential = match.group()[len(match.group(1)):].strip()
        if credential != '<REDACTED>' and not _CREDENTIAL_MARKER.fullmatch(credential):
            spans.append((match.end(1), match.end(), 'community'))
    return spans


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
    value = sub(_forti_enc_pattern(), _replace_forti_enc, value)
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
    value = sub(_forti_enc_pattern(), _replace_forti_enc, value)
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
    """The product redaction (``netops.redaction``) with the span operations of the tracked ranges (a private instance
    of the module file, built by the Core chain; the imported product module itself is not changed)."""
    if not _TRACKED_PRODUCT:
        from netops import redaction
        _TRACKED_PRODUCT.append(chain.build_tracked_product(redaction))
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


# Platform parts of this module, each in its own file. They import the shared
# primitives above, so they are bound here as modules (an import in either order works); the chain above
# reads their rules as attributes when it runs. Every moved name stays importable from this module.
from . import (  # noqa: E402
    sanitize_cisco as _cisco, sanitize_cisco_mgmt as _cisco_mgmt, sanitize_eos as _eos,
    sanitize_exos as _exos, sanitize_forti as _forti, sanitize_ruckus as _ruckus,
)


# The response chain is the Core's (`netops_core.disclosure.response_chain`): it takes the layers of this role. The
# layers are built on first use, because `proxy_sanitize` and this module import each other.
_LAYERS = []


def _layers():
    # Each layer is looked up by its name in this module (and in `proxy_sanitize`) when it runs, so a layer that is
    # replaced (a test double, a later rewiring) is the one the chain calls.
    if not _LAYERS:
        from . import proxy_sanitize
        _LAYERS.append(chain.Layers(
            current=lambda value, normalized: _redact_current(value, normalized),
            released=lambda value, normalized: _redact_1_0_8(value, normalized),
            proxy=lambda *args, **keywords: proxy_sanitize._sanitize_object(*args, **keywords),
            proxy_released=lambda value, secrets: _proxy_1_0_8(value, secrets),
            contains_snmp=lambda value, **keywords: proxy_sanitize._contains_snmp(value, **keywords),
            snmp_spans=lambda value: _snmp_spans(value),
            account=chain.AccountRules(_ACCOUNT_HINT, _ACCOUNT_SECRETS, _ACCOUNT_REPLACE,
                                       lambda text: _line_account_edits(text)),
            product=lambda value, secrets: _product_redact(value, secrets),
            tracked_product=lambda: _tracked_product()))
    return _LAYERS[0]


def _product_redact(value, secrets):
    from netops.redaction import redact
    return redact(value, secrets)


_mask_snmp = chain._mask_snmp
_known_in_document = chain._known_in_document
_replace_known = chain._replace_known
_needs_worker_before_mask = chain._needs_worker_before_mask
_mask_tracked = chain._mask_tracked
_PartialFloor = chain._PartialFloor
_SIMPLE_SNMP_VALUE = chain._SIMPLE_SNMP_VALUE
_WORKER_ANCHOR_ENDS = chain._WORKER_ANCHOR_ENDS
_redact_labeled_values = credential_steps.redact_labeled_values
_credential_attributes = credential_steps.credential_attributes
_private_key_rests = credential_steps.private_key_rests
_PRIVATE_KEY_ARMOR = credential_steps._PRIVATE_KEY_ARMOR


def _mark_snmp(value):
    return chain._mark_snmp(_snmp_spans, value)


def redact_snmp_credentials(value: str) -> str:
    return chain.redact_snmp_credentials(_snmp_spans, value)


def _account_edits(text: str, cache: dict) -> list:
    return chain._account_edits(_layers().account, text, cache)


def _json_account_edits(text: str, cache: dict) -> list | None:
    return chain._json_account_edits(_layers().account, text, cache)


def _account_credentials(value):
    return chain._account_credentials(_layers().account, value)


def _floor_1_0_8_ranges(value: str, normalized: tuple[str, ...]) -> list:
    return chain._floor_1_0_8_ranges(_layers(), value, normalized)


def _later_layers(value, normalized: tuple[str, ...], typed: bool):
    return chain._later_layers(_layers(), value, normalized, typed)


def _redact_credentials(value: str, normalized: tuple[str, ...], cut_bytes: int | None = None) -> str:
    return chain._redact_credentials(_layers(), value, normalized, cut_bytes)


def _settle_response(value, secrets, *, helper=False, credentials=None, proxy=None):
    return chain._settle_response(_layers(), value, secrets, helper=helper, credentials=credentials, proxy=proxy)


def _mark_tracked(value):
    return chain._mark_tracked(_snmp_spans, value)


def _snmp_response(value, secrets, *, helper=False, credentials=None, proxy=None):
    return chain._snmp_response(_layers(), value, secrets, helper=helper, credentials=credentials, proxy=proxy)


def _response_chain(text, secrets, credentials, proxy=None):
    return chain._response_chain(_layers(), text, secrets, credentials, proxy)


def redact_response(text: str, secrets: Iterable[str] = ()) -> str:
    return chain.redact_response(_layers(), text, secrets)


def _floor_response(text, secrets, floor, released):
    return chain._floor_response(_layers(), text, secrets, floor, released)


def _settle_floor_result(text, secrets):
    return chain._settle_floor_result(_layers(), text, secrets)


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
    if name == "FORTI_ENC":  # the pattern of the plugin, read when asked for (see `_forti_rule`)
        return _forti_enc_pattern()
    module = _MOVED.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(module, name)
