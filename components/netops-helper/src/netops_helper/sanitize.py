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
from netops_core.api import Family
from netops_core.registry import layer
from netops_core.disclosure import credential_steps, response_chain as chain, sanitize_rules as rules
from netops_core.disclosure.redaction import FORMAT_CONTROL as FORMAT_CONTROL, PVE_TOKEN as PVE_TOKEN
from netops_core.secret_classes import (
    SNMP_HOST_COMMUNITY, SNMP_LABELED_COMMUNITY,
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

from . import deferred


_URL_TOKEN_PREFIX = r"(?<=[?&])(?:api[_-]?|access[_-]?)?token="
_URL_TOKEN_VALUE = r"""[^&#\s"']+"""
# One credential value on its own line: quoted (escape-aware, an unclosed quote
# runs to the end of the line) or bare with backslash-escaped characters.
_LINE_CREDENTIAL = (r"(?:" + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED
                    + r"|(?:\\[^\r\n]?|[^\s\\])+)")
_ACCOUNT_VALUE = re.compile(_LINE_CREDENTIAL)
# Type of a Cisco IOS/IOS XE, NX-OS or Arista EOS secret/password (verification): a numeric
# type (IOS/XE 0/5/7/8/9, NX-OS 0/5, EOS 0/5/7), an algorithm name (EOS `sha512`, IOS XE
# `algorithm-type` names `md5`/`scrypt`/`sha256`, `pbkdf2`, `sha1`), or any other word directly
# followed by a crypt hash (`$...`). It is a type only when a value follows it.
_SECRET_WORD_TYPE = r"(?:sha512|sha256|sha1|scrypt|pbkdf2|md5)(?=[ \t]+\S)|[A-Za-z][\w-]*(?=[ \t]+\$)"
_SECRET_TYPE = r"\d+(?=[ \t]+\S)|" + _SECRET_WORD_TYPE
_WRAPPED_ACCOUNT_TYPE = re.compile(r"(?:" + _SECRET_TYPE + r")[ \t]+", re.I)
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


@deferred.once
def _account_rules():
    rules = _hcfg()
    patterns = rules.sanitize___ACCOUNT_SECRETS(
        AAA_SERVER_KEY, EXOS_ACCOUNT_SECRET, _SECRET_TYPE=_SECRET_TYPE, _LINE_CREDENTIAL=_LINE_CREDENTIAL)
    return patterns, rules.sanitize___ACCOUNT_REPLACE(patterns[1])


_ACCOUNT_HINT = re.compile(r"(?i)username|enable|(?:tacacs|radius)-server|account|community|\\u")


@deferred.once
def _log_command():
    return re.compile(
        r"(?im)%PARSER-[0-7]-CFGLOG_LOGGEDCMD:[ \t]*(?P<body>[^\r\n]*)"
        r"|\b(?:CLI[ -]command|logged command|executed command|command (?:executed|entered|logged))"
        r"[ \t]*[:=][ \t]*(?P<explicit>[^\r\n]*)"
        + layer(Family.JUNIPER, "read.hcfg")._LOG_COMMAND
        + r"|\bUser ran:[ \t]*(?P<voss>[^\r\n]*)"
    )


def _mask_log_values(text: str, *patterns: re.Pattern) -> str:
    for pattern in patterns:
        text = edits(text, [_log_value_edit(match, match.lastgroup) for match in pattern.finditer(text)])
    return text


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


def _mask_other_commands(body, platform):
    body = layer(Family.JUNIPER, "read.hcfg")._mask_logged_command(body, platform, _mask_log_values=_mask_log_values)
    if step := _COMMAND_STEPS.get(platform):
        body = step(body, platform)
    return body


def _mask_logged_command(command: str, platform: str) -> str:
    return _hcfg().sanitize___mask_logged_command(command, platform)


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


# The step of the one plugin that has rules for a log of the platform. The platform decides before the plugin is asked,
# so a log of another family loads no plugin.
_COMMAND_STEPS = {
    "exos": lambda body, platform: _exos().mask_logged_command(body, platform, mask_log_values=_mask_log_values),
}
_LOG_STEPS = {
    "exos": lambda output, platform, logged_command: _exos().redact_log(
        output, platform, logged_command=logged_command, mask_log_values=_mask_log_values),
    **dict.fromkeys(("fortinet", "fortiadc"), lambda output, platform, logged_command: _fortinet_log(output, platform)),
    "linux": lambda output, platform, logged_command: _linux().redact_log(
        output, platform, mask_log_values=_mask_log_values),
    "ruckus_unleashed": lambda output, platform, logged_command: plugin_host.ru_layer(
        "disclosure.ruckus_redaction").redact_log(output, platform),
}
# The step of a plugin after every other rule: it only masks more of the text that they leave.
_LOG_LAST_STEPS = {"linux": lambda output: _linux().mask_shell_commands(output)}


def redact_device_log(output: str, secrets: Iterable[str] = (), *, platform: str = "") -> str:
    """Preserve captured log text except for credential values and terminal controls."""
    output = strip_terminal_controls(output.replace("\r\n", "\n").replace("\r", "\n"))
    output = LOG_PRIVATE_PEM.sub("<REDACTED>", output)

    def logged_command(match):
        name = match.lastgroup
        start = match.start(name) - match.start() if name else 0
        end = match.end(name) - match.start() if name else len(match[0])
        return match[0][:start] + _mask_logged_command(match[0][start:end], platform) + match[0][end:]

    # Every alternative contains a colon or an equals sign. Never use a partial grammar if loading fails.
    if ":" in output or "=" in output:
        output = _log_command().sub(logged_command, output)
    output = _hcfg().sanitize__redact_device_log(
        output, platform, _mask_logged_command=_mask_logged_command, _mask_log_values=_mask_log_values)
    if step := _LOG_STEPS.get(platform):
        output = step(output, platform, logged_command)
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
    output = redact_log_secrets(output, secrets)
    return step(output) if (step := _LOG_LAST_STEPS.get(platform)) else output


# The format words, the type and C9800 `set-key` after the label stay visible: Junos `pre-shared-key ascii-text|hexadecimal
# <value>` and MACsec `pre-shared-key cak <value>`, IOS `pre-shared-key local|remote <value>`, `wpa-psk ascii 0 <value>`,
# C9800 `security wpa psk set-key ascii|hex 0|8 <value>` and FortiOS `set psksecret ENC <value>`.
_PRESHARED_FORMAT = (r"(?:(?:ascii-text|hexadecimal|cak|local|remote|set-key|ascii|hex|ENC)[ \t]+(?=\S))*"
                     r"(?:[0-9][ \t]+(?=\S))?")
PRESHARED_SECRET = re.compile(
    r"(?im)(\b(?:pre-shared-key|psksecret|psk|wpa[-_]passphrase|bind-password)(?:[ \t]*[:=][ \t]*|[ \t]+)"
    + _PRESHARED_FORMAT + r")(?:" + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED + r"|\S+)"
)


def redact_cisco_sa_keys(text: str) -> str:
    return _hcfg().sanitize__redact_cisco_sa_keys(text)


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
        end = _hcfg().sanitize___snmp_spans(lines, start, end)
        if start < end:
            contextual.append((start, end))
    contextual.extend((match.end(1), match.end()) for match in COMMUNITY_VALUE_SECRET.finditer(lines))
    contextual.extend(layer(Family.JUNIPER, "disclosure.kmask").junos_snmp_communities(value))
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
    _ACCOUNT_SECRETS, _ACCOUNT_REPLACE = _account_rules()
    for pattern in _ACCOUNT_SECRETS:
        replace = _ACCOUNT_REPLACE.get(pattern, _replace_credential)
        for match in pattern.finditer(text):
            replacement = replace(match)
            if replacement != match.group(0):
                changes.append((match.start(), match.end(), replacement))
    return _hcfg().sanitize___line_account_edits(
        text, changes, _WRAPPED_ACCOUNT_TYPE=_WRAPPED_ACCOUNT_TYPE, _ACCOUNT_VALUE=_ACCOUNT_VALUE)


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
    value = _hcfg().sanitize___redact_1_0_8(value)
    value = sub(SNMP_CLI_SECRET, _replace_snmp_cli, value)
    # A status label can be followed by a pasted SNMP command. Keep its explicit value in the floor.
    value = sub(COMMUNITY_VALUE_SECRET, _replace_credential, value)
    value = sub(SNMP_STATUS_SECRET, _replace_credential, value)
    value = _hcfg().sanitize___redact_1_0_8(value, type7=True)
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
    rules = _hcfg()
    value = rules.sanitize___redact_current(value, rules.sanitize__CISCO_MANAGEMENT_SECRET)
    value = _account_credentials(value)
    value = _http_credentials(value)
    value = _linux()._linux_credentials(value)
    value = _mask_log_values(value, SNMP_BAD_COMMUNITY)
    value = _assigned(ASSIGNED_QUOTED_SECRET, _replace_quoted, value)
    value = sub(_forti_enc_pattern(), _replace_forti_enc, value)
    value = sub(SHADOW_HASH, lambda match: match.group(1) + "<REDACTED>", value)
    value = rules.sanitize___redact_current(value, rules.sanitize__CISCO_ENABLE_SECRET)
    value = sub(SNMP_CLI_SECRET, _replace_snmp_cli, value)
    # Before the status rule, which could take the `snmp-server` of an SNMP command as its value.
    value = sub(COMMUNITY_VALUE_SECRET, _replace_credential, value)
    value = sub(SNMP_STATUS_SECRET, _replace_credential, value)
    value = sub(PRESHARED_SECRET, _replace_preshared, value)
    value = rules.sanitize___redact_current(value, rules.sanitize__CISCO_TYPE7_SECRET)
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
    return _hcfg().sanitize___proxy_1_0_8(value, secrets, _sanitize_object=_sanitize_object)


from . import plugin_host  # noqa: E402


@deferred.once
def _hcfg():
    rules = layer(Family.CISCO, "read.hcfg")
    rules.bind_log(commands=_cisco, management=_cisco_mgmt, mask_other=_mask_other_commands,
                   _mask_log_values=_mask_log_values)
    return rules


@deferred.once
def _cisco():
    module = layer(Family.CISCO, "read.sanitize_cisco")
    module.bind(_SECRET_TYPE=_SECRET_TYPE)
    return module


@deferred.once
def _cisco_mgmt():
    _hcfg()
    module = layer(Family.CISCO, "read.sanitize_cisco_mgmt")
    module.bind(_mask_log_values=_mask_log_values)
    return module


# The engine imports these services before the plugin host has been built.
def nxos_management_output(query: str, output: str) -> tuple[str, bool]:
    return _cisco_mgmt().nxos_management_output(query, output)


def redact_ios_management(query: str, output: str, *, classic_ios=False) -> tuple[str, bool]:
    return _cisco_mgmt().redact_ios_management(query, output, classic_ios=classic_ios)


def redact_nxos_snmp_communities(text: str, *, community_secrets: set[str] | None = None) -> tuple[str, bool]:
    return _cisco_mgmt().redact_nxos_snmp_communities(text, community_secrets=community_secrets)


# The Switch Engine (EXOS) part is a layer of the Extreme plugin (through the registry); the chain above reads its
# rules from the layer on the first device log, not at import (importing this module activates no plugin).
# None of its names is bound in this module: a caller asks the layer
# (`plugin_host.xt_layer("disclosure.sanitize_exos")`).
def _exos():
    return plugin_host.xt_layer("disclosure.sanitize_exos")


# The Linux part is a layer of the Linux plugin, reached the same way: on the first use, never at import.
def _linux():
    return plugin_host.lx_layer("disclosure.sanitize_linux")


# The Ruckus part is a layer of the Ruckus plugin, reached the same way. Its configuration rules end with the log rules
# of this module, which they take from the host.
def _ruckus():
    return plugin_host.ru_layer("disclosure.sanitize_ruckus")


def ruckus_config_allowlist(value: str, secrets: Iterable[str] = ()) -> str:
    return _ruckus().ruckus_config_allowlist(value, secrets, host=plugin_host.host())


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
            account=chain.AccountRules(_ACCOUNT_HINT, *_account_rules(),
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


def _eos(query, output):
    return layer(Family.ARISTA, "read.sanitize_eos").eos_management_status(
        query, output, mask_log_values=_mask_log_values)


@deferred.once
def _moved_loaders():
    return {
        **_hcfg().sanitize___MOVED_PARTS(_cisco, _cisco_mgmt),
        _ruckus: (
            'RUCKUS_CONFIG_SECTIONS', 'RUCKUS_CONFIG_WITHHELD', 'RUCKUS_SECRET_LINE', '_RUCKUS_C1_CONTROL',
            '_RUCKUS_SECRET_STATE', 'redact_ruckus_secrets'
        ),
    }


@deferred.once
def _moved_parts():
    # Keep module objects as keys for callers inspecting the original table.
    return {(load if load is _ruckus else load()): names for load, names in _moved_loaders().items()}


@deferred.once
def _moved():
    return _hcfg().sanitize___MOVED(_moved_parts())


@deferred.once
def _loaders():
    return _hcfg().sanitize___MOVED(_moved_loaders())


def __getattr__(name):
    if name == "FORTI_ENC":  # the pattern of the plugin, read when asked for (see `_forti_rule`)
        return _forti_enc_pattern()
    if name == "_LOG_COMMAND":
        return _log_command()
    if name == "eos_management_status":
        return _eos
    if name.startswith("__"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    if name == "_MOVED_PARTS":
        return _moved_parts()
    if name == "_MOVED":
        return _moved()
    if name == "_ACCOUNT_SECRETS":
        return _account_rules()[0]
    if name == "_ACCOUNT_REPLACE":
        return _account_rules()[1]
    if name == "CISCO_USER_ACCOUNT_SECRET":
        return _account_rules()[0][0]
    if name == "CISCO_ENABLE_ACCOUNT_SECRET":
        return _account_rules()[0][1]
    module = _loaders().get(name)
    if module is _ruckus:
        return getattr(module(), name)
    if module is not None:
        return _hcfg().sanitize____getattr__(name, module)
    if hasattr(_hcfg(), "sanitize__" + name):
        return getattr(_hcfg(), "sanitize__" + name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
