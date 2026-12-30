"""Switch Engine (EXOS) log redaction (moved from sanitize)."""

from __future__ import annotations

import re

from netops_core.disclosure.sanitize_rules import CREDENTIAL_MARKER, _LOG_CLI_VALUE, _SNMP_PREFIX


SNMP_CANDIDATE = r"configure[ \t]+snmp(?:v3)?[ \t]+(?:add|delete)[ \t]+community\b"
_COMMUNITY = re.compile(
    r"(?im)^(" + _SNMP_PREFIX + r"configure[ \t]+(?:snmp[ \t]+(?:add|delete)[ \t]+community[ \t]+"
    r"(?:readonly|readwrite|<REDACTED>|\[REDACTED\])|snmpv3[ \t]+(?:add|delete)[ \t]+community)[ \t]+)[^\r\n]+"
)


def account_secret(line_credential: str) -> re.Pattern:
    return re.compile(
        r"(?im)^([ \t]*(?:configure[ \t]+account|create[ \t]+account[ \t]+(?:admin|user))[ \t]+\S+"
        r"[ \t]+encrypted[ \t]+)" + line_credential
    )


def community_spans(lines: str):
    """Offsets in the caller's length-preserving view, including incomplete command tails."""
    for match in _COMMUNITY.finditer(lines):
        credential = lines[match.end(1):match.end()].strip()
        if credential != "<REDACTED>" and not CREDENTIAL_MARKER.fullmatch(credential):
            yield match.end(1), match.end(), "community"


_LOG_EXOS_COMMAND = re.compile(
    r"(?im)\b(?:configure[ \t]+(?:snmp(?:v3)?|radius|tacacs|account)|create[ \t]+account)\b[^\r\n]*"
)
_LOG_EXOS_CREDENTIAL = re.compile(
    rf"(?i)^[ \t]*(?:"
    rf"(?:configure[ \t]+account|create[ \t]+account[ \t]+(?:admin|user))[ \t]+\S+"
    rf"(?:[ \t]+encrypted)?(?![ \t]+(?:privilege|password-policy)\b)"
    rf"|configure[ \t]+snmp[ \t]+(?:add|delete)[ \t]+community(?:[ \t]+(?:readonly|readwrite))?"
    rf"(?:[ \t]+(?:encrypted|hex))?"
    rf"|configure[ \t]+snmp[ \t]+add[ \t]+trapreceiver[ \t]+\S+(?:[ \t]+port[ \t]+\d+)?"
    rf"[ \t]+community(?:[ \t]+hex)?"
    rf"|configure[ \t]+snmpv3[ \t]+add[ \t]+community[ \t]+(?:hex[ \t]+)?{_LOG_CLI_VALUE}"
    rf"[ \t]+(?:encrypted[ \t]+)?name(?:[ \t]+hex)?"
    rf"|configure[ \t]+(?:radius|tacacs)\b[^\r\n]*?[ \t]+shared-secret(?:[ \t]+encrypted)?"
    rf")[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)
_LOG_EXOS_SNMP_USER_START = re.compile(
    rf"(?i)^[ \t]*configure[ \t]+snmpv3[ \t]+add[ \t]+user[ \t]+(?:hex[ \t]+)?{_LOG_CLI_VALUE}"
)
_LOG_EXOS_PRIVACY_ALGORITHM = r"(?:aes(?:-(?:128|192|256)|[ \t]+(?:128|192|256))?|des|3des)"
_LOG_EXOS_SNMP_USER = re.compile(
    rf"(?i)(?<!\S)(?:authentication[ \t]+(?:md5|sha)|privacy(?:[ \t]+{_LOG_EXOS_PRIVACY_ALGORITHM})?)"
    rf"(?:[ \t]+(?:hex|localized-key))?[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)
_LOG_EXOS_CONTINUATIONS = re.compile(
    r"(?im)\bCLI[ -]command[ \t]*:[ \t]*configure[ \t]+snmpv3[ \t]+(?:add[ \t]+)?user\b[^\n]*"
    r"(?P<body>(?:\n(?![ \t]*\d{2}/\d{2}/\d{4} )[ \t]+[^\n]*)+)"
)
_LOG_EXOS_CONTINUATION_VALUE = re.compile(
    rf"(?im)^[ \t]+(?:auth(?:entication)?(?:[ \t]+(?:md5|sha))?"
    rf"|priv(?:acy)?(?:[ \t]+{_LOG_EXOS_PRIVACY_ALGORITHM})?)"
    rf"(?:[ \t]+(?:hex|localized-key))?[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)


EXOS_LOG_ENTRY = re.compile(
    r"(?P<prefix>(?P<stamp>\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}(?:\.\d{2})?) "
    r"<(?P<level>Crit|Erro|Warn|Noti|Info|Summ|Verb|Data|UNKNW):(?P<event>[A-Za-z0-9_.-]+)>[ \t]+)"
    r"(?P<body>\S.*)")
EXOS_LOG_TOTAL = re.compile(r"A total of (\d{1,7}) log messages? (?:was|were) displayed\.")
EXOS_LOG_EMPTY = "No log messages were displayed."


def mask_logged_command(body: str, platform: str, *, mask_log_values) -> str:
    """The Switch Engine part of one logged command; `mask_log_values` is the role's log masking."""
    if platform == "exos":
        body = mask_log_values(body, _LOG_EXOS_CREDENTIAL)
        if user := _LOG_EXOS_SNMP_USER_START.match(body):
            body = body[:user.end()] + mask_log_values(body[user.end():], _LOG_EXOS_SNMP_USER)
    return body


def redact_log(output: str, platform: str, *, logged_command, mask_log_values) -> str:
    """The Switch Engine part of the role's device log redaction; `logged_command` masks one matched command."""
    if platform == "exos":
        output = _LOG_EXOS_COMMAND.sub(logged_command, output)
        output = _LOG_EXOS_CONTINUATIONS.sub(
            lambda m: m[0][:m.start("body") - m.start()] + mask_log_values(m["body"], _LOG_EXOS_CONTINUATION_VALUE),
            output,
        )
    return output


def redact_exos_log_commands(output: str, redact_device_log) -> str:
    # ``redact_device_log``: the calling role's device log redaction (its log chain), passed at call time.
    return redact_device_log(output, platform="exos")
