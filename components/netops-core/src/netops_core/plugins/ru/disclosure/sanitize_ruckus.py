"""Redaction for Ruckus CLI listings and configuration."""

from __future__ import annotations

import re
from typing import Iterable

from netops_core.disclosure.sanitize_rules import ANSI_CONTROL, _MARKER, _MARKERS_ONLY, strip_terminal_controls

from .ruckus_redaction import SECRET_LINE as RUCKUS_SECRET_LINE, SECRET_STATE as _RUCKUS_SECRET_STATE

PASSPHRASE = re.compile(r"(?im)^([ \t]*passphrase[ \t]*=[ \t]*)[^\r\n]*")

_MIN_SECRET_BYTES = 3

# ZoneFlex security getters use whole-line fields. Neither the separator nor
# its padding may consume a newline when the field has no value.
_ZONEFLEX_SECRET_LINE = re.compile(
    r"(?im)^([ \t]*(?:WPA[ \t]+(?:Passphrase|PSK|Pre[- ]Shared[ \t]+Key)|Passphrase|PSK"
    r"|(?:WEP[ \t]+)?Key(?:[ \t]*(?:[1-4]|\[[1-4]\]))?"
    r"|RADIUS(?:[ \t]+(?:Primary|Secondary|Backup|Accounting|Server|Auth))*[ \t]+(?:Shared[ \t]+)?(?:Key|Secret)"
    r"|(?:Shared|Backup)[ \t]+Secret"
    # get encryption of a WPA 802.1X WLAN (7055, Solo 104.0.0.0.1347): primary authentication and accounting server.
    r"|(?:Auth|Acct)\(P\)[ \t]+Secret"
    r"|(?:SNMPv[23][ \t]+)?(?:RO|RW|Trap(?:[ \t]+Server)?)[ \t]+Community"
    r"|SNMPv3[ \t]+(?:RO|RW|Trap)[ \t]+(?:Auth(?:entication)?|Priv(?:acy)?)[ \t]+Key)"
    r"[ \t]*[:=][ \t]*)([^ \t\r\n][^\r\n]*?)([ \t]*)(?=\r?$)"
)


# get encryption of a WEP WLAN (7055, Solo 104.0.0.0.1347) prints the key type before the quoted key:
# `\tKey 1:128-bit HEX   "<key>"`. Only the text between the quotes is the value.
_ZONEFLEX_TYPED_WEP_KEY = re.compile(
    r'(?im)^([ \t]*Key[ \t]*[1-4][ \t]*:[ \t]*(?:64|128)-bit[ \t]+(?:HEX|ASCII)[ \t]+")([^\r\n]+)("[ \t]*)(?=\r?$)'
)
_ZONEFLEX_TYPED_WEP_MASKED = re.compile(r'(?i)(?:64|128)-bit[ \t]+(?:HEX|ASCII)[ \t]+"<REDACTED>"')


def redact_zoneflex_security(value: str, secrets: Iterable[str] = (), *, host) -> str:
    """Keep the CLI fields and mask the values of classified ZoneFlex credentials; `host` gives the role's log rules."""
    listing = strip_terminal_controls(_normalize_c1(value))
    listing = _ZONEFLEX_TYPED_WEP_KEY.sub(r"\g<1><REDACTED>\g<3>", listing)

    def mask(match: re.Match[str]) -> str:
        if _ZONEFLEX_TYPED_WEP_MASKED.fullmatch(match[2]):
            return match[0]
        return match[1] + "<REDACTED>" + match[3]
    listing = _ZONEFLEX_SECRET_LINE.sub(mask, listing)
    return host.sanitize.redact_log_secrets(listing, secrets)


def _secret_line_value(match: re.Match[str]) -> str | None:
    value = match[2]
    if _MARKERS_ONLY.fullmatch(value):
        return None
    # Only a suffix made up of ANSI controls and horizontal space may follow a public state.
    state = _RUCKUS_SECRET_STATE.match(match[0])
    if state and not ANSI_CONTROL.sub("", match[0][state.end():]).strip(" \t"):
        return None
    return value


def _normalize_c1(value: str) -> str:
    # Use the equivalent ESC form so both encodings of C1 controls use the same ANSI grammar.
    return _RUCKUS_C1_CONTROL.sub(lambda match: "\x1b" + chr(ord(match[0]) - 0x40), value)


def redact_ruckus_secrets(value: str, secrets: Iterable[str] = ()) -> str:
    """Whole-value redaction of secret lines in Ruckus Unleashed output, before the general rules (wireless inventory).

    The result has no terminal controls when the input had any: the line rule runs both on the text as read and
    on the text without ANSI sequences and C0 controls, so a label split by them is still recognised.

    The known secrets (`secrets`, e.g. the login password, possibly spanning lines) are replaced first, as the
    general chain does: a line rule must never cut a known secret and leave its other lines unmatched.
    """
    for secret in sorted({item for item in secrets if len(item.encode("utf-8")) >= _MIN_SECRET_BYTES},
                         key=lambda item: (-len(item), item)):
        value = value.replace(secret, "<REDACTED>")
    value = _normalize_c1(value)

    def replace(match: re.Match[str]) -> str:
        return match[1] + "<REDACTED>" if _secret_line_value(match) is not None else match[0]
    value = RUCKUS_SECRET_LINE.sub(replace, value)
    # A label is recognisable only once ANSI sequences and other controls are gone: the line rule runs
    # again on that cleaned text, which is what the general chain and the response finally carry.
    cleaned = strip_terminal_controls(value)
    return RUCKUS_SECRET_LINE.sub(replace, cleaned) if cleaned != value else value


# Sections used by the parser to detect a partial R610 capture, independent of which sections are returned.
RUCKUS_CONFIG_SECTIONS = (
    "Device IP Address", "Country Code", "Identity", "NTP", "Log", "Bonjour Service", "Telnet Server", "FTP Server",
    "IPv4 Management Interface", "Management ACL", "L2/MAC ACL", "AAA", "DHCP servers for DHCP relay agent",
    "Static Route", "SNMP Agent", "SNMP Trap", "SNMPV3 Agent",
)
RUCKUS_CONFIG_WITHHELD = "[section withheld]"  # marker in pre-version-2 configuration records


def ruckus_config_allowlist(value: str, secrets: Iterable[str] = (), *, host) -> str:
    """Return every section of `show config` with secret values redacted; `host` gives the role's log rules."""
    listing = strip_terminal_controls(_normalize_c1(value))
    classified = {secret for match in RUCKUS_SECRET_LINE.finditer(listing)
                  if (secret := _secret_line_value(match)) is not None}
    secrets = tuple(secrets)
    safe = redact_ruckus_secrets(value, secrets)
    if classified:
        # Match repeated values only in reviewed text fields. Short, numeric and address-like
        # values must fill the entire field because they otherwise collide with public facts.
        tokens = [secret for secret in classified if len(secret.encode("utf-8")) >= _MIN_SECRET_BYTES
                  and not secret.isdecimal() and not _RUCKUS_IP_LIKE.fullmatch(secret)]
        occurrences = None
        if tokens:
            alternatives = "|".join(map(re.escape, sorted(tokens, key=lambda item: (-len(item), item))))
            # A standalone RO/RW annotation uses its colon as a separator, as in RO:value.
            occurrences = re.compile(
                rf"{_MARKER}|(?<![A-Za-z0-9_])"
                rf"(?:(?<![A-Za-z0-9][.:])|(?<=(?<![A-Za-z0-9_.:])(?i:RO|RW):))"
                rf"(?P<secret>{alternatives})(?![A-Za-z0-9_]|[.:][A-Za-z0-9])"
            )

        def redact_field(field: re.Match[str]) -> str:
            content = field["content"]
            trimmed = content.rstrip(" \t")
            if field["name"] and (len(trimmed.encode("utf-8")) < _MIN_SECRET_BYTES or trimmed.isdecimal()):
                return field[0]
            if trimmed in classified:
                return field[1] + "<REDACTED>" + content[len(trimmed):]
            if occurrences is not None and not field["name"]:
                content = occurrences.sub(lambda match: "<REDACTED>" if match["secret"] else match[0], content)
            return field[1] + content

        safe = _RUCKUS_CONFIG_FIELD.sub(redact_field, safe)
    # Free text can also carry inline credentials, such as a token in a URL query. Use the same
    # value-aware rules as device logs so an empty field never consumes the next line.
    logged = host.sanitize.redact_device_log(safe, secrets)
    return _keep_dynamic_psk_state(safe, logged, host.sanitize.DYNAMIC_PSK_STATE)


def _keep_dynamic_psk_state(before: str, after: str, state: re.Pattern[str]) -> str:
    """Restore the public `Dynamic PSK = Enabled|Disabled` lines that the device log rules masked.

    The restore applies only when both texts have the same lines, so a rule that joined or split lines
    keeps its masking."""
    if after == before:
        return after
    old, new = before.split("\n"), after.split("\n")
    if len(old) != len(new):
        return after
    return "\n".join(line.rstrip("\r") if state.fullmatch(line) else masked
                     for line, masked in zip(old, new))


_RUCKUS_C1_CONTROL = re.compile(r"[\x80-\x9f]")
_RUCKUS_CONFIG_FIELD = re.compile(
    r"(?im)^([ \t]*(?:(?P<name>Name)|(?:SNMPv2[ \t]+)?Sys[ \t]+(?:Contact|Location)|"
    r"Contact|Location|Description|SSID|Company|Label|Content|Host[ \t]*Name|Banner|Comment|"
    r"(?:AP|Device|Group|System|WLAN(?:[ \t]+Group)?)[ \t]+Name|"
    r"(?:SSID|WLAN)[ \t]+Description)[ \t]*[=:][ \t]*)(?P<content>[^ \t\r\n][^\r\n]*)"
)
_RUCKUS_IP_LIKE = re.compile(
    r"(?:[0-9]+(?:\.[0-9]+)+|[0-9a-f]*:[0-9a-f.]*:[0-9a-f:.]*(?:%[A-Za-z0-9_.-]+)?)(?:/[0-9]+)?",
    re.IGNORECASE,
)
