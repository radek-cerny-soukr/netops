"""Credential rules needed even when a different platform returns embedded configuration text."""
import ipaddress
import re

from .classes import FORTINET_SNMP_SECTION
from .sanitize_rules import CREDENTIAL_MARKER as _CREDENTIAL_MARKER, json_text as _json_text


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


def _wtp_128_length_password_capability(match: re.Match[str]) -> bool:
    value = match.string
    start = value.rfind("\n", 0, match.start()) + 1
    end = value.find("\n", match.end())
    line = value[start:len(value) if end < 0 else end]
    return re.fullmatch(r"[ \t]*128-length passwd[ \t]*:[ \t]*enabled[ \t]*\r?", line) is not None


# FortiOS/FortiADC's SNMP `name` is the v1/v2c credential, not an object label.
_SNMP_CONTEXTS = {('system snmp community',), ('switch-controller snmp-community',),
    ('switch-controller managed-switch', 'snmp-community'), ('wireless-controller snmp', 'community')}
_SNMP_VALUE = re.compile(r"(?:\"(?:\\[\s\S]|[^\"\\])*(?:\"|\Z)|'(?:[^'])*(?:'|\Z)|[^\r\n]*)[^\r\n]*")


class SnmpSections:
    """The FortiOS/FortiADC section context of ``sanitize_rules.snmp_line_spans``: the `config`/`end` stack, its SNMP
    sections (a `set community` there is a community whatever its shape) and the `set name` credential of the SNMP
    community tables. One instance reads one text."""

    def __init__(self):
        self.stack, self.snmp_depth = [], 0

    def snmp(self) -> bool:
        return bool(self.snmp_depth)

    def line(self, value, match, cursor):
        command = match.group(2).lower()
        if command.startswith('config'):
            section = ' '.join(command.split()[1:])
            self.stack.append(section)
            self.snmp_depth += bool(FORTINET_SNMP_SECTION.match(section))
        elif command.strip() == 'end':
            if self.stack:
                self.snmp_depth -= bool(FORTINET_SNMP_SECTION.match(self.stack.pop()))
        elif any(tuple(self.stack[-len(context):]) == context for context in _SNMP_CONTEXTS):
            found = _SNMP_VALUE.match(value, match.end())
            if found is not None:
                cursor = found.end()
                if not _CREDENTIAL_MARKER.fullmatch(found.group().strip()) and found.group().strip() != '<REDACTED>':
                    return cursor, (match.end(), found.end(), None)
        return cursor, None
