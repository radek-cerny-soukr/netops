"""Junos credential attributes and SNMP context for shared redaction."""
from __future__ import annotations

import re

from netops_core.credential_attributes import _plain, credential_values_masked
from netops_core.disclosure.classes import Verdict, _QUOTED_SNMP_WORD

_JUNOS_LEAF = re.compile(r'(?P<head>[ \t]*(?:[-+][ \t]+)?(?:inactive: |protect: )?)(?P<name>[A-Za-z][A-Za-z0-9_.-]*)'
                         r'(?P<gap>[ \t]+)(?P<value>"(?:[^"\\]|\\.)*"|[^\s";{}\[\]#]+)'
                         r'(?P<tail>;[ \t]*(?:## SECRET-DATA)?[ \t]*)')


def _junos_words(words):
    """The words of a display set line without a trailing ``## SECRET-DATA`` comment (the hierarchical form prints it
    after a secret leaf; the display set lines of the captures do not, the rule reads both)."""
    if len(words) >= 2 and words[-2][2] == "##" and words[-1][2] == "SECRET-DATA":
        return words[:-2]
    return words


def display_set(platform, indent):
    return platform == "junos" or (platform is None and not indent)


def display_attribute(words, platform, indent):
    return set_attribute(words) if display_set(platform, indent) else None


def set_attribute(words: list[tuple[int, int, str]]) -> tuple[list[tuple[int, int, str]], str, int] | None:
    words = _junos_words(words)
    if len(words) < 2 or any(word in ("[", "]", "{", "}", ";") for _, _, word in words):
        return None   # a list (`authentication-order [ radius password ]`) or a block is no attribute value
    name, first = words[-2][2], len(words) - 1
    return words, name, first


def mask_junos_leaf(line: str, mask):
    """(line, masked values) of one Junos hierarchical leaf ``<attribute> <value>;`` (also a ``+``/``-`` diff line)."""
    found = _JUNOS_LEAF.fullmatch(line)
    if found is None:
        return line, 0
    value = found.group("value")
    if not credential_values_masked(found.group("name"), [_plain(value)]):
        return line, 0
    quote = value[0] if value[0] == '"' and len(value) >= 2 else ""
    return (line[:found.start("value")] + quote + mask() + quote + line[found.end("value"):]), 1


def snmp_rules(_rule):
    return (
        ("snmp-v3-key", "junos-usm", _rule(r"(?:authentication|privacy)-(?:key|password)\s+\"?")),
        ("snmp-community", "junos-community", _rule(r"(?:set\s+snmp\s+)?(?:community|trap-group)\s+\"?")),
    )


JUNOS_SNMP_BLOCK = re.compile(r"(?i)\bsnmp\s*\{")
_JUNOS_TOKEN = re.compile(rf'/\*[\s\S]*?(?:\*/|\Z)|\#[^\r\n]*|{_QUOTED_SNMP_WORD}|[{{}};]|[^\s{{}};"\'#]+')


def junos_snmp_communities(text: str):
    """Yield the community name spans from Junos configuration inside an SNMP block."""
    if not JUNOS_SNMP_BLOCK.search(text):
        return
    depth = snmp_depth = 0
    statement = []
    for token in _JUNOS_TOKEN.finditer(text):
        word = token.group()
        if word.startswith(("#", "/*")):
            continue
        if word == "{":
            depth += 1
            if not snmp_depth and len(statement) == 1 and statement[0].group().lower() == "snmp":
                snmp_depth = depth
            elif snmp_depth and len(statement) == 2 and statement[0].group().lower() == "community":
                yield statement[1].span()
        elif word == "}":
            if depth == snmp_depth:
                snmp_depth = 0
            depth = max(0, depth - 1)
        if word in ("{", "}", ";"):
            statement.clear()
        elif word.lower() == "snmp" and not text[text.rfind("\n", 0, token.start()) + 1:token.start()].strip():
            statement[:] = [token]
        elif len(statement) < 3:
            statement.append(token)


def snmp_verdict(snmp_line, offset):
    if any(low <= offset < high for low, high in junos_snmp_communities(snmp_line)):
        return Verdict("secret", "snmp-community", "junos-community")
    return None


def snmp_context(name, rule, context, snmp, snmp_near):
    if name == "snmp-community" and rule in ("junos-community", "snmp-set-community", "snmp-host-user") \
            and not snmp and not (rule == "junos-community" and "set snmp" in context):
        return False
    if name == "snmp-community" and rule in ("junos-community", "snmp-set-community") and not snmp_near:
        return False
    if rule == "junos-usm" and not re.search(r"(?i)snmp|usm", context):
        return False
    return True
