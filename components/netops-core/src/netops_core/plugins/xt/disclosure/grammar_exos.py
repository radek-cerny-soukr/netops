"""Strict projection of Switch Engine (EXOS) configuration captures."""

import re

from netops_core.disclosure_strict.markers import contains_placeholder
from netops_core.disclosure_strict.projection import Refusal, hide, keep

from .tables.table_exos import TABLES

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufffd]")
_PAGER = re.compile(r"--\s*More\s*--|Press\s*<\s*SPACE\s*>\s*to\s+continue", re.I)
_REFUSAL = re.compile(r"%%|(?:Error|ERROR)[ \t]*:|Permission denied\b")
_READ_ONLY_REFUSAL = "This user does not have permissions for this command."
_QUOTED_STOP = re.compile(r'[\\"]')
# The standard EXOS masker can replace a keyword with a credential placeholder.
_UPM_OPEN = re.compile(r"(?:create|<REDACTED>)[ \t]+(?:upm|<REDACTED>)[ \t]+(?:profile|<REDACTED>)(?:[ \t]|$)")
# The released EXOS content builder also screened verified sentences for these strings.
_RESERVED = ("-----BEGIN", "ENC ", "$6$", "$9$")

_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,63}")
_NUMBER = re.compile(r"[1-9][0-9]{0,5}")
_PORT = r"[1-9][0-9]{0,3}(?::[1-9][0-9]{0,3})?"
_PORT_ITEM = rf"{_PORT}(?:-{_PORT})?"
_PORTS = re.compile(rf"{_PORT_ITEM}(?:,{_PORT_ITEM}){{0,127}}")
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_IPV4 = re.compile(rf"{_OCTET}(?:\.{_OCTET}){{3}}")
_PREFIX = re.compile(r"(?:3[0-2]|[12]?[0-9])")
_PORT_OPTIONS = {"auto": ("on", "off"), "speed": TABLES["speeds"], "duplex": ("full", "half")}


def _name(token):
    if len(token) > 2 and token[0] == token[-1] == '"':
        token = token[1:-1]
    return _NAME.fullmatch(token) is not None


def _number(token, low, high):
    return _NUMBER.fullmatch(token) is not None and low <= int(token) <= high


def _ports(token):
    return token == "all" or _PORTS.fullmatch(token) is not None


def _address(words):
    if len(words) == 1:
        address, _, prefix = words[0].partition("/")
        return _IPV4.fullmatch(address) is not None and _PREFIX.fullmatch(prefix) is not None
    if len(words) != 2 or not all(_IPV4.fullmatch(word) for word in words):
        return False
    netmask = int.from_bytes(bytes(map(int, words[1].split("."))), "big")
    inverted = ~netmask & 0xFFFFFFFF
    return inverted & (inverted + 1) == 0


def _port_options(words):
    if not words or len(words) % 2:
        return False
    seen = set()
    for key, value in zip(words[::2], words[1::2]):
        if key in seen:
            return False
        if key == "max-frame-size":
            if not _number(value, 1500, 9216):
                return False
        elif value not in _PORT_OPTIONS.get(key, ()):
            return False
        seen.add(key)
    return True


def _verified_sentence(line):
    if not line.isascii() or line.startswith((" ", "\t")) or _CONTROL.search(line):
        return False
    if line.rstrip(" \t") in TABLES["service_states"]:
        return True
    words = line.split()
    if words[:2] == ["create", "vlan"]:
        return ((len(words) == 3 and _name(words[2]))
                or (len(words) == 5 and _name(words[2]) and words[3] == "tag" and _number(words[4], 1, 4095)))
    if words[:2] == ["configure", "vlan"] and len(words) >= 5 and _name(words[2]):
        action, *arguments = words[3:]
        if action == "tag":
            return len(arguments) == 1 and _number(arguments[0], 1, 4095)
        if action in ("add", "delete"):
            return (len(arguments) in (2, 3) and arguments[0] == "ports" and _ports(arguments[1])
                    and (len(arguments) == 2 or arguments[2] in ("tagged", "untagged")))
        return action == "ipaddress" and _address(arguments)
    if len(words) >= 2 and words[0] in ("enable", "disable"):
        if words[1] == "ipforwarding":
            return len(words) == 2 or (len(words) == 4 and words[2] == "vlan" and _name(words[3]))
        return words[1] == "ports" and len(words) == 3 and _ports(words[2])
    return (words[:2] == ["configure", "ports"] and len(words) >= 5 and _ports(words[2])
            and _port_options(words[3:]))


def _quote_state(line, quoted):
    position = 0
    while True:
        if quoted:
            match = _QUOTED_STOP.search(line, position)
            if match is None:
                return True
            if match.group() == '"':
                quoted, position = False, match.end()
            else:
                position = match.end() + 1
        else:
            quote = line.find('"', position)
            if quote < 0:
                return False
            quoted, position = True, quote + 1


class ExosGrammar:
    name = "exos"
    platforms = ("exos",)
    kinds = frozenset({"config"})
    tables = TABLES

    def decide(self, lines, kind, meta):
        decisions = []
        block = None
        quoted = verified = False
        first = None
        for number, line in enumerate(lines):
            stripped = line.strip(" \t")
            if _CONTROL.search(line):
                return Refusal("invalid-control")
            if _PAGER.search(line):
                return Refusal("pager-prompt")
            if _REFUSAL.match(stripped):
                return Refusal("cli-refused")
            if stripped:
                first = stripped if first is None else ""

            if block is not None:
                if (block == "pem" and "-----END" in line) or (block == "upm" and stripped == "."):
                    block = None
                decision = hide(number, reason="opaque-block") if stripped else keep(number, "blank")
            elif not quoted and stripped.startswith("#"):
                decision = hide(number, reason="comment")
            else:
                was_quoted, quoted = quoted, _quote_state(line, quoted)
                if was_quoted or quoted:
                    decision = hide(number, reason="multiline-record")
                elif not stripped:
                    decision = keep(number, "blank")
                elif _verified_sentence(line):
                    if contains_placeholder(line):
                        decision = hide(number, reason="placeholder")
                    elif any(marker in line for marker in _RESERVED):
                        decision = hide(number, reason="reserved-marker-collision")
                    else:
                        decision = keep(number)
                        verified = True
                else:
                    block = _open_block(line)
                    decision = hide(number, reason="opaque-block" if block else "not-allowlisted")
            decisions.append(decision)

        if first == _READ_ONLY_REFUSAL:
            return Refusal("cli-refused")
        if quoted or block is not None:
            return Refusal("stream-incomplete")
        return decisions if verified else Refusal("no-verified-sentence")


def _open_block(line):
    if "-----BEGIN" in line and "-----END" not in line:
        return "pem"
    if _UPM_OPEN.match(line):
        return "upm"
    return None


GRAMMAR = ExosGrammar()
