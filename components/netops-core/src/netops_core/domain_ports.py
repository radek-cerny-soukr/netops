"""Port comparison and selector validation using the adapter's naming rules."""

from __future__ import annotations

import re
from dataclasses import dataclass


PORT_NAME = re.compile(r"([A-Za-z][A-Za-z-]*)[ \t]*([0-9][0-9/:.]*)")
PORT_RANGE = re.compile(r"([A-Za-z][A-Za-z-]*[ \t]*\d+(?:/\d+)*)[ \t]*-[ \t]*(\d+(?:/\d+)*)")
PHYSICAL_PORT = re.compile(r"([a-z-]+)(\d+(?:/\d+)*)")


@dataclass(frozen=True)
class PortRules:
    aliases: tuple[tuple[str, str], ...] = ()
    single_prefix: str = ""
    strip_unit: bool = False
    physical: re.Pattern[str] | None = None


def _long_name(rules, name):
    """Expand a known CLI abbreviation or an unambiguous prefix."""
    match = PORT_NAME.fullmatch(name)
    if match is None:
        return None
    pairs = rules.aliases
    prefix = match[1].casefold()
    known = [long for long, short in pairs if prefix in (long.casefold(), short.casefold())]
    if not known and (len(prefix) >= 2 or prefix == rules.single_prefix):
        known = [long for long, _short in pairs if long.casefold().startswith(prefix)]
    return known[0] + match[2] if len(known) == 1 else None


def port_name(rules: PortRules, name) -> str:
    """Compare aliases and logical units by physical port where applicable."""
    name = str(name).strip()
    if rules.aliases:
        name = _long_name(rules, name) or name
    if rules.aliases or rules.strip_unit:
        name = name.split(".", 1)[0]
    return name.casefold()


def port_protected(rules: PortRules, key, names) -> bool:
    wanted = port_name(rules, key)
    for name in names or ():
        selected = port_name(rules, name)
        if selected == wanted:
            return True
        if rules.physical and rules.physical.fullmatch(wanted) and (
            rules.physical.fullmatch(selected) and (
                selected.startswith(wanted + "/") or wanted.startswith(selected + "/")
            )
        ):
            return True
        if rules.aliases and _in_port_range(rules, wanted, str(name).strip()):
            return True
    return False


def _port_span(rules, name):
    span = PORT_RANGE.fullmatch(name)
    if span is None:
        return None
    first = PHYSICAL_PORT.fullmatch(port_name(rules, span[1]))
    if first is None:
        return None
    start, end = first[2].split("/"), span[2].split("/")
    if len(end) == 1:
        end = start[:-1] + end
    return first[1], start, end


def _in_port_range(rules, wanted, name):
    span = _port_span(rules, name)
    target = PHYSICAL_PORT.fullmatch(wanted)
    if span is None or target is None or span[0] != target[1]:
        return False
    _, start, end = span
    port = target[2].split("/")
    return start[:-1] == port[:-1] == end[:-1] and int(start[-1]) <= int(port[-1]) <= int(end[-1])


def valid_protected_port(rules: PortRules, name, pattern: re.Pattern[str]) -> bool:
    if not rules.aliases:
        return pattern.fullmatch(name) is not None
    if (canonical := _long_name(rules, name)) is not None:
        return pattern.fullmatch(canonical) is not None

    span = _port_span(rules, name)
    if span is None:
        return False
    prefix, start, end = span
    if start[:-1] != end[:-1] or int(start[-1]) > int(end[-1]):
        return False
    return all((canonical := _long_name(rules, prefix + "/".join(port))) is not None
               and pattern.fullmatch(canonical) is not None for port in (start, end))


def vlan_identifier(value):
    """Compare VLAN names case-insensitively and VLAN IDs without leading zeros."""
    identifier = str(value).strip().casefold()
    if identifier.isdecimal():
        return identifier.lstrip("0") or "0"
    return identifier
