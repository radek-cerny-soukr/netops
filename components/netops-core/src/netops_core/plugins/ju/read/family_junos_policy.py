"""Juniper Junos in the read policy: slot values, reviewed commands and the log history.

The shared order of the checks is in `read_policy`; `platform` is the catalogue name."""

from __future__ import annotations

import re

from .family_junos_slots import _JUNOS_VLAN_KEYWORDS

# Junos has no line-count argument: the fixed `last 200` pipe is part of the template, in front of the paging suffix.
_JUNOS_LOG_COMMANDS = frozenset({
    "show log messages | last 200",
    "show log interactive-commands | last 200",
})
_JUNOS_FILTER_KEYWORDS = ("regex", "version")
_JUNOS_PLATFORMS = frozenset({"juniper_junos", "juniper_junos_els"})
_JUNOS_SUFFIX = " | no-more"

DNS_NAME_KINDS = frozenset({"junos_dns_name"})
DNS_NAME_PLATFORMS = _JUNOS_PLATFORMS


def validate_slot(value: str, kind: str) -> str | None:
    """The value of a log history slot, a `ValueError` when it is not valid, None for another kind."""
    if kind == "junos_log_time":
        from .query_catalog.junos import log_time
        log_time(value)
        return value
    if kind == "junos_log_severity":
        if re.fullmatch(r"[0-7]", value):
            return value
        raise ValueError("log severity must be one digit from 0 to 7")
    return None


def refuse_reserved(value: str, kind: str) -> None:
    if kind == "junos_vlan_name" and any(word.startswith(value.casefold()) for word in _JUNOS_VLAN_KEYWORDS):
        raise ValueError("reserved Junos VLAN selector")
    if kind == "junos_firewall_filter" and any(word.startswith(value.casefold()) for word in _JUNOS_FILTER_KEYWORDS):
        raise ValueError("reserved Junos firewall filter selector")


def inspected_command(platform: str, command: str) -> str | None:
    """The command without its fixed paging suffix, None when it is a whole reviewed command.

    The command of another platform is returned as it is."""
    if platform in _JUNOS_PLATFORMS:
        from .query_catalog.junos import CONFIG_COMMANDS, FILTER_BINDING_COMMAND, LOG_HISTORY_COMMAND
        if command in (FILTER_BINDING_COMMAND, LOG_HISTORY_COMMAND, *CONFIG_COMMANDS.values()):
            return None
        if command.count(_JUNOS_SUFFIX) != 1 or not command.endswith(_JUNOS_SUFFIX):
            raise RuntimeError("Junos query must have one fixed paging suffix")
        inspected = command.removesuffix(_JUNOS_SUFFIX)
        if inspected in _JUNOS_LOG_COMMANDS:
            return None
        if "|" in inspected:
            raise RuntimeError("Junos query contains an extra pipe")
        return inspected
    return command


def reviewed_command(platform: str, inspected: str) -> bool:
    # Fixed Junos probes (junos routing): typed enrolled IPv4/instance slots, bounded count, hops and wait.
    return platform in _JUNOS_PLATFORMS and inspected in {
        "ping {address} count 5 source {source}",
        "ping {address} count 5 source {source} routing-instance {instance}",
        "traceroute {address} no-resolve ttl 30 wait 1",
        "traceroute {address} no-resolve routing-instance {instance} ttl 30 wait 1",
    }


def required_log_filters(platform: str, query) -> bool:
    """The messages history: it is filtered locally by its required interval slots as well."""
    from .query_catalog.junos import LOG_HISTORY_COMMAND
    return platform in _JUNOS_PLATFORMS and query.command == LOG_HISTORY_COMMAND


def render(platform: str, query_name: str, rendered: dict[str, str]) -> None:
    from .query_catalog.junos import LOG_HISTORY_QUERY, log_window
    if platform in _JUNOS_PLATFORMS and query_name == LOG_HISTORY_QUERY:
        log_window(rendered)


def rendered_slot(value: str, kind: str) -> str:
    return value.replace(".", " unit ", 1) if kind == "junos_filter_interface" else value
