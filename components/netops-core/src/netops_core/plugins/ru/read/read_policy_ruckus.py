"""The Ruckus part of the Helper read policy: the reviewed ZoneFlex and Unleashed commands and the reserved WLAN name.

The role keeps the shared order of the checks; `platform` is the catalogue name."""

import re

TOKEN_PATTERNS = {
    "ruckus_wlan_name": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"),
}
KIND_INVENTORY = {"ruckus_wlan_name": "wlan_names"}
INVENTORY_KINDS = {category: kind for kind, category in KIND_INVENTORY.items()}

_ZONEFLEX_COMMANDS = frozenset({
    "get version", "get eth", "get ipaddr wan", "get wlanlist", "get countrycode", "get syslog info", "get snmp",
    "get ntp", "get telnet",
})


def refuse_reserved(value, kind):
    if kind == "ruckus_wlan_name" and value.casefold() == "all":
        raise ValueError("reserved WLAN selector")


def fixed_command(platform, command):
    """Whether the command is a whole reviewed ZoneFlex command; a `RuntimeError` for another one of the platform."""
    if platform == "ruckus_zoneflex":
        if command not in _ZONEFLEX_COMMANDS:
            raise RuntimeError("ZoneFlex query is outside the reviewed read commands")
        return True
    return False


def reviewed_command(platform, inspected):
    # wireless path: the Unleashed CLI ping is bounded by the device (three echo requests); one enrolled IPv4 slot.
    if platform == "ruckus_unleashed" and inspected == "ping {address}":
        return True
    # This fixed Ruckus configuration display redacts secret values before returning the configuration.
    if platform == "ruckus_unleashed" and inspected == "show config":
        return True
    return False


def validate_query(platform, query):
    if platform == "ruckus_zoneflex" and query.slots:
        raise RuntimeError("ZoneFlex reads take no caller parameters")
