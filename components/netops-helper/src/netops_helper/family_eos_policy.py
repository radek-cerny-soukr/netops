"""Arista EOS in the read policy: slot values, reviewed commands and the log queries.

The shared order of the checks is in `read_policy`; `platform` is the catalogue name."""

from __future__ import annotations

import re

from .family_eos_slots import _EOS_PC
from .query_catalog.arista import LOG_WINDOW_QUERIES, LOGGING_STATUS_COMMAND
from .query_catalog.model import Slot

DNS_NAME_KINDS = frozenset({"eos_dns_name"})
DNS_NAME_PLATFORMS = frozenset({"arista_eos"})
# The highest accepted count of a log window slot.
LOG_WINDOW_LIMITS = {"eos_log_minutes": 9999}
LOG_RANGE_QUERIES = frozenset({("arista_eos", "log_messages_range")})


def refuse_reserved(value: str, kind: str) -> None:
    if kind == "eos_lacp_interface" and re.fullmatch(_EOS_PC, value):
        raise ValueError(
            "lacp_peer_interface needs a member Ethernet interface; "
            "a Port-Channel is not a member of a port channel"
        )


def fixed_command(platform: str, command: str) -> bool:
    # Fixed, slotless EOS CLI filter over operational logging headers.
    return platform == "arista_eos" and command == LOGGING_STATUS_COMMAND


def reviewed_command(platform: str, inspected: str) -> bool:
    # Fixed EOS probes use typed, enrolled parameters and a bounded ping count.
    return platform == "arista_eos" and inspected in {
        "ping vrf {vrf} {address} source {source} repeat 5",
        "ping {name} repeat 1",
        "traceroute vrf {vrf} {address}",
        "traceroute vrf {vrf} {address} source {source}",
    }


def log_interface_filter(platform: str, name: str, query) -> bool:
    return (platform == "arista_eos" and name in LOG_WINDOW_QUERIES and query.filter_slots == {"interface"}
            and query.slots["interface"] == Slot("interfaces", "eos_interface"))
