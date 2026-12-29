"""Cisco per-port spanning-tree, storm suppression and UDLD settings."""
from decimal import Decimal
import re

GUARD = "l2-guard"
PRIORITY = "stp-vlan-priority"
TABLES = (GUARD, PRIORITY)
STORMS = ("broadcast", "multicast", "unicast")
STORM_LEVEL = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,2})?(?: [0-9]{1,3}(?:\.[0-9]{1,2})?)?")


def storm_level(value, platform):
    if not STORM_LEVEL.fullmatch(value):
        raise ValueError
    levels = [Decimal(part) for part in value.split()]
    if levels[0] > 100 or levels[-1] > levels[0] or (platform == "nxos" and len(levels) > 1):
        raise ValueError
    if len(levels) == 2 and levels[0] == levels[1]:
        levels.pop()
    return " ".join(format(level.normalize(), "f") for level in levels)


def priority(value):
    number = int(value)
    if not 0 <= number <= 61440 or number % 4096:
        raise ValueError
    return str(number)
