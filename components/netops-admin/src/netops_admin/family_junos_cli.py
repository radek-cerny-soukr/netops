"""Junos in the port bounce and the PoE cycle of the command line and of MCP."""

from __future__ import annotations

CYCLE_PLATFORMS = ("junos",)


def cycles(platform, command) -> bool:
    return platform in CYCLE_PLATFORMS


def cycle_modules():
    from netops_admin import junos_cycle

    return {"junos": junos_cycle}
