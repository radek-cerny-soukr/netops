"""Arista EOS in the port bounce and the PoE cycle of the command line and of MCP."""

from __future__ import annotations

CYCLE_PLATFORMS = ("eos",)


def cycles(platform, command) -> bool:
    return platform in CYCLE_PLATFORMS


def cycle_modules():
    from netops_admin import eos_cycle

    return {"eos": eos_cycle}
