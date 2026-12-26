"""Cisco IOS, IOS XE and NX-OS in the port bounce and the PoE cycle of the command line and of MCP."""

from __future__ import annotations

from netops_admin import ios

CYCLE_PLATFORMS = (*ios.PLATFORMS, "nxos")


def cycles(platform, command) -> bool:
    """NX-OS has only the port bounce."""
    return platform in ios.PLATFORMS or (platform == "nxos" and command == "port-bounce")


def cycle_modules():
    """The cycle module by platform; IOS and IOS XE are resolved by the shared step."""
    from netops_admin import exec_nxos

    return {"nxos": exec_nxos}
