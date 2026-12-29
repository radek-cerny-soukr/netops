"""Cisco IOS, IOS XE and NX-OS in the port bounce and the PoE cycle of the command line and of MCP."""

from __future__ import annotations

CYCLE_PLATFORMS: tuple[str, ...]


def __getattr__(name: str):
    if name == "CYCLE_PLATFORMS":
        global CYCLE_PLATFORMS
        import netops_core.plugins.cs.plan.ios as ios

        CYCLE_PLATFORMS = (*ios.PLATFORMS, "nxos")
        return CYCLE_PLATFORMS
    raise AttributeError(name)


def cycles(platform, command) -> bool:
    """NX-OS has only the port bounce."""
    from ..plan import ios

    return platform in ios.PLATFORMS or (platform == "nxos" and command == "port-bounce")


def cycle_modules():
    """The cycle module by platform; IOS and IOS XE are resolved by the shared step."""
    from . import exec_nxos

    return {"nxos": exec_nxos}
