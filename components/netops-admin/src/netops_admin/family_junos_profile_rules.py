"""Juniper Junos rules of the Admin profiles.

profiles.py keeps the order of the checks and asks for a rule by its name at a fixed point."""

from __future__ import annotations

PLATFORMS = frozenset(("junos",))


def aaa_target(platform, table):
    """Whether the table holds an AAA server with one shared secret."""
    from netops_admin import junos_aaa

    return platform == "junos" and table in junos_aaa.TARGETS
