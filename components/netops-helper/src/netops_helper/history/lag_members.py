"""Read structured LAG members from live tables and historical projections."""

from ast import literal_eval

from netops_core.api import Family
from netops_core.registry import layer


def lacp_only(platform: str) -> bool:
    """Whether the `lag` table of a platform lists LACP alone, so that a missing row does not rule out a static aggregate."""
    return platform in layer(Family.JUNIPER, "read.hport").LACP_ONLY_LAG


def decode_member(value: object) -> dict | None:
    """Leave port normalization and the meaning of an absent state to each reader."""
    if isinstance(value, str):
        # History writes str(member). Bound the literal parser to small records and
        # require an exact round trip so duplicate keys cannot silently pick a port.
        if len(value) > 1024 or not value.startswith("{"):
            return None
        try:
            member = literal_eval(value)
        except (SyntaxError, ValueError, TypeError, RecursionError):
            return None
        if str(member) != value:
            return None
    else:
        member = value
    if not isinstance(member, dict) or not isinstance(member.get("port"), str) or not member["port"]:
        return None
    return member
