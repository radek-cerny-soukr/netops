"""Linux IPv4 snapshots retain the metric and both state flags of each next hop."""

from dataclasses import replace

from netops_core.history_kinds import KINDS

ROUTE_FIELDS = ("metric", "linkdown", "dead")
LINUX_ROUTE4 = replace(KINDS["route4"], multi=(*KINDS["route4"].multi, *ROUTE_FIELDS))
ROUTE_KINDS = {"linux": {"route4": LINUX_ROUTE4}}


def route_validator(kind):
    return valid_route_state if kind is LINUX_ROUTE4 else None


def valid_route_state(row):
    """False is measured, but a missing flag or a numeric zero is not a boolean."""
    return isinstance(row["linkdown"], bool) and isinstance(row["dead"], bool)
