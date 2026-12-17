"""Permission and cost rules of one proxy read that no device family owns (Helper proxy 1.0.23 behaviour).

This module holds the pure parts of the proxy's authorization: the refusal helpers, the egress port rule and the
default cost of a read. What a family adds (the FortiOS and FortiADC rules and costs) lives in that family's plugin
(`plugins/ft/read/costs.py`); the rules of the other families stay in the role until their points. Nothing here
holds state, a lock or a cache and nothing imports a role or a plugin.

The role translates the errors at its boundary, with the same text, code and details as before:
`ScopeRefused` (`data` = the details) -> the role's `PolicyScopeError(data=error.data)`;
`netops_core.tools.PlanArgumentError(field, hint)` -> `ToolArgumentsError(argument_error(field, hint))`.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netops_core import api


class ScopeRefused(api.PolicyScopeError):
    """A requested read is outside the enrolled scope of the target; `data` carries the refused field."""

    def __init__(self, data: dict[str, Any] | None = None):
        super().__init__()
        self.data = data


def refuse(field: str) -> None:
    """Refuse the read for the named field of the enrolled scope."""
    raise ScopeRefused({"field": field})


def require(condition: bool, field: str) -> None:
    """Refuse for `field` unless the condition holds."""
    if not condition:
        refuse(field)


def port_allowed(port: object, egress: Mapping[str, Any], protocol: str) -> bool:
    """True for a TCP or UDP port inside the enrolled egress ports or port ranges of the target."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
        return False
    if port in egress[f"{protocol}_ports"]:
        return True
    return any(
        start <= port <= end
        for start, end in egress[f"{protocol}_port_ranges"]
    )


def default_cost(tool: str, triage_reads: Mapping[str, int], surcharge: int = 0) -> int:
    """The cost of a read no family rule priced: the reserved reads of the tool (1 for a plain read) and the
    `surcharge` the family of the target adds for its own extra reads (0 when it adds none)."""
    return triage_reads.get(tool, 1) + surcharge
