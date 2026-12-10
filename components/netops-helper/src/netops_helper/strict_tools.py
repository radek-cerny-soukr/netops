"""Strict handling of every Helper MCP tool (disclosure mode ``strict``).

Each tool of the Helper server declares how its output is projected in the strict mode:

* ``projected:<class>``: the output is projected with the visibility class (``facts``, ``config``, ``log``,
  ``opaque``); ``projected:query`` and ``projected:recipe`` take the class of the catalogue query or the diagnostic
  recipe of the call, ``projected:kind`` the class of the source query of a stored snapshot kind;
* ``derived``: quoted excerpts by the class of their source query, structured fields by the facts field list
  (``derived_visibility`` for ``triage_*`` and ``network_overview``);
* ``no-device-text``: the tool returns no device text and selects no device; in the global strict mode the
  response names it in ``strict_layer``.

A tool whose projection is ``pending``, and a tool without a declaration, is withheld in the strict mode: only the
result metadata stays, with ``strict_coverage`` ``none``; the error response of a tool without a declaration is
withheld the same way. The registry is also the list of tools the proxy checks
for ``strict_layer``.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Mapping

from netops_core import disclosure_strict, security_modes

from . import disclosure

NO_DEVICE_TEXT = "no-device-text"
DERIVED = "derived"
IMPLEMENTED, PENDING = "implemented", "pending"
STATUSES = (IMPLEMENTED, PENDING)
PROJECTED_SOURCES = ("facts", "config", "log", "opaque", "query", "recipe", "kind")
# Fields of a withheld result: outcome and engine refusal text, never device text.
WITHHELD_METADATA = frozenset({"ok", "target", "status", "error_code", "error", "reason"})


@dataclass(frozen=True)
class Handling:
    projection: str  # projected:<class>, derived or no-device-text
    status: str = PENDING

    def valid(self) -> bool:
        kind, _, source = self.projection.partition(":")
        return self.status in STATUSES and (
            kind == "projected" and source in PROJECTED_SOURCES
            or self.projection in (DERIVED, NO_DEVICE_TEXT) and not source)


def _tools(projection: str, *names: str, status: str = PENDING) -> dict[str, Handling]:
    return {name: Handling(projection, status) for name in names}


TOOLS: dict[str, Handling] = {
    **_tools("projected:query", "ssh_read", "switch_read", status=IMPLEMENTED),
    **_tools("projected:recipe", "fortios_diagnostics", status=IMPLEMENTED),
    **_tools("projected:opaque", "schema_read", status=IMPLEMENTED),
    **_tools(NO_DEVICE_TEXT, "helper_status", "read_query_catalog", status=IMPLEMENTED),
    # config_read also verifies baseline approvals against its projected configuration.
    **_tools("projected:config", "config_read", "config_backup", status=IMPLEMENTED),
    **_tools("projected:config", "config_diff", "config_drift", status=IMPLEMENTED),
    **_tools("projected:kind", "history_capture", "history_changes", status=IMPLEMENTED),
    **_tools("projected:facts", "dns_probe", "tcp_probe", "icmp_probe", "tls_probe", "sftp_stat", "ftp_list",
             "topology", "locate_endpoint", "client_inventory", "fortiswitch_overview", "firewall_policy_hits",
             status=IMPLEMENTED),
    **_tools("projected:opaque", "snmp_get", "snmp_walk", status=IMPLEMENTED),
    **_tools(DERIVED, "network_overview", "triage_health", "triage_nxos_path", "triage_flow", "triage_routing",
             "triage_vpn", "triage_slb", "triage_port", status=IMPLEMENTED),
    **_tools(DERIVED, "wifi_triage", "wifi_clients", "wifi_aps_live", "wifi_rogue", "vpc_compare",
             status=IMPLEMENTED),
}


def disclosure_modes(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Resolve the strictest disclosure mode among the targets the call can select."""
    inputs = disclosure.current()
    config = inputs.config()
    target = arguments.get("target")
    if isinstance(target, str):
        return security_modes.resolve(config, target, inputs.header)
    plan = arguments.get("overview_plan")
    rows = plan.get("rows") if isinstance(plan, dict) else None
    named = [name for name in arguments.get("targets") or () if isinstance(name, str)]
    if isinstance(rows, list) and rows and all(isinstance(row, dict) and isinstance(row.get("target"), str)
                                               for row in rows):
        # The proxy plan names every target the call reads.
        candidates = [row["target"] for row in rows]
    elif named and not arguments.get("groups") and not arguments.get("inventory_groups"):
        candidates = named
    else:
        # A selection by group or of the whole inventory can reach any device with its own mode.
        candidates = [None, *named, *security_modes.names(config)]
    resolved = (security_modes.resolve(config, name, inputs.header) for name in candidates)
    first = next(resolved)
    if first["disclosure"] == disclosure.STRICT:
        return first
    return next((modes for modes in resolved if modes["disclosure"] == disclosure.STRICT), first)


def strict(arguments: Mapping[str, Any]) -> bool:
    return disclosure_modes(arguments)["disclosure"] == disclosure.STRICT


def withheld(result: Any) -> dict[str, Any]:
    """The fail-closed strict view of a tool without a projection: the result metadata only."""
    kept = {key: value for key, value in result.items() if key in WITHHELD_METADATA} if isinstance(
        result, dict) else {}
    return {**kept, "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "none"}


def strict_result(name: str, arguments: Mapping[str, Any], result: Any) -> Any:
    """The structured result of a tool call in the strict mode; None when the tool handles the mode itself or the
    call is not strict. A tool without a declaration is withheld like a pending one."""
    handling = TOOLS.get(name, Handling(""))
    if handling.status == IMPLEMENTED:
        if handling.projection != NO_DEVICE_TEXT:
            return None
        # No device is selected: the global mode applies, not the exceptions of single devices.
        if disclosure.mode() != disclosure.STRICT:
            return None
        return {**result, "strict_layer": NO_DEVICE_TEXT} if isinstance(result, dict) else None
    if not strict(arguments):
        return None
    return withheld(result)


def middleware():
    """Server middleware that applies the registry to the tools that do not project their own output."""
    from fastmcp.server.middleware import Middleware
    from fastmcp.tools import ToolResult
    from mcp.types import TextContent

    class StrictTools(Middleware):
        async def on_call_tool(self, context, call_next):
            result = await call_next(context)
            message = context.message
            error = getattr(result, "is_error", False)
            if error and message.name in TOOLS:
                return result
            # An error response of a tool without a declaration is withheld like its result.
            structured = result.structured_content
            if structured is None and TOOLS.get(message.name, Handling("")).status == PENDING:  # also undeclared
                structured = {}
            payload = strict_result(message.name, message.arguments or {}, structured)
            if payload is None:
                return result
            return ToolResult(content=[TextContent(type="text", text=json.dumps(payload, separators=(",", ":")))],
                              structured_content=payload, meta=result.meta, is_error=error)

    return StrictTools()
