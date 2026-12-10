"""Registry of the strict handling of every Helper MCP tool (strict_tools.TOOLS) and its server middleware."""
from __future__ import annotations

import ast
import asyncio
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.tools import ToolResult
import pytest

from netops_core import disclosure_strict, security_modes
from netops_helper import disclosure, server, strict_tools

SERVER = Path(server.__file__)
STRICT = disclosure.Input({"schema": security_modes.SCHEMA})  # no disclosure key: the default (strict)
STANDARD = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})


def _declared_tools(source: str) -> set[str]:
    """Names of the functions of a module that are decorated with ``mcp.tool``."""
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                target = decorator.func if isinstance(decorator, ast.Call) else decorator
                if ast.unparse(target) == "mcp.tool":
                    names.add(node.name)
    return names


def _undeclared(tools: set[str], registry: dict) -> list[str]:
    """Tools without a valid registry entry."""
    return sorted(name for name in tools if name not in registry or not registry[name].valid())


def test_every_server_tool_declares_its_strict_handling():
    tools = _declared_tools(SERVER.read_text(encoding="utf-8"))
    assert len(tools) >= 38 and {"ssh_read", "fortios_diagnostics", "schema_read", "switch_read"} <= tools
    assert _undeclared(tools, strict_tools.TOOLS) == []
    # No stale entry: the registry is the list of Helper tools the proxy checks for strict_layer.
    assert set(strict_tools.TOOLS) == tools
    listed = {tool.name for tool in asyncio.run(server.mcp.list_tools())}
    assert listed and listed <= set(strict_tools.TOOLS)


def test_the_check_names_a_new_tool_without_declaration_and_an_invalid_one():
    source = ("@mcp.tool\ndef new_read(target: str) -> dict:\n    pass\n\n"
              "@mcp.tool\n@_refusals\nasync def old_read(target: str) -> dict:\n    pass\n\n"
              "@other.tool\ndef helper() -> dict:\n    pass\n")
    assert _declared_tools(source) == {"new_read", "old_read"}
    registry = {"old_read": strict_tools.Handling("projected:public")}
    assert _undeclared({"new_read", "old_read"}, registry) == ["new_read", "old_read"]
    for value in ("projected:facts", "projected:query", "derived", "no-device-text"):
        assert _undeclared({"old_read"}, {"old_read": strict_tools.Handling(value)}) == []
    for value in ("projected", "derived:facts", "none", ""):
        assert _undeclared({"old_read"}, {"old_read": strict_tools.Handling(value)}) == ["old_read"]
    assert not strict_tools.Handling("derived", "done").valid()


def test_initial_assignment():
    tools = strict_tools.TOOLS
    implemented = {name for name, handling in tools.items() if handling.status == strict_tools.IMPLEMENTED}
    derived_tools = {"dns_probe", "tcp_probe", "icmp_probe", "tls_probe", "sftp_stat", "ftp_list", "topology",
                     "locate_endpoint", "client_inventory", "vpc_compare", "fortiswitch_overview",
                     "firewall_policy_hits", "snmp_get", "snmp_walk", "wifi_triage", "wifi_clients", "wifi_aps_live",
                     "wifi_rogue"}
    assert implemented == {"ssh_read", "fortios_diagnostics", "schema_read", "switch_read", "helper_status",
                           "read_query_catalog", "history_capture", "history_changes", "config_read", "config_backup", "config_diff", "config_drift",
                           "network_overview", "triage_health", "triage_nxos_path", "triage_flow", "triage_routing",
                           "triage_vpn", "triage_slb", "triage_port", *derived_tools}
    assert tools["config_read"].projection == tools["config_backup"].projection == "projected:config"
    assert tools["fortios_diagnostics"].projection == "projected:recipe"
    assert tools["switch_read"].projection == tools["ssh_read"].projection == "projected:query"
    assert tools["history_capture"].projection == tools["history_changes"].projection == "projected:kind"
    assert tools["schema_read"].projection == tools["snmp_get"].projection == "projected:opaque"
    assert {name for name, handling in tools.items() if handling.projection == "derived"} == {
        "network_overview", "triage_health", "triage_nxos_path", "triage_flow", "triage_routing", "triage_vpn",
        "triage_slb", "triage_port", "wifi_triage", "wifi_clients", "wifi_aps_live", "wifi_rogue", "vpc_compare"}
    for name in ("dns_probe", "tcp_probe", "icmp_probe", "tls_probe", "sftp_stat", "ftp_list", "topology",
                 "locate_endpoint", "client_inventory", "fortiswitch_overview", "firewall_policy_hits"):
        assert tools[name] == strict_tools.Handling("projected:facts", strict_tools.IMPLEMENTED)


def _app():
    """A server with the registry middleware and two tools named like registry entries."""
    app = FastMCP("strict-tools-test")
    app.add_middleware(strict_tools.middleware())

    @app.tool
    def pending_read(target: str, tunnel: str) -> dict:
        return {"ok": True, "target": target, "status": "ok", "tunnel": {"name": tunnel, "phase2": ["198.51.100.0/24"]},
                "untrusted_device_output": "name=" + tunnel + "\n"}

    @app.tool
    def helper_status() -> dict:
        return {"ok": True, "name": "NetOps Helper"}

    @app.tool
    def undeclared_read(target: str) -> dict:
        return {"ok": True, "target": target, "status": "ok", "untrusted_device_output": "hostname core-7f3a\n"}

    @app.tool
    def undeclared_error(target: str) -> ToolResult:
        return ToolResult(content="device answered: hostname core-7f3a", is_error=True)

    return app


def _call(app, mode, name, arguments):
    async def call():
        with disclosure.use(mode):
            return await app.call_tool(name, arguments)
    return asyncio.run(call())


def test_a_pending_tool_is_withheld_in_strict_and_unchanged_in_standard(monkeypatch):
    monkeypatch.setitem(strict_tools.TOOLS, "pending_read", strict_tools.Handling(strict_tools.DERIVED))
    app = _app()
    arguments = {"target": "fw-1", "tunnel": "branch-vpn"}
    standard = _call(app, STANDARD, "pending_read", arguments)
    assert standard.structured_content["tunnel"]["name"] == "branch-vpn" and "strict_layer" not in str(standard)
    strict = _call(app, STRICT, "pending_read", arguments)
    expected = {"ok": True, "target": "fw-1", "status": "ok", "strict_layer": disclosure_strict.strict_layer(),
                "strict_coverage": "none"}
    assert strict.structured_content == expected
    assert "branch-vpn" not in str(strict.content) and "198.51.100.0" not in str(strict.content)
    # A device exception relaxes only its own device.
    exception = disclosure.Input({"schema": security_modes.SCHEMA, "devices": {
        "fw-1": {"disclosure": "standard", "reason": "lab"}}})
    assert _call(app, exception, "pending_read", arguments).structured_content == standard.structured_content
    other = _call(app, exception, "pending_read", {**arguments, "target": "fw-2"}).structured_content
    assert other == {**expected, "target": "fw-2"}


def test_a_tool_without_device_text_names_it_in_strict():
    app = _app()
    assert _call(app, STANDARD, "helper_status", {}).structured_content == {"ok": True, "name": "NetOps Helper"}
    assert _call(app, STRICT, "helper_status", {}).structured_content == {
        "ok": True, "name": "NetOps Helper", "strict_layer": "no-device-text"}


def test_a_tool_without_declaration_is_withheld_in_strict():
    app = _app()
    assert "undeclared_read" not in strict_tools.TOOLS
    arguments = {"target": "fw-1"}
    standard = _call(app, STANDARD, "undeclared_read", arguments).structured_content
    assert standard["untrusted_device_output"] == "hostname core-7f3a\n"
    strict = _call(app, STRICT, "undeclared_read", arguments)
    assert strict.structured_content == {"ok": True, "target": "fw-1", "status": "ok",
                                         "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "none"}
    assert "core-7f3a" not in str(strict.content)


def test_the_error_response_of_a_tool_without_declaration_is_withheld_in_strict():
    app = _app()
    assert "undeclared_error" not in strict_tools.TOOLS
    arguments = {"target": "fw-1"}
    standard = _call(app, STANDARD, "undeclared_error", arguments)
    assert standard.is_error is True and "core-7f3a" in str(standard.content)
    strict = _call(app, STRICT, "undeclared_error", arguments)
    assert strict.is_error is True
    assert strict.structured_content == {"strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "none"}
    assert "core-7f3a" not in str(strict.content)
    # A device exception relaxes only its own device.
    exception = disclosure.Input({"schema": security_modes.SCHEMA, "devices": {
        "fw-1": {"disclosure": "standard", "reason": "lab"}}})
    assert "core-7f3a" in str(_call(app, exception, "undeclared_error", arguments).content)


def test_a_tool_without_device_text_follows_the_global_mode():
    app = _app()
    plain = {"ok": True, "name": "NetOps Helper"}
    # Global standard with a strict device: the tool selects no device, its output is unchanged.
    standard = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard", "devices": {
        "core-sw": {"disclosure": "strict", "reason": "production"}}})
    assert _call(app, standard, "helper_status", {}).structured_content == plain
    arguments = {"platform": "fortinet", "limit": 1}
    catalog = _call(server.mcp, standard, "read_query_catalog", arguments).structured_content
    assert "strict_layer" not in catalog
    # Global strict with a standard device: the strict response names it.
    strict = disclosure.Input({"schema": security_modes.SCHEMA, "devices": {
        "lab-fw": {"disclosure": "standard", "reason": "lab"}}})
    assert _call(app, strict, "helper_status", {}).structured_content == {**plain, "strict_layer": "no-device-text"}
    assert _call(server.mcp, strict, "read_query_catalog", arguments).structured_content == {
        **catalog, "strict_layer": "no-device-text"}


def test_the_helper_server_applies_the_registry():
    arguments = {"platform": "fortinet", "limit": 1}
    standard = _call(server.mcp, STANDARD, "read_query_catalog", arguments).structured_content
    strict = _call(server.mcp, STRICT, "read_query_catalog", arguments).structured_content
    assert "strict_layer" not in standard and standard["returned"] == 1
    assert strict == {**standard, "strict_layer": "no-device-text"}


@pytest.mark.parametrize(("arguments", "expected"), [
    ({"target": "lab-fw"}, False),
    ({"target": "core-sw"}, True),
    ({"targets": ["lab-fw", "lab-sw"]}, False),
    ({"targets": ["lab-fw", "core-sw"]}, True),
    # A group or the whole inventory can select the strict device.
    ({"targets": ["lab-fw"], "groups": ["switch"]}, True),
    ({}, True),
    # The proxy plan names the targets the call reads.
    ({"groups": ["firewall"], "overview_plan": {"rows": [{"target": "lab-fw"}]}}, False),
    ({"overview_plan": {"rows": [{"target": "lab-fw"}, {"target": "core-sw"}]}}, True),
])
def test_the_mode_of_a_call_covers_every_target_it_can_read(arguments, expected):
    document = {"schema": security_modes.SCHEMA, "disclosure": "standard",
                "devices": {"core-sw": {"disclosure": "strict", "reason": "production"}}}
    with disclosure.use(disclosure.parse({"document": document, "error": None, "header": {}})):
        assert strict_tools.strict(arguments) is expected
    with disclosure.use(disclosure.parse({"document": {"schema": security_modes.SCHEMA, "disclosure": "standard"},
                                          "error": None, "header": {}})):
        assert strict_tools.strict(arguments) is False
    with disclosure.use(STRICT):
        assert strict_tools.strict(arguments) is True
