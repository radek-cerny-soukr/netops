"""Only publish Helper callbacks that accept the arguments used at dispatch."""

import asyncio
import importlib
import json
import sys

import pytest

import netops_helper
from netops_core import tools
from netops_helper import proxy, registry, server
from history_support import exos, history, structured  # noqa: F401 (pytest fixture)


CAPTURE_USERS = {"history_capture", "history_changes"}
PLANNERS = {"history_capture", "client_inventory", "topology"}


class Uninspectable:
    @property
    def __signature__(self):
        raise ValueError("no signature available")

    def __call__(self, *args):
        pytest.fail("registration must not invoke a callback")


@pytest.mark.parametrize("table, name", [
    *(("TOOLS", name) for name in sorted(registry.NEW_TOOLS)),
    *(("PLANNERS", name) for name in sorted(PLANNERS)),
])
@pytest.mark.parametrize("invalid", [
    None, False, lambda: None, lambda *args, required: None, Uninspectable(),
], ids=["missing", "non-callable", "no-parameters", "required-keyword", "uninspectable"])
def test_invalid_callback_hides_only_dependent_tools(monkeypatch, table, name, invalid):
    packages = registry.PACKAGES
    monkeypatch.setitem(getattr(packages[name], table), name, invalid)
    hidden = {name}
    if table == "PLANNERS":
        if name == "history_capture":
            hidden = CAPTURE_USERS
        for tool in hidden:
            assert registry.planner(tool) is tools.planner(tool, packages) is None
    else:
        assert registry.implementation(name) is tools.implementation(name, packages) is None
    assert registry.unpublished() == tools.unpublished(packages) == hidden
    assert registry.published() == tools.published(packages) == registry.NEW_TOOLS - hidden


def test_registration_binds_positional_arguments_without_calling(monkeypatch):
    def two(first, second, /):
        pytest.fail("registration invoked a two-argument callback")

    def four(first, second, third, fourth, /):
        pytest.fail("registration invoked a four-argument callback")

    for name, package in registry.PACKAGES.items():
        monkeypatch.setitem(package.TOOLS, name, two if name in {"config_backup", "config_drift"} else four)
    for name in PLANNERS:
        monkeypatch.setitem(registry.PACKAGES[name].PLANNERS, name, two)
    assert registry.published() == tools.published(registry.PACKAGES) == registry.NEW_TOOLS
    assert registry.planner("client_inventory") is two
    monkeypatch.setitem(registry.PACKAGES["config_drift"].TOOLS, "config_drift", four)
    monkeypatch.setitem(registry.PACKAGES["topology"].TOOLS, "topology", two)
    monkeypatch.setitem(registry.PACKAGES["history_capture"].PLANNERS, "history_capture", four)
    assert registry.unpublished() == CAPTURE_USERS | {"config_drift", "topology"}


def proxy_listing():
    """A remote server may still offer every tool, even those unavailable locally."""
    stdio = proxy.Proxy()
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    stdio.request(json.dumps(request).encode())
    entries = [{"name": name, "inputSchema": {"type": "object", "properties": {}}}
               for name in sorted(registry.NEW_TOOLS)]
    reply = {"jsonrpc": "2.0", "id": 1, "result": {"tools": entries}}
    result = json.loads(stdio.response(json.dumps(reply).encode()))
    return {entry["name"] for entry in result["result"]["tools"]}


@pytest.mark.parametrize("table, name, invalid, hidden", [
    ("TOOLS", "config_backup", False, {"config_backup"}),
    ("TOOLS", "topology", lambda: None, {"topology"}),
    ("PLANNERS", "history_capture", lambda scope, args, extra: [], CAPTURE_USERS),
])
def test_server_worker_and_proxy_agree_at_startup(monkeypatch, capsys, history, table, name, invalid, hidden):
    monkeypatch.setitem(getattr(registry.PACKAGES[name], table), name, invalid)
    # Run the real registration code with the bad entry, leaving the shared test server intact.
    monkeypatch.delitem(sys.modules, server.__name__)
    monkeypatch.delattr(netops_helper, "server")
    mcp = importlib.import_module(server.__name__).mcp
    output = capsys.readouterr()
    assert not output.out
    reason = "not callable" if invalid is False else "signature"
    for tool in hidden:
        assert any(f"hidden {tool}:" in line and f"{table}[{name}]" in line and reason in line
                   for line in output.err.splitlines()), output.err
    expected = registry.NEW_TOOLS - hidden
    listed = {tool.name for tool in asyncio.run(mcp.list_tools())}
    worker = {tool["name"] for tool in asyncio.run(history.bridge.tools(mcp))}
    assert listed & registry.NEW_TOOLS == worker & registry.NEW_TOOLS == proxy_listing() & registry.NEW_TOOLS == expected
    for tool in hidden:
        result = asyncio.run(history.bridge.call(mcp, tool, {}))
        assert result["isError"]
        error = json.loads(result["content"][0]["text"])
        assert error["code"] == -32602 and error["data"]["field"] == "tool"
    assert not history.calls


def test_missing_tool_table_reports_each_hidden_tool(monkeypatch, capsys):
    monkeypatch.delattr(registry.PACKAGES["config_backup"], "TOOLS")
    monkeypatch.delitem(sys.modules, server.__name__)
    monkeypatch.delattr(netops_helper, "server")
    mcp = importlib.import_module(server.__name__).mcp
    output = capsys.readouterr()
    assert not output.out
    for name in ("config_backup", "config_drift"):
        assert f"hidden {name}: missing TOOLS" in output.err
    assert {tool.name for tool in asyncio.run(mcp.list_tools())} & registry.NEW_TOOLS == (
        registry.NEW_TOOLS - {"config_backup", "config_drift"})


def test_shipped_callbacks_are_published_and_capture_reads_through_the_bridge(history):
    assert registry.published() == tools.published(registry.PACKAGES) == registry.NEW_TOOLS
    for name, package in registry.PACKAGES.items():
        assert registry.implementation(name) is package.TOOLS[name]
    for name in PLANNERS:
        assert registry.planner(name) is registry.PACKAGES[name].PLANNERS[name]
    assert registry.planner("history_changes") is registry.planner("history_capture")
    history.configure(exos("edge", 10))
    result = structured(history.call("history_capture", {"targets": ["edge"], "kinds": ["arp4"]}))
    assert result["status"] == "complete" and history.calls
    unit, = result["devices"][0]["units"]
    assert unit["kind"] == "arp4" and unit["status"] in {"ok", "empty"}
