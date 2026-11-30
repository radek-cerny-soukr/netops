"""Production proxy, worker and engine contracts for the private capture plan."""
import asyncio
import json
import time
from itertools import count
from threading import Event

import pytest

from netops_helper import backup, engine, history, registry, server, tables
from netops_helper.auth import PolicyScopeError, TargetAuth
from netops_helper.proxy import Proxy
from netops_helper.read_policy import public_query_catalog
from test_network_overview import device, setup  # noqa: F401 (pytest fixture)
from test_network_overview_fortinet import Device, SWITCHES, controller

LINUX_STEP = {"id": "interface", "tool": "switch_read", "arguments": {"table": "interface"}}


@pytest.fixture(autouse=True)
def enable_tool_wrappers():
    # Afterwards exactly the tools this build does not publish are hidden again; the published ones stay served.
    hidden = registry.unpublished()
    server.mcp.enable(names=set(registry.NEW_TOOLS), components={"tool"})
    try:
        yield
    finally:
        server.mcp.disable(names=set(hidden), components={"tool"})


def enable(monkeypatch, tool, implementation, steps=None):
    registry = history if tool.startswith("history_") else backup
    monkeypatch.setitem(registry.TOOLS, tool, implementation)
    if steps is not None:
        monkeypatch.setitem(registry.PLANNERS, tool, steps)


def test_a_planned_switch_read_audits_the_same_real_table_as_switch_read(setup, monkeypatch):
    setup.configure(device("edge", 10))
    seen = []

    def capture(plan, arguments, cancelled, deadline):
        row, = plan["rows"]
        auth = TargetAuth.decode("edge", row["context"])
        stage, = row["steps"]
        assert stage["reason"] is None
        seen.append(engine.read_planned_step(auth, stage["spec"], cancelled, deadline))
        return {"status": "complete"}

    enable(monkeypatch, "history_capture", capture, lambda *_: [LINUX_STEP])
    result = asyncio.run(setup.bridge.call(server.mcp, "history_capture", {"targets": ["edge"], "managed_switches": []}))
    assert not result["isError"] and seen[0]["records"]
    assert seen[0]["source_scope"] == [
        {"profile": "linux", "query": "links", "parameters": {}, "transport": "ssh"},
        {"profile": "linux", "query": "kernel", "parameters": {}, "transport": "ssh"},
    ]
    assert setup.calls
    assert setup.audit.read_text().count("_execute_planned_read") == 2


def test_placement_of_rest_sources_uses_the_https_route_and_reserves_all_gets(setup, monkeypatch):
    entry = controller()
    entry["helper"]["egress"]["tcp_ports"] = [443]
    setup.configure(entry, extra_credentials={
        "controller-monitor": {"kind": "api-token", "value": "a" * 32}
    })
    observed = []

    def plan(scope, arguments):
        observed.append(scope.https_enrolled)
        return [{"id": "wifi_clients", "tool": "wifi_clients", "arguments": {}}]

    def inspect_plan(plan, *args):
        row, = plan["rows"]
        stage, = row["steps"]
        assert stage["reason"] is None
        assert stage["spec"]["cost"] == 3
        assert [item["query"] for item in stage["spec"]["sources"]] == ["client", "managed_ap", "device_identity"]
        assert {item["transport"] for item in stage["spec"]["sources"]} == {"https"}
        return {"status": "complete"}

    enable(monkeypatch, "history_capture", inspect_plan, plan)
    answer = asyncio.run(setup.bridge.call(server.mcp, "history_capture", {"targets": ["controller"]}))
    assert not answer["isError"] and observed == [True]
    assert setup.calls == []


@pytest.mark.parametrize("tool", ["config_backup", "config_drift"])
@pytest.mark.parametrize("rights", [("read",), ("compare",), ("read", "compare")])
def test_configuration_callbacks_require_both_read_and_compare(setup, monkeypatch, tool, rights):
    setup.configure(controller(rest=False, read_inventory={"config_access": list(rights)}))
    received = []

    def callback(auth, args):
        received.append((auth.alias, args["platform"]))
        return {"ok": True, "status": "ok"}

    enable(monkeypatch, tool, callback)
    result = asyncio.run(setup.bridge.call(server.mcp, tool, {"target": "controller", "platform": "fortios"}))
    allowed = len(rights) == 2
    assert result["isError"] is not allowed
    assert received == ([("controller", "fortios")] if allowed else [])


def test_cancelled_configuration_capture_stops_the_running_read(setup, monkeypatch):
    setup.configure(controller(rest=False, read_inventory={"config_access": ["read", "compare"]}))
    started, stopped = Event(), Event()

    def callback(auth, arguments):
        # The transport stub stays inside the same bound reader that an actual capture uses.
        budget = engine._OVERVIEW_BUDGET.get()
        started.set()
        try:
            assert budget.cancelled.wait(2)
            budget.remaining()
        finally:
            stopped.set()

    enable(monkeypatch, "config_backup", callback)

    async def cancel():
        task = asyncio.create_task(setup.bridge.call(server.mcp, "config_backup",
                                                     {"target": "controller", "platform": "fortios"}))
        assert await asyncio.to_thread(started.wait, 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancel())
    assert stopped.is_set()


def test_private_fortilink_sources_require_qualified_bindings(setup, monkeypatch):
    from netops_helper.query_catalog.table_sources import CANDIDATES

    device_io = Device(monkeypatch)
    source_outputs = {
        "switch_stp": "fixture bridge",
        "switch_modules": "fixture transceiver",
    }
    for table, query in (("stp_bridge", "switch_stp"), ("transceiver", "switch_modules")):
        for mapping, key in ((tables.FIELDS, table), (tables.MANAGED_BINDINGS, table),
                             (tables.QUERY_PARSERS, ("fortinet", table, query))):
            monkeypatch.delitem(mapping, key, raising=False)
            # monkeypatch restores a newly added registered entry too.
            monkeypatch.setitem(mapping, key, None)
            del mapping[key]
        tables.register_private_table("fortinet", table, query,
                                      parser=lambda table, text: ([{"qualified": text.strip().startswith("fixture")}], []),
                                      evidence="synthetic profile capture", fields=("qualified",))
        source = CANDIDATES["fortinet"][query]
        device_io.answers[source.command.format(managed_switch=SWITCHES[0])] = (
            source_outputs[query] + f"\n{SWITCHES[0]}:\n")

    entry = controller(enabled=("system_status", *source_outputs.keys()), rest=False)
    setup.configure(entry)
    for table in ("stp_bridge", "transceiver"):
        arguments = {"target": "controller", "table": table, "managed_switch": SWITCHES[0]}
        assert Proxy._validate_tool_arguments("switch_read", arguments) == arguments
        # The engine and its audit are exercised through a normalized call; the test register is
        # ephemeral, while the installed edition decides its FastMCP enum at server import.
        encoded = json.dumps({"jsonrpc": "2.0", "id": table, "method": "tools/call",
                              "params": {"name": "switch_read", "arguments": arguments}}).encode()
        request = json.loads(setup.bridge.proxy.request(encoded))
        auth = TargetAuth.decode("controller", request["params"]["arguments"]["auth_context"])
        with engine.planned_reads(auth, Event(), time.monotonic() + 10):
            result = engine.switch_read(auth, table, managed_switch=SWITCHES[0])
        assert result["records"], (result["status"], result.get("error_code"), device_io.commands)
    assert not set(source_outputs) & set(public_query_catalog()["fortinet"])



def test_fortilink_trunk_scope_is_bound_to_the_requested_serial(setup, monkeypatch):
    requested, other = SWITCHES
    name = "shared-trunk"
    scope = (f"{requested}:{name}", f"{other}:{name}")
    outgoing = []
    requests = count(1)

    def capture(auth, arguments, read):
        outgoing.append(arguments["managed_switch"])
        return read("switch_trunk_status", "lag", {**arguments, "mclag_trunk": name})

    monkeypatch.setitem(tables.MANAGED_BINDINGS, "lag", "switch_mclag_icl")
    monkeypatch.setitem(tables.MANAGED_READERS, "lag", capture)
    monkeypatch.setitem(tables.MANAGED_STEP_QUERIES, "lag", ("switch_trunk_status",))
    device_io = Device(monkeypatch)
    from test_switch_mclag import trunk, trunk_output
    def command(serial):
        return f"diagnose switch-controller switch-info trunk status {serial} {name}"

    for serial in SWITCHES:
        device_io.answers[command(serial)] = trunk_output(trunk(name, "mclag", "up", [("port1", "up")]))

    def run(bindings, serial):
        enrollment = {"managed_switches": list(SWITCHES), "managed_switch_trunks": [name],
                      "managed_switch_trunk_bindings": list(bindings)}
        setup.configure(controller(rest=False, enabled=("system_status", "switch_mclag_icl", "switch_trunk_status"),
                                   read_inventory=enrollment))
        args = {"target": "controller", "table": "lag", "managed_switch": serial}
        encoded = json.dumps({"jsonrpc": "2.0", "id": next(requests), "method": "tools/call",
                              "params": {"name": "switch_read", "arguments": args}}).encode()
        request = json.loads(setup.bridge.proxy.request(encoded))
        auth = TargetAuth.decode("controller", request["params"]["arguments"]["auth_context"])
        with engine.planned_reads(auth, Event(), time.monotonic() + 10):
            return engine.switch_read(auth, "lag", managed_switch=serial)

    with pytest.raises(PolicyScopeError):
        run(scope[1:], requested)
    assert not device_io.events
    for serial in SWITCHES:
        run(scope, serial)
    assert outgoing == [requested, requested, other]
    assert all(command(serial) in device_io.commands for serial in SWITCHES)


def test_running_ssh_stream_releases_its_process_when_cancelled():
    import os
    import subprocess
    import sys
    from netops_core import ssh

    cancelled = Event()
    with pytest.raises(subprocess.TimeoutExpired):
        ssh._run_capped(
            [sys.executable, "-I", "-c", "import time; print('started', flush=True); time.sleep(5)"],
            4096, timeout=5, env={"PATH": os.defpath}, stdin_bytes=None,
            stdout_consumer=lambda _: cancelled.set(), cancelled=cancelled.is_set,
        )
    assert cancelled.is_set()


def test_junos_non_els_registration_chooses_an_explicitly_qualified_variant(monkeypatch):
    from netops_helper.read_policy import render_read_query

    profile, table = "juniper_junos", "mac_entry"
    templates = {"non_els_srx_mac": "show ethernet-switching table | no-more",
                 "non_els_mx_mac": "show bridge mac-table | no-more"}
    monkeypatch.setitem(tables.PRIVATE_BINDINGS, (profile, table), set())
    for name, command in templates.items():
        assert tables.request(profile, table, enabled_queries=(name,))[0] is None
        for mapping, key in ((tables.PRIVATE_QUERIES, (profile, name)),
                             (tables.QUERY_PARSERS, (profile, table, name))):
            monkeypatch.setitem(mapping, key, None)
            del mapping[key]
        tables.register_private_table(profile, table, name, parser=lambda *_: ([], []),
                                      evidence="synthetic qualification of the published syntax")
        assert tables.request(profile, table, enabled_queries=(name,))[0] == name
        assert render_read_query(profile, name, {}, {}) == (profile, command)
        assert name not in public_query_catalog()[profile]
    assert tables.request(profile, table, enabled_queries=tuple(templates))[0] is None



def test_only_planned_reads_cancel_running_core_io_network_overview_keeps_its_reads(monkeypatch):
    """network_overview passes no `cancelled` to Core (its reads run to the deadline as
    before); the planned reads of the history and backup tools stop a running SSH read on a client disconnect."""
    from netops_helper.overview.runner import Budget
    seen = []

    def run_command(*args, **options):
        seen.append(options.get("cancelled"))
        return engine.core_ssh.Result(0, b"ok", b"", "", "")

    monkeypatch.setattr(engine.core_ssh, "run_command", run_command)
    monkeypatch.setattr(engine, "_paced_connection", lambda *args: __import__("contextlib").nullcontext())
    target = TargetAuth(alias="edge", host="192.0.2.10", port=22, login="reader", secret="reader-secret-value",
                        host_key_fingerprint="SHA256:" + "A" * 43, ssh_platform="extreme_exos")
    credential = engine.DeviceCredential(target)
    cancelled = Event()
    overview = Budget(time.monotonic() + 30, cancelled)
    with engine._overview_transport(target, overview):
        engine._exec_command(target, "192.0.2.10", "line", credential, "show version", "extreme_exos")
    with engine.planned_reads(target, cancelled, time.monotonic() + 30) as planned:
        engine._exec_command(target, "192.0.2.10", "line", credential, "show version", "extreme_exos")
    assert seen[0] is None and seen[1] == cancelled.is_set
    assert overview.cancel_io is False and planned.cancel_io is True
    # Both still count their SSH sessions.
    assert overview.sessions == planned.sessions == 1
