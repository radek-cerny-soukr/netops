"""Registration of the history, backup, topology and client tools in the server, the proxy and the HTTPS worker.

The packages that implement the tools are integrated separately; these tests install a recording implementation
through the registration seam (the package TOOLS and PLANNERS tables) and exercise the real server, proxy and
worker paths: publication, selection, per-step authorization, caps, zero accounting, deadlines, cancellation,
strict schemas and protected page metadata.
"""

import asyncio
import json
from threading import Event

import pytest

from netops_helper import backup, clients, history, inventory as helper_inventory, proxy, registry, server, topology
from netops_helper.overview import model
from test_network_overview import SECRET, device, setup  # noqa: F401 (pytest fixture)

NEW = sorted(registry.NEW_TOOLS)


def call(setup, tool, args):
    return asyncio.run(setup.bridge.call(server.mcp, tool, args))


def error_code(result):
    assert result["isError"], result
    return json.loads(result["content"][0]["text"])


def recorded(plan, arguments, cancelled, deadline):
    rows = [{"target": row["target"], "reason": row["reason"], "context": row["context"] is not None,
             "steps": [{"id": step["spec"].get("id"), "cost": step["spec"].get("cost"), "reason": step["reason"]}
                       for step in row["steps"]]} for row in plan["rows"]]
    return {"status": "complete", "selection": plan["selection"], "rows": rows,
            "arguments": {name: value for name, value in arguments.items() if value is not None},
            "remaining_ms": plan["remaining_ms"]}


def interface_steps(count=1):
    def plan(scope, arguments):
        steps = [{"id": f"interface-{index}", "tool": "switch_read", "arguments": {"table": "interface"}}
                 for index in range(count)]
        steps.append({"id": "neighbors", "tool": "switch_read", "arguments": {"table": "neighbor_l3"}})
        return steps
    return plan


@pytest.fixture
def published(monkeypatch):
    """Install recording implementations through the package registration tables and serve them."""
    active = set(registry.NEW_TOOLS) - registry.unpublished()
    def install(*, capture=recorded, planner=None, backup_tool=None, drift_tool=None, store_tool=recorded):
        monkeypatch.setitem(history.TOOLS, "history_capture", capture)
        monkeypatch.setitem(history.TOOLS, "history_changes", store_tool)
        monkeypatch.setitem(history.PLANNERS, "history_capture", planner or interface_steps())
        monkeypatch.setitem(topology.TOOLS, "topology", recorded)
        monkeypatch.setitem(topology.PLANNERS, "topology", planner or interface_steps())
        monkeypatch.setitem(clients.PLANNERS, "client_inventory", planner or interface_steps())
        monkeypatch.setitem(backup.TOOLS, "config_backup",
                            backup_tool or (lambda auth, arguments: {"status": "ok", "alias": auth.alias, **arguments}))
        monkeypatch.setitem(backup.TOOLS, "config_drift",
                            drift_tool or (lambda auth, arguments: {"status": "ok", "alias": auth.alias}))
        server.mcp.enable(names=set(NEW), components={"tool"})
    yield install
    server.mcp.disable(names=set(NEW), components={"tool"})
    if active:
        server.mcp.enable(names=active, components={"tool"})


def test_unpublished_tools_are_neither_listed_nor_callable(setup, monkeypatch):
    active = set(registry.NEW_TOOLS) - registry.unpublished()
    with monkeypatch.context() as patch:
        for name in active:
            patch.delitem(registry.PACKAGES[name].TOOLS, name)
        if active:
            server.mcp.disable(names=active, components={"tool"})
        try:
            _assert_unpublished_tools(setup)
        finally:
            if active:
                server.mcp.enable(names=active, components={"tool"})


def _assert_unpublished_tools(setup):
    setup.configure(device("switch-a", 10))
    hidden = registry.unpublished()
    assert hidden == registry.NEW_TOOLS and not registry.published()
    tools = asyncio.run(setup.bridge.tools(server.mcp))
    names = {tool["name"] for tool in tools}
    assert names == set(proxy.TOOL_ARGUMENT_SCHEMAS) - hidden
    for tool in sorted(hidden):
        with pytest.raises(Exception):
            asyncio.run(server.mcp.call_tool(tool, {}))
        refused = error_code(call(setup, tool, {"target": "switch-a"} if tool.startswith("config") else {}))
        assert refused["code"] == -32602 and refused["data"]["field"] == "tool"
    assert setup.calls == []
    # The stdio proxy drops them from a remote tools/list too (a server of another build).
    stdio = proxy.Proxy()
    stdio.request(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode())
    listing = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [
        {"name": "config_backup", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "topology", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "switch_read", "inputSchema": {"type": "object", "properties": {"table": {"type": "string"}}}}]}}
    answered = json.loads(stdio.response(json.dumps(listing).encode()))
    listed = {item["name"]: item for item in answered["result"]["tools"]}
    assert "config_backup" in hidden and "config_backup" not in listed
    assert "topology" not in listed
    assert listed["switch_read"]["inputSchema"]["additionalProperties"] is False


def test_published_tools_have_strict_schemas_in_both_paths(setup, published):
    published()
    tools = {tool["name"]: tool for tool in asyncio.run(setup.bridge.tools(server.mcp))}
    assert registry.NEW_TOOLS <= set(tools)
    for name in registry.STRICT_SCHEMA_TOOLS:
        schema = tools[name]["inputSchema"]
        assert schema["additionalProperties"] is False, name
        assert not set(schema["properties"]) & proxy.PRIVATE_ARGUMENTS, name
        required, optional = proxy.TOOL_ARGUMENT_SCHEMAS[name]
        assert set(schema["properties"]) - {"disclosure"} == required | optional, name
        assert set(schema.get("required", ())) == required, name


def test_history_capture_plans_authorizes_and_reserves_each_step_up_to_its_cap(setup, published):
    setup.configure(device("alpha", 10, requests=30), device("bravo", 11, requests=30))
    published(planner=interface_steps(20))
    first = call(setup, "history_capture", {"targets": ["alpha"]})
    assert not first["isError"], first
    row, = first["structuredContent"]["rows"]
    assert row["context"] and row["reason"] is None
    reasons = [step["reason"] for step in row["steps"]]
    # The cost of a step is its concrete source plan: the Linux interface table reads its links and checks the
    # kernel identity (H-REG r2), two commands. 16 commands are reserved (cap): eight steps; the rest never
    # starts and the disabled query is refused per step.
    cost = row["steps"][0]["cost"]
    assert cost == 2 and {step["cost"] for step in row["steps"][:20]} == {2}
    cap = registry.MULTI_TARGET["history_capture"]
    assert cap == 16 and reasons.count(None) == cap // cost == 8
    assert reasons[8:20] == ["read_limit"] * 12 and reasons[20] == "policy_scope"
    assert setup.bridge.proxy._rate_status("alpha", {"requests": 30, "window_seconds": 60}, triage=True)["used"] == 16
    second = call(setup, "history_capture", {"targets": ["alpha"]})["structuredContent"]["rows"][0]
    reasons = [step["reason"] for step in second["steps"]]
    # 14 slots of the window remain: seven steps of two commands.
    assert reasons.count(None) == 7 and reasons[7] == "rate_limited"
    assert setup.calls == []


def test_unknown_kind_from_the_planner_refuses_the_whole_call_before_any_reservation(setup, published):
    setup.configure(device("alpha", 10))

    def refusing(scope, arguments):
        raise registry.PlanArgumentError("kinds", "unknown kind")

    published(planner=refusing)
    refused = error_code(call(setup, "history_capture", {"kinds": ["nonsense"]}))
    assert refused["data"]["field"] == "kinds"
    assert setup.bridge.proxy._rate_status("alpha", {"requests": 30, "window_seconds": 60})["used"] == 0


def test_store_backed_calls_never_charge_even_with_an_exhausted_budget(setup, published):
    setup.configure(device("alpha", 10, requests=3))
    published()
    limit = {"requests": 3, "window_seconds": 60}
    setup.bridge.proxy._consume_rate_limit("alpha", limit, 3)
    before = setup.bridge.proxy._rate_status("alpha", limit)
    for _ in range(100):
        result = call(setup, "history_changes", {"since": "24h"})
        assert not result["isError"], result
    clients_result = call(setup, "client_inventory", {})
    assert not clients_result["isError"] and clients_result["structuredContent"]["clients"] == []
    for args in ({}, {"source": "snapshot"}):
        result = call(setup, "topology", args)
        assert not result["isError"], result
        row, = result["structuredContent"]["rows"]
        # Store-backed modes still carry an authorized context and the steps that the policy authorizes now.
        assert row["context"] and [step["reason"] for step in row["steps"]] == [None, "policy_scope"]
    after = setup.bridge.proxy._rate_status("alpha", limit)
    assert (after["used"], after["remaining"]) == (before["used"], before["remaining"]) == (3, 0)
    live = call(setup, "topology", {"source": "live"})["structuredContent"]["rows"][0]
    assert [step["reason"] for step in live["steps"]] == ["rate_limited", "policy_scope"]


def test_live_reads_need_an_id_and_get_a_deadline_store_reads_do_not(setup, published):
    setup.configure(device("alpha", 10))
    published()
    stdio = proxy.Proxy()
    for tool, args, live in (("history_capture", {}, True), ("topology", {"source": "live"}, True),
                             ("topology", {}, False), ("history_changes", {"since": "1h"}, False)):
        notification = {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": tool, "arguments": args}}
        forwarded = stdio.request(json.dumps(notification).encode())
        assert (forwarded is None) is live, tool
        request = {**notification, "id": tool + str(live)}
        forwarded = json.loads(stdio.request(json.dumps(request).encode()))
        plan = forwarded["params"]["arguments"]["overview_plan"]
        assert set(plan) == {"remaining_ms", "started_at", "rows", "selection", "secrets"}
        assert (request["id"] in stdio.overview_deadlines) is live
        assert request["id"] in stdio.pending_deadlines
        assert SECRET not in json.dumps(plan["rows"][0]["steps"])


def test_cancelled_live_capture_clears_the_pending_request_and_stops_the_implementation(setup, published):
    setup.configure(device("alpha", 10))
    started, seen = Event(), {}

    def blocking(plan, arguments, cancelled, deadline):
        started.set()
        seen["cancelled"] = cancelled.wait(5)
        return {"status": "incomplete"}

    published(capture=blocking)

    async def exercise():
        operation = asyncio.create_task(setup.bridge.call(server.mcp, "history_capture", {}))
        assert await asyncio.to_thread(started.wait, 5)
        operation.cancel()
        with pytest.raises(asyncio.CancelledError):
            await operation

    asyncio.run(exercise())
    assert seen["cancelled"] is True
    assert not setup.bridge.proxy.pending and not setup.bridge.proxy.pending_deadlines


def test_history_page_metadata_survives_redaction_in_both_paths(setup, published):
    token = "f" * 64
    setup.configure(device("alpha", 10), extra_credentials={"other": {
        "kind": "password", "login": "reader", "value": "f" * 16}})

    def page(plan, arguments, cancelled, deadline):
        return {"ok": True, "since_at": "2026-11-24T10:00:00.000000Z", "as_of": "2026-11-25T10:00:00.000000Z",
                "selection_sha256": token, "offset": 0, "next_offset": 100, "returned": 100, "total": 250,
                "changes": [{"target": "alpha", "detail": "secret " + SECRET}]}

    published(store_tool=page)
    setup.bridge.proxy.session_secrets.update({"f" * 16: None})
    result = call(setup, "history_changes", {"since": "1d"})
    assert not result["isError"], result
    structured = result["structuredContent"]
    assert structured["selection_sha256"] == token
    assert structured["since_at"] == "2026-11-24T10:00:00.000000Z"
    assert SECRET not in json.dumps(result)
    assert json.loads(result["content"][0]["text"])["selection_sha256"] == token
    # The stdio proxy keeps the same fields out of its redaction.
    stdio = proxy.Proxy()
    stdio.session_secrets.update({"f" * 16: None})
    request = {"jsonrpc": "2.0", "id": "changes", "method": "tools/call",
               "params": {"name": "history_changes", "arguments": {"since": "1d"}}}
    stdio.request(json.dumps(request).encode())
    payload = page(None, None, None, None)
    answer = {"jsonrpc": "2.0", "id": "changes", "result": {
        "content": [{"type": "text", "text": json.dumps(payload)}], "structuredContent": payload, "isError": False}}
    relayed = json.loads(stdio.response(json.dumps(answer).encode()))
    assert relayed["result"]["structuredContent"]["selection_sha256"] == token


@pytest.mark.parametrize("args, field", [
    ({"since": "2026-11-25"}, "since"), ({"since": "0h"}, "since"), ({"since": "1h", "until": "yesterday"}, "until"),
    ({"since": "1h", "selection_sha256": "abc"}, "selection_sha256"), ({"since": "1h", "limit": 501}, "limit"),
    ({"since": "1h", "offset": 100}, "selection_sha256"),
    ({"since": "1h", "inventory_groups": ["switch"]}, "inventory_groups"),
    ({"since": "1h", "inventory_groups": ["Lab-A"]}, "inventory_groups"),
    ({"since": "1h", "kinds": ["mac", "mac"]}, "kinds"), ({"since": "1h", "unknown": 1}, "arguments"),
])
def test_store_tool_arguments_are_refused_before_planning(setup, published, args, field):
    setup.configure(device("alpha", 10))
    published()
    refused = error_code(call(setup, "history_changes", args))
    assert refused["data"]["field"] == field


@pytest.mark.parametrize("tool, args, field", [
    ("history_capture", {"managed_switches": ["port1"]}, "managed_switches"),
    ("history_capture", {"timeout_seconds": 121}, "timeout_seconds"),
    ("topology", {"source": "cache"}, "source"), ("topology", {"after": "alpha"}, "arguments"),
    ("topology", {"max_age_seconds": 10}, "max_age_seconds"),
    ("client_inventory", {"vlan_id": 4095}, "vlan_id"), ("client_inventory", {"mac": "not-a-mac"}, "mac"),
])
def test_multi_target_tool_arguments_are_refused(setup, published, tool, args, field):
    setup.configure(device("alpha", 10))
    published()
    assert error_code(call(setup, tool, args))["data"]["field"] == field


def grouped(alias, number, groups=None, **options):
    entry = device(alias, number, **options)
    if groups is not None:
        entry["helper"]["inventory_groups"] = groups
    return entry


@pytest.fixture
def inventory_groups(monkeypatch):
    """The inventory field itself belongs to the inventory schema; accept it here like the integrated build."""
    monkeypatch.setattr(helper_inventory, "SECTION_FIELDS", (*helper_inventory.SECTION_FIELDS, "inventory_groups"))


def test_inventory_group_selection_follows_the_groups_rule(setup, inventory_groups):
    setup.configure(grouped("alpha", 10, ["lab-a"]), grouped("bravo", 11, ["lab-b"]), grouped("charlie", 12),
                    grouped("delta", 13, ["lab-a", "lab-b"], types=("router",)),
                    grouped("echo", 14, ["lab-a", "lab-a"]))
    result = setup.call({"inventory_groups": ["lab-a"]})["structuredContent"]
    assert [row["target"] for row in result["devices"]] == ["alpha", "delta"]
    assert result["selection"]["unknown_inventory_groups"] == []
    both = setup.call({"inventory_groups": ["lab-a"], "groups": ["switch"]})["structuredContent"]
    assert [row["target"] for row in both["devices"]] == ["alpha"]
    either = setup.call({"inventory_groups": ["lab-a", "lab-b"]})["structuredContent"]
    assert [row["target"] for row in either["devices"]] == ["alpha", "bravo", "delta"]
    explicit = setup.call({"inventory_groups": ["lab-a"], "targets": ["bravo", "charlie"]})["structuredContent"]
    assert explicit["devices"] == [] and explicit["status"] == "complete"
    unknown = setup.call({"inventory_groups": ["lab-z", "lab-a"]})["structuredContent"]
    assert unknown["selection"]["unknown_inventory_groups"] == ["lab-z"]
    assert [row["target"] for row in unknown["devices"]] == ["alpha", "delta"]
    first = setup.call({"inventory_groups": ["lab-a"], "limit": 1})["structuredContent"]
    assert first["selection"]["next_after"] == "alpha" and first["selection"]["matched"] == 2
    second = setup.call({"inventory_groups": ["lab-a"], "limit": 1, "after": "alpha"})["structuredContent"]
    assert [row["target"] for row in second["devices"]] == ["delta"]
    plain = setup.call({})["structuredContent"]
    assert "unknown_inventory_groups" not in plain["selection"]
    # A wrongly declared list (echo repeats a name) never matches a group.
    assert "echo" not in [row["target"] for row in either["devices"]]


def test_target_scope_reports_declared_inventory_groups_only(setup, inventory_groups):
    setup.configure(grouped("alpha", 10, ["lab-a"]), grouped("charlie", 12))
    scopes = {alias: setup.bridge.proxy._target_scope_payload(alias) for alias in ("alpha", "charlie")}
    assert scopes["alpha"]["inventory_groups"] == ["lab-a"]
    assert "inventory_groups" not in scopes["charlie"]


def configuration_device(alias, number, access):
    entry = device(alias, number)
    helper = entry["helper"]
    helper.update(ssh_platform="cisco_ios", enabled_queries=["version"], device_types=["switch"],
                  read_inventory={"config_access": list(access)})
    return dict(entry, platform="cisco_ios")


def test_configuration_tools_authorize_as_config_read_and_config_diff(setup, published):
    setup.configure(configuration_device("ios-full", 20, ("read", "compare")),
                    configuration_device("ios-read", 21, ("read",)))
    published()
    limit = {"requests": 30, "window_seconds": 60}
    stored = call(setup, "config_backup", {"target": "ios-full", "platform": "cisco_ios"})
    assert not stored["isError"], stored
    assert stored["structuredContent"]["alias"] == "ios-full"
    # The fixed complete capture is charged like config_read: show version and show running-config.
    assert setup.bridge.proxy._rate_status("ios-full", limit)["used"] == 2
    wrong = error_code(call(setup, "config_backup", {"target": "ios-full", "platform": "arista_eos"}))
    assert wrong["data"]["field"] == "platform"
    drift = call(setup, "config_drift", {"target": "ios-full", "platform": "cisco_ios"})
    assert not drift["isError"], drift
    assert setup.bridge.proxy._rate_status("ios-full", limit)["used"] == 2
    refused = error_code(call(setup, "config_drift", {"target": "ios-read", "platform": "cisco_ios"}))
    assert refused["data"]["field"] == "config_access"
    for args, field in (({"base_snapshot": "cfg_" + "0" * 32}, "base_snapshot"),
                        ({"base_snapshot": "startup", "other_snapshot": "running"}, "base_snapshot"),
                        ({"offset": 10}, "base_snapshot"), ({"platform": "linux"}, "platform")):
        result = call(setup, "config_drift", {"target": "ios-full", "platform": "cisco_ios", **args})
        assert error_code(result)["data"]["field"] == field
    assert setup.bridge.proxy._rate_status("ios-full", limit)["used"] == 2
    assert setup.calls == []


def test_registry_is_the_one_source_of_the_branch_sets():
    from netops import gateway, worker
    assert proxy.MULTI_TARGET is registry.MULTI_TARGET and proxy.DISK_TOOLS is registry.DISK_TOOLS
    # The tools whose call a client disconnect cancels: every multi-target tool and the configuration backup.
    assert worker.CANCELLABLE_TOOLS == gateway.CANCELLABLE_TOOLS == set(registry.MULTI_TARGET) | {"config_backup"}
    assert worker.PROGRESS_TOOLS == gateway.PROGRESS_TOOLS >= registry.PROGRESS_TOOLS
    # The Helper reports progress per target for exactly the multi-target tools; the gateway and the worker add the
    # four single-target triage tools. Both lists come from the one declaration of netops_core.
    from netops_core import progress_tools
    assert registry.PROGRESS_TOOLS == set(registry.MULTI_TARGET) == progress_tools.TARGET_PROGRESS
    assert worker.PROGRESS_TOOLS is gateway.PROGRESS_TOOLS is progress_tools.PROGRESS_TOOLS
    assert worker.OWNED_TOOLS == set(registry.MULTI_TARGET) | {"config_backup"}
    assert registry.LONG_TOOLS <= proxy.LONG_TOOLS
    assert {name: proxy.TRIAGE_READS[name] for name in registry.MULTI_TARGET} == registry.MULTI_TARGET
    assert set(model.ARGUMENTS) == set(proxy.TOOL_ARGUMENT_SCHEMAS["network_overview"][1])
    for name in registry.NEW_TOOLS:
        assert name in proxy.TOOL_ARGUMENT_SCHEMAS and name in proxy.REMOTE_SERVER_TOOLS
