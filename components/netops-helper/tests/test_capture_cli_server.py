"""Capture against real history replies and the public MCP gateway.

The page tests use the Helper bridge with a substitute SSH transport. Refusal tests use HTTP and Unix IPC,
substituting the device transport and injecting faults at the boundary under test.
"""

import pytest

from history_support import SERIAL, eos, exos, fortigate, history, structured  # noqa: F401
from netops_helper.overview import model
from test_capture_cli_outage import private_lock, run  # noqa: F401


@pytest.fixture
def serve(history, capsys):  # noqa: F811
    """Run the client against the product server; returns (code, result, calls, replies)."""
    def start(*, next_inventory=None, **values):
        replies = []

        def handler(name, args):
            replies.append(structured(history.call(name, args)))
            if len(replies) == 1 and next_inventory is not None:
                history.configure(*next_inventory)
            return replies[-1]

        code, result, calls, slept = run(handler, capsys, **values)
        assert slept == []
        return code, result, calls, replies

    return start


@pytest.mark.parametrize("names", [None, ["mac", "lldp"]], ids=["default-selection", "named"])
def test_a_complete_reply_of_the_server_is_complete(history, serve, names):  # noqa: F811
    history.configure(exos("exos-a", 10))
    code, result, calls, replies = serve(kinds=names)
    assert replies[0]["status"] == "complete" and len(calls) == 1
    assert (code, result["status"], result["issues"], result["targets"]) == (0, "complete", [], [])
    assert {item["kind"] for item in result["units"]} == (
        set(names) if names else {"interface", "counters", "mac", "arp4", "nd6", "lldp"})


def test_the_default_alias_with_a_named_kind_is_complete(history, serve):  # noqa: F811
    """RED before: the units of the expanded `default` were taken for kinds that were not requested."""
    history.configure(exos("exos-a", 10))
    code, result, _, replies = serve(kinds=["default", "route4"])
    # The per-target cap of 16 commands leaves the last kind for a continuation.
    assert [(item["kind"], item["reason"]) for item in replies[0]["pending"]] == [("lldp", "read_limit")]
    assert (code, result["status"], result["issues"]) == (0, "complete", [])
    assert {item["kind"] for item in result["units"]} == {"interface", "counters", "mac", "arp4", "nd6", "lldp",
                                                       "route4"}


@pytest.mark.parametrize("names, code", [(["mac", "poe"], 2), (["poe"], 1), (["default", "poe"], 2)],
                         ids=["with-a-stored-kind", "alone", "with-default"])
def test_a_named_kind_that_the_server_reports_missing_keeps_its_reason(history, serve, names, code):  # noqa: F811
    history.configure(exos("exos-a", 10))
    rc, result, _, _ = serve(kinds=names)
    assert (rc, result["issues"]) == (code, [])
    failed, = [item for item in result["units"] if item["status"] == "failed"]
    assert (failed["kind"], failed["reason"]) == ("poe", "source_limit")


def test_every_page_of_the_server_is_followed(history, serve):  # noqa: F811
    names = ["exos-%02d" % index for index in range(model.DEFAULT_LIMIT + 1)]
    history.configure(*(exos(name, 10 + index) for index, name in enumerate(names)))
    code, result, calls, replies = serve(kinds=["mac", "lldp"])
    assert [args.get("after") for _, args in calls] == [None, names[-2]]
    assert [len(reply["devices"]) for reply in replies] == [model.DEFAULT_LIMIT, 1]
    assert (code, result["status"], result["issues"]) == (0, "complete", [])
    assert sorted((item["target"], item["kind"]) for item in result["units"]) == sorted(
        (name, kind) for name in names for kind in ("mac", "lldp"))
    assert result["position"] == {"pages": 2, "next_after": None, "complete": True}


def test_server_adds_a_target_after_the_first_page(history, serve):  # noqa: F811
    names = ["exos-%02d" % index for index in range(model.DEFAULT_LIMIT + 2)]
    devices = [exos(name, 10 + index) for index, name in enumerate(names)]
    history.configure(*devices[:-1])
    code, result, calls, replies = serve(kinds=["mac"], next_inventory=devices)
    assert [args.get("after") for _, args in calls] == [None, names[-3]]
    assert [reply["selection"]["matched"] for reply in replies] == [len(names) - 1, len(names)]
    assert (code, result["status"], result["issues"]) == (2, "incomplete", ["selection_changed"])
    assert result["position"] == {"pages": 2, "next_after": None, "complete": True}
    assert [unit["target"] for unit in result["units"]] == names
    assert [unit["snapshot_id"] for unit in result["units"]] == [
        device["units"][0]["snapshot_id"] for reply in replies for device in reply["devices"]]


def test_server_filters_out_one_of_two_pending_targets(history, serve):  # noqa: F811
    other = exos("b", 11, groups=["west"])
    history.configure(exos("a", 10, groups=["west"]), other)
    code, result, calls, replies = serve(kinds=["default", "route4"], inventory_group=["west"],
                                         next_inventory=[exos("a", 10, groups=["east"]), other])
    assert [(p["target"], p["kind"], p["reason"]) for p in replies[0]["pending"]] == [
        ("a", "lldp", "read_limit"), ("b", "lldp", "read_limit")]
    empty = replies[1]
    assert empty["status"] == "complete" and empty["devices"] == empty["pending"] == []
    assert [empty["selection"][key] for key in ("matched", "returned", "remaining")] == [0, 0, 0]
    assert [args.get("targets") for _, args in calls] == [None, ["a"], ["b"]]
    assert (code, result["status"], result["issues"]) == (2, "incomplete", [])
    failed, stored = [unit for unit in result["units"] if unit["kind"] == "lldp"]
    assert (failed["target"], failed["status"], failed["reason"], failed["trend"]) == (
        "a", "failed", "read_limit", False)
    assert stored["target"] == "b" and stored["trend"]
    assert stored["snapshot_id"] == replies[2]["devices"][0]["units"][0]["snapshot_id"]


def test_units_repeated_by_a_continuation_are_captured_once(history, serve):  # noqa: F811
    """The per-target cap of 16 commands leaves units pending; the server repeats each in its continuation reply."""
    serials = tuple("S108ENTQ0000001%d" % index for index in range(8))
    command = "diagnose switch-controller switch-info port-stats "
    for serial in serials:  # derived: the real port statistics under a synthetic serial
        history.fortinet[command + serial] = history.fortinet[command + SERIAL].replace(SERIAL, serial)
    history.configure(fortigate("fg-lab", 20, serials=serials))
    code, result, calls, replies = serve(kinds=["interface", "counters"])
    first = {(item["kind"], item.get("managed_switch")) for item in replies[0]["devices"][0]["units"]}
    pending = [(item["kind"], item.get("managed_switch")) for item in replies[0]["pending"]]
    assert pending and set(pending) <= first and len(calls) == 1 + len(pending)
    repeated = [(item["kind"], item.get("managed_switch")) for reply in replies[1:]
                for item in reply["devices"][0]["units"]]
    assert repeated == pending
    assert (code, result["status"], result["issues"]) == (0, "complete", []), result
    keys = [(item["kind"], item.get("managed_switch")) for item in result["units"]]
    assert len(keys) == len(set(keys)) and set(keys) == first


def test_server_page_confirms_each_stored_id_and_target_count(history, serve):  # noqa: F811
    history.configure(exos("a", 10), exos("b", 11))
    code, result, calls, replies = serve(kinds=["mac", "lldp"])
    assert code == 0 and len(calls) == 1
    reply, = replies
    assert reply["selection"] == {"matched": 2, "returned": 2, "remaining": 0, "next_after": None, "unverified": 0}
    expected = [(d["target"], u["kind"], u["snapshot_id"]) for d in reply["devices"] for u in d["units"]]
    assert len(expected) == 4 and len({identity for _, _, identity in expected}) == 4
    assert [(u["target"], u["kind"], u["snapshot_id"]) for u in result["units"]] == expected
    assert all(u["trend"] for u in result["units"])


@pytest.fixture
def endpoint(tmp_path, monkeypatch, history, capsys):  # noqa: F811
    """Drive the synchronous CLI through HTTP, the audit boundary and the Helper's Unix socket."""
    import asyncio
    import json
    import os

    import httpx

    from netops import access_tokens, capture, gateway, ipc, state_seal, worker
    from netops.files import write_private
    from netops_helper import engine
    from test_capture_cli_outage import arguments

    runtime = tmp_path / "run"
    (runtime / "helper").mkdir(parents=True)
    (tmp_path / "gateway").mkdir()
    token = "synthetic-capture-gateway-test-credential"
    write_private(tmp_path / "gateway/token", access_tokens.record(token, os.urandom(state_seal.KEY_BYTES)))
    for role in ("helper", "gateway"):
        monkeypatch.setitem(worker.UIDS, role, os.geteuid())
    monkeypatch.setattr(worker, "TARGET_LOCK_ROLES", frozenset())
    monkeypatch.setattr(os, "getgroups", lambda: [])
    monkeypatch.setattr(worker, "role_environment", lambda name: tmp_path)
    monkeypatch.setattr(os, "environ", os.environ.copy())
    monkeypatch.setattr(worker, "HelperBridge", lambda: history.bridge)
    monkeypatch.setattr(worker, "RUNTIME", runtime)
    monkeypatch.setattr(ipc, "RUNTIME", runtime)
    monkeypatch.setattr(gateway, "STATE", tmp_path)
    monkeypatch.setattr(engine, "_lane_directory", lambda: tmp_path / "lanes")

    async def exercise(options, before, after):
        task = asyncio.create_task(worker.run("helper"))
        calls, waits = [], []
        try:
            async with asyncio.timeout(10):
                while not (runtime / "helper/worker.sock").exists():
                    if task.done():
                        task.result()
                    await asyncio.sleep(.01)
                boundary = await gateway.application({"audit": {"mode": "local"}}, ["helper"], [])
            loop = asyncio.get_running_loop()
            async with boundary.app.router.lifespan_context(boundary.app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=boundary),
            ) as http:
                async def send(request):
                    body = json.loads(request.content)
                    name = body.get("params", {}).get("name")
                    if name:
                        calls.append(name)
                        if before:
                            if before(name, boundary, request, body) is False:
                                body = None
                    headers = dict(request.headers)
                    headers.pop("content-length")
                    content = json.dumps(body).encode() if body is not None else b"{"
                    response = await http.post(request.url, content=content, headers=headers)
                    return after(name, response) if name and after else response

                def forward(request):
                    response = asyncio.run_coroutine_threadsafe(send(request), loop).result()
                    return httpx.Response(response.status_code, headers=response.headers, content=response.content)

                def factory(args, timeout):
                    return httpx.Client(transport=httpx.MockTransport(forward), timeout=timeout, headers={
                        "Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"})

                rc, = await asyncio.gather(asyncio.to_thread(capture.main, arguments(**options), factory, waits.append),
                                           return_exceptions=True)
            if isinstance(rc, BaseException):
                raise rc
            return rc, json.loads(capsys.readouterr().out), calls, waits
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    def invoke(*, before=None, after=None, **options):
        return asyncio.run(exercise(options, before, after))

    return invoke


@pytest.mark.parametrize("kind", ["config", "state"])
@pytest.mark.parametrize("case, reason", [
    ("size", "message_size_limit"), ("query", "query_parameters_are_not_supported"),
    ("bad_json", "invalid_json"), ("proxy_size", "message_size_limit"),
    ("read_scope", "read-scope-denied"), ("grant", "delegated-results-denied"), ("disclosure", "invalid_params"),
    ("schema", "invalid_params"), ("arguments", "invalid_params"), ("inventory", "policy_schema"),
    ("queue", "role_busy"), ("capacity", "server_busy"), ("auth", "authentication_required"),
    ("audit", "audit_unavailable"), ("pending", "pending_limit"), ("internal", "internal_error"),
])
def test_refusal_before_dispatch(history, endpoint, monkeypatch, kind, case, reason):  # noqa: F811
    import asyncio

    from netops import worker
    from netops_helper import proxy

    edge = exos("edge", 11)
    edge["helper"]["read_inventory"]["config_access"] = ["read", "compare"]
    history.configure(edge)
    tool = "config_backup" if kind == "config" else "history_capture"

    def before(name, boundary, request, body):
        if name != tool:
            return
        if case == "bad_json":
            return False
        if case == "size":
            monkeypatch.setattr("netops.gateway.MAX_MESSAGE", 1)
        elif case == "query":
            request.url = request.url.copy_with(query=b"test=1")
        elif case == "proxy_size":
            monkeypatch.setattr(proxy, "MAX_REQUEST_BYTES", 1)
        elif case == "read_scope":
            monkeypatch.setattr(boundary, "read_token", boundary.token)
            monkeypatch.setattr(boundary, "token", lambda: None)
            monkeypatch.setattr("netops.gateway.read_scope_tools", lambda: {})
        elif case == "grant":
            from netops import auditor_delegation
            monkeypatch.setattr(boundary, "token", lambda: None)
            grant = ("test", auditor_delegation.Grant("reader", "example", False))
            monkeypatch.setattr(boundary, "auditor_grant", lambda value: grant)
        elif case == "disclosure":
            request.headers["X-NetOps-Disclosure"] = "invalid"
        elif case == "schema":
            body["params"]["arguments"]["targets" if kind == "state" else "target"] = 42
        elif case == "arguments":
            def reject(*args, **kwargs):
                raise proxy.ToolArgumentsError(data={"hint": "/private/fixture"})
            monkeypatch.setattr(history.bridge.proxy, "_validate_tool_arguments", reject)
        elif case == "inventory":
            proxy.INVENTORY.write_text("{}")
        elif case == "queue":
            monkeypatch.setattr(worker, "QUEUE_WAIT_SECONDS", 0)
            original = worker._slot

            def occupied(lock, reader, wait):
                async def blocked():
                    await asyncio.Event().wait()
                monkeypatch.setattr(lock, "acquire", blocked)
                return original(lock, reader, wait)
            monkeypatch.setattr(worker, "_slot", occupied)
        elif case == "capacity":
            async def full(*args):
                return False
            monkeypatch.setattr(boundary, "_admit", full)
        elif case == "auth":
            del request.headers["Authorization"]
        elif case == "audit":
            def unavailable():
                raise OSError("/private/fixture")
            monkeypatch.setattr(boundary, "token", unavailable)
        elif case == "internal":
            def fail():
                raise RuntimeError("rate_limited /private/fixture")
            monkeypatch.setattr(history.bridge.proxy, "_load_inventory", fail)
        elif case == "pending":
            monkeypatch.setattr(proxy, "MAX_PENDING_REQUESTS", 0)

    rc, result, calls, waits = endpoint(kind=kind, target=["edge"], before=before)
    assert (rc, result["status"], history.calls) == (1, "failed", [])
    assert waits == ([1] if case == "capacity" else [])
    assert calls.count(tool) == 1 + len(waits)
    if kind == "state":
        assert result["issues"] == ["page_refused"] and not result["units"]
        record = result
    else:
        record, = result["units"]
        assert record["reason"] == "page_refused"
    assert "/private" not in str(result)
    assert record["refusal"] == {"status": "refused", "reason": reason}


@pytest.mark.parametrize("case, reason", [
    ("unknown", "unknown_alias"), ("policy", "policy_scope"), ("rate", "rate_limited"),
    ("key", "fortiadc_backup_key_missing"), ("store", "history_unavailable"),
    ("not_enrolled", "policy_rejected"), ("role", "role_rejected"), ("credentials", "auth_material"),
    ("bad_vault", "vault_schema"), ("preflight", "audit_preflight_failed"),
    ("vault", "vault_permission"), ("busy", "capture_busy"), ("disabled", "history_not_retained"),
])
def test_backup_refused_before_read(history, endpoint, monkeypatch, case, reason):  # noqa: F811
    from netops_helper import configuration, engine, proxy
    from netops_helper.backup import backup

    edge = exos("edge", 11, requests=1 if case == "rate" else 60)
    if case == "key":
        edge["platform"] = "fortiadc"
        edge["helper"].update(ssh_platform="fortiadc", enabled_queries=["system_status"], device_types=[])
        monkeypatch.setattr(configuration, "fortiadc_history_enabled", lambda auth: False)
    edge["helper"]["read_inventory"]["config_access"] = ["read", "compare"]
    history.configure(edge)

    def before(name, boundary, request, body):
        if name != "config_backup":
            return
        if case == "policy":
            edge["helper"]["read_inventory"]["config_access"] = []
            history.configure(edge)
        elif case == "rate":
            history.bridge.proxy._consume_rate_limit("edge", edge["helper"]["rate_limit"])
        elif case == "not_enrolled":
            edge.update(helper=None, auditor={})
            history.configure(edge)
        elif case == "role":
            def deny(*args):
                raise proxy.RoleRejectedError()
            monkeypatch.setattr(history.bridge.proxy, "_section", deny)
        elif case == "credentials":
            proxy.VAULT.unlink()
        elif case == "bad_vault":
            proxy.VAULT.write_text("{}")
        elif case == "preflight":
            def fail(*args, **kwargs):
                raise OSError("/private/fixture")
            monkeypatch.setattr(engine, "record", fail)
        elif case == "vault":
            proxy.VAULT.chmod(0o644)
        elif case == "busy":
            def busy(directory):
                raise backup.CaptureBusy
            monkeypatch.setattr(backup, "_capture_slot", busy)
        elif case == "store":
            def unavailable(*args):
                raise backup.store.StoreError("history_unavailable", "/private/fixture")
            monkeypatch.setattr(configuration, "_history_directory", unavailable)
        elif case == "disabled":
            monkeypatch.setattr(configuration, "_history_directory", lambda *a: None)

    target = "missing" if case == "unknown" else "edge"
    rc, result, calls, waits = endpoint(kind="config", target=[target], before=before)
    assert (rc, result["status"], history.calls) == (1, "failed", [])
    assert waits == ([30] if case == "busy" else [])
    assert calls.count("config_backup") == (0 if case == "unknown" else 1 + len(waits))
    unit, = result["units"]
    assert "/private" not in str(result)
    assert unit["refusal"] == {"status": "refused", "reason": reason}


@pytest.mark.parametrize("platform", ["arista_eos", "juniper_junos", "juniper_junos_els",
                                      "fortios", "exos", "ruckus_unleashed"])
def test_busy_adapter_refuses_both_backup_attempts_before_read(history, endpoint, monkeypatch, platform):  # noqa: F811
    from netops_helper import configuration, engine

    # Both native read plugins route configuration captures through the shared CLI lock.
    if platform in ("juniper_junos", "juniper_junos_els"):
        edge = eos("edge", 11, enabled=("version",))
        edge.update(platform=platform)
        edge["helper"].update(ssh_platform=platform)
    else:
        device = {"arista_eos": eos, "fortios": fortigate, "exos": exos, "ruckus_unleashed": exos}[platform]
        edge = device("edge", 11)
    if platform == "ruckus_unleashed":
        edge.update(platform=platform, legacy_ssh="rsa-sha1")
        edge["helper"].update(ssh_platform=platform, enabled_queries=["system_info"], device_types=[],
                              account_role="admin-bounded", role_boundary="catalogue")
    edge["helper"]["read_inventory"]["config_access"] = ["read", "compare"]
    history.configure(edge)
    reads = []

    def unexpected_read(*args, **kwargs):
        reads.append(platform)
        raise AssertionError("device read before acquiring the configuration lock")

    monkeypatch.setattr(engine, "read_from_device", unexpected_read)
    monkeypatch.setattr(engine, "_verified_read", unexpected_read)
    with configuration.capture():
        rc, result, calls, waits = endpoint(kind="config", target=["edge"])
    assert not reads and not history.calls and not history.sessions
    assert (rc, result["status"], calls.count("config_backup"), waits) == (1, "failed", 2, [30])
    unit, = result["units"]
    assert (unit["status"], unit["reason"]) == ("failed", "capture_busy")
    assert unit["refusal"] == {"status": "refused", "reason": "capture_busy"}


@pytest.mark.parametrize("kind", ["config", "state"])
@pytest.mark.parametrize("case", [
    "legacy", "unknown", "rotated", "timeout", "unreadable", "after", "malformed", "conflict", "rpc",
    "wrong_tool", "bad_marker", "contradiction", "no_proof", "lost", "duplicate",
])
def test_uncertain_capture_is_never_repeated(history, endpoint, monkeypatch, kind, case):  # noqa: F811
    import httpx

    from netops_helper import engine, server

    edge = exos("edge", 11)
    edge["helper"]["read_inventory"]["config_access"] = ["read", "compare"]
    history.configure(edge)
    reads = []
    tool = "config_backup" if kind == "config" else "history_capture"

    def read(*args, **kwargs):
        reads.append("edge")
        return {"history_retained": True, "configuration_complete": True, "snapshot_id": "cfg_" + "a" * 32}

    monkeypatch.setattr(engine, "_config_read", read)
    if case == "after":
        original = server._cancellable

        async def fail_after_read(*args, **kwargs):
            await original(*args, **kwargs)
            raise ValueError("rate_limited /private/fixture")

        monkeypatch.setattr(server, "_cancellable", fail_after_read)

    def after(name, response):
        if name != tool or case == "after":
            return response
        if case == "rotated":
            return httpx.Response(401, json={"error": "token_rotated", "operation_may_have_completed": True,
                                             "automatic_retry": False})
        if case == "timeout":
            raise httpx.ReadTimeout("rate_limited /private/fixture")
        if case == "lost":
            raise httpx.ReadError("connection lost")
        if case == "no_proof":
            return httpx.Response(503, json={"error": "/private/fixture", "operation_may_have_completed": False,
                                             "automatic_retry": True})
        if case == "duplicate":
            return httpx.Response(503, content=b'{"error":"server_busy","automatic_retry":true,'
                                  b'"operation_may_have_completed":true,"operation_may_have_completed":false}')
        if case == "unreadable":
            return httpx.Response(200, content=b"{")
        message = response.json()
        if case == "rpc":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"],
                                             "error": {"code": -32603, "message": "rate_limited"}})
        if case == "malformed":
            return httpx.Response(200, json={**message, "result": []})
        if case == "conflict":
            message["result"].update(isError=True, _meta={
                "netops/capture_refusal": {"tool": tool, "reason": "policy_scope"}})
            return httpx.Response(200, json=message)
        error = {"content": [{"type": "text", "text": "rate_limited /private/fixture"}], "isError": True}
        if case != "legacy":
            marker = {"tool": tool, "reason": "policy_scope"}
            if case == "unknown":
                marker["reason"] = "/private/fixture"
            elif case == "bad_marker":
                marker["reason"] = []
            elif case == "wrong_tool":
                marker["tool"] = "helper_status"
            elif case == "contradiction":
                marker["operation_may_have_completed"] = True
            error["_meta"] = {"netops/capture_refusal": marker}
        return httpx.Response(200, json={**message, "result": error})

    rc, result, calls, waits = endpoint(kind=kind, target=["edge"], kinds=["mac"], after=after)
    assert reads or history.calls
    assert (rc, calls.count(tool), waits) == (1, 1, [])
    assert "/private" not in str(result) and "refusal" not in str(result)
    if kind == "state":
        assert result["issues"] == ["effect_unknown"]
    else:
        assert result["units"][0]["reason"] == "effect_unknown"


def test_refused_continuation_keeps_confirmed_units(history, endpoint):  # noqa: F811
    from netops_helper import proxy

    history.configure(exos("edge", 11))

    def before(name, boundary, request, body):
        if "managed_switches" in body["params"]["arguments"]:
            proxy.INVENTORY.write_text("{}")

    rc, result, calls, waits = endpoint(kinds=["default", "route4"], before=before)
    assert (rc, result["status"], calls, waits) == (2, "incomplete", ["history_capture"] * 2, [])
    assert result["issues"] == ["page_refused"]
    assert result["refusal"] == {"status": "refused", "reason": "policy_schema"}
    assert any(unit["trend"] and unit["snapshot_id"] for unit in result["units"])
    pending, = [unit for unit in result["units"] if unit["kind"] == "lldp"]
    assert pending["reason"] == "page_refused"


def test_refused_status_prevents_automatic_backup(history, endpoint):  # noqa: F811
    from netops_helper import proxy

    history.configure(exos("edge", 11))
    proxy.INVENTORY.write_text("{}")
    rc, result, calls, waits = endpoint(kind="config")
    assert (rc, result["status"], calls, waits) == (1, "failed", ["helper_status"], [])
    assert result["refusal"] == {"status": "refused", "reason": "policy_schema"}


def test_backup_refusal_keeps_previous_write(history, endpoint, monkeypatch):  # noqa: F811
    from netops_helper import engine

    core, edge = exos("core", 10), exos("edge", 11, requests=1)
    for device in (core, edge):
        device["helper"]["read_inventory"]["config_access"] = ["read", "compare"]
    history.configure(core, edge)
    history.bridge.proxy._consume_rate_limit("edge", edge["helper"]["rate_limit"])
    reads = []

    def read(auth, *args, **kwargs):
        reads.append(auth.alias)
        return {"history_retained": True, "configuration_complete": True, "snapshot_id": "cfg_" + "a" * 32}

    monkeypatch.setattr(engine, "_config_read", read)
    rc, result, calls, waits = endpoint(kind="config")
    assert (rc, result["status"], reads, waits) == (2, "incomplete", ["core"], [])
    assert calls.count("config_backup") == 2
    stored, refused = result["units"]
    assert stored["snapshot_id"] == "cfg_" + "a" * 32
    assert refused["refusal"] == {"status": "refused", "reason": "rate_limited"}


@pytest.mark.parametrize("failure", ["store", "retention", "busy_code", "post_audit"])
def test_failed_backup_after_read_is_uncertain(history, endpoint, monkeypatch, failure):  # noqa: F811
    from netops_helper import engine
    from netops_helper.history import store

    edge = exos("edge", 11)
    edge["helper"]["read_inventory"]["config_access"] = ["read", "compare"]
    history.configure(edge)
    reads = []

    def read(auth, *args, **kwargs):
        reads.append(auth.alias)
        if failure == "store":
            raise store.StoreError("history_unavailable", "/private/fixture")
        if failure == "busy_code":
            return {"history_retained": False, "error_code": "capture_busy"}
        if failure == "post_audit":
            def fail(*args, **kwargs):
                raise OSError("/private/fixture")
            monkeypatch.setattr(engine, "record", fail)
            return {"history_retained": True, "configuration_complete": True, "snapshot_id": "cfg_" + "a" * 32}
        return {"history_retained": False}

    monkeypatch.setattr(engine, "_config_read", read)
    rc, result, calls, waits = endpoint(kind="config", target=["edge"])
    assert (rc, reads, calls.count("config_backup"), waits) == (1, ["edge"], 1, [])
    assert result["units"] == [{"target": "edge", "kind": "config", "status": "failed", "reason": "effect_unknown"}]


def test_rate_limited_unit_is_continued_after_the_requested_wait(history, endpoint):  # noqa: F811
    edge = exos("edge", 11, requests=4)
    history.configure(edge)
    proxy = history.bridge.proxy
    proxy._consume_rate_limit("edge", edge["helper"]["rate_limit"], cost=4)
    delays = []

    def after(name, response):
        if not delays:
            page = response.json()["result"]["structuredContent"]
            unit, = page["pending"]
            assert unit["reason"] == "rate_limited"
            delays.append(unit["retry_after_seconds"])
            proxy.rate_history.clear()  # Simulate the end of the window without delaying the test.
        return response

    rc, result, calls, waits = endpoint(kinds=["mac"], target=["edge"], after=after)
    assert (rc, result["status"], calls, waits) == (0, "complete", ["history_capture"] * 2, delays)
    assert 0 < waits[0] <= 60 and "refusal" not in result
