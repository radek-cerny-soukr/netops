import asyncio
import hashlib
import json
import os
import stat
import threading
from contextlib import AsyncExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from netops import access_tokens, auditor_delegation, gateway, ipc, operator, worker
from netops.files import write_private
from netops_auditor import cli, inventory, mcp_server, store as store_module
from netops_core.plugins.ft.audit import fortios_audit
from netops_auditor.disclosure import COVERAGE_ORDER, NO_DEVICE_TEXT_TOOLS, STRICT_TOOLS
from netops_auditor.store import Store
from netops_core import security_modes
from netops_core.disclosure_strict import strict_layer
from test_channel_events_on_failure import CONSOLE, DEVICE, DUMP, LOGIN, stored, write_inventory, write_vault
from test_fabric_engine_auditor import _fake_transport, _responses
from netops_auditor.plugin_host import lx_layer, xt_layer
from test_fortinet_ssh_collection import LDAP_COMMAND, PUBLIC_KEY, READBACKS, _fake_client
from test_fortios_delegated_profile import HIDDEN_RULES, SNAPSHOT, live_replies, restricted_client
from test_linux_auditor import CANARY, LinuxHost, _canary_sources
from test_schema_reports import fixture as schema_report_fixture

fabric = xt_layer("audit.fabric_engine_collect")
l1_linux = lx_layer("audit.l1_linux")
OWNER = "synthetic-owner-authentication-token-for-tests"
COLLECTOR = "synthetic-collector-authentication-token-for-tests"
OBSERVER = "synthetic-observer-authentication-token-for-tests"
OUTSIDER = "synthetic-outsider-authentication-token-for-tests"
SECOND_DEVICE = "other-firewall"
PROFILE_PASSWORD = "audit-canary"
SECURITY_MODES = {"admin_gate": "enforce", "admin_gate_source": "default", "disclosure": "strict",
                  "disclosure_source": "default"}


def split_security_modes(result):
    """Check the gateway's disclosure metadata before comparing the tool payload."""
    structured = dict(result["structuredContent"])
    assert structured.pop("security_modes") == SECURITY_MODES
    texts = [json.loads(block["text"]) for block in result["content"] if block["type"] == "text"]
    expected = {"security_modes": SECURITY_MODES, **{key: structured[key] for key in
                ("strict_layer", "strict_coverage", "disclosure_summary")}}
    assert any(isinstance(text, dict) and all(key in text and text[key] == value for key, value in expected.items())
               for text in texts)
    assert structured.pop("disclosure_summary") is None
    if structured["strict_layer"] in (None, "no-device-text"):
        structured.pop("strict_layer")
        assert structured.pop("strict_coverage") == "none"
    return structured


def _profile(directory, device):
    inventory = json.loads(write_inventory(directory).read_text())
    inventory["devices"][0].update(host_key=PUBLIC_KEY, name=device)
    vault = json.loads(write_vault(directory).read_text())
    for credential in vault["credentials"].values():
        credential.update(kind="password", value=PROFILE_PASSWORD)
    return {"inventory": inventory, "vault": vault}


def _settings(directory):
    return {
        "profiles": {"collection": _profile(directory, DEVICE), "other": _profile(directory, SECOND_DEVICE)},
        "callers": {
            "collector": {"profile": "collection", "token": COLLECTOR, "collect": True},
            "observer": {"profile": "collection", "token": OBSERVER, "collect": False},
            "outsider": {"profile": "other", "token": OUTSIDER, "collect": True},
        },
    }


def owner_record():
    return access_tokens.parse(access_tokens.record(OWNER, os.urandom(32)))


def test_delegation_requires_records(tmp_path):
    settings = _settings(tmp_path)
    owner = owner_record()
    for records in ((OWNER, None), (owner, OBSERVER + "-other")):
        with pytest.raises(ValueError, match="token record"):
            operator._delegation_document(settings, *records)


def test_immutable_profile_and_distinct_tokens(tmp_path):
    settings = _settings(tmp_path)
    profiles, grants = operator._delegation_document(settings, owner_record())
    directory = tmp_path / "profiles"
    operator._prepare_delegated_profiles(directory, profiles)
    assert len(grants) == 3 and COLLECTOR not in json.dumps(grants)
    settings["callers"]["outsider"]["token"] = COLLECTOR
    with pytest.raises(ValueError, match="distinct"):
        operator._delegation_document(settings, owner_record())
    profiles["collection"]["inventory"]["devices"][0]["address"] = "198.51.100.11"
    with pytest.raises(ValueError, match="new name"):
        operator._prepare_delegated_profiles(directory, profiles)
    saved = json.loads((directory / "collection" / "inventory.json").read_text())
    assert saved["devices"][0]["address"] == "198.51.100.10"


@pytest.fixture(autouse=True)
def runtime_state_key(tmp_path, monkeypatch):
    """The runtime state key that the privileged start gives the Auditor (profiles hold encrypted vaults)."""
    key_file = tmp_path / "runtime-state.key"
    write_private(key_file, os.urandom(32))
    monkeypatch.setenv("NETOPS_STATE_KEY_FILE", str(key_file))
    return key_file


def test_published_grants_require_read_only_group_access(tmp_path, monkeypatch):
    monkeypatch.setitem(auditor_delegation.UIDS, "gateway", os.getuid())
    monkeypatch.setitem(auditor_delegation.UIDS, "auditor", os.getgid())
    monkeypatch.setattr(auditor_delegation, "STATE", tmp_path)
    gateway_dir = tmp_path / "gateway"
    gateway_dir.mkdir()
    _, grants = operator._delegation_document(_settings(tmp_path), owner_record())
    auditor_delegation.publish(tmp_path, json.dumps(grants).encode(), replace=False)
    shared = tmp_path / auditor_delegation.CONFIG_NAME
    assert stat.S_IMODE(shared.stat().st_mode) == 0o440
    key = auditor_delegation.digest(COLLECTOR.encode())
    assert auditor_delegation.lookup(key) == auditor_delegation.Grant("collector", "collection", True)
    replace = os.replace

    def replace_shared_grants(source, target, **kwargs):
        assert Path(source).parent == gateway_dir
        return replace(source, target, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", replace_shared_grants)
        auditor_delegation.publish(tmp_path, b"{}")
    assert auditor_delegation.lookup(key) is None
    shared.chmod(0o644)
    with pytest.raises(ValueError):
        auditor_delegation.lookup(key)


@pytest.mark.parametrize("case", ("scope", "revoked-before-ssh", "revoked-before-commit",
                                  "changed-collect", "revoked-before-delivery", "cancelled-rpc",
                                  "catalog", "complete", "fabric_engine", "linux", "disclosure"))
def test_https_identity_scopes_collection_and_reads(tmp_path, monkeypatch, caplog, capsys, case):
    settings = _settings(tmp_path)
    profiles, grants = operator._delegation_document(settings, owner_record())
    # Derive a fixture that puts the profile password in an ordinary evidence value.
    replies = {command: body.replace(b'"wan1"', b'"' + PROFILE_PASSWORD.encode() + b'"')
               for command, body in {"show": SNAPSHOT, **live_replies()}.items()}
    transport = restricted_client(tmp_path, monkeypatch, replies)
    if case == "complete":
        transport = _fake_client(tmp_path, monkeypatch, CONSOLE, DUMP.encode(), readbacks={
            "show full-configuration system admin": (READBACKS / "admin-full.conf").read_bytes(),
            LDAP_COMMAND: (READBACKS / "ldap-empty-full.conf").read_bytes(),
        })
    if case == "fabric_engine":
        entry = profiles["collection"]["inventory"]["devices"][0]
        entry.update(platform="fabric_engine")
        entry["auditor"]["required_sections"] = ["management"]
        fabric_replies = _responses()
        fabric_replies[fabric.fabric_engine.account_query(LOGIN)] = f"{LOGIN} ro\n".encode()
        fabric_replies[fabric.RUNNING] = fabric_replies[fabric.RUNNING].replace(
            b"\nend\n", f"\nsnmp-server community {PROFILE_PASSWORD}\nend\n".encode())
        fabric_calls = _fake_transport(monkeypatch, fabric_replies, login=LOGIN, key=PUBLIC_KEY)
    if case == "linux":
        entry = profiles["collection"]["inventory"]["devices"][0]
        entry.update(platform="linux")
        entry["auditor"]["required_sections"] = ["sshd"]
        linux_host = LinuxHost(_canary_sources())
        linux_run = linux_host.run

        def verify_pinned_key(command, **kwargs):
            option = next(arg for arg in command if arg.startswith("UserKnownHostsFile="))
            assert Path(option.split("=", 1)[1]).read_text() == f"{entry['address']} {PUBLIC_KEY}\n"
            return linux_run(command, **kwargs)

        def unexpected_scan(*args, **kwargs):
            pytest.fail("enrolled Linux host key must be used directly")

        linux_host.run = verify_pinned_key
        linux_host.scan = unexpected_scan
        linux_host.install(monkeypatch)
    uid = os.getuid()
    monkeypatch.setitem(worker.UIDS, "gateway", uid)
    monkeypatch.setitem(worker.UIDS, "auditor", uid)
    monkeypatch.setattr(os, "getgroups", lambda: [])
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", None)
    for key in ("NETOPS_INVENTORY_PATH", "NETOPS_VAULT_PATH", "NETOPS_ADMIN_CONFIG",
                "NETOPS_AUDITOR_STORE", "NETOPS_AUDITOR_TENANT", "NETOPS_AUDITOR_CATALOG",
                "NETOPS_AUDITOR_SUPPRESSIONS", "NETOPS_TARGET_LOCK_DIR"):
        monkeypatch.delenv(key, raising=False)

    async def exercise(state):
        private = state / "auditor"
        private.mkdir()
        gateway_dir = state / "gateway"
        gateway_dir.mkdir()
        # The owner token record of 1.0.22 and the runtime state key of the (single-process) roles of this test.
        key_file = state / "state.key"
        write_private(key_file, os.urandom(32))
        monkeypatch.setenv("NETOPS_STATE_KEY_FILE", str(key_file))
        write_private(gateway_dir / "token", access_tokens.record(OWNER, key_file.read_bytes()))
        auditor_delegation.publish(state, json.dumps(grants).encode())
        if case == "catalog":
            write_private(private / "config.json", b'{"tenant":"default","catalog":" exos "}')
        if case == "fabric_engine":
            write_private(private / "config.json", b'{"tenant":"default","catalog":"fabric_engine"}')
        if case == "linux":
            write_private(private / "config.json", b'{"tenant":"default","catalog":"linux"}')
        operator._prepare_delegated_profiles(private / auditor_delegation.PROFILE_DIR, profiles)
        with Store(private / "store.sqlite") as store:
            owner_id = store.record_run("default", DEVICE, "b" * 64, "owner-only-source", "fortios", ())
            store.record_run("default", "owner-firewall", "b" * 64, "owner-only-source", "fortios", ())
        monkeypatch.setattr(worker, "role_environment", lambda role: private)
        for module in (worker, ipc):
            monkeypatch.setattr(module, "RUNTIME", state)
        for module in (gateway, auditor_delegation):
            monkeypatch.setattr(module, "STATE", state)
        startup_rpc = gateway.startup_rpc

        async def startup(role):
            if role == "helper":
                return {"tools": [{"name": "helper_status", "inputSchema": {"type": "object"}}]}
            return await startup_rpc(role)

        monkeypatch.setattr(gateway, "startup_rpc", startup)
        fastmcp = gateway.FastMCP

        def server(*args, **kwargs):
            instance = fastmcp(*args, **kwargs)

            @instance.tool
            def local_tool() -> str:
                return "owner-only"

            @instance.resource("test://fixed")
            def local_resource() -> str:
                return "owner-only"

            @instance.resource("test://items/{name}")
            def local_template(name: str) -> str:
                return name

            return instance

        monkeypatch.setattr(gateway, "FastMCP", server)
        worker_task = asyncio.create_task(worker.run("auditor"))
        try:
            async with asyncio.timeout(10):
                while not (private / "worker.sock").exists():
                    if worker_task.done():
                        worker_task.result()
                    await asyncio.sleep(.01)
                boundary = await gateway.application({"audit": {"mode": "local"}}, ["auditor", "helper"], [])
            lifespan = AsyncExitStack()
            await lifespan.enter_async_context(boundary.app.router.lifespan_context(boundary.app))
            try:
                await exercise_calls(boundary, private, state, owner_id)
            finally:
                await lifespan.aclose()
            protected = boundary.audit.current.read_text()
            delegated = boundary.audit.read_current.read_text()
            assert '"auditor_caller":' not in protected
            if case == "scope":
                assert '"auditor_caller":"collector"' in delegated and '"auditor_caller":"observer"' in delegated
                assert '"interface":"[REDACTED]"' in delegated
            if case in ("fabric_engine", "linux"):
                assert "audit_collect" in delegated and "list_findings" in delegated
                assert PROFILE_PASSWORD not in caplog.text
            for audit in (protected, delegated):
                if case == "linux":
                    assert CANARY not in audit and CANARY not in caplog.text
                assert not any(secret in audit for secret in (OWNER, COLLECTOR, OBSERVER, OUTSIDER, PROFILE_PASSWORD))
        finally:
            worker_task.cancel()
            await asyncio.gather(worker_task, return_exceptions=True)

    async def exercise_calls(boundary, private, state, owner_id):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=boundary),
                                     base_url="https://example.invalid",
                                     headers={"Accept": "application/json, text/event-stream"}) as client:
            async def post(bearer, method, params=None, **extra):
                return await client.post("/mcp", headers={"Authorization": "Bearer " + bearer,
                                         "MCP-Protocol-Version": "2025-03-26", **extra},
                                         json={"jsonrpc": "2.0", "id": 1, "method": method,
                                               "params": params or {}})

            async def rpc(bearer, method, params=None, **extra):
                response = await post(bearer, method, params, **extra)
                assert response.status_code == 200, response.text
                return response.json()["result"]

            async def call(bearer, name, **arguments):
                result = await rpc(bearer, "tools/call", {"name": name, "arguments": arguments},
                                   **{"X-Auditor-Caller": "collector"})
                assert PROFILE_PASSWORD not in json.dumps(result)
                if case == "linux":
                    assert CANARY not in json.dumps(result)
                return split_security_modes(result), result.get("isError", False)

            store_path = private / auditor_delegation.PROFILE_DIR / "collection" / "store.sqlite"
            if case == "disclosure":
                async def strict_call(bearer, name, arguments):
                    result = await rpc(bearer, "tools/call", {"name": name, "arguments": arguments})
                    assert not result.get("isError"), (name, result)
                    answer = result["structuredContent"]
                    expected_layer = "no-device-text" if name in NO_DEVICE_TEXT_TOOLS else strict_layer()
                    assert answer["strict_layer"] == expected_layer, name
                    assert answer["security_modes"]["disclosure"] == "strict", name
                    assert answer["security_modes"]["disclosure_source"] == "default", name
                    assert "disclosure_summary" in answer and isinstance(answer["strict_coverage"], str), name
                    return answer

                collected = await strict_call(COLLECTOR, "audit_collect", {"device": DEVICE})
                assert collected["ok"]
                with mcp_server.ReadOnlyStore(store_path) as store:
                    run = store.last_run("default", DEVICE)
                    assert run["disclosure_at_capture"] == "strict"
                    finding = store.findings_for_run("default", run["id"])[0]
                # The restricted profile keeps unevaluated rules. Compare two evaluated owner runs.
                with Store(private / "store.sqlite") as store:
                    next_owner_id = store.record_run("default", DEVICE, "c" * 64, "owner-second-run", "fortios", ())
                report_dir = tmp_path / "schema"
                report_dir.mkdir()
                manifest, _, _ = schema_report_fixture(report_dir, tenant="default")
                monkeypatch.setenv("NETOPS_AUDITOR_SCHEMA_REPORTS", str(manifest))
                rules = await strict_call(COLLECTOR, "list_rules", {})
                cases = {
                    "audit_status": (COLLECTOR, {"device": DEVICE}),
                    "list_findings": (COLLECTOR, {"device": DEVICE}),
                    "finding_detail": (COLLECTOR, {"device": DEVICE, "fingerprint": finding["fingerprint"]}),
                    "findings_summary": (COLLECTOR, {"device": DEVICE}),
                    "rule_detail": (COLLECTOR, {"rule_id": rules["result"][0]["id"]}),
                    "compare": (OWNER, {"device": DEVICE, "first_run_id": owner_id, "second_run_id": next_owner_id}),
                    "schema_report": (OWNER, {"device": "device-a", "view": "reference"}),
                }
                assert {*cases, "audit_collect", "list_rules"} == STRICT_TOOLS
                for name, (bearer, arguments) in cases.items():
                    await strict_call(bearer, name, arguments)
                # The read tools answer in the mode of the call: the strict answer projects the evidence of the
                # same verdicts, the standard answer is that of 1.0.19.
                answers = {}
                modes_path = state / "gateway" / security_modes.CONFIG_NAME
                for wanted in ("strict", "standard"):
                    document = {"schema": security_modes.SCHEMA, "devices": {
                        DEVICE: {"disclosure": wanted, "reason": "disclosure test"}}}
                    write_private(modes_path, json.dumps(document).encode(), uid, replace=modes_path.exists())
                    for name, arguments in (("list_findings", {"device": DEVICE}),
                                            ("audit_status", {"device": DEVICE})):
                        reply = await rpc(COLLECTOR, "tools/call", {"name": name, "arguments": arguments})
                        assert not reply.get("isError")
                        answer = dict(reply["structuredContent"])
                        modes = answer.pop("security_modes")
                        assert (modes["disclosure"], modes["disclosure_source"]) == (wanted, "device")
                        assert answer.pop("disclosure_summary") is None
                        answers[wanted, name] = answer
                strict, standard = answers["strict", "list_findings"], answers["standard", "list_findings"]
                assert (strict.pop("strict_layer"), strict.pop("strict_coverage") in COVERAGE_ORDER) == (
                    strict_layer(), True)
                assert standard.pop("strict_layer") is None
                assert standard.pop("strict_coverage") == "none"
                for wanted, layer in (("strict", "no-device-text"), ("standard", None)):
                    status = answers[wanted, "audit_status"]
                    assert status.pop("strict_layer") == layer
                    assert status.pop("strict_coverage") == "none"
                assert answers["strict", "audit_status"] == answers["standard", "audit_status"]
                assert standard["findings"] and len(strict["findings"]) == len(standard["findings"])
                assert [{**item, "evidence": sorted(item["evidence"])} for item in strict["findings"]] == [
                    {**item, "evidence": sorted(item["evidence"])} for item in standard["findings"]]
                assert {key: value for key, value in strict.items() if key != "findings"} == {
                    key: value for key, value in standard.items() if key != "findings"}
                with mcp_server.ReadOnlyStore(store_path) as store:
                    assert len(store.findings_for_run("default", run["id"])) == len(standard["findings"])
                return
            if case != "scope":
                await exercise_collection(boundary, state, store_path, post, rpc, call)
                return

            collector_tools = {tool["name"]: tool["inputSchema"]
                               for tool in (await rpc(COLLECTOR, "tools/list"))["tools"]}
            assert collector_tools["audit_collect"]["required"] == ["device"]
            assert collector_tools["audit_collect"]["additionalProperties"] is False
            owner_tools = {tool["name"] for tool in (await rpc(OWNER, "tools/list"))["tools"]}
            assert "local_tool" in owner_tools and "audit_collect" not in owner_tools
            viewer_tools = {tool["name"] for tool in (await rpc(OBSERVER, "tools/list"))["tools"]}
            assert viewer_tools == set(mcp_server.TOOL_NAMES) - {"schema_report"}
            assert (await call(OBSERVER, "helper_status"))[0]["reason"] == mcp_server.RESULTS_DENIED
            assert (await call(OBSERVER, "local_tool"))[0]["reason"] == mcp_server.RESULTS_DENIED
            assert (await call(OBSERVER, "schema_report", device=DEVICE))[0]["reason"] == mcp_server.RESULTS_DENIED
            denied = ({"ok": False, "reason": mcp_server.RESULTS_DENIED}, True)
            for name in ("schema_report", "helper_status", "local_tool", "unknown_tool"):
                assert await call(COLLECTOR, name, device=[DEVICE]) == denied
            assert await call(OBSERVER, "audit_collect", device=[DEVICE]) == (
                {"ok": False, "reason": mcp_server.COLLECTION_DENIED}, True)
            for method, field in (("resources/list", "resources"),
                                  ("resources/templates/list", "resourceTemplates")):
                assert (await rpc(OWNER, method))[field]
                assert (await rpc(OBSERVER, method))[field] == []
            for uri in ("test://fixed", "test://items/owner-only"):
                assert (await rpc(OWNER, "resources/read", {"uri": uri}))["contents"][0]["text"] == "owner-only"
                response = await post(OBSERVER, "resources/read", {"uri": uri})
                assert response.json()["error"]["message"] == mcp_server.RESULTS_DENIED
            for bearer, device in ((OWNER, DEVICE), (OBSERVER, DEVICE), (OUTSIDER, DEVICE), (COLLECTOR, SECOND_DEVICE)):
                assert await call(bearer, "audit_collect", device=device) == (
                    {"ok": False, "reason": mcp_server.COLLECTION_DENIED}, True)
            assert not transport.exists()
            assert (await call(OBSERVER, "audit_status"))[0]["totals"]["devices"] == 0

            started, release = threading.Event(), threading.Event()
            real_collect = cli.collect_for_delegate

            def pause_collection(*args, **kwargs):
                started.set()
                assert release.wait(10)
                return real_collect(*args, **kwargs)

            with monkeypatch.context() as patch:
                patch.setattr(cli, "collect_for_delegate", pause_collection)
                pending = asyncio.create_task(call(COLLECTOR, "audit_collect", device=DEVICE))
                try:
                    assert await asyncio.to_thread(started.wait, 5)
                    status, _ = await asyncio.wait_for(call(OWNER, "audit_status"), 2)
                    assert status["totals"]["devices"] == 2
                    assert await asyncio.wait_for(call(COLLECTOR, "audit_collect", device=DEVICE), 2) == (
                        {"ok": False, "reason": mcp_server.COLLECTION_IN_PROGRESS}, True)
                finally:
                    release.set()
                    receipt, failed = await pending
            assert not failed and receipt["ok"] and receipt["run_id"] == owner_id
            assert not receipt["evaluation_complete"]
            denied = {item["rule_id"] for item in receipt["coverage"]["actionable_gaps"]
                      if item["reason"] == "permission-denied"}
            optional = {"fortios.aaa.external-login", "fortios.logging.syslog-level"}
            assert denied == HIDDEN_RULES - optional
            assert transport.read_text().splitlines() == ["ssh", *["command: " + step.command
                                                                  for step in fortios_audit.SSH_STEPS]]
            status, _ = await call(OBSERVER, "audit_status")
            assert [item["device"] for item in status["devices"]] == [DEVICE]
            assert "owner-only-source" not in json.dumps(status)
            owner, _ = await call(OWNER, "audit_status")
            assert {item["device"] for item in owner["devices"]} == {DEVICE, "owner-firewall"}
            summary, _ = await call(OBSERVER, "findings_summary")
            finding = summary["items"][0]
            assert finding["device"] == DEVICE
            detail, err = await call(OBSERVER, "finding_detail", device=DEVICE, fingerprint=finding["fingerprint"])
            assert not err and detail
            listed, err = await call(OBSERVER, "list_findings", device=DEVICE)
            assert not err
            redacted = next(item for item in listed["findings"]
                            if item.get("evidence", {}).get("interface") == "[REDACTED]")
            detail, err = await call(OBSERVER, "finding_detail", device=DEVICE, fingerprint=redacted["fingerprint"])
            assert not err and detail["result"]["evidence"]["interface"] == "[REDACTED]"
            assert detail["strict_layer"] == detail["result"]["strict_layer"] == strict_layer()
            for name, params in (
                ("audit_status", {"device": DEVICE}), ("findings_summary", {"device": DEVICE}),
                ("list_findings", {"device": DEVICE}),
                ("finding_detail", {"device": DEVICE, "fingerprint": finding["fingerprint"]}),
                ("compare", {"device": DEVICE, "first_run_id": owner_id, "second_run_id": owner_id}),
            ):
                refusal, err = await call(OUTSIDER, name, **params)
                assert err and refusal["reason"] == mcp_server.RESULTS_DENIED
            assert (await call(OUTSIDER, "audit_status"))[0]["totals"]["devices"] == 0

            with Store(store_path) as store:
                runs_before = store.runs_for_device("default", DEVICE)
            failure = ({"ok": False, "reason": mcp_server.COLLECTION_FAILED}, True)
            restricted_client(tmp_path, monkeypatch, {}, login_refused=True)
            assert await call(COLLECTOR, "audit_collect", device=DEVICE) == failure
            assert transport.read_text().splitlines()[-1] == "ssh"
            restricted_client(tmp_path, monkeypatch, {**live_replies(), "show": b"config system global\n"})
            assert await call(COLLECTOR, "audit_collect", device=DEVICE) == failure
            assert transport.read_text().splitlines().count("command: show") == 2

            def unexpected_error(*args, **kwargs):
                raise OSError("private transport " + PROFILE_PASSWORD)

            for module, attribute in ((cli, "collect_for_delegate"), (inventory, "load"),
                                      (mcp_server, "configuration")):
                with monkeypatch.context() as patch:
                    patch.setattr(module, attribute, unexpected_error)
                    result = await rpc(COLLECTOR, "tools/call", {"name": "audit_collect",
                                                                "arguments": {"device": DEVICE}})
                    assert PROFILE_PASSWORD not in json.dumps(result)
                    assert (split_security_modes(result), result["isError"]) == failure
                operator_log = capsys.readouterr().err
                assert "Auditor delegated collection failed: OSError" in operator_log
                assert PROFILE_PASSWORD not in operator_log
            with monkeypatch.context() as patch:
                patch.setattr(mcp_server.delegated_mcp, "call_tool", AsyncMock(
                    return_value=SimpleNamespace(structured_content=None, is_error=True)
                ))
                assert await call(COLLECTOR, "audit_collect", device=DEVICE) == failure
            with Store(store_path) as store:
                assert store.runs_for_device("default", DEVICE) == runs_before

            auditor_delegation.publish(state, b"{")
            corrupted = await post(OBSERVER, "tools/list")
            assert (corrupted.status_code, corrupted.json()) == (401, {"error": "authentication_required"})
            assert "Auditor delegation configuration is unreadable or invalid" in caplog.text
            assert await rpc(OWNER, "tools/list")
            auditor_delegation.publish(state, b"{}")
            revoked = await client.post("/mcp", headers={"Authorization": "Bearer " + OBSERVER},
                                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert revoked.status_code == 401

    async def exercise_collection(boundary, state, store_path, post, rpc, call):
        params = {"name": "audit_collect", "arguments": {"device": DEVICE}}
        if case == "catalog":
            rules = await rpc(COLLECTOR, "tools/call", {"name": "list_rules"})
            assert {item["id"].split(".")[0] for item in rules["structuredContent"]["result"]} == {"exos"}
            assert await call(COLLECTOR, "audit_collect", device=DEVICE) == (
                {"ok": False, "reason": mcp_server.COLLECTION_FAILED}, True)
            assert stored(store_path) == ([], []) and not transport.exists()
            return
        if case == "complete":
            receipt, failed = await call(COLLECTOR, "audit_collect", device=DEVICE)
            assert not failed and receipt["evaluation_complete"]
            with Store(store_path) as store:
                findings = store.findings_for_run("default", receipt["run_id"])
            assert findings and all(item["rule_id"] != cli.COMPLETENESS_RULE % "fortios" for item in findings)
            return

        if case == "fabric_engine":
            receipt, failed = await call(COLLECTOR, "audit_collect", device=DEVICE)
            assert not failed and receipt["ok"] and not receipt["evaluation_complete"]
            assert PROFILE_PASSWORD not in json.dumps(receipt)
            assert fabric.RUNNING in fabric_calls
            listing, error = await call(OBSERVER, "list_findings", device=DEVICE)
            assert not error
            assert "fabric-engine.snmp.v1v2c-community" in {row["rule_id"] for row in listing["findings"]}
            assert PROFILE_PASSWORD not in json.dumps(listing)
            run_id = receipt["run_id"]
            with Store(store_path) as store:
                stored_run = store.run_for_device("default", DEVICE, run_id)
                findings = store.findings_for_run("default", run_id)
                status = store.rule_status_for_run("default", run_id)
                events = store.channel_events_for_run("default", run_id)
            assert stored_run and findings and status and events
            assert PROFILE_PASSWORD not in json.dumps((stored_run, findings, status, events))
            assert PROFILE_PASSWORD.encode() not in store_path.read_bytes()
            rules, error = await call(OBSERVER, "list_rules")
            assert not error and all(row["id"].startswith("fabric-engine.") for row in rules["result"])
            before = list(fabric_calls)
            assert (await call(OUTSIDER, "audit_collect", device=DEVICE))[1]
            assert fabric_calls == before
            return

        if case == "linux":
            assert (await call(OBSERVER, "audit_collect", device=DEVICE))[1]
            assert (await call(OUTSIDER, "audit_collect", device=DEVICE))[1]
            refused = await post(COLLECTOR, "tools/call", {
                "name": "audit_collect", "arguments": {"device": DEVICE, "command": "uname -a"},
            })
            assert refused.status_code == 200
            reply = refused.json()
            assert "error" in reply or reply["result"]["isError"]
            assert linux_host.commands == []

            first, error = await call(COLLECTOR, "audit_collect", device=DEVICE)
            assert not error and first["ok"] and first["device"] == DEVICE
            # The default strict mode marks the receipt; it holds no device text.
            assert set(first) == {"ok", "device", "run_id", "evaluation_complete", "coverage", "strict_layer",
                                  "strict_coverage"}
            assert (first["strict_layer"], first["strict_coverage"]) == (strict_layer(), "facts")
            snmp_command = l1_linux.SOURCES["snmpd"][0]
            rc, stdout, stderr = linux_host.answers[snmp_command]
            linux_host.answers[snmp_command] = (rc, stdout.replace(CANARY.encode(), (CANARY + "Longer").encode()), stderr)
            second, error = await call(COLLECTOR, "audit_collect", device=DEVICE)
            assert not error and second["ok"] and second["run_id"] != first["run_id"]
            assert (second["evaluation_complete"], second["coverage"]) == (first["evaluation_complete"], first["coverage"])
            # the host is Ubuntu: the dnf sources are read on Fedora only
            sources = [command for name, (command, _) in l1_linux.SOURCES.items()
                       if name not in l1_linux.FEDORA_SOURCES]
            assert linux_host.commands == sources * 2

            listing, error = await call(OBSERVER, "list_findings", device=DEVICE)
            assert not error and "linux.snmp.v1v2c-community" in {row["rule_id"] for row in listing["findings"]}
            rules, error = await call(OBSERVER, "list_rules")
            assert not error and rules["result"] and all(row["id"].startswith("linux.") for row in rules["result"])
            with Store(store_path) as store:
                first_run, second_run = (store.run_for_device("default", DEVICE, receipt["run_id"])
                                         for receipt in (first, second))
                first_events, second_events = (store.channel_events_for_run("default", receipt["run_id"])
                                               for receipt in (first, second))
            assert first_run["snapshot_sha256"] == second_run["snapshot_sha256"]
            fields = ("request", "response_sha256", "response_bytes")
            assert [{key: row[key] for key in fields} for row in first_events] == [
                {key: row[key] for key in fields} for row in second_events]
            assert len(first_events) == len(sources)
            snmp_event = next(row for row in first_events if row["request"].endswith(" " + snmp_command))
            expected = l1_linux.redact("snmpd", stdout.decode()).encode()
            assert snmp_event["response_sha256"] == hashlib.sha256(expected).hexdigest()
            assert snmp_event["response_bytes"] == len(expected)
            assert CANARY.encode() not in store_path.read_bytes()

            def revoke_after_read(command, **kwargs):
                result = verify_pinned_key(command, **kwargs)
                del grants[auditor_delegation.digest(COLLECTOR.encode())]
                auditor_delegation.publish(state, json.dumps(grants).encode())
                return result

            with monkeypatch.context() as patch:
                patch.setattr(linux_host, "run", revoke_after_read)
                linux_host.commands.clear()
                revoked = await post(COLLECTOR, "tools/call", params)
            assert revoked.status_code == 401 and revoked.json()["error"] == "token_rotated"
            assert linux_host.commands == [l1_linux.SOURCES["os-release"][0]]
            with Store(store_path) as store:
                assert len(store.runs_for_device("default", DEVICE)) == 2
            return

        if case == "revoked-before-delivery":
            started, release = asyncio.Event(), asyncio.Event()
            record = boundary.audit.record

            async def paused_record(event, *args, **kwargs):
                if event == "response":
                    started.set()
                    await release.wait()
                return await record(event, *args, **kwargs)

            monkeypatch.setattr(boundary.audit, "record", paused_record)
            pending = asyncio.create_task(post(COLLECTOR, "tools/call", params))
            try:
                await asyncio.wait_for(started.wait(), 30)
                runs_before, events_before = stored(store_path)
                assert len(runs_before) == 1 and events_before
                auditor_delegation.publish(state, b"{}")
            finally:
                release.set()
                response = await pending
            assert response.status_code == 401 and response.json()["error"] == "token_rotated"
            assert stored(store_path) == (runs_before, events_before)
            return

        started, release = threading.Event(), threading.Event()

        def pause():
            started.set()
            assert release.wait(45)

        if case in ("revoked-before-ssh", "cancelled-rpc"):
            collect = cli.collect_for_delegate

            def paused_collect(*args, **kwargs):
                if args[-1] == DEVICE:
                    pause()
                return collect(*args, **kwargs)

            monkeypatch.setattr(cli, "collect_for_delegate", paused_collect)
        else:
            insert = store_module._insert_events

            def paused_insert(*args, **kwargs):
                count = insert(*args, **kwargs)
                pause()
                return count

            monkeypatch.setattr(store_module, "_insert_events", paused_insert)

        if case == "cancelled-rpc":
            key = auditor_delegation.digest(COLLECTOR.encode())
            request = {"action": "call", **params, "auditor_grant": grants[key], "auditor_grant_key": key}
            pending = asyncio.create_task(ipc.rpc("auditor", request))
            try:
                assert await asyncio.to_thread(started.wait, 5)
                pending.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await pending
                assert await call(COLLECTOR, "audit_collect", device=DEVICE) == (
                    {"ok": False, "reason": mcp_server.COLLECTION_IN_PROGRESS}, True)
                receipt, failed = await asyncio.wait_for(call(OUTSIDER, "audit_collect", device=SECOND_DEVICE), 30)
                assert not failed and receipt["device"] == SECOND_DEVICE
            finally:
                release.set()
                await asyncio.gather(pending, return_exceptions=True)
                async with asyncio.timeout(30):
                    while not stored(store_path)[0]:
                        await asyncio.sleep(.01)
            return

        pending = asyncio.create_task(post(COLLECTOR, "tools/call", params))
        try:
            assert await asyncio.to_thread(started.wait, 30)
            assert transport.exists() == (case != "revoked-before-ssh")
            assert stored(store_path) == ([], [])
            key = auditor_delegation.digest(COLLECTOR.encode())
            if case == "changed-collect":
                grants[key]["collect"] = False
            else:
                del grants[key]
            auditor_delegation.publish(state, json.dumps(grants).encode())
        finally:
            release.set()
            response = await pending
        assert response.status_code == 401 and response.json()["error"] == "token_rotated"
        assert stored(store_path) == ([], [])
        assert transport.exists() == (case != "revoked-before-ssh")
        if case == "changed-collect":
            assert await call(COLLECTOR, "audit_collect", device=DEVICE) == (
                {"ok": False, "reason": mcp_server.COLLECTION_DENIED}, True)

    with TemporaryDirectory(prefix="mcp-auditor-") as directory:
        asyncio.run(exercise(Path(directory)))


@pytest.mark.parametrize(("run_id", "exit_code"), [(None, cli.EXIT_OK), (1, cli.EXIT_ERROR)])
def test_collection_receipt_requires_run_and_supported_exit(monkeypatch, run_id, exit_code):
    monkeypatch.setattr(cli, "collection_report", lambda *args, **kwargs: ({}, None, run_id))
    monkeypatch.setattr(cli, "_exit_code", lambda report: exit_code)
    with pytest.raises(cli.Failure, match="committed run"):
        cli.collect_for_delegate("inventory", "vault", "store", "tenant", "fortios", DEVICE)


@pytest.mark.parametrize("catalog", ("exos", None))
def test_delegated_collection_checks_the_configured_catalog_before_ssh(tmp_path, catalog):
    profile = _profile(tmp_path, DEVICE)
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps(profile["inventory"]))
    with pytest.raises(cli.Failure, match="configured catalog"):
        cli.collect_for_delegate(inventory, tmp_path / "vault.json", tmp_path / "store.sqlite",
                                 "tenant", catalog, DEVICE)


def test_baseline_accept_reports_total_with_a_limited_response(tmp_path, monkeypatch, capsys):
    profile = _profile(tmp_path, DEVICE)
    directory = tmp_path / "profile"
    operator._prepare_delegated_profiles(directory, {"edge": profile})
    inventory_path, vault_path, store_path = auditor_delegation.profile_paths(directory / "edge")
    _fake_client(tmp_path, monkeypatch, CONSOLE, DUMP.encode(), readbacks={
        "show full-configuration system admin": (READBACKS / "admin-full.conf").read_bytes(),
        LDAP_COMMAND: (READBACKS / "ldap-empty-full.conf").read_bytes(),
    })
    full_report = cli._report

    def limited_report(*args):
        report = full_report(*args)
        # Model a response that has room for only the first entry.
        report["findings"] = report["findings"][:1]
        return report

    monkeypatch.setattr(cli, "_report", limited_report)
    assert cli.main([
        "collect", "--inventory", str(inventory_path), "--vault", str(vault_path),
        "--store", str(store_path), "--tenant", "default", "--device", DEVICE,
        "--max-response-bytes", "16384", "--baseline-accept", "--accepted-by", "operator",
        "--note", "accepted", "--json",
    ]) == cli.EXIT_OK
    out, err = capsys.readouterr()
    report = json.loads(out)
    total = report["summary"]["total"]
    assert len(report["findings"]) == 1 and total > 1
    assert err == f"baseline: accepted {total} of {total} findings\n"
