"""The optional read token through real HTTPS MCP, the audited gateway and the real Helper, Auditor and Admin
workers: one policy for tools/list and tools/call, empty prompts and resources, refusals before any worker,
rotation, revocation, token collisions and unchanged owner and delegate access over state written by 1.0.20."""

import asyncio
import base64
import contextlib
import io
import json
import os
import ssl
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import pytest
import uvicorn

from netops import __version__, access_tokens, auditor_delegation, certificates, cli, gateway, init, ipc, operator, state_key, worker
from netops.state import STATE_PREDECESSORS, read_state_settings
from netops.files import write_private
from netops_auditor import mcp_server as auditor_server
from netops_auditor.store import Store
from netops_core.audit import Recorder
from netops_helper import audit as helper_audit, engine, proxy
from support.replay_capture import load

FIXTURES = Path(__file__).parent / "fixtures"
SCENARIO = load(FIXTURES / "real/scenarios/linux_ubuntu_24.04.5.json")
LINKS = next(capture for capture in SCENARIO["captures"] if capture["query"] == "links")
IDENTITY = SCENARIO["environment"]["version"]["stdout"]
# Private state written by the NetOps 1.0.20 code: the gateway configuration and the owner token file of netops init,
# and the published delegate grants.
STATE_1_0_20 = json.loads((FIXTURES / "upgrade/state-1.0.20-tokens.json").read_text())
OWNER = STATE_1_0_20["tokens"]["owner"]
OBSERVER = STATE_1_0_20["tokens"]["observer"]
COLLECTOR = STATE_1_0_20["tokens"]["collector"]
DEVICE = "edge-linux"
AUDITED = "audited-firewall"
SERVER_NAME = "localhost"
UNLISTED = "helper_unlisted_probe"
ADMIN_TOOLS = {"admin_status", "admin_preview", "admin_apply", "admin_doctor"}


def inventory(directory):
    address = "192.0.2.40"
    device = {
        "name": DEVICE, "platform": "linux", "role": "internal", "address": address, "port": 22,
        "credential": "reader", "legacy_ssh": None, "auditor": None,
        "host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "helper": {"account_role": "read-only", "ssh_platform": "linux", "device_types": ["switch"],
                   "enabled_queries": ["links"],
                   "egress": {"addresses": [address], "tcp_ports": [22], "tcp_port_ranges": [], "udp_ports": [],
                              "udp_port_ranges": [], "allow_icmp": False, "allow_dns": False,
                              "tls_server_names": []}},
    }
    write_private(directory / "inventory.json", json.dumps({"version": 2, "devices": [device]}).encode())
    write_private(directory / "vault.json", json.dumps({"version": 2, "credentials": {
        "reader": {"kind": "password", "login": "reader", "value": "synthetic-reader-secret"}}}).encode())


def operator_cli(state, *arguments):
    """Run the operator command as the image default user does (geteuid 0) against this state."""
    output, errors = io.StringIO(), io.StringIO()
    with contextlib.ExitStack() as stack:
        patch = stack.enter_context(pytest.MonkeyPatch.context())
        patch.setattr(cli, "STATE", state)
        patch.setattr(cli.os, "geteuid", lambda: 0)
        patch.setattr(sys, "argv", ["netops", *arguments])
        stack.enter_context(contextlib.redirect_stdout(output))
        stack.enter_context(contextlib.redirect_stderr(errors))
        try:
            code = cli.main()
        except SystemExit as exit:
            code = exit.code
    return code, output.getvalue(), errors.getvalue()


@pytest.fixture(autouse=True)
def state_key_directory(tmp_path, monkeypatch):
    """The host key directory outside the state volume (compose mounts it at /etc/netops-key)."""
    directory = tmp_path / "netops-key"
    directory.mkdir(mode=0o700)
    monkeypatch.setattr(state_key, "KEY_DIRECTORY", directory)
    write_private(directory / state_key.KEY_NAME, base64.b64encode(os.urandom(32)) + b"\n")
    # The runtime key that the privileged start gives the role processes of this single-process test.
    runtime = tmp_path / "runtime.key"
    write_private(runtime, state_key.derive(state_key.master(), state_key.STATE_PURPOSE))
    monkeypatch.setenv("NETOPS_STATE_KEY_FILE", str(runtime))
    return directory


def read_token(state):
    """The current read token as the operator displays it (decrypted with the state key)."""
    return access_tokens.reveal(state, access_tokens.READ_FILE)


def prepare_state(state):
    """Restore the files of the 1.0.20 state unchanged, as an upgrade keeps the state volume, and convert it as the
    first start of a later release does (bootstrap): the recorded product version changes and the plain token
    files are converted to records encrypted with the state key outside the volume."""
    (state / "gateway").mkdir(mode=0o700)
    assert set(STATE_1_0_20["files"]) == {"gateway/config.json", "gateway/token", auditor_delegation.CONFIG_NAME}
    for name, text in STATE_1_0_20["files"].items():
        if name == auditor_delegation.CONFIG_NAME:
            auditor_delegation.publish(state, text.encode(), replace=False)
        else:
            write_private(state / name, text.encode())
    config = state / "gateway/config.json"
    settings = json.loads(config.read_bytes())
    # Reproduce the intermediate 1.0.21 metadata upgrade before migrating the plain token.
    assert STATE_PREDECESSORS["1.0.21"] == settings["product_version"]
    write_private(config, json.dumps(dict(settings, product_version="1.0.21")).encode(), replace=True)
    settings = read_state_settings(state, allow_previous=True)
    assert STATE_PREDECESSORS[__version__] == settings["product_version"]
    write_private(config, json.dumps(dict(settings, product_version=__version__)).encode(), replace=True)
    assert state_key.migrate(state) == ["gateway/token"]


def test_token_lifecycle_and_collisions(monkeypatch):
    uid = os.geteuid()
    for role in ("gateway", "auditor"):
        monkeypatch.setitem(worker.UIDS, role, uid)
    with TemporaryDirectory(prefix="netops-read-") as raw:
        state = Path(raw)
        prepare_state(state)
        owner_before = (state / "gateway/token").read_bytes()
        grants_before = (state / auditor_delegation.CONFIG_NAME).read_bytes()
        code, output, errors = operator_cli(state, "token", "show", "--scope", "read")
        assert (code, output) == (2, "")
        assert access_tokens.MISSING in errors
        assert operator_cli(state, "token", "revoke", "--scope", "read")[:2] == (0, "No read token was configured.\n")
        code, _, errors = operator_cli(state, "token", "revoke")
        assert code == 2 and "--scope read only" in errors
        # A generated value equal to the owner token or a delegate token is refused and nothing is written.
        for value in (OWNER, OBSERVER):
            with monkeypatch.context() as patch:
                patch.setattr(access_tokens.secrets, "token_urlsafe", lambda size, value=value: value)
                code, output, errors = operator_cli(state, "token", "rotate", "--scope", "read")
            assert (code, output) == (2, "")
            assert access_tokens.COLLISION in errors and value not in errors
            assert not (state / "gateway" / access_tokens.READ_FILE).exists()
        assert operator_cli(state, "token", "rotate", "--scope", "read")[:2] == (
            0, "Read token rotated; the previous read token is invalid.\n")
        path = state / "gateway" / access_tokens.READ_FILE
        assert oct(path.stat().st_mode & 0o777) == "0o600" and path.stat().st_uid == uid
        code, shown, _ = operator_cli(state, "token", "show", "--scope", "read")
        read = shown.strip()
        assert code == 0 and auditor_delegation.TOKEN.fullmatch(read) and read != OWNER
        assert operator_cli(state, "token", "rotate", "--scope", "read")[0] == 0
        assert operator_cli(state, "token", "show", "--scope", "read")[1].strip() not in (read, OWNER)
        # The delegation configuration refuses a caller token equal to the read token or the owner token.
        current = read_token(state)
        settings = {"profiles": {"collection": {"inventory": {}, "vault": {}}},
                    "callers": {"reader": {"profile": "collection", "token": current, "collect": False}}}
        records = access_tokens.owner_record(state), access_tokens.read_record(state)
        for token in (current, OWNER):
            settings["callers"]["reader"]["token"] = token
            with pytest.raises(ValueError, match="Invalid caller"):
                operator._delegation_document(settings, *records)
        settings["callers"]["reader"]["token"] = OBSERVER
        assert operator._delegation_document(settings, *records)[1]
        assert operator_cli(state, "token", "revoke", "--scope", "read")[:2] == (
            0, "Read token revoked; it is no longer accepted.\n")
        assert not path.exists()
        assert (state / "gateway/token").read_bytes() == owner_before
        assert (state / auditor_delegation.CONFIG_NAME).read_bytes() == grants_before


def test_read_token_scope_through_https(monkeypatch, caplog):
    uid = os.geteuid()
    for role in ("gateway", "helper", "auditor", "admin"):
        monkeypatch.setitem(worker.UIDS, role, uid)
    monkeypatch.setattr(worker, "TARGET_LOCK_ROLES", frozenset())
    monkeypatch.setattr(os, "getgroups", lambda: [])
    monkeypatch.setattr(auditor_server, "_CONFIGURATION", None)
    for key in ("NETOPS_INVENTORY_PATH", "NETOPS_VAULT_PATH", "NETOPS_ADMIN_CONFIG", "NETOPS_AUDITOR_STORE",
                "NETOPS_AUDITOR_TENANT", "NETOPS_AUDITOR_CATALOG", "NETOPS_AUDITOR_SUPPRESSIONS",
                "NETOPS_TARGET_LOCK_DIR"):
        monkeypatch.delenv(key, raising=False)
    device_commands = []
    rotate_during_read = []

    def read_from_device(auth, platform, command, *, stdout_consumer=None, **options):
        device_commands.append(command)
        while rotate_during_read:
            # The operator rotates the read token while this read is running.
            access_tokens.rotate_read(rotate_during_read.pop())
        if command == "uname -a":
            return 0, IDENTITY
        assert command == LINKS["command"]
        if stdout_consumer is not None:
            stdout_consumer(LINKS["stdout"].encode())
            return LINKS["rc"], ""
        return LINKS["rc"], LINKS["stdout"]

    monkeypatch.setattr(engine, "read_from_device", read_from_device)
    calls = []
    real_rpc = gateway.rpc

    async def observed_rpc(role, message, **options):
        calls.append((role, message.get("action"), message.get("name")))
        return await real_rpc(role, message, **options)

    monkeypatch.setattr(gateway, "rpc", observed_rpc)
    startup_rpc = gateway.startup_rpc

    async def startup(role):
        reply = await startup_rpc(role)
        if role == "helper":
            # A registration the Helper worker offers but the Helper registry does not know.
            reply["tools"].append({"name": UNLISTED, "inputSchema": {"type": "object"}})
        return reply

    monkeypatch.setattr(gateway, "startup_rpc", startup)

    async def exercise(base):
        state, runtime = base / "state", base / "run"
        role = state / "helper"
        role.mkdir(parents=True)
        for name in ("helper", "auditor", "admin"):
            (runtime / name).mkdir(parents=True)
        prepare_state(state)
        inventory(role)
        # One role directory for the three in-process workers: the Auditor reads its tenant and catalog from
        # config.json, Admin finds no devices in it.
        write_private(role / "config.json", json.dumps({"tenant": "default", "catalog": "fortios"}).encode())
        with Store(role / "store.sqlite") as store:
            store.record_run("default", AUDITED, "b" * 64, "owner-source", "fortios", ())
        monkeypatch.setattr(worker, "role_environment", lambda name: role)
        monkeypatch.setattr(proxy, "INVENTORY", role / "inventory.json")
        monkeypatch.setattr(engine, "_lane_directory", lambda: base / "lanes")
        monkeypatch.setattr(helper_audit, "_RECORDER", Recorder(role / "operations.jsonl", "helper"))
        for module in (worker, ipc):
            monkeypatch.setattr(module, "RUNTIME", runtime)
        for module in (gateway, auditor_delegation, worker):
            monkeypatch.setattr(module, "STATE", state)
        monkeypatch.setattr(certificates, "DIRECTORY", state / "gateway")
        # The gateway starts as serve() does after the upgrade: settings and start checks from the converted 1.0.20 state.
        settings = read_state_settings(state)
        assert settings["product_version"] == __version__ and settings["server_name"] == SERVER_NAME
        certificates.create_ca(SERVER_NAME)
        certificates.renew(SERVER_NAME, force=True)
        init.check_start(settings, state)
        workers = []
        try:
            async with asyncio.timeout(60):
                for name in ("helper", "auditor", "admin"):
                    task = asyncio.create_task(worker.run(name))
                    workers.append(task)
                    while not (runtime / name / "worker.sock").exists():
                        if task.done():
                            task.result()
                        await asyncio.sleep(.01)
                boundary = await gateway.application(settings, ["helper", "auditor", "admin"], [])
            lifespan = AsyncExitStack()
            await lifespan.enter_async_context(boundary.app.router.lifespan_context(boundary.app))
            web = uvicorn.Server(uvicorn.Config(boundary, host="127.0.0.1", port=0, http="h11", lifespan="off",
                                                ssl_certfile=str(state / "gateway/server.pem"),
                                                ssl_keyfile=str(state / "gateway/server.key"), log_level="critical"))
            serving = asyncio.create_task(web.serve())
            try:
                async with asyncio.timeout(10):
                    while not web.started:
                        if serving.done():
                            serving.result()
                        await asyncio.sleep(.01)
                port = web.servers[0].sockets[0].getsockname()[1]
                tokens = await exercise_calls(state, f"https://{SERVER_NAME}:{port}")
            finally:
                web.should_exit = True
                await asyncio.wait_for(serving, 10)
                await lifespan.aclose()
            return boundary.audit.current.read_text() + boundary.audit.read_current.read_text(), tokens
        finally:
            for task in workers:
                task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

    async def exercise_calls(state, base_url):
        trust = ssl.create_default_context(cafile=str(state / "gateway/ca.pem"))
        async with httpx.AsyncClient(base_url=base_url, verify=trust, timeout=60,
                                     headers={"Accept": "application/json, text/event-stream"}) as client:
            async def post(bearer, method, params=None, path="/mcp"):
                return await client.post(path, headers={"Authorization": "Bearer " + bearer,
                                                        "MCP-Protocol-Version": "2025-03-26"},
                                         json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})

            async def answer(bearer, method, params=None):
                response = await post(bearer, method, params)
                assert response.status_code == 200, response.text
                return response.json()

            async def names(bearer):
                return {tool["name"] for tool in (await answer(bearer, "tools/list"))["result"]["tools"]}

            async def call(bearer, name, arguments):
                return (await answer(bearer, "tools/call", {"name": name, "arguments": arguments}))["result"]

            assert (await post("synthetic-unknown-token-for-the-read-scope-test-0000", "tools/list")).status_code == 401
            code, _, _ = operator_cli(state, "token", "rotate", "--scope", "read")
            assert code == 0
            read = read_token(state)
            handshake = await answer(read, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                                          "clientInfo": {"name": "read-scope-test", "version": "1"}})
            assert handshake["result"]["serverInfo"]["name"] == "NetOps"

            owner_names, read_names = await names(OWNER), await names(read)
            observer_names, collector_names = await names(OBSERVER), await names(COLLECTOR)
            helper = set(proxy.TOOL_ARGUMENT_SCHEMAS)
            auditor = set(auditor_server.TOOL_NAMES)
            assert ADMIN_TOOLS <= owner_names and UNLISTED in owner_names
            assert read_names == (owner_names & helper) | auditor
            assert "target_scope" in read_names and "ssh_read" in read_names and "schema_report" in read_names
            assert not read_names & (ADMIN_TOOLS | {UNLISTED, auditor_delegation.COLLECT_TOOL})
            # Registration contract: every tool the Helper worker publishes is in the Helper registry, and the
            # Auditor worker publishes its read tools and audit_collect.
            published = {tool["name"] for tool in (await ipc.rpc("helper", {"action": "list"}))["tools"]}
            assert published - {UNLISTED} <= helper and published - {UNLISTED} <= read_names
            assert {tool["name"] for tool in (await ipc.rpc("auditor", {"action": "list"}))["tools"]} == (
                auditor | {auditor_delegation.COLLECT_TOOL})
            # Owner and delegate scopes are those of 1.0.20.
            assert auditor_delegation.COLLECT_TOOL not in owner_names
            assert observer_names == auditor - {"schema_report"}
            assert collector_names == observer_names | {auditor_delegation.COLLECT_TOOL}

            for method, key in (("prompts/list", "prompts"), ("resources/list", "resources"),
                                ("resources/templates/list", "resourceTemplates")):
                assert (await answer(read, method))["result"][key] == [], method
            assert (await answer(OWNER, "prompts/list"))["result"]["prompts"]
            prompt = (await answer(OWNER, "prompts/list"))["result"]["prompts"][0]["name"]
            refused = await answer(read, "prompts/get", {"name": prompt, "arguments": {"target": DEVICE}})
            assert refused["error"]["code"] == -32602 and "read token" in refused["error"]["message"]
            refused = await answer(read, "resources/read", {"uri": "netops://anything"})
            assert refused["error"]["message"] == access_tokens.READ_SCOPE_DENIED

            # Allowed reads reach the workers and answer as for the owner.
            links = {"target": DEVICE, "platform": "linux", "query": "links"}
            owner_read, scoped_read = await call(OWNER, "ssh_read", links), await call(read, "ssh_read", links)
            assert not scoped_read.get("isError") and not owner_read.get("isError"), scoped_read
            owner_answer, read_answer = owner_read["structuredContent"], scoped_read["structuredContent"]
            assert read_answer["ok"] is True and owner_answer["ok"] is True
            for key in ("platform", "query", "content_sha256", "strict_layer", "security_modes"):
                assert read_answer.get(key) == owner_answer.get(key), key
            assert LINKS["command"] in device_commands
            status = await call(read, "audit_status", {"device": AUDITED})
            owner_status = await call(OWNER, "audit_status", {"device": AUDITED})
            assert not status.get("isError"), status
            device_status = status["structuredContent"]["devices"][0]
            assert device_status["device"] == AUDITED
            assert device_status["run_id"] == owner_status["structuredContent"]["devices"][0]["run_id"]
            assert ("helper", "call", "ssh_read") in calls and ("auditor", "call", "audit_status") in calls

            # Admin, collection and unknown registrations are refused before any worker.
            before = list(calls)
            for name, refused_arguments in (("admin_status", {}), ("admin_doctor", {}),
                                    (auditor_delegation.COLLECT_TOOL, {"device": AUDITED}),
                                    (UNLISTED, {}), ("no_such_tool", {})):
                result = await call(read, name, refused_arguments)
                assert result["isError"] is True, name
                assert result["structuredContent"]["reason"] == access_tokens.READ_SCOPE_DENIED, name
            assert calls == before
            owner_admin = await call(OWNER, "admin_status", {})
            assert ("admin", "call", "admin_status") in calls and "read-scope-denied" not in json.dumps(owner_admin)
            observer_refusal = await call(OBSERVER, "ssh_read", links)
            assert observer_refusal["structuredContent"]["reason"] == auditor_delegation.RESULTS_DENIED

            # A rotation during a running read withholds its response.
            rotate_during_read.append(state)
            withheld = await post(read, "tools/call", {"name": "ssh_read", "arguments": links})
            assert withheld.status_code == 401 and withheld.json()["error"] == "token_rotated", withheld.text
            assert not rotate_during_read
            first = read
            read = read_token(state)
            assert read != first and (await post(first, "tools/list")).status_code == 401

            # The read token is accepted only on /mcp; rotation and revocation take effect without a restart.
            health = await client.get("/healthz", headers={"Authorization": "Bearer " + read})
            assert health.status_code == 401
            assert (await client.get("/healthz", headers={"Authorization": "Bearer " + OWNER})).status_code in (200, 503)
            assert operator_cli(state, "token", "rotate", "--scope", "read")[0] == 0
            rotated = read_token(state)
            assert (await post(read, "tools/list")).status_code == 401
            assert await names(rotated) == read_names
            # An unreadable optional read token file (a wrong mode or owner after a restore) refuses only the read
            # token; the owner token and the delegate tokens keep their access, and the log names the file.
            path = state / "gateway" / access_tokens.READ_FILE
            for mode in (0o640, 0o000):
                path.chmod(mode)
                caplog.clear()
                for delegate in (OBSERVER, COLLECTOR):
                    response = await post(delegate, "tools/list")
                    assert response.status_code == 200, (oct(mode), response.status_code, response.text)
                assert await names(OBSERVER) == observer_names and await names(COLLECTOR) == collector_names
                assert await names(OWNER) == owner_names
                assert (await post(rotated, "tools/list")).status_code == 401
                assert "gateway/token-read is unreadable" in caplog.text and rotated not in caplog.text
            path.chmod(0o600)
            assert await names(rotated) == read_names
            assert operator_cli(state, "token", "revoke", "--scope", "read")[0] == 0
            assert (await post(rotated, "tools/list")).status_code == 401
            assert await names(OWNER) == owner_names and await names(OBSERVER) == observer_names
            return first, read, rotated

    with TemporaryDirectory(prefix="netops-read-") as raw:
        audit, tokens = asyncio.run(exercise(Path(raw)))
    records = [json.loads(line) for line in audit.splitlines()]
    requests = [record for record in records if record.get("direction") == "request"]
    read_requests = [record for record in requests if record.get("caller_kind") == "read"]
    assert read_requests and all("auditor_caller" not in record for record in read_requests)
    withheld = [record for record in records if record.get("direction") == "response_withheld"]
    assert len(withheld) == 1 and withheld[0]["correlation"] in {record["correlation"] for record in read_requests}
    assert any(record.get("auditor_caller") == "observer" for record in requests)
    assert all(record.get("caller_kind") != "read" for record in requests if "auditor_caller" in record)
    assert not any(token in audit for token in (OWNER, OBSERVER, COLLECTOR, *tokens))
    assert "synthetic-reader-secret" not in audit
