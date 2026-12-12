import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import httpx
import jsonschema
from fastmcp import FastMCP
from netops import __version__, gateway
from netops.audit import Audit
from state_key_support import gateway_token
from netops.files import write_private
from netops.ipc import RoleUnavailable
from netops_core.disclosure_strict import strict_layer
from netops_helper.proxy import Proxy
import state_key_support

setUpModule, tearDownModule = state_key_support.module_fixture()


class ArgumentGuidance(unittest.IsolatedAsyncioTestCase):
    async def descriptor(self, role, name):
        import importlib
        module = importlib.import_module({
            "admin": "netops_admin.mcp_server", "auditor": "netops_auditor.mcp_server",
            "helper": "netops_helper.server",
        }[role])
        return next(tool.to_mcp_tool().model_dump(by_alias=True, exclude_none=True)
                    for tool in await module.mcp.list_tools() if tool.name == name)

    def remote(self, role, descriptor):
        return gateway.RemoteTool(name=descriptor["name"], parameters=descriptor["inputSchema"], role=role)

    async def test_auditor_platform_filter_through_https_and_worker(self):
        import asyncio
        import socket
        import ssl

        import uvicorn

        from netops import certificates, ipc, worker
        from netops_auditor import mcp_server
        from netops_auditor.store import Store

        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            role = state / "auditor"
            role.mkdir(mode=0o700)
            gateway_dir = state / "gateway"
            gateway_dir.mkdir(mode=0o700)
            token = "synthetic-gateway-audit-token-for-tests"
            source = "SYNTHETIC-SOURCE-CANARY"
            uid = os.geteuid()
            write_private(gateway_dir / "token", gateway_token(token))
            with Store(role / "store.sqlite") as store:
                for name, platform in (("switch", "exos"), ("firewall", "fortios")):
                    store.record_run("default", name, "b" * 64, source, f"{platform}:1:" + "a" * 64, (),
                                     rule_status={platform + ".mgmt.test": {
                                         "status": "evaluated", "reason": "", "required": True}})

            listener = socket.socket()
            self.addCleanup(listener.close)
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            with (patch.dict(worker.UIDS, {"gateway": uid, "auditor": uid}),
                  patch.dict(os.environ, {}),
                  patch.object(os, "getgroups", return_value=[]),
                  patch.object(worker, "role_environment", return_value=role),
                  patch.object(worker, "RUNTIME", state), patch.object(ipc, "RUNTIME", state),
                  patch.object(gateway, "STATE", state), patch.object(certificates, "DIRECTORY", gateway_dir),
                  patch.object(mcp_server, "_CONFIGURATION", None)):
                certificates.create_ca("localhost")
                certificates.renew("localhost")
                worker_task = asyncio.create_task(worker.run("auditor"))
                server_task = None
                try:
                    async with asyncio.timeout(10):
                        while not (role / "worker.sock").exists():
                            if worker_task.done():
                                worker_task.result()
                            await asyncio.sleep(0.01)
                    app = await gateway.application({"audit": {"mode": "local"}}, ["auditor"], [])
                    server = uvicorn.Server(uvicorn.Config(
                        app, ssl_certfile=str(gateway_dir / "server.pem"), ssl_keyfile=str(gateway_dir / "server.key"),
                        access_log=False, log_level="warning", ws="none",
                    ))
                    server_task = asyncio.create_task(server.serve(sockets=[listener]))
                    async with asyncio.timeout(10):
                        while not server.started:
                            if server_task.done():
                                server_task.result()
                                self.fail("HTTPS gateway did not start")
                            await asyncio.sleep(0.01)
                    verify = ssl.create_default_context(cafile=str(gateway_dir / "ca.pem"))
                    headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
                    async with httpx.AsyncClient(base_url=f"https://localhost:{port}", headers=headers,
                                                 verify=verify, trust_env=False) as client:
                        initialized = await client.post("/mcp", json={
                            "jsonrpc": "2.0", "id": 1, "method": "initialize",
                            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                                       "clientInfo": {"name": "Auditor test", "version": "1.0.0"}},
                        })
                        self.assertEqual(initialized.status_code, 200)
                        client.headers["MCP-Protocol-Version"] = initialized.json()["result"]["protocolVersion"]
                        ready = await client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
                        self.assertEqual(ready.status_code, 202)
                        listed = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                        tools = {tool["name"]: tool["inputSchema"] for tool in listed.json()["result"]["tools"]}
                        self.assertEqual(set(tools), set(mcp_server.TOOL_NAMES))
                        for name in ("audit_status", "list_rules", "rule_detail", "findings_summary"):
                            self.assertIn("platform", tools[name]["properties"])
                        result = await client.post("/mcp", json={
                            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                            "params": {"name": "audit_status", "arguments": {"platform": "exos"}},
                        })
                        self.assertEqual(result.status_code, 200)
                        self.assertNotIn(source, result.text)
                        devices = result.json()["result"]["structuredContent"]["devices"]
                        self.assertEqual([item["device"] for item in devices], ["switch"])
                        self.assertEqual(devices[0]["coverage"]["counts"]["evaluated"], 1)
                finally:
                    if server_task is not None:
                        server.should_exit = True
                        await asyncio.wait_for(server_task, timeout=10)
                    worker_task.cancel()
                    await asyncio.gather(worker_task, return_exceptions=True)

    async def test_tcp_timeout_descriptor_advertises_existing_inclusive_bounds(self):
        descriptor = await self.descriptor("helper", "tcp_probe")
        schema = descriptor["inputSchema"]
        timeout = schema["properties"]["timeout"]
        self.assertEqual(timeout.get("type"), "number")
        self.assertEqual(timeout.get("default"), 5.0)
        self.assertEqual(timeout.get("minimum"), 0.2)
        self.assertEqual(timeout.get("maximum"), 15.0)
        self.assertEqual(set(schema.get("required", [])), {"target", "port"})

    async def test_tcp_timeout_schema_refuses_invalid_values_before_rpc_and_preserves_valid_arguments(self):
        remote = self.remote("helper", await self.descriptor("helper", "tcp_probe"))
        base = {"target": "fixture-device", "port": 443}
        for arguments in (base, *({**base, "timeout": value} for value in (0.2, 5.0, 15.0, 10, 10.0))):
            rpc = AsyncMock(return_value={"result": {
                "content": [{"type": "text", "text": "synthetic TCP response"}], "isError": False,
                "structuredContent": {"ok": True, "strict_layer": strict_layer()}}})
            with self.subTest(arguments=arguments), patch.object(gateway, "rpc", rpc):
                result = await remote.run(arguments)
                self.assertFalse(result.is_error)
                self.assertEqual(result.content[0].text, "synthetic TCP response")
                rpc.assert_awaited_once_with("helper", {"action": "call", "name": "tcp_probe",
                                                       "arguments": arguments})
                self.assertIs(rpc.await_args.args[1]["arguments"], arguments)
        for value in (0.199, 15.001, 20, True, False, "5", None):
            rpc = AsyncMock(return_value={"result": {
                "content": [{"type": "text", "text": "unexpected dispatch"}], "isError": False}})
            with self.subTest(timeout=value), patch.object(gateway, "rpc", rpc):
                result = await remote.run({**base, "timeout": value})
                rpc.assert_not_awaited()
                self.assertTrue(result.is_error)
                error = json.loads(result.content[0].text)
                self.assertEqual(error["code"], -32602)
                self.assertEqual(error["data"]["category"], "invalid_params")
                self.assertEqual(error["message"], "Tool arguments do not match tools/list inputSchema")

    async def test_admin_doctor_local_schema_and_gateway_forwarding(self):
        descriptor = await self.descriptor("admin", "admin_doctor")
        local = descriptor["inputSchema"]["properties"]["local"]
        self.assertEqual(local["type"], "boolean")
        self.assertFalse(local["default"])
        arguments = {"device": "lab", "local": True}
        rpc = AsyncMock(return_value={"result": {"content": [{"type": "text", "text": "ok"}], "isError": False}})
        with patch.object(gateway, "rpc", rpc):
            result = await self.remote("admin", descriptor).run(arguments)
        self.assertFalse(result.is_error)
        rpc.assert_awaited_once_with("admin", {"action": "call", "name": "admin_doctor", "arguments": arguments})

    async def test_gateway_uses_the_served_admin_changeset_schema(self):
        from netops_admin import changeset, mcp_server
        published = changeset.implementation() is not None
        names = {tool.name for tool in await mcp_server.mcp.list_tools()}
        self.assertEqual(names & set(changeset.TOOL_NAMES), set(changeset.TOOL_NAMES) if published else set())
        descriptor = await self.descriptor("admin", "admin_status")
        self.assertEqual("changeset_id" in descriptor["inputSchema"]["properties"], published)
        arguments = {"changeset_id": "m0-smoke-0001"}
        rpc = AsyncMock(return_value={"result": {"content": [{"type": "text", "text": "synthetic status"}]}})
        with patch.object(gateway, "rpc", rpc):
            result = await self.remote("admin", descriptor).run(arguments)
        self.assertEqual(result.is_error, not published)
        if published:
            rpc.assert_awaited_once_with("admin", {"action": "call", "name": "admin_status", "arguments": arguments})
        else:
            self.assertEqual(json.loads(result.content[0].text)["code"], -32602)
            rpc.assert_not_awaited()

    async def test_ssh_switch_and_locate_descriptors_publish_their_limits(self):
        # Live 1.0.7 check: max_bytes 300, an unknown table and nine targets were refused without field or hint.
        ssh = (await self.descriptor("helper", "ssh_read"))["inputSchema"]["properties"]
        self.assertEqual((ssh["max_bytes"]["minimum"], ssh["max_bytes"]["maximum"]), (1000, 48000))
        self.assertEqual((ssh["offset"]["minimum"], ssh["offset"]["maximum"]), (0, 8000000))
        for tool in ("switch_read", "wifi_clients", "wifi_aps_live", "wifi_rogue"):
            props = (await self.descriptor("helper", tool))["inputSchema"]["properties"]
            for field, bounds in (("limit", (1, 500)), ("offset", (0, 8000000)), ("max_bytes", (1000, 48000))):
                self.assertEqual((props[field]["minimum"], props[field]["maximum"]), bounds)
        table = (await self.descriptor("helper", "switch_read"))["inputSchema"]["properties"]["table"]
        from netops_helper.tables import BINDINGS, FIELDS
        self.assertEqual(table["enum"], list(dict.fromkeys((*FIELDS, *BINDINGS["fabric_engine"]))))
        targets = (await self.descriptor("helper", "locate_endpoint"))["inputSchema"]["properties"]["targets"]
        self.assertEqual((targets["minItems"], targets["maxItems"], targets["uniqueItems"]), (1, 64, True))

    async def test_a_value_outside_a_published_limit_names_the_field_and_the_limit_without_dispatch(self):
        from netops_helper.tables import BINDINGS, FIELDS
        switch_tables = dict.fromkeys((*FIELDS, *BINDINGS["fabric_engine"]))
        cases = [
            ("ssh_read", {"target": "fixture-device", "platform": "fortios", "query": "system_status", "max_bytes": 300},
             "max_bytes", "max_bytes is at least 1000, as shown by tools/list"),
            ("ssh_read", {"target": "fixture-device", "platform": "fortios", "query": "system_status", "max_bytes": 48001},
             "max_bytes", "max_bytes is at most 48000, as shown by tools/list"),
            ("switch_read", {"target": "fixture-device", "table": "synthetic-table"}, "table",
             "table is one of " + ", ".join(switch_tables) + ", as shown by tools/list"),
            ("locate_endpoint", {"targets": ["t%d" % index for index in range(65)], "endpoint": "192.0.2.1"}, "targets",
             "targets holds at most 64 items, as shown by tools/list"),
            ("locate_endpoint", {"targets": ["t1", "t1"], "endpoint": "192.0.2.1"}, "targets",
             "targets holds distinct items, as shown by tools/list"),
            ("locate_endpoint", {"targets": [], "endpoint": "192.0.2.1"}, "targets",
             "targets holds at least 1 items, as shown by tools/list"),
        ]
        for name, arguments, field, hint in cases:
            remote = self.remote("helper", await self.descriptor("helper", name))
            rpc = AsyncMock()
            with self.subTest(name=name, field=field, hint=hint), patch.object(gateway, "rpc", rpc):
                result = await remote.run(arguments)
                rpc.assert_not_awaited()
                self.assertTrue(result.is_error)
                error = json.loads(result.content[0].text)
                self.assertEqual((error["code"], error["data"]["field"], error["data"]["hint"]), (-32602, field, hint))
                self.assertNotIn("synthetic-table", result.content[0].text)
                self.assertNotIn("300", result.content[0].text)

    async def test_missing_required_fields_are_tool_errors_without_dispatch(self):
        for role, name, field in (("admin", "admin_doctor", "device"), ("auditor", "rule_detail", "rule_id")):
            remote = self.remote(role, await self.descriptor(role, name))
            server = FastMCP("argument-contract")
            server.add_tool(remote)
            rpc = AsyncMock(return_value={"result": {"content": [{"type": "text", "text": "unexpected dispatch"}]}})
            with self.subTest(name=name), patch.object(gateway, "rpc", rpc):
                result = await server.call_tool(name, {})
                self.assertTrue(result.is_error)
                error = json.loads(result.content[0].text)
                self.assertEqual(error["code"], -32602)
                self.assertEqual(error["data"]["category"], "invalid_params")
                self.assertIn(field, error["message"])
                rpc.assert_not_awaited()

    async def test_schema_wrong_types_and_unknown_private_fields_are_refused_without_echo(self):
        descriptor = Proxy._target_scope_tool()
        remote = self.remote("helper", descriptor)
        for arguments in ({"target": 5}, {"target": None},
                          {"target": "example", "SYNTHETIC-PRIVATE-KEY-CANARY": "SYNTHETIC-PRIVATE-VALUE-CANARY"}):
            rpc = AsyncMock(return_value={"result": {"content": [{"type": "text", "text": "unexpected dispatch"}]}})
            with self.subTest(arguments=arguments), patch.object(gateway, "rpc", rpc):
                result = await remote.run(arguments)
                self.assertTrue(result.is_error)
                encoded = "".join(item.text for item in result.content)
                self.assertNotIn("SYNTHETIC-PRIVATE", encoded)
                self.assertEqual(json.loads(encoded)["data"]["category"], "invalid_params")
                rpc.assert_not_awaited()

    async def test_valid_arguments_and_optional_null_default_semantics_are_preserved(self):
        schema = {"type": "object", "properties": {
            "count": {"type": "integer"}, "note": {"anyOf": [{"type": "string"}, {"type": "null"}]}},
            "required": ["count"], "additionalProperties": False}
        remote = gateway.RemoteTool(name="synthetic", role="auditor", parameters=schema)
        for arguments in ({"count": 5}, {"count": 0, "note": None}, {"count": 1, "note": "example"}):
            rpc = AsyncMock(return_value={"result": {"content": [{"type": "text", "text": "success"}]}})
            with self.subTest(arguments=arguments), patch.object(gateway, "rpc", rpc):
                result = await remote.run(arguments)
                self.assertFalse(result.is_error)
                self.assertEqual(result.content[0].text, "success")
                rpc.assert_awaited_once_with("auditor", {"action": "call", "name": "synthetic", "arguments": arguments})
        for arguments in ({"count": "5"}, {"count": True}):
            rpc = AsyncMock(return_value={"result": {"content": [{"type": "text", "text": "unexpected dispatch"}]}})
            with self.subTest(arguments=arguments), patch.object(gateway, "rpc", rpc):
                self.assertTrue((await remote.run(arguments)).is_error)
                rpc.assert_not_awaited()

    async def test_invalid_installed_schema_and_role_transport_faults_are_operational(self):
        remote = gateway.RemoteTool(name="synthetic", role="auditor", parameters={"type": "not-a-type"})
        rpc = AsyncMock(return_value={"result": {"content": [{"type": "text", "text": "unexpected dispatch"}]}})
        with patch.object(gateway, "rpc", rpc), self.assertRaises(RoleUnavailable) as caught:
            await remote.run({"SYNTHETIC-PRIVATE-KEY-CANARY": "SYNTHETIC-PRIVATE-VALUE-CANARY"})
        self.assertNotIn("invalid_params", str(caught.exception))
        self.assertNotIn("SYNTHETIC-PRIVATE", str(caught.exception))
        rpc.assert_not_awaited()
        remote = gateway.RemoteTool(name="synthetic", role="auditor", parameters={"type": "object"})
        with patch.object(gateway, "rpc", AsyncMock(side_effect=RoleUnavailable("Role transport unavailable"))), \
                self.assertRaisesRegex(RoleUnavailable, "^Role transport unavailable$"):
            await remote.run({})

    async def test_invalid_call_has_a_complete_actual_audit_and_no_pending_operation(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            directory = state / "gateway"
            directory.mkdir(mode=0o700)
            token = "synthetic-gateway-token-for-public-test-only-12345"
            write_private(directory / "token", gateway_token(token))
            write_private(directory / "config.json", json.dumps({"version": 1, "product_version": __version__, "audit": {"mode": "local"}}, separators=(",", ":")).encode())
            audit = Audit(directory / "audit", {"mode": "local"})
            server = FastMCP("audited-argument-contract")
            server.add_tool(self.remote("helper", Proxy._target_scope_tool()))
            inner = server.http_app(path="/mcp", json_response=True, stateless_http=True)
            boundary = gateway.AuditBoundary(inner, audit)
            rpc = AsyncMock(return_value={"result": {"content": [{"type": "text", "text": "unexpected dispatch"}]}})
            headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
            with patch.object(gateway, "STATE", state), patch.object(gateway, "rpc", rpc):
                async with inner.router.lifespan_context(inner):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=boundary), base_url="https://mcp.example.invalid", headers=headers) as client:
                        initialized = await client.post("/mcp", json={"jsonrpc": "2.0", "id": "initialize", "method": "initialize",
                            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                                       "clientInfo": {"name": "NetOps contract test", "version": "1.0.0"}}})
                        self.assertEqual(initialized.status_code, 200, initialized.text)
                        client.headers["MCP-Protocol-Version"] = initialized.json()["result"]["protocolVersion"]
                        ready = await client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
                        self.assertEqual(ready.status_code, 202, ready.text)
                        result = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": "target_scope", "arguments": {}}})
                        for path in (directory / "audit").glob("*.jsonl"):
                            path.chmod(0o400)
                        (directory / "audit").chmod(0o500)
                        try:
                            with patch.object(gateway, "argument_error") as validate:
                                refused = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                    "params": {"name": "target_scope", "arguments": {}}})
                                self.assertEqual(refused.status_code, 503)
                                self.assertEqual(refused.json()["error"], "audit_unavailable")
                                validate.assert_not_called()
                        finally:
                            (directory / "audit").chmod(0o700)
                            for path in (directory / "audit").glob("*.jsonl"):
                                path.chmod(0o600)
            self.assertEqual(result.status_code, 200, result.text)
            self.assertTrue(result.json()["result"]["isError"])
            rpc.assert_not_awaited()
            records = [json.loads(line) for path in (directory / "audit").glob("*.jsonl") for line in path.read_text().splitlines()]
            requests = [item for item in records if item["direction"] == "request" and item["payload"].get("method") == "tools/call"]
            self.assertEqual(len(requests), 1)
            key = requests[0]["correlation"]
            self.assertEqual([item["direction"] for item in records if item["correlation"] == key],
                             ["request", "response", "connection_end"])
            done = subprocess.run([sys.executable, "-B", "-m", "netops", "audit", "pending"],
                                  env=dict(os.environ, NETOPS_STATE_DIR=raw), capture_output=True, text=True, timeout=60)
            self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "", ""))

    async def test_large_invalid_argument_keeps_event_loop_responsive(self):
        import asyncio
        import threading
        from loop_handoff import answered
        from netops_helper import server as helper_server
        descriptor = next(tool.to_mcp_tool().model_dump(by_alias=True, exclude_none=True)
                          for tool in await helper_server.mcp.list_tools() if tool.name == "snmp_get")
        remote = self.remote("helper", descriptor)
        arguments = {"target": "synthetic.example.invalid", "oids": [1] * 1000000}
        self.assertLess(len(json.dumps(arguments, separators=(",", ":")).encode()), gateway.MAX_MESSAGE)
        rpc = AsyncMock()
        loop, loop_thread, handoffs = asyncio.get_running_loop(), threading.get_ident(), []
        validate = gateway.argument_error

        def handed_off(*args):
            # Nothing is timed: the validation of the million-item array answers a request of the
            # loop before and after its work, which the loop can only answer while it runs.
            before = answered(loop, loop_thread)
            try:
                return validate(*args)
            finally:
                handoffs.append((before, answered(loop, loop_thread)))

        with patch.object(gateway, "rpc", rpc), patch.object(gateway, "argument_error", handed_off):
            result = await remote.run(arguments)
        self.assertEqual(handoffs, [(True, True)], "the validation must not run on the event loop")
        self.assertTrue(result.is_error)
        self.assertEqual(json.loads(result.content[0].text)["data"]["category"], "invalid_params")
        rpc.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
