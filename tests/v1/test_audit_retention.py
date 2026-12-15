import asyncio
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from fastmcp import FastMCP
import httpx
from starlette.responses import JSONResponse

from netops import audit as audit_module, gateway
from netops.audit import Audit, AuditUnavailable
from netops.files import MAX_MESSAGE, write_private
from state_key_support import gateway_token
from test_audit_file_order import StateDirectory


OWNER = "owner-" + "O" * 43
READER = "read-" + "R" * 43
SETTINGS = {"mode": "local", "budget_bytes": 4 * MAX_MESSAGE, "segment_bytes": MAX_MESSAGE}


class AuditRetention(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.state = StateDirectory()
        self.addCleanup(self.state.close)
        self.directory = self.state.audit
        state_patch = patch.object(gateway, "STATE", self.state.state)
        state_patch.start()
        self.addCleanup(state_patch.stop)
        for name, value in (("token", OWNER), ("token-read", READER)):
            write_private(self.directory.parent / name, gateway_token(value, name), os.geteuid())
        self.audit = Audit(self.directory, SETTINGS)

    @staticmethod
    async def request(boundary, method="tools/list", token=OWNER):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=boundary), base_url="https://test.invalid",
                                     headers={"Authorization": "Bearer " + token,
                                              "Accept": "application/json, text/event-stream"}) as client:
            return await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method})

    def segment(self, name, size, age=0):
        path = self.directory / name
        prefix = b'{"time":"2026-01-01T00:00:00+00:00","correlation":"fixture","direction":"operator","payload":"'
        write_private(path, prefix + b"x" * (size - len(prefix) - 3) + b'"}\n')
        timestamp = time.time() - age
        os.utime(path, (timestamp, timestamp))
        return path

    async def catalog_response(self, app, method):
        response = await self.request(gateway.AuditBoundary(app, self.audit), method)
        rows = [json.loads(line) for line in (self.directory / "current.jsonl").read_bytes().splitlines()]
        request, = [row for row in rows if row["direction"] == "request"]
        entry, = [row for row in rows if row["direction"] == "response"]
        self.assertEqual(request["payload"]["method"], method)
        self.assertTrue(request["correlation"])
        self.assertEqual(entry["correlation"], request["correlation"])
        self.assertTrue(entry["time"])
        self.assertEqual(entry["status"], response.status_code)
        self.assertEqual(entry["response_headers"],
                         {name: response.headers.get_list(name) for name in response.headers})
        return response, entry

    async def check_catalog_digest(self, server, method, collection):
        app = server.http_app(path="/mcp", json_response=True, stateless_http=True)
        async with app.router.lifespan_context(app):
            response, entry = await self.catalog_response(app, method)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["result"][collection][0]["name"], "sample")
        self.assertEqual(set(entry["payload"]), {"sha256", "bytes"})
        self.assertEqual(entry["payload"], {"sha256": hashlib.sha256(response.content).hexdigest(),
                                            "bytes": len(response.content)})
        self.assertEqual(entry["redaction"]["representation"], "sha256")
        self.assertFalse(entry["redaction"]["complete_content"])
        return response

    async def test_tools_list_audit_digest(self):
        server = FastMCP("catalog test")

        @server.tool(description="synthetic-schema-description" * 3000)
        def sample() -> str:
            return "unused"

        response = await self.check_catalog_digest(server, "tools/list", "tools")
        self.assertGreater(len(response.content), 65536)

    async def test_prompts_list_audit_digest(self):
        server = FastMCP("catalog test")

        @server.prompt()
        def sample() -> str:
            return "unused"

        await self.check_catalog_digest(server, "prompts/list", "prompts")

    async def test_resources_list_audit_digest(self):
        server = FastMCP("catalog test")

        @server.resource("catalog://sample", name="sample")
        def sample() -> str:
            return "unused"

        await self.check_catalog_digest(server, "resources/list", "resources")

    async def test_resource_templates_list_audit_digest(self):
        server = FastMCP("catalog test")

        @server.resource("catalog://sample/{item}", name="sample")
        def sample(item: str) -> str:
            return item

        await self.check_catalog_digest(server, "resources/templates/list", "resourceTemplates")

    async def test_catalog_non_200_audits_parsed_response(self):
        app = JSONResponse({"error": "catalog unavailable"}, status_code=503)
        response, entry = await self.catalog_response(app, "tools/list")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"error": "catalog unavailable"})
        self.assertEqual(entry["payload"], response.json())
        self.assertEqual(entry["redaction"]["representation"], "parsed-json")
        self.assertTrue(entry["redaction"]["complete_content"])

    async def test_catalog_fingerprint_does_not_decode_the_body(self):
        body = b"\xff\xfe not UTF-8 and not JSON"
        await self.audit.record("response", body, "catalog", decode="sha256", status=200)
        entry = json.loads((self.directory / "current.jsonl").read_bytes().splitlines()[-1])
        self.assertEqual(entry["payload"], {"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)})
        self.assertEqual(entry["redaction"]["paths"], [])

    async def test_read_request_and_its_response_reclaim_only_read_history(self):
        await self.audit.record("operator", {"action": "admin-change"}, "admin")
        legacy = self.segment("1000.jsonl", MAX_MESSAGE, self.audit.retention_seconds + 60)
        reader = self.segment("2000-read.jsonl", MAX_MESSAGE)
        self.segment("3000-read.jsonl", MAX_MESSAGE)
        protected = (self.directory / "current.jsonl").read_bytes()

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b'{"result":true}'})

        boundary = gateway.AuditBoundary(app, self.audit)
        response = await self.request(boundary, token=READER)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(legacy.exists())
        self.assertEqual((self.directory / "current.jsonl").read_bytes(), protected)
        self.assertFalse(reader.exists())
        read_rows = [json.loads(line) for line in (self.directory / "current-read.jsonl").read_bytes().splitlines()]
        self.assertEqual([row["direction"] for row in read_rows], ["request", "response", "connection_end"])
        self.assertEqual({row["caller_kind"] for row in read_rows}, {"read"})
        self.assertEqual(self.state.inline("stats")[0]["evicted_segments"], 1)
        self.assertEqual(await asyncio.to_thread(lambda: boundary.health_snapshot()["audit"]["evicted_segments"]), 1)
        evictions = [row for row in self.state.inline("tail") if row["direction"] == "audit_segment_evicted"]
        self.assertEqual([row["payload"] for row in evictions], [
            {"segment": reader.name, "bytes": MAX_MESSAGE, "scope": "read", "reason": "budget"}])

    @staticmethod
    async def padded(boundary, token, size):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=boundary), base_url="https://test.invalid",
                                     headers={"Authorization": "Bearer " + token,
                                              "Accept": "application/json, text/event-stream"}) as client:
            return await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping",
                                                   "params": {"pad": "p" * size}})

    async def test_full_protected_history_keeps_read_service_and_admin_history(self):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b'{"result":true}'})

        boundary = gateway.AuditBoundary(app, self.audit)
        # Owner and Admin work alone writes more than the whole budget: protected history is full.
        for _ in range(6 * 4):
            self.assertEqual((await self.padded(boundary, OWNER, MAX_MESSAGE // 4)).status_code, 200)
        protected = {path.name: path.read_bytes() for path in self.directory.glob("*.jsonl")}
        self.assertNotIn("current-read.jsonl", protected)
        # The read token keeps working, also once its own records outgrow its share.
        for _ in range(3 * 4):
            self.assertEqual((await self.padded(boundary, READER, MAX_MESSAGE // 4)).status_code, 200)
        self.assertEqual({path.name: path.read_bytes() for path in self.directory.glob("*.jsonl")
                          if not audit_module.READ_SEGMENT.fullmatch(path.name)}, protected)
        total = sum(path.stat().st_size for path in self.directory.glob("*.jsonl"))
        self.assertLessEqual(total, SETTINGS["budget_bytes"])
        health = await asyncio.to_thread(boundary.health_snapshot)
        # Without role processes the test instance is degraded, never failed.
        self.assertEqual((health["status"], health["audit"]["writable"]), ("degraded", True))
        _, history = audit_module.eviction_snapshot(self.directory)
        self.assertIn("read", {row["payload"]["scope"] for row in history})

    async def test_eviction_counter_survives_partial_removal_and_restart(self):
        paths = [self.segment(name, 2048, self.audit.retention_seconds + 60) for name in ("1000.jsonl", "2000.jsonl")]
        unlink = Path.unlink

        def fail_second(path, *args, **kwargs):
            if path == paths[1]:
                raise OSError("synthetic unlink error")
            return unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", fail_second), self.assertRaises(AuditUnavailable):
            await self.audit.record("operator", {}, "first")
        self.assertEqual([path.exists() for path in paths], [False, True])
        self.assertEqual(audit_module.eviction_snapshot(self.directory)[0], 1)
        journal = json.loads((self.directory / "segment-evictions.json").read_bytes())
        first_attempt = {row["payload"]["segment"]: row["correlation"] for row in journal["pending"]}
        restarted = Audit(self.directory, SETTINGS)
        await restarted.record("operator", {}, "second")
        count, history = audit_module.eviction_snapshot(self.directory)
        self.assertEqual(count, 2)
        self.assertEqual([(row["payload"]["segment"], row["payload"]["reason"]) for row in history],
                         [(path.name, "retention") for path in paths])
        # The failed attempt stays in the history; the later removal does not replace it.
        self.assertEqual([row["correlation"] for row in history], [first_attempt[path.name] for path in paths])

    async def test_syslog_read_quota_leaves_room_for_protected_records(self):
        audit = Audit(self.directory, {**SETTINGS, "mode": "syslog"})
        name = "1000-" + "0" * 32 + "-read.queue"
        queued = self.segment(name, 2 * MAX_MESSAGE)
        context = audit_module.READ_CALLER.set(True)
        try:
            with self.assertRaises(AuditUnavailable):
                await audit.record("request", {}, "read")
        finally:
            audit_module.READ_CALLER.reset(context)
        # A refused audit write is visible in /healthz, not a silent denial.
        self.assertTrue(audit.write_failed)
        health = await asyncio.to_thread(gateway.AuditBoundary(None, audit).health_snapshot)
        self.assertEqual((health["status"], health["audit"]["writable"]), ("failed", False))
        self.assertEqual(audit_module.queued_bytes(self.directory), 2 * MAX_MESSAGE)
        await audit.record("operator", {"action": "admin-change"}, "admin")
        self.assertTrue(audit.write_failed, "a protected write hid the exhausted read quota")
        self.assertTrue(queued.exists())
        self.assertEqual(len(audit_module.queue_names(self.directory)), 2)

    async def test_stalled_syslog_tls_does_not_hold_up_a_request(self):
        accepted = asyncio.get_running_loop().create_future()
        server = await asyncio.start_server(lambda reader, writer: accepted.set_result(writer), "127.0.0.1", 0)
        audit = Audit(self.directory, {**SETTINGS, "mode": "syslog", "host": "127.0.0.1",
                                      "port": server.sockets[0].getsockname()[1]})
        await audit.record("operator", {}, "pending")
        forwarder = asyncio.create_task(audit.forward())

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b'{"result":true}'})

        try:
            await asyncio.wait_for(asyncio.shield(accepted), 5)
            response = await asyncio.wait_for(self.request(gateway.AuditBoundary(app, audit)), 3)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(len(audit_module.queue_names(self.directory)), 4)
        finally:
            audit.stop.set()
            if accepted.done():
                accepted.result().close()
                await accepted.result().wait_closed()
            server.close()
            await server.wait_closed()
            await asyncio.wait_for(forwarder, 15)
        self.assertEqual(audit.syslog_delivery_errors, 1)
