"""Security modes (1.0.19 admin_gate): operator CLI `netops mode`, the security_modes field of every MCP
answer, the strict-only client header, and backup and restore of the modes with the instance state."""
import asyncio
import contextlib
import importlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import httpx

from netops import __version__, bootstrap, certificates, cli, gateway, init, modes as mode_cli, operator, state
from netops.files import UIDS, write_private
from netops.ipc import RoleUnavailable
from netops_core import security_modes

ROLE_MODULES = {"helper": "netops_helper.server", "auditor": "netops_auditor.mcp_server",
                "admin": "netops_admin.mcp_server"}
DEFAULT = {"admin_gate": "enforce", "admin_gate_source": "default"}
TOKEN = "synthetic-security-modes-gateway-token-0123456789"


def private(path, document):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_private(path, (json.dumps(document) + "\n").encode(), os.geteuid(), replace=path.exists())


def audit_records(directory):
    path = directory / security_modes.AUDIT_NAME
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


class StateCase(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())) / "state"
        self.root.mkdir(mode=0o700)
        self.gateway = self.root / "gateway"
        self.gateway.mkdir(mode=0o700)
        uid = os.geteuid()
        self.stack.enter_context(patch.dict(UIDS, {role: uid for role in UIDS}))
        for module in (cli, mode_cli):
            self.stack.enter_context(patch.object(module, "STATE", self.root))
        self.settings = {"version": 1, "product_version": __version__, "server_name": "modes.example.invalid",
                         "external_port": 8443, "admin_enabled": True,
                         "audit": {"mode": "local", "budget_bytes": 16777216, "segment_bytes": 4194304,
                                   "retention_seconds": 604800}}
        private(self.gateway / "config.json", self.settings)
        private(self.root / "helper" / "inventory.json", {"version": 2, "devices": [{"name": "lab-fw-1"}]})
        private(self.root / "admin" / "config.json", {"devices": {"core-sw-1": {}}})
        self.root_user = self.stack.enter_context(patch.object(mode_cli, "euid", return_value=0))


class AdminOperatorInput(StateCase):
    """`netops admin` reads the modes as root before the demotion and passes them to the Admin command."""

    def test_operator_input_is_resolved_by_admin_per_device_and_build(self):
        from netops_admin import gate
        self.stack.enter_context(patch.object(operator, "STATE", self.root))
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(gate.ENVIRONMENT, None)
            self.assertIsNone(gate.environment_input())  # not run by netops admin: the caller's input applies
        empty = json.loads(operator.admin_security_modes())
        self.assertEqual(empty, {"document": None, "error": None})
        self.assertEqual(gate.modes("core-sw-1", gate.parse(empty)), DEFAULT)
        private(self.gateway / security_modes.CONFIG_NAME, {
            "schema": security_modes.SCHEMA, "admin_gate": "warn",
            "devices": {"core-sw-1": {"admin_gate": "enforce", "reason": "production"}},
            security_modes.ACCEPT_KEY: [{"platform": "eos", "firmware": "4.36.2F", "all_devices": True,
                                         "reason": "CAB-2", "accepted": "2026-12-09"}]})
        with patch.dict(os.environ, {gate.ENVIRONMENT: operator.admin_security_modes()}):
            value = gate.environment_input()
        self.assertEqual(gate.modes("lab-fw-1", value), {"admin_gate": "warn", "admin_gate_source": "config"})
        self.assertEqual(gate.modes("core-sw-1", value), {"admin_gate": "enforce", "admin_gate_source": "device"})
        self.assertIsNotNone(gate.accepted("eos", "4.36.2F", "core-sw-1", value))
        self.assertIsNone(gate.accepted("eos", "4.36.3F", "core-sw-1", value))
        # the manual edit read by the operator command is recorded like the gateway records it
        self.assertEqual([record["source"] for record in audit_records(self.gateway)], ["file"])
        (self.gateway / security_modes.CONFIG_NAME).write_text("{")
        with patch.dict(os.environ, {gate.ENVIRONMENT: operator.admin_security_modes()}):
            broken = gate.modes("lab-fw-1", gate.environment_input())
        self.assertEqual(broken["admin_gate"], "enforce")
        self.assertIn("not valid JSON", broken["config_error"])
        with patch.dict(os.environ, {gate.ENVIRONMENT: "not json"}):
            self.assertEqual(gate.modes("lab-fw-1", gate.environment_input())["admin_gate"], "enforce")


class ModeCommand(StateCase):
    def run_cli(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["netops", "mode", *arguments]), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main()
            except SystemExit as stopped:
                code = stopped.code
        return code, out.getvalue(), err.getvalue()

    def show(self):
        code, out, err = self.run_cli("show")
        self.assertEqual((code, err), (0, ""))
        return json.loads(out)

    def test_show_set_clear_with_file_rights_and_audit(self):
        report = self.show()
        self.assertEqual((report["admin_gate"], report["admin_gate_source"]), ("enforce", "default"))
        self.assertEqual((report["config_present"], report["config_sha256"], report["warnings"]), (False, None, []))
        code, out, err = self.run_cli("set", "--admin-gate", "warn", "--reason", "keep 1.0.18 behaviour")
        self.assertEqual((code, err), (0, ""), out)
        path = self.gateway / security_modes.CONFIG_NAME
        info = path.stat()
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_uid, info.st_nlink), (0o600, os.geteuid(), 1))
        self.assertEqual(json.loads(path.read_text()), {"schema": security_modes.SCHEMA, "admin_gate": "warn"})
        report = self.show()
        self.assertEqual((report["admin_gate"], report["admin_gate_source"]), ("warn", "config"))
        self.assertEqual(report["config_sha256"], security_modes.load(self.gateway, os.geteuid()).sha256)
        code, out, err = self.run_cli("set", "--device", "core-sw-1", "--admin-gate", "enforce", "--reason", "core")
        self.assertEqual(code, 0, err)
        code, out, err = self.run_cli("set", "--device", "typo-fw", "--admin-gate", "warn", "--reason", "lab")
        self.assertEqual(code, 0, err)
        report = self.show()
        self.assertEqual(report["devices"], {"core-sw-1": {"admin_gate": "enforce", "reason": "core"},
                                             "typo-fw": {"admin_gate": "warn", "reason": "lab"}})
        self.assertEqual(len(report["warnings"]), 1)
        self.assertIn("typo-fw is in no Helper, Auditor or Admin inventory", report["warnings"][0])
        code, out, err = self.run_cli("set", "--device", "typo-fw", "--clear", "--reason", "typo")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.show()["warnings"], [])
        code, out, err = self.run_cli("set", "--device", "typo-fw", "--clear", "--reason", "again")
        self.assertEqual(code, 2)
        self.assertIn("typo-fw has no exception to clear", err)
        code, out, err = self.run_cli("set", "--admin-gate", "warn", "--reason", "same value")
        self.assertEqual(code, 0)
        self.assertIn("unchanged", out)
        records = audit_records(self.gateway)
        self.assertEqual([(record["source"], record["command"]) for record in records],
                         [("cli", "set"), ("cli", "set"), ("cli", "set"), ("cli", "set --clear")])
        self.assertEqual(records[0]["changes"], [{"scope": "global", "axis": "admin_gate", "from": None, "to": "warn"}])
        self.assertEqual((records[0]["reason"], records[0]["actor"]), ("keep 1.0.18 behaviour", "uid=0"))
        self.assertEqual(records[3]["changes"], [
            {"scope": "device:typo-fw", "axis": "admin_gate", "from": "warn", "to": None},
            {"scope": "device:typo-fw", "field": "reason", "from": "lab", "to": None}])
        for before, after in zip(records, records[1:]):
            self.assertEqual(after["config_sha256_before"], before["config_sha256_after"])
        audit_info = (self.gateway / security_modes.AUDIT_NAME).stat()
        self.assertEqual((stat.S_IMODE(audit_info.st_mode), audit_info.st_uid), (0o600, os.geteuid()))
        self.assertEqual(sorted(item.name for item in self.gateway.iterdir()),
                         ["config.json", security_modes.AUDIT_NAME, security_modes.CONFIG_NAME])

    def test_reason_and_arguments_are_required(self):
        for arguments, text in ((("set", "--admin-gate", "warn"), "--reason"),
                                (("set", "--admin-gate", "off", "--reason", "x"), "invalid choice"),
                                (("set", "--reason", "x"), "needs --admin-gate"),
                                (("set", "--clear", "--reason", "x"), "--clear needs --device"),
                                (("accept-firmware", "--platform", "fortios", "--firmware", "7.6.9 build3800",
                                  "--reason", "x"), "--device NAME (repeatable) or --all-devices"),
                                (("accept-firmware", "--platform", "fortios", "--firmware", "7.6.9 build3800",
                                  "--device", "fw-a", "--all-devices", "--reason", "x"), "--all-devices"),
                                (("set", "--admin-gate", "warn", "--reason", " "), "reason must be non-empty")):
            with self.subTest(arguments=arguments):
                code, out, err = self.run_cli(*arguments)
                self.assertEqual(code, 2)
                self.assertIn(text, err)
        self.assertFalse((self.gateway / security_modes.CONFIG_NAME).exists())
        self.assertEqual(audit_records(self.gateway), [])

    def test_accept_firmware_scope_exact_build_and_revoke(self):
        code, _, err = self.run_cli("accept-firmware", "--platform", "fortios", "--firmware", "7.6.9 build3800",
                                    "--device", "fw-a", "--device", "fw-b", "--reason", "change 1234")
        self.assertEqual(code, 0, err)
        code, _, err = self.run_cli("accept-firmware", "--platform", "eos", "--firmware", "4.36.1F",
                                    "--all-devices", "--reason", "lab EOS")
        self.assertEqual(code, 0, err)
        config = security_modes.load(self.gateway, os.geteuid())
        self.assertEqual(security_modes.accepted(config, "fortios", "7.6.9 build3800", "fw-a")["reason"], "change 1234")
        self.assertIsNone(security_modes.accepted(config, "fortios", "7.6.9 build3800", "fw-c"))
        self.assertIsNone(security_modes.accepted(config, "fortios", "7.6.9 build3801", "fw-a"))
        self.assertEqual(security_modes.accepted(config, "eos", "4.36.1F", "any-eos")["all_devices"], True)
        self.assertIsNone(security_modes.accepted(config, "eos", "4.36.2F", "any-eos"))
        self.assertIsNone(security_modes.accepted(config, "fortios", "4.36.1F", "any-eos"))
        report = json.loads(self.run_cli("show")[1])
        self.assertEqual([entry["platform"] for entry in report["admin_gate_accept"]], ["fortios", "eos"])
        self.assertIn("fw-a is in no Helper, Auditor or Admin inventory", " ".join(report["warnings"]))
        code, _, err = self.run_cli("accept-firmware", "--revoke", "--platform", "fortios", "--firmware",
                                    "7.6.9 build3800", "--device", "fw-a", "--reason", "fw-a replaced")
        self.assertEqual(code, 0, err)
        config = security_modes.load(self.gateway, os.geteuid())
        self.assertIsNone(security_modes.accepted(config, "fortios", "7.6.9 build3800", "fw-a"))
        self.assertIsNotNone(security_modes.accepted(config, "fortios", "7.6.9 build3800", "fw-b"))
        code, _, err = self.run_cli("accept-firmware", "--revoke", "--platform", "eos", "--firmware", "4.36.1F",
                                    "--reason", "done")
        self.assertEqual(code, 0, err)
        code, _, err = self.run_cli("accept-firmware", "--revoke", "--platform", "eos", "--firmware", "4.36.1F",
                                    "--reason", "again")
        self.assertEqual(code, 2)
        self.assertIn("no acceptance of eos 4.36.1F matches", err)
        records = audit_records(self.gateway)
        self.assertEqual([record["command"] for record in records],
                         ["accept-firmware", "accept-firmware", "accept-firmware --revoke", "accept-firmware --revoke"])
        self.assertEqual(records[1]["changes"][0]["to"]["all_devices"], True)

    def test_atomic_write_failure_keeps_file_and_records_nothing(self):
        self.assertEqual(self.run_cli("set", "--admin-gate", "enforce", "--reason", "start")[0], 0)
        before = (self.gateway / security_modes.CONFIG_NAME).read_bytes()
        with patch.object(security_modes.os, "replace", side_effect=OSError("synthetic rename failure")):
            code, _, err = self.run_cli("set", "--admin-gate", "warn", "--reason", "relax")
        self.assertEqual(code, 2)
        self.assertEqual((self.gateway / security_modes.CONFIG_NAME).read_bytes(), before)
        self.assertEqual(len(audit_records(self.gateway)), 1)
        self.assertEqual(sorted(item.name for item in self.gateway.iterdir()),
                         ["config.json", security_modes.AUDIT_NAME, security_modes.CONFIG_NAME])

    def test_operator_user_and_current_state_are_required(self):
        self.root_user.return_value = 51000
        code, _, err = self.run_cli("show")
        self.assertEqual(code, 2)
        self.assertIn("image default container user", err)
        self.root_user.return_value = 0
        private(self.gateway / "config.json", dict(self.settings, product_version=state.STATE_PREDECESSORS[__version__]))
        code, _, err = self.run_cli("set", "--admin-gate", "warn", "--reason", "x")
        self.assertEqual(code, 2)
        self.assertIn("start NetOps " + __version__ + " to upgrade it", err)
        self.assertFalse((self.gateway / security_modes.CONFIG_NAME).exists())

    def test_help_names_the_operator_command(self):
        code, out, _ = self.run_cli("--help")
        self.assertEqual(code, 0)
        self.assertIn("docker compose exec netops netops mode", " ".join(out.split()))
        self.assertIn("enforce", out)


class ModesOverMcp(StateCase, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.stack.enter_context(patch.object(gateway, "STATE", self.root))
        write_private(self.gateway / "token", TOKEN.encode())
        self.descriptors = {}
        for role, name in ROLE_MODULES.items():
            module = importlib.import_module(name)
            self.descriptors[role] = [tool.to_mcp_tool().model_dump(by_alias=True, exclude_none=True)
                                      for tool in await module.mcp.list_tools()]
        from netops_helper.proxy import Proxy
        self.descriptors["helper"].append(Proxy._target_scope_tool())
        self.calls = []
        self.messages = []
        self.unavailable = set()

        async def transport(role, message, on_progress=None):
            # Fake worker transport: the gateway, FastMCP and the audit boundary are the real product path.
            if message["action"] == "list":
                return {"tools": self.descriptors[role]}
            self.calls.append((role, message["name"], message["arguments"]))
            self.messages.append(message)
            if message["name"] in self.unavailable:
                raise RoleUnavailable("Role is unavailable")
            payload = {"ok": True, "tool": message["name"], "untrusted_device_output": "{\"a\": 1}"}
            return {"result": {"content": [{"type": "text", "text": json.dumps(payload)},
                                           {"type": "text", "text": "{\"device\": \"raw\"}"}],
                               "structuredContent": payload, "isError": False}}
        self.stack.enter_context(patch.object(gateway, "rpc", transport))
        self.boundary = await gateway.application(self.settings, list(ROLE_MODULES), [])
        self.client = None

    @contextlib.asynccontextmanager
    async def connected(self, headers=None):
        inner = self.boundary.app
        async with inner.router.lifespan_context(inner):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.boundary),
                                         base_url="https://modes.example.invalid",
                                         headers={"Authorization": "Bearer " + TOKEN,
                                                  "Accept": "application/json, text/event-stream",
                                                  **(headers or {})}) as client:
                initialized = await client.post("/mcp", json={
                    "jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
                        "protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "security-modes", "version": "1.0.0"}}})
                self.assertEqual(initialized.status_code, 200, initialized.text)
                self.assertNotIn("security_modes", initialized.text)
                client.headers["MCP-Protocol-Version"] = initialized.json()["result"]["protocolVersion"]
                yield client

    async def call(self, client, name, arguments, number=1, headers=None):
        response = await client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": number, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(int(response.headers["content-length"]), len(response.content))
        return response.json()

    def field(self, message):
        if "error" in message:
            return message["error"]["data"]["security_modes"]
        result = message["result"]
        texts = [json.loads(block["text"]) for block in result["content"] if block["type"] == "text"
                 and block["text"].startswith("{") and "security_modes" in json.loads(block["text"])]
        self.assertEqual(len(texts), 1, result)
        if isinstance(result.get("structuredContent"), dict):
            self.assertEqual(result["structuredContent"]["security_modes"], texts[0]["security_modes"])
        return texts[0]["security_modes"]

    async def test_every_tool_answer_carries_security_modes(self):
        tools = {role: {item["name"] for item in descriptors} for role, descriptors in self.descriptors.items()}
        self.assertGreater(sum(len(names) for names in tools.values()), 50)
        self.unavailable = {"audit_status", "admin_status"}
        async with self.connected() as client:
            listed = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            published = listed.json()["result"]["tools"]
            self.assertNotIn("security_modes", listed.text)
            names = [tool["name"] for tool in published]
            self.assertEqual(set(names), set().union(*tools.values()) - {"audit_collect"})
            paths = set()
            for number, tool in enumerate(published, 2):
                # Clients validate structuredContent against outputSchema: the extra field must be allowed.
                self.assertIsNot((tool.get("outputSchema") or {}).get("additionalProperties"), False, tool["name"])
                with self.subTest(tool=tool["name"]):
                    message = await self.call(client, tool["name"], {}, number)
                    self.assertEqual(self.field(message), DEFAULT)
                    result = message.get("result") or {}
                    paths.add("error" if "error" in message else "error-result" if result.get("isError")
                              else "result")
            unknown = await self.call(client, "no_such_tool", {}, 999)
            self.assertEqual(self.field(unknown), DEFAULT)
        self.assertEqual(paths, {"error-result", "result"})
        self.assertTrue({"audit_status", "admin_status"} <= {name for _, name, _ in self.calls})
        rows = [json.loads(line) for path in (self.gateway / "audit").glob("*.jsonl")
                for line in path.read_text().splitlines()]
        responses = [row for row in rows if row["direction"] == "response"]
        self.assertGreaterEqual(len(responses), len(published) + 1)
        for row in responses:
            if isinstance(row["payload"], dict) and row["payload"].get("id") not in (0, 1):
                self.assertIn("security_modes", json.dumps(row["payload"]))

    async def test_success_keeps_device_text_and_adds_the_field_to_the_structured_form(self):
        async with self.connected() as client:
            message = await self.call(client, "helper_status", {})
        result = message["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"], {"ok": True, "tool": "helper_status",
                                                       "untrusted_device_output": "{\"a\": 1}",
                                                       "security_modes": DEFAULT})
        self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
        self.assertEqual(result["content"][1], {"type": "text", "text": "{\"device\": \"raw\"}"})

    async def test_target_device_value_header_and_manual_edit(self):
        private(self.gateway / security_modes.CONFIG_NAME, {
            "schema": security_modes.SCHEMA, "admin_gate": "warn",
            "devices": {"core-sw-1": {"admin_gate": "enforce", "reason": "production"}}})
        async with self.connected() as client:
            self.assertEqual(self.field(await self.call(client, "helper_status", {})),
                             {"admin_gate": "warn", "admin_gate_source": "config"})
            for name, arguments in (("target_scope", {"target": "core-sw-1"}),
                                    ("ssh_read", {"target": "core-sw-1", "platform": "linux", "query": "kernel"}),
                                    ("admin_doctor", {"device": "core-sw-1"}),
                                    ("admin_submit", {"tool": "admin_preview", "arguments": {"device": "core-sw-1"}})):
                with self.subTest(tool=name):
                    self.assertEqual(self.field(await self.call(client, name, arguments)),
                                     {"admin_gate": "enforce", "admin_gate_source": "device"})
            self.assertEqual(self.field(await self.call(client, "target_scope", {"target": "lab-fw-1"})),
                             {"admin_gate": "warn", "admin_gate_source": "config"})
            strict = {"X-NetOps-Admin-Gate": "enforce"}
            self.assertEqual(self.field(await self.call(client, "target_scope", {"target": "lab-fw-1"}, headers=strict)),
                             {"admin_gate": "enforce", "admin_gate_source": "header"})
            # a manual edit applies to the next request without a restart and is recorded as source file
            private(self.gateway / security_modes.CONFIG_NAME, {"schema": security_modes.SCHEMA, "admin_gate": "enforce"})
            self.assertEqual(self.field(await self.call(client, "target_scope", {"target": "lab-fw-1"})),
                             {"admin_gate": "enforce", "admin_gate_source": "config"})
            (self.gateway / security_modes.CONFIG_NAME).write_text("{")
            broken = self.field(await self.call(client, "helper_status", {}))
            self.assertEqual((broken["admin_gate"], broken["admin_gate_source"]), ("enforce", "default"))
            self.assertIn("not valid JSON", broken["config_error"])
        records = audit_records(self.gateway)
        self.assertEqual([record["source"] for record in records], ["file", "file", "file"])
        self.assertEqual(records[1]["changes"], [
            {"scope": "global", "axis": "admin_gate", "from": "warn", "to": "enforce"},
            {"scope": "device:core-sw-1", "axis": "admin_gate", "from": "enforce", "to": None},
            {"scope": "device:core-sw-1", "field": "reason", "from": "production", "to": None}])

    async def test_return_to_earlier_file_after_cli_change_is_recorded(self):
        path = self.gateway / security_modes.CONFIG_NAME
        private(path, {"schema": security_modes.SCHEMA, "admin_gate": "warn"})
        original = path.read_bytes()
        async with self.connected() as client:
            self.assertEqual(self.field(await self.call(client, "helper_status", {})),
                             {"admin_gate": "warn", "admin_gate_source": "config"})
            out, err = io.StringIO(), io.StringIO()
            with patch.object(sys, "argv", ["netops", "mode", "set", "--admin-gate", "enforce", "--reason", "tighten"]), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = cli.main()
                except SystemExit as stopped:
                    code = stopped.code
            self.assertEqual(code or 0, 0, err.getvalue())
            # no MCP request between the CLI change and the manual return to the original file
            write_private(path, original, os.geteuid(), replace=True)
            self.assertEqual(self.field(await self.call(client, "helper_status", {}, 2)),
                             {"admin_gate": "warn", "admin_gate_source": "config"})
        records = audit_records(self.gateway)
        self.assertEqual([record["source"] for record in records], ["file", "cli", "file"])
        self.assertEqual(records[2]["changes"], [{"scope": "global", "axis": "admin_gate", "from": "enforce", "to": "warn"}])
        self.assertEqual(records[2]["config_sha256_before"], records[1]["config_sha256_after"])
        self.assertEqual(records[2]["config_sha256_after"], records[0]["config_sha256_after"])

    async def test_admin_call_carries_the_modes_input_and_a_relaxing_parameter_is_invalid_params(self):
        # Admin (another user) cannot read the private file: the gateway passes the validated document and the
        # client header with every Admin call; Admin resolves each device and its build with the Core functions
        document = {"schema": security_modes.SCHEMA, "admin_gate": "warn",
                    "devices": {"core-sw-1": {"admin_gate": "enforce", "reason": "production"}},
                    security_modes.ACCEPT_KEY: [{"platform": "fortios", "firmware": "8.0.0 build0168",
                                                 "devices": ["lab-fw-1"], "reason": "CAB-1",
                                                 "accepted": "2026-12-09"}]}
        private(self.gateway / security_modes.CONFIG_NAME, document)
        arguments = {"device": "lab-fw-1", "table": "firewall address", "op": "create", "key": "gate-host",
                     "changes": {}, "reason": "r", "user_request": "u", "request_id": "gate-v1-0001"}
        async with self.connected() as client:
            header = await self.call(client, "admin_preview", arguments, 2, headers={"X-NetOps-Admin-Gate": "enforce"})
            stricter = await self.call(client, "admin_preview", dict(arguments, admin_gate="enforce"), 3)
            # the answer names the mode Admin decides with: the parameter makes it stricter (source request)
            self.assertEqual((self.field(header)["admin_gate"], self.field(header)["admin_gate_source"]),
                             ("enforce", "header"))
            self.assertEqual((self.field(stricter)["admin_gate"], self.field(stricter)["admin_gate_source"]),
                             ("enforce", "request"))
            submitted = await self.call(client, "admin_submit", {"request_id": "gate-v1-0003", "tool": "admin_preview",
                                                                 "arguments": dict(arguments, admin_gate="enforce")}, 30)
            self.assertEqual(self.field(submitted)["admin_gate_source"], "request")
            plain = await self.call(client, "admin_preview", arguments, 31)
            self.assertEqual((self.field(plain)["admin_gate"], self.field(plain)["admin_gate_source"]),
                             ("warn", "config"))
            await self.call(client, "helper_status", {}, 4)
            for number, (name, call_arguments, field) in enumerate((
                    ("admin_preview", dict(arguments, admin_gate="warn"), "admin_gate"),
                    ("admin_apply", dict(arguments, admin_gate="standard", expected_plan_sha256="a" * 64),
                     "admin_gate"),
                    ("admin_submit", {"request_id": "gate-v1-0002", "tool": "admin_preview",
                                      "arguments": dict(arguments, admin_gate="warn")}, "arguments")), 5):
                with self.subTest(tool=name):
                    message = await self.call(client, name, call_arguments, number)
                    result = message["result"]
                    self.assertTrue(result["isError"])
                    payload = json.loads(result["content"][0]["text"])
                    self.assertEqual(payload["code"], -32602)
                    self.assertEqual(payload["data"]["field"], field)
                    self.assertIn("netops mode set", payload["message"])
                    self.assertIn("netops mode set", payload["data"]["hint"])
        admin = [message for message in self.messages if message["name"] == "admin_preview"]
        self.assertEqual(len(admin), 3)
        self.assertEqual(admin[0]["security_modes"], {"document": document, "error": None,
                                                      "header": {"admin_gate": "enforce"}})
        self.assertEqual(admin[1]["security_modes"], {"document": document, "error": None, "header": {}})
        self.assertEqual(admin[1]["arguments"]["admin_gate"], "enforce")
        helper = [message for message in self.messages if message["name"] == "helper_status"]
        self.assertNotIn("security_modes", helper[0])
        # no relaxing call reached a worker
        self.assertEqual([message["name"] for message in self.messages], ["admin_preview", "admin_preview",
                                                                         "admin_submit", "admin_preview",
                                                                         "helper_status"])

    async def test_relaxing_header_is_refused_with_invalid_params(self):
        async with self.connected() as client:
            for value in ("warn", "standard", "ENFORCE"):
                with self.subTest(value=value):
                    message = await self.call(client, "target_scope", {"target": "lab-fw-1"}, 7,
                                              headers={"X-NetOps-Admin-Gate": value})
                    self.assertEqual(message["id"], 7)
                    self.assertEqual(message["error"]["code"], -32602)
                    self.assertIn("relaxing it is operator-only", message["error"]["message"])
                    self.assertIn("netops mode set", message["error"]["message"])
                    self.assertEqual(message["error"]["data"]["field"], "X-NetOps-Admin-Gate")
                    self.assertEqual(message["error"]["data"]["security_modes"], DEFAULT)
            listed = await client.post("/mcp", headers={"X-NetOps-Admin-Gate": "warn"},
                                       json={"jsonrpc": "2.0", "id": 8, "method": "tools/list"})
            self.assertEqual(listed.json()["error"]["code"], -32602)
        self.assertEqual([name for _, name, _ in self.calls], [])

    async def test_refused_header_reports_the_mode_of_the_request_target(self):
        private(self.gateway / security_modes.CONFIG_NAME, {
            "schema": security_modes.SCHEMA, "admin_gate": "warn",
            "devices": {"core-sw-1": {"admin_gate": "enforce", "reason": "production"}}})
        relaxing = {"X-NetOps-Admin-Gate": "warn"}
        async with self.connected() as client:
            for number, (name, arguments, expected) in enumerate((
                    ("target_scope", {"target": "core-sw-1"}, {"admin_gate": "enforce", "admin_gate_source": "device"}),
                    ("admin_submit", {"tool": "admin_preview", "arguments": {"device": "core-sw-1"}},
                     {"admin_gate": "enforce", "admin_gate_source": "device"}),
                    ("target_scope", {"target": "lab-fw-1"}, {"admin_gate": "warn", "admin_gate_source": "config"}),
                    ("helper_status", {}, {"admin_gate": "warn", "admin_gate_source": "config"})), 20):
                with self.subTest(tool=name, arguments=arguments):
                    message = await self.call(client, name, arguments, number, headers=relaxing)
                    self.assertEqual(message["error"]["code"], -32602)
                    self.assertEqual(message["error"]["data"]["security_modes"], expected)
            listed = await client.post("/mcp", headers=relaxing,
                                       json={"jsonrpc": "2.0", "id": 30, "method": "tools/list"})
            self.assertEqual(listed.json()["error"]["data"]["security_modes"],
                             {"admin_gate": "warn", "admin_gate_source": "config"})
        self.assertEqual([name for _, name, _ in self.calls], [])


class BackupRestore(StateCase):
    """Quickstart backup (tar of the state volume with owners and modes) and restore into a clean instance
    on the upgrade path (first start of the new release): the modes and their audit survive unchanged."""

    def manifest(self, root):
        rows = {}
        for path in sorted(root.rglob("*")):
            info = path.lstat()
            data = path.read_bytes() if path.is_file() else b""
            rows[str(path.relative_to(root))] = (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), data)
        return rows

    def test_backup_restore_into_clean_instance_keeps_modes_and_audit(self):
        code = ModeCommand.run_cli(self, "set", "--admin-gate", "warn", "--reason", "keep 1.0.18 behaviour")[0]
        self.assertEqual(code, 0)
        self.assertEqual(ModeCommand.run_cli(self, "accept-firmware", "--platform", "fortios", "--firmware",
                                             "7.6.9 build3800", "--device", "lab-fw-1", "--reason", "lab")[0], 0)
        previous = state.STATE_PREDECESSORS[__version__]
        private(self.gateway / "config.json", dict(self.settings, product_version=previous))
        expected = security_modes.load(self.gateway, os.geteuid())
        records = audit_records(self.gateway)
        backup = self.root.parent / "netops-state.tar"
        subprocess.run(["tar", "--numeric-owner", "-C", str(self.root), "-cpf", str(backup), "."], check=True)
        restored = self.root.parent / "restored"
        restored.mkdir(mode=0o700)
        self.assertEqual(list(restored.iterdir()), [])
        subprocess.run(["tar", "--numeric-owner", "-C", str(restored), "-xpf", str(backup)], check=True)
        source = self.manifest(self.root)
        self.assertEqual(self.manifest(restored), source)
        # first start of this release on the restored state (the upgrade conversion), with no child processes
        for module in (bootstrap, init, operator, gateway, mode_cli, cli):
            self.stack.enter_context(patch.object(module, "STATE", restored))
        self.stack.enter_context(patch.object(bootstrap, "RUNTIME", restored.parent / "runtime"))
        for name in ("prepare", "demote", "role_environment"):
            self.stack.enter_context(patch.object(bootstrap, name))
        self.stack.enter_context(patch.object(bootstrap, "stop_requested", return_value=False))
        children = self.stack.enter_context(patch.object(bootstrap.subprocess, "Popen"))
        children.return_value.poll.return_value = None
        self.stack.enter_context(patch.object(bootstrap.os, "kill"))
        started = self.stack.enter_context(patch.object(gateway, "serve"))
        self.stack.enter_context(patch.dict(os.environ, {"NETOPS_SERVER_NAME": self.settings["server_name"]}))
        self.stack.enter_context(patch.object(certificates, "DIRECTORY", restored / "gateway"))
        certificates.create_ca(self.settings["server_name"])
        certificates.renew(self.settings["server_name"])
        bootstrap.serve()
        self.assertEqual(started.call_args.kwargs, {"upgraded_from": previous})
        after = self.manifest(restored)
        for name in (security_modes.CONFIG_NAME, security_modes.AUDIT_NAME):
            self.assertEqual(after["gateway/" + name], source["gateway/" + name], name)
        config = security_modes.load(restored / "gateway", os.geteuid())
        self.assertEqual((config.document, config.sha256, config.error), (expected.document, expected.sha256, None))
        self.assertEqual(audit_records(restored / "gateway"), records)
        self.assertEqual(security_modes.Store(restored / "gateway", os.geteuid()).resolve("lab-fw-1"),
                         {"admin_gate": "warn", "admin_gate_source": "config"})
        self.assertIsNotNone(security_modes.accepted(config, "fortios", "7.6.9 build3800", "lab-fw-1"))
        self.assertEqual(audit_records(restored / "gateway"), records)
        report = json.loads(ModeCommand.run_cli(self, "show")[1])
        self.assertEqual((report["admin_gate"], report["config_sha256"]), ("warn", expected.sha256))


if __name__ == "__main__":
    unittest.main()
