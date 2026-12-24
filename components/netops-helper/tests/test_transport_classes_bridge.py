"""FortiADC transport failures through the real proxy, worker bridge, engine and SSH transport (live).

The fake pinned OpenSSH client reports an unreachable host, a refused connection, a host key that is not
the pin, a refused password and a dropped connection. Every tool answers a structured result with the transport class and its advice instead of the
JSON-RPC error -32603 "Role operation failed", and the Helper operation summary records the same class.
It lives in the Helper suite, whose temporary directory may hold executables; the image selftest mounts /tmp noexec.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from conftest import FORTIADC_STATUS, HOST_KEY_BLOB, _fortinet_wire
from netops import worker
from netops.files import write_private
from netops_core.plugins.ru.identity import ruckus_zoneflex_ssh
from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_core.audit import Recorder
from netops_core.hostkey import fingerprint_of
from netops_helper import audit as helper_audit, configuration, engine, proxy, server
from netops_helper.proxy import TRIAGE_SLB_REQUIRED_QUERIES

PASSWORD = "synthetic-bridge-password-only"
FAKE_SSH = """#!{python}
import json, sys
step = json.load(open({plan!r}))
assert "-tt" in sys.argv and "StrictHostKeyChecking=yes" in sys.argv
with open(sys.argv[sys.argv.index("-E") + 1], "a") as client_log:
    client_log.write(step + "\\n")
sys.exit(255)
"""
FAKE_KEYSCAN = """#!{python}
raise SystemExit(99)
"""
SCENARIOS = {
    "unreachable": "ssh: connect to host 192.0.2.40 port 22: No route to host",
    "connection_refused": "ssh: connect to host 192.0.2.40 port 22: Connection refused",
    "host_key_mismatch": "Host key verification failed.",
    "auth": "fixture-user@192.0.2.40: Permission denied (password,keyboard-interactive).",
    "disconnected": "Connection to 192.0.2.40 closed by remote host.",
}
CALLS = (
    ("ssh_read", {"target": "adc-a", "platform": "fortiadc", "query": "system_status"}),
    ("config_read", {"target": "adc-a", "platform": "fortiadc", "section": "all", "include_all": True,
                     "redaction": "full"}),
    ("fortios_diagnostics", {"target": "adc-a", "recipe": "ping", "address": "192.0.2.11", "interface": ""}),
    ("fortios_diagnostics", {"target": "adc-a", "recipe": "system_event_logs", "address": "", "interface": "",
                             "count": 10}),
    ("triage_slb", {"target": "adc-a", "virtual_server": "VS_ONE"}),
)


def _program(path, body):
    path.write_text(body.replace("{python}", sys.executable, 1), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class TransportClassesThroughTheBridge(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        helper = self.state / "helper"
        helper.mkdir(mode=0o700)
        device = {
            "name": "adc-a", "platform": "fortiadc", "address": "192.0.2.40", "port": 22, "role": "lab",
            "credential": "fixture-ro", "host_key_fingerprint": fingerprint_of(HOST_KEY_BLOB),
            "host_key": f"ssh-ed25519 {HOST_KEY_BLOB}", "legacy_ssh": None,
            "auditor": None, "helper": {
                "account_role": "read-only", "rate_limit": {"requests": 60, "window_seconds": 1},
                "egress": {"addresses": ["192.0.2.40"], "tcp_ports": [22], "udp_ports": [], "tcp_port_ranges": [],
                           "udp_port_ranges": [], "allow_icmp": True, "allow_dns": False, "tls_server_names": []},
                "ssh_platform": "fortiadc", "enabled_queries": sorted({*TRIAGE_SLB_REQUIRED_QUERIES, "system_status"}),
                "read_inventory": {"config_access": ["read"], "adc_virtual_servers": ["VS_ONE"], "adc_vdoms": ["root"],
                                   "addresses": ["192.0.2.11"], "diagnostic_recipes": ["ping", "system_event_logs"]}}}
        firewall = json.loads(json.dumps(device))
        firewall.update(name="fw-a", platform="fortios")
        firewall["helper"].update(
            ssh_platform="fortios", fortios_output_standard_verified=True,
            enabled_queries=["system_status", "physical_interfaces", "interface_vlan_ids", "lldp_summary", "bridge_mac_table"],
            read_inventory={"switches": ["internal"]})
        write_private(helper / "inventory.json", json.dumps({"version": 2, "devices": [device, firewall]}).encode())
        write_private(helper / "vault.json", json.dumps({"version": 2, "credentials": {
            "fixture-ro": {"kind": "password", "login": "fixture-user", "value": PASSWORD}}}).encode())
        self.audit = helper / "operations.jsonl"
        self.plan = self.state / "plan.json"
        binaries = self.state / "bin"
        binaries.mkdir()
        _program(binaries / "ssh", FAKE_SSH.replace("{plan!r}", repr(str(self.plan))))
        _program(binaries / "ssh-keyscan", FAKE_KEYSCAN)
        self.enterContext(patch.dict(os.environ, {"PATH": "%s:%s" % (binaries, os.environ.get("PATH", ""))}))
        self.enterContext(patch.object(worker, "STATE", self.state))
        self.enterContext(patch.object(proxy, "INVENTORY", helper / "inventory.json"))
        self.enterContext(patch.object(helper_audit, "_RECORDER", Recorder(self.audit, "helper")))
        self.enterContext(patch.object(engine, "_sleep", lambda seconds: None))
        engine._HOST_KEY_LINE_CACHE.clear()
        self.addCleanup(engine._HOST_KEY_LINE_CACHE.clear)
        self.bridge = worker.HelperBridge()
        await self.bridge.tools(server.mcp)
        self.enterContext(patch.object(self.bridge.proxy, "_consume_rate_limit"))
        self.enterContext(patch.object(self.bridge.proxy, "_consume_rate_limits", create=True))

    def use(self, code):
        self.plan.write_text(json.dumps(SCENARIOS[code]))
        engine._HOST_KEY_LINE_CACHE.clear()

    async def test_config_read_missing_object_requires_the_exact_complete_reply(self):
        fixture = (Path(__file__).parent / "fixtures/real/fortiadc"
                   / "fortiadc-kvm_7.6.7_adc_content_routing_20261117/cr-missing.out")
        command, reply = fixture.read_text().split("\n", 1)
        body, prompt = reply.rsplit("\n", 1)
        body += "\n"
        # Derived real-server case: change only the family and object name of the recorded exchange.
        derived = "show load-balance real-server RS_MISSING"
        missing = {"code": -32602, "message": "The requested configuration object was not found",
                   "data": {"category": "object-not-found", "reason": "object-not-found",
                            "guidance": "Check the object name and configuration section."}}
        failed = {"code": -32603, "message": "Role operation failed"}
        wire = {"binaries": self.state / "bin", "log": self.state / "calls.jsonl",
                "transcript": self.state / "transcript.txt"}
        snapshots = set(configuration._SNAPSHOTS)
        for case, request, answer, terminal_prompt, expected in (
            ("recorded", command, body, prompt, missing),
            # Derived HA prompt. The transport frames the diagnostic with both prompts, no blank line.
            ("FortiADC primary prompt", command, body.removesuffix("\n"), "(P) " + prompt, missing),
            ("derived", derived, body.replace("NETOPS_TEST_CR_MISSING", "RS_MISSING"), prompt, missing),
            ("other object", derived, body, prompt, failed),
            ("other text", command, body.replace("!", "?"), prompt, failed),
            ("extra line", command, body + "private detail\n", prompt, failed),
            ("disconnected", command, {"partial": body}, prompt, failed),
            ("truncated", command, body.split("found")[0] + "\n", prompt, failed),
        ):
            with self.subTest(case=case):
                _fortinet_wire(wire, {"get system status": FORTIADC_STATUS, request: answer}, prompt=terminal_prompt)
                result = await self.bridge.call(server.mcp, "config_read", {
                    "target": "adc-a", "platform": "fortiadc", "section": request.removeprefix("show "),
                    "redaction": "full"})
                self.assertEqual(wire["transcript"].read_text().splitlines()[-2:], ["get system status", request])
                self.assertTrue(result["isError"])
                self.assertEqual(json.loads(result["content"][0]["text"]), expected)
                self.assertEqual(set(configuration._SNAPSHOTS), snapshots)

    def summaries(self, event):
        lines = self.audit.read_text().splitlines() if self.audit.exists() else []
        return [entry for entry in map(json.loads, lines) if entry["event"] == event and entry["status"] == "failed"]

    async def test_pinned_ssh_reads_refuse_unenrolled_dns_addresses_before_connecting(self):
        for platform, query, transport in (("fabric_engine", "version", fabric_engine_ssh),
                                           ("ruckus_zoneflex", "system_info", ruckus_zoneflex_ssh)):
            with self.subTest(platform=platform):
                inventory = self.state / "helper" / "inventory.json"
                listing = json.loads(inventory.read_text())
                device = listing["devices"][0]
                device.update(platform=platform, address="fixture.example.invalid")
                section = device["helper"]
                section.update(ssh_platform=platform, enabled_queries=[query], read_inventory={})
                section["egress"].update(allow_dns=True)
                inventory.write_text(json.dumps(listing))

                with patch.object(engine.socket, "getaddrinfo", return_value=[
                    (engine.socket.AF_INET, engine.socket.SOCK_STREAM, 6, "", ("192.0.2.41", 0)),
                ]) as resolve, patch.object(transport, "open_session") as connect:
                    result = await self.bridge.call(server.mcp, "ssh_read", {
                        "target": "adc-a", "platform": platform, "query": query,
                    })

                resolve.assert_called_once()
                connect.assert_not_called()
                self.assertTrue(result["isError"], result)
                error = json.loads(result["content"][0]["text"])
                self.assertEqual(error.get("data", {}).get("reason"), "egress_scope", error)
                self.assertIn("egress scope", error["message"])

    async def test_every_fortiadc_tool_names_the_transport_class(self):
        for code in SCENARIOS:
            for tool, arguments in CALLS:
                with self.subTest(code=code, tool=tool, recipe=arguments.get("recipe")):
                    self.use(code)
                    before = len(self.summaries(tool))
                    result = await self.bridge.call(server.mcp, tool, arguments)
                    wire = json.dumps(result)
                    self.assertNotIn("-32603", wire)
                    self.assertNotIn("Role operation failed", wire)
                    for private in (PASSWORD, "Permission denied", "No route to host", "closed by", "port 22:"):
                        self.assertNotIn(private, wire)
                    self.assertIn("structuredContent", result, wire)
                    data = result["structuredContent"]
                    self.assertIs(data["ok"], False, data)
                    self.assertEqual((data["error_code"], data["error"]), (code, engine._TRANSPORT_ADVICE[code]))
                    if tool == "triage_slb":
                        self.assertEqual(data["missing"][0]["error_code"], code)
                    failed = self.summaries(tool)
                    self.assertEqual(len(failed), before + 1)
                    self.assertEqual(failed[-1]["detail"], code)

    async def test_the_password_and_the_network_are_told_apart(self):
        answers = {}
        for code in ("unreachable", "host_key_mismatch", "auth"):
            self.use(code)
            result = await self.bridge.call(server.mcp, "fortios_diagnostics", CALLS[2][1])
            answers[code] = result["structuredContent"]["error"]
        self.assertIn("reachable", answers["unreachable"])
        self.assertNotIn("password", answers["unreachable"])
        self.assertIn("pin", answers["host_key_mismatch"])
        self.assertIn("password", answers["auth"])
        self.assertNotIn(" pin", answers["auth"])

    async def test_local_fortigate_tables_keep_transport_classes_through_the_bridge(self):
        for code in SCENARIOS:
            for table in ("interface", "vlan", "lldp_neighbor", "mac_entry"):
                with self.subTest(code=code, table=table):
                    self.use(code)
                    before = len(self.summaries("switch_read"))
                    result = await self.bridge.call(server.mcp, "switch_read", {"target": "fw-a", "table": table})
                    self.assertFalse(result["isError"], result)
                    data = result["structuredContent"]
                    self.assertFalse(data["ok"])
                    self.assertEqual((data["error_code"], data["error"]), (code, engine._TRANSPORT_ADVICE[code]))
                    self.assertEqual(data["records"], [])
                    failed = self.summaries("switch_read")
                    self.assertEqual(len(failed), before + 1)
                    self.assertEqual(failed[-1]["detail"], code)
                    wire = json.dumps(result)
                    for private in (PASSWORD, "Permission denied", "No route to host", "closed by", "-32603"):
                        self.assertNotIn(private, wire)

    async def test_clean_success_and_classified_failure_share_the_worker_path(self):
        plain = "CPU usage: 1%\n"
        identity = "Version: FortiADC-KVM v7.6.7,build0676,260522 (GA.M)\n"
        colored = "\x1b[1m" + plain.rstrip("\n") + "\x1b[0m\x07\n"
        arguments = {"target": "adc-a", "platform": "fortiadc", "query": "system_performance"}
        # Successful device text uses the real engine, response sanitizer, proxy and worker.
        with patch.object(engine, "read_from_device",
                          side_effect=lambda auth, platform, command: (0, identity if command == "get system status" else colored)):
            result = await self.bridge.call(server.mcp, "ssh_read", arguments)
        data = result["structuredContent"]
        self.assertTrue(data["ok"], data)
        self.assertEqual(data["untrusted_device_output"], plain)
        self.assertEqual(data["content_sha256"], hashlib.sha256(plain.encode()).hexdigest())
        self.assertEqual(data["total_bytes"], len(plain.encode()))
        self.assertEqual(json.loads(result["content"][0]["text"]), data)
        # The same bridge next runs real SSH classification; sanitization must retain its fields.
        self.use("auth")
        failed = (await self.bridge.call(server.mcp, "ssh_read", arguments))["structuredContent"]
        self.assertEqual((failed["error_code"], failed["error"]), ("auth", engine._TRANSPORT_ADVICE["auth"]))


if __name__ == "__main__":
    unittest.main()
