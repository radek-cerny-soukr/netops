"""A device log read in the standard disclosure mode through engine, proxy, worker and audit (finding F-07, 1.0.21).

The journal of a Linux service has the shape of the audit input (fixtures/standard_disclosure_journal.json): a
password, `secret <value>`, a GitHub token after `token:`, a private key, an SNMP community in CLI syntax, terminal
controls and a bidi override. Only the SSH exec of the device is replaced. The client response and the audit record
hold none of the values and no format character, the rest of every line stays, and `_meta.netops/redactions` names the
strings that the Helper masked. The strict mode shows no more. All values are synthetic.
"""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from netops import worker
from netops.audit import Audit
from netops.files import write_private
from netops_core.audit import Recorder
from netops_helper import audit as helper_audit, disclosure, engine, proxy, server

# Synthetic probes are split so secret scanners do not flag them.
_GHP_PREFIX = "".join(('ghp', '_'))
_PEM_BEGIN = '-----BEGIN'

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "standard_disclosure_journal.json").read_text())
VALUES = {"PASSWORD": "FixturePass0001", "SECRET": "FixtureSecret0002",
          "TOKEN": _GHP_PREFIX + "FIXTURE0003abcdefghijklmnopqrstuvwxyz",
          "KEY_BODY": "Rml4dHVyZUtleUJvZHkwMDA0", "COMMUNITY": "FixtureCommunity0005"}
LEAKS = ("FixturePass0001", "FixtureSecret0002", "FIXTURE0003", "Rml4dHVyZUtleUJvZHkwMDA0", "FixtureCommunity0005")
JOURNAL = "journalctl --no-pager -u ssh.service --since -1h"
KERNEL = "Linux host01 6.8.0-147-generic #147-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\n"
BIDI = "\u202e"


def journal():
    text = FIXTURE["journal"]
    for name, value in VALUES.items():
        text = text.replace("<<" + name + ">>", value)
    return text


def expected_text():
    text = FIXTURE["journal"]
    for name, mask in (("PASSWORD", "<REDACTED>"), ("SECRET", "<REDACTED>"), ("TOKEN", f"{_GHP_PREFIX}<REDACTED>"),
                       ("COMMUNITY", "<REDACTED>")):
        text = text.replace("<<" + name + ">>", mask)
    text = text.replace(f"{_PEM_BEGIN} OPENSSH PRIVATE KEY-----\n<<KEY_BODY>>\n-----END OPENSSH PRIVATE KEY-----",
                        "<REDACTED>")
    controls = "\x1b[2J\x1b[31mANSI-RED\x1b[0m \x1b]0;title-injection\x07 \x00NUL\b\b bidi:" + BIDI
    assert controls in text
    return text.replace(controls, "ANSI-RED  NUL bidi:")


class StandardDisclosureLog(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        helper = self.state / "helper"
        helper.mkdir(mode=0o700)
        device = {"name": "device-a", "platform": "linux", "address": "192.0.2.10",
                  "port": 22, "role": "lab", "credential": "fixture-ro",
                  "host_key_fingerprint": "SHA256:" + "A" * 43, "legacy_ssh": None, "auditor": None,
                  "helper": {"account_role": "read-only", "ssh_platform": "linux",
                             "enabled_queries": ["service_logs_recent"],
                             "read_inventory": {"services": ["ssh.service"]},
                             "rate_limit": {"requests": 60, "window_seconds": 60},
                             "egress": {"addresses": ["192.0.2.10"], "tcp_ports": [22],
                                        "udp_ports": [], "tcp_port_ranges": [], "udp_port_ranges": [],
                                        "allow_icmp": False, "allow_dns": False, "tls_server_names": []}}}
        write_private(helper / "inventory.json", json.dumps({"version": 2, "devices": [device]}).encode())
        write_private(helper / "vault.json", json.dumps({"version": 2, "credentials": {
            "fixture-ro": {"kind": "password", "login": "fixture-user",
                           "value": "synthetic-journal-password-only"}}}).encode())
        self.enterContext(patch.object(worker, "STATE", self.state))
        self.enterContext(patch.object(proxy, "INVENTORY", helper / "inventory.json"))
        self.enterContext(patch.object(helper_audit, "_RECORDER", Recorder(helper / "operations.jsonl", "helper")))
        self.enterContext(patch.object(engine, "_SSH_PAGE_CACHE", {}))
        self.enterContext(patch.object(engine, "read_from_device", side_effect=self.device_read))
        self.bridge = worker.HelperBridge()
        await self.bridge.tools(server.mcp)
        self.enterContext(patch.object(self.bridge.proxy, "_consume_rate_limit"))

    def device_read(self, auth, platform, command, *, stdout_consumer=None):
        self.assertEqual(platform, "linux")
        output = journal() if command == JOURNAL else KERNEL
        self.assertTrue(command in (JOURNAL, "uname -a"), command)
        if stdout_consumer is not None:
            stdout_consumer(output.encode())
            return 0, ""
        return 0, output

    async def read(self, mode):
        with patch.object(disclosure, "DEFAULT", disclosure.Input(
                {"schema": "netops-security-modes-1", "disclosure": mode})):
            engine._SSH_PAGE_CACHE.clear()
            result = await self.bridge.call(server.mcp, "ssh_read", {
                "target": "device-a", "platform": "linux", "query": "service_logs_recent",
                "parameters": {"service": "ssh.service"}})
        self.assertFalse(result["isError"], result)
        return result

    async def audited(self, result):
        audit = Audit(self.state / "audit", {"mode": "local"})
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()
        await audit.record("response", body, "correlation-f07", decode="response", status=200)
        events = [json.loads(line) for line in (self.state / "audit" / "current.jsonl").read_text().splitlines()]
        return [event for event in events if event["direction"] == "response"][-1]

    def assert_clean(self, text):
        for value in LEAKS:
            self.assertNotIn(value, text)
        self.assertNotIn(BIDI, text)
        self.assertNotIn("\\u202e", text)
        self.assertNotIn("\x1b", text)

    async def test_the_response_masks_the_values_and_keeps_every_line(self):
        result = await self.read("standard")
        page = result["structuredContent"]
        self.assertEqual(page["untrusted_device_output"], expected_text())
        self.assertEqual(json.loads(result["content"][0]["text"]), page)
        self.assertEqual(page["content_sha256"], hashlib.sha256(expected_text().encode()).hexdigest())
        self.assertTrue(page["complete"])
        self.assert_clean(json.dumps(result, ensure_ascii=False))

    async def test_the_redaction_record_names_the_masks_of_the_helper(self):
        result = await self.read("standard")
        paths = result["_meta"]["netops/redactions"]
        inner = ["content", "0", "text", "$json", "untrusted_device_output"]
        for path in (inner, ["content", "0", "text"], ["structuredContent", "untrusted_device_output"]):
            self.assertIn(path, paths)
        self.assertLess(paths.index(inner), paths.index(["content", "0", "text"]))
        self.assertEqual(len(paths), len({json.dumps(path) for path in paths}))

    async def test_the_audit_record_holds_no_value_and_no_format_character(self):
        event = await self.audited(await self.read("standard"))
        self.assert_clean(json.dumps(event, ensure_ascii=False))
        self.assert_clean(json.dumps(event))
        text = event["payload"]["result"]["structuredContent"]["untrusted_device_output"]
        # the audit masks the same values: only its own marker may differ
        self.assertEqual(text.replace("[REDACTED]", "<REDACTED>"),
                         expected_text().replace(f"token: {_GHP_PREFIX}<REDACTED>", "token: <REDACTED>"))

    async def test_the_strict_view_shows_no_more(self):
        result = await self.read("strict")
        self.assert_clean(json.dumps(result, ensure_ascii=False))
        self.assert_clean(json.dumps(await self.audited(result), ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
