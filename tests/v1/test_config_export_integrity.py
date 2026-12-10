"""A configuration export read through engine, proxy and worker: the declared hash and size describe the joined pages.

ConfigurationExportBase holds the shared fixture (asyncSetUp, pages) and no tests; the other tests of
this layer are in test_config_export_integrity_pages (split so that the CI unit shards stay short).

The engine applies the response redaction of proxy and worker (byte-identical to 1.0.6 but for
`unset password`) to the whole text before it computes the hash, the size and the pages.
"""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from netops import worker
from netops.files import write_private
from netops_core.audit import Recorder
from netops_helper import audit as helper_audit, disclosure, configuration, engine, proxy, server

from test_config_fortiadc import STATUS


class ConfigurationExportBase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # The bridge is called without the gateway input: these tests check the standard view.
        self.enterContext(patch.object(disclosure, "DEFAULT", disclosure.Input(
            {"schema": "netops-security-modes-1", "disclosure": "standard"})))
        helper = self.state / "helper"
        helper.mkdir(mode=0o700)
        section = {"account_role": "read-only", "ssh_platform": "fortiadc",
                   "enabled_queries": ["system_status"],
                   "read_inventory": {"config_access": ["read"]},
                   "rate_limit": {"requests": 60, "window_seconds": 1},
                   "egress": {"addresses": ["192.0.2.40"], "tcp_ports": [22],
                              "udp_ports": [], "tcp_port_ranges": [], "udp_port_ranges": [],
                              "allow_icmp": False, "allow_dns": False, "tls_server_names": []}}
        device = {"name": "adc-a", "platform": "fortiadc", "address": "192.0.2.40",
                  "port": 22, "role": "lab", "credential": "fixture-ro",
                  "host_key_fingerprint": "SHA256:" + "A" * 43, "legacy_ssh": None, "auditor": None,
                  "helper": section}
        write_private(helper / "inventory.json", json.dumps({"version": 2, "devices": [device]}).encode())
        write_private(helper / "vault.json", json.dumps({"version": 2, "credentials": {
            "fixture-ro": {"kind": "password", "login": "netops-read",
                           "value": "synthetic-export-password-only"}}}).encode())
        self.enterContext(patch.object(worker, "STATE", self.state))
        self.enterContext(patch.object(proxy, "INVENTORY", helper / "inventory.json"))
        self.enterContext(patch.object(helper_audit, "_RECORDER", Recorder(helper / "operations.jsonl", "helper")))
        configuration._SNAPSHOTS.clear()
        self.addCleanup(configuration._SNAPSHOTS.clear)
        self.bridge = worker.HelperBridge()
        await self.bridge.tools(server.mcp)
        self.enterContext(patch.object(self.bridge.proxy, "_consume_rate_limit"))

    async def pages(self, name, arguments, raw=None):
        def wire(auth, platform, command, **kwargs):
            if command == "get system status":
                return 0, STATUS
            kwargs["stdout_consumer"](raw.encode())
            return 0, ""

        pages = []
        with patch.object(engine, "read_from_device", side_effect=wire):
            while True:
                result = await self.bridge.call(server.mcp, name, arguments)
                self.assertFalse(result["isError"], result)
                page = result["structuredContent"]
                # Both representations carry the same text and metadata.
                wire_page = json.loads(result["content"][0]["text"])
                for field in ("untrusted_device_output", "content_sha256", "total_bytes", "returned_bytes",
                              "offset", "next_offset"):
                    self.assertEqual(wire_page[field], page[field], field)
                self.assertEqual(page["returned_bytes"], len(page["untrusted_device_output"].encode()))
                self.assertEqual(page["offset"], sum(item["returned_bytes"] for item in pages))
                pages.append(page)
                if page["next_offset"] is None:
                    break
                arguments = dict(arguments, offset=page["next_offset"])
                if name == "config_read":
                    arguments["snapshot_id"] = page["snapshot_id"]
        joined = "".join(page["untrusted_device_output"] for page in pages).encode()
        self.assertEqual({page["total_bytes"] for page in pages}, {len(joined)})
        self.assertEqual({page["content_sha256"] for page in pages}, {hashlib.sha256(joined).hexdigest()})
        return joined, pages


class ConfigurationExportIntegrity(ConfigurationExportBase):
    async def test_real_60f_canaries_cross_proxy_worker_pages_and_audit(self):
        inventory_path = self.state / "helper" / "inventory.json"
        inventory = json.loads(inventory_path.read_text())
        device = inventory["devices"][0]
        device.update(name="fw-a", platform="fortios")
        device["helper"]["ssh_platform"] = "fortios"
        write_private(inventory_path, json.dumps(inventory).encode(), replace=True)
        canaries = ("CNRY6000001Q", "CNRY6000002Q", "CNRY6000003Q")
        raw = (Path(__file__).parent / "fixtures/fortios_60f_7_6_8_show.conf").read_text()
        raw += ('\nconfig system snmp community\n edit 55\n set name "' + canaries[0] +
                ' two words"\n next\nend\nconfig system admin\n edit "synthetic-reader"\n' +
                ' set password "' + canaries[1] + '"\n set passwd "' + canaries[2] + '"\n next\nend\n')
        status = 'Version: FortiGate-60F v7.6.8,build3744,260929 (GA.M)\nVirtual domain configuration: disable\n'
        with patch(__name__ + ".STATUS", status):
            for redaction in ("full",):
                for limit in (1000, 4096):
                    with self.subTest(redaction=redaction, limit=limit):
                        joined, pages = await self.pages("config_read", {
                            "target": "fw-a", "platform": "fortios", "section": "all", "include_all": True,
                            "redaction": redaction, "limit": limit}, raw)
                        text = joined.decode()
                        self.assertGreater(len(pages), 1)
                        self.assertIn("config system replacemsg admin pre_admin-disclaimer-text", text)
                        self.assertRegex(text, r"(?m)^\s*set password \S+")
                        self.assertRegex(text, r"(?m)^\s*set passwd \S+")
                        for canary in canaries:
                            self.assertNotIn(canary, text)
                            self.assertNotIn(canary, json.dumps(pages))
        audit_text = (self.state / "helper" / "operations.jsonl").read_text()
        for canary in canaries:
            self.assertNotIn(canary, audit_text)
        records = [json.loads(line) for line in audit_text.splitlines()]
        starts = {row['operation_id'] for row in records if row['status'] == 'started'}
        ends = {row['operation_id'] for row in records if row['status'] != 'started'}
        self.assertTrue(starts)
        self.assertEqual(starts, ends)


if __name__ == "__main__":
    unittest.main()
