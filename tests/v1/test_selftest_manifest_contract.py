import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from netops import __version__, cli


HELPER_TOOLS = {
    "helper_status", "target_scope", "read_query_catalog", "dns_probe",
    "tcp_probe", "icmp_probe", "tls_probe", "ssh_read", "schema_read",
    "fortios_diagnostics", "sftp_stat", "snmp_get", "snmp_walk", "ftp_list",
    "switch_read", "locate_endpoint", "vpc_compare", "config_read", "config_diff", "triage_slb", "triage_health", "triage_port", "triage_routing", "triage_vpn",
    "triage_nxos_path", "network_overview",
    "wifi_triage", "wifi_clients", "wifi_aps_live", "wifi_rogue", "triage_flow", "fortiswitch_overview", "firewall_policy_hits",
    "history_capture", "history_changes", "client_inventory", "topology", "config_backup", "config_drift",
}


class SelftestManifestContract(unittest.IsolatedAsyncioTestCase):
    async def manifest(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(await cli.selftest(), 0)
        value = json.loads(output.getvalue())
        self.assertEqual(value["version"], __version__)
        roles = value["roles"]
        self.assertEqual(set(roles), {"helper", "auditor", "admin"})
        self.assertEqual(set(roles["helper"]["names"]), HELPER_TOOLS)
        from netops_admin import changeset, mcp_server as admin_server
        admin_names = set(admin_server.TOOL_NAMES)
        if changeset.implementation() is not None:
            admin_names.update(changeset.TOOL_NAMES)
        self.assertEqual(set(roles["admin"]["names"]), admin_names)
        from netops_auditor import mcp_server as auditor_server
        self.assertEqual(set(roles["auditor"]["names"]), set(auditor_server.TOOL_NAMES))
        for role, count in (("helper", 39), ("auditor", 8), ("admin", len(admin_names))):
            self.assertEqual(roles[role]["tools"], count)
            self.assertEqual(len(roles[role]["names"]), count)
            self.assertEqual(len(set(roles[role]["names"])), count)
        self.assertEqual(sum(role["tools"] for role in roles.values()), 47 + len(admin_names))
        return value

    async def test_shipped_manifest_matches_documented_helper_tools(self):
        await self.manifest()

    async def test_image_selftest_needs_no_instance_state_or_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / "gateway").mkdir()
            (state / "gateway" / "config.json").write_text(
                '{"admin_enabled":false,"private":"synthetic-selftest-canary"}'
            )
            with patch.object(cli, "STATE", state), patch.object(
                cli, "read_private", side_effect=AssertionError("selftest must not load instance secrets")
            ):
                value = await self.manifest()
            self.assertNotIn("synthetic-selftest-canary", json.dumps(value))


if __name__ == "__main__":
    unittest.main()
