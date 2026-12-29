import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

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


# Reviewed image contract. Changes to a server's registry cannot update this list.
AUDITOR_TOOLS = {
    "audit_status", "list_rules", "rule_detail", "list_findings", "finding_detail",
    "compare", "schema_report", "findings_summary",
}
ADMIN_TOOLS = {
    "admin_apply", "admin_status", "admin_preview", "admin_doctor", "admin_schema_apply",
    "admin_schema_preview", "admin_undo_preview", "admin_undo", "admin_unblock_preview",
    "admin_unblock", "admin_submit", "admin_poe_status", "admin_fortios_maintenance",
    "admin_fabric_engine_pair_preview", "admin_fabric_engine_pair_apply",
}
CHANGESET_TOOLS = {
    "admin_changeset_preview",
    "admin_changeset_apply", "admin_changeset_undo_preview", "admin_changeset_undo",
}


class SelftestManifestContract(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        if importlib.util.find_spec("netops_admin") is None:
            self.skipTest("The image selftest requires the Admin role")

    async def manifest(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(await cli.selftest(), 0)
        value = json.loads(output.getvalue())
        self.check_manifest(value)
        return value

    def check_manifest(self, value):
        from netops_admin import changeset

        self.assertEqual(value["version"], __version__)
        roles = value["roles"]
        self.assertEqual(set(roles), {"helper", "auditor", "admin"})
        admin = ADMIN_TOOLS if changeset.implementation() is None else ADMIN_TOOLS | CHANGESET_TOOLS
        for role, expected in (("helper", HELPER_TOOLS), ("auditor", AUDITOR_TOOLS), ("admin", admin)):
            self.assertEqual(roles[role]["tools"], len(expected))
            self.assertEqual(len(roles[role]["names"]), len(expected))
            self.assertEqual(set(roles[role]["names"]), expected)

    async def test_renamed_tool_with_unchanged_count_is_refused(self):
        for role in ("admin", "auditor"):
            with self.subTest(role=role):
                value = await self.manifest()
                value["roles"][role]["names"][0] = "renamed_tool"
                with self.assertRaises(AssertionError):
                    self.check_manifest(value)

    async def test_missing_shipped_tool_fails_selftest(self):
        from unittest.mock import patch
        from netops_helper import server

        listed = await server.mcp.list_tools()
        remaining = [tool for tool in listed if tool.name != "topology"]
        output, error = io.StringIO(), io.StringIO()
        with (
            patch.object(server.mcp, "list_tools", return_value=remaining),
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(error),
        ):
            self.assertNotEqual(await cli.selftest(), 0)
        self.assertNotIn("topology", json.loads(output.getvalue())["roles"]["helper"]["names"])
        self.assertIn("topology", error.getvalue())

    async def test_shipped_manifest_matches_documented_helper_tools(self):
        value = await self.manifest()
        series, patch = __version__.rsplit(".", 1)
        for number in (int(patch) - 1, int(patch) + 1):
            with self.subTest(patch=number), self.assertRaises(AssertionError):
                self.check_manifest(dict(value, version=f"{series}.{number}"))

    async def test_image_selftest_needs_no_instance_state_or_credentials(self):
        from unittest.mock import patch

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
