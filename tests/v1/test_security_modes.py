"""Security modes: operator CLI `netops mode`, the security_modes field of every MCP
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

from netops import __version__, bootstrap, certificates, cli, gateway, init, modes as mode_cli, operator
from state_key_support import gateway_token
from netops.files import UIDS, write_private
from netops.ipc import RoleUnavailable
from netops_core import security_modes
from netops_auditor.disclosure import NO_DEVICE_TEXT_TOOLS, STRICT_TOOLS as AUDITOR_STRICT_TOOLS
from netops_helper.strict_tools import NO_DEVICE_TEXT, TOOLS as HELPER_STRICT_TOOLS
import state_key_support

setUpModule, tearDownModule = state_key_support.module_fixture()

ROLE_MODULES = {"helper": "netops_helper.server", "auditor": "netops_auditor.mcp_server",
                "admin": "netops_admin.mcp_server"}
DEFAULT = {"admin_gate": "enforce", "admin_gate_source": "default"}
DISCLOSURE_DEFAULT = {"disclosure": "strict", "disclosure_source": "default"}
MCP_DEFAULT = {**DEFAULT, **DISCLOSURE_DEFAULT}
NO_PROJECTION = {"strict_layer": None, "strict_coverage": "none", "disclosure_summary": None}
PROJECTED = {"strict_layer": "strict-allowlist-1:123456789abc", "strict_coverage": "facts",
             "disclosure_summary": {"withheld": 0}}
TOKEN = "synthetic-security-modes-gateway-token-0123456789"


def private(path, document):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_private(path, (json.dumps(document) + "\n").encode(), os.geteuid(), replace=path.exists())


def audit_records(directory):
    path = directory / security_modes.AUDIT_NAME
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


class GatewayDisclosureFallback(unittest.TestCase):
    def test_registered_tools_require_projection_without_resolved_modes(self):
        for role, name in (("helper", "ssh_read"), ("auditor", "list_findings")):
            with self.subTest(role=role):
                self.assertTrue(gateway.requires_projection(role, name, {}, None, None))
                self.assertFalse(gateway.requires_projection(role, "unregistered", {}, None, None))

    def test_non_object_error_data_keeps_its_jsonrpc_shape_in_both_modes(self):
        for modes in (MCP_DEFAULT, {**MCP_DEFAULT, "disclosure": "standard"}):
            for data in ("diagnostic", [1, 2], 7, False):
                with self.subTest(disclosure=modes["disclosure"], data=data):
                    error = {"error": {"code": -32603, "message": "diagnostic", "data": data}}
                    self.assertFalse(gateway.with_security_modes(error, modes))
                    self.assertIs(error["error"]["data"], data)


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
        default_disclosure = {"disclosure": "strict", "disclosure_source": "default"}
        self.assertEqual(gate.modes("core-sw-1", gate.parse(empty)), DEFAULT | default_disclosure)
        private(self.gateway / security_modes.CONFIG_NAME, {
            "schema": security_modes.SCHEMA, "admin_gate": "warn",
            "devices": {"core-sw-1": {"admin_gate": "enforce", "reason": "production"}},
            security_modes.ACCEPT_KEY: [{"platform": "eos", "firmware": "4.36.2F", "all_devices": True,
                                         "reason": "CAB-2", "accepted": "2026-12-09"}]})
        with patch.dict(os.environ, {gate.ENVIRONMENT: operator.admin_security_modes()}):
            value = gate.environment_input()
        self.assertEqual(gate.modes("lab-fw-1", value),
                         {"admin_gate": "warn", "admin_gate_source": "config"} | default_disclosure)
        self.assertEqual(gate.modes("core-sw-1", value),
                         {"admin_gate": "enforce", "admin_gate_source": "device"} | default_disclosure)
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

    def test_show_preserves_config_error_for_unusable_file(self):
        path = self.gateway / security_modes.CONFIG_NAME
        write_private(path, b"{", os.geteuid())
        report = self.show()
        self.assertEqual(report["config_error"], "security-modes.json: the file is not valid JSON")
        self.assertEqual((report["admin_gate"], report["admin_gate_source"]), ("enforce", "default"))
        self.assertIn(report["config_error"], report["warnings"][0])

    def test_show_set_clear_with_file_rights_and_audit(self):
        report = self.show()
        self.assertEqual((report["admin_gate"], report["admin_gate_source"]), ("enforce", "default"))
        self.assertEqual((report["config_present"], report["config_sha256"], report["warnings"]), (False, None, []))
        self.assertNotIn("config_error", report)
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
                                (("set", "--reason", "x"), "one of the arguments --admin-gate"),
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

    def test_disclosure_standard_requires_a_reason(self):
        for scope in ((), ("--device", "core-sw-1")):
            for reason in ((), ("--reason", " ")):
                with self.subTest(scope=scope, reason=reason):
                    code, _, err = self.run_cli("set", "--disclosure", "standard", *scope, *reason)
                    self.assertEqual(code, 2)
                    self.assertIn("reason", err)
        code, _, err = self.run_cli("set", "--disclosure", "standard", "--clear-axis", "disclosure")
        self.assertEqual(code, 2)
        self.assertIn("not allowed with argument", err)
        self.assertFalse((self.gateway / security_modes.CONFIG_NAME).exists())
        self.assertEqual(audit_records(self.gateway), [])

    def test_disclosure_set_and_clear_keep_admin_gate_and_audit(self):
        report = self.show()
        self.assertEqual((report["disclosure"], report["disclosure_source"]), ("strict", "default"))
        for flags in (("--admin-gate", "warn"),
                      ("--device", "core-sw-1", "--admin-gate", "enforce"),
                      ("--disclosure", "standard"),
                      ("--device", "core-sw-1", "--disclosure", "strict"),
                      ("--device", "lab-fw-1", "--disclosure", "standard")):
            code, _, err = self.run_cli("set", *flags, "--reason", "operating policy")
            self.assertEqual(code, 0, err)
        report = self.show()
        self.assertEqual((report["admin_gate"], report["admin_gate_source"]), ("warn", "config"))
        self.assertEqual((report["disclosure"], report["disclosure_source"], report["source"]),
                         ("standard", "config", "cli"))
        self.assertEqual(report["devices"]["core-sw-1"],
                         {"admin_gate": "enforce", "disclosure": "strict", "reason": "operating policy"})
        self.assertIn("cannot load this file", report["warnings"][0])
        self.assertIn("config_error", report["warnings"][0])
        self.assertIn('netops mode set --clear-axis disclosure --reason "Make the modes file readable by 1.0.19"',
                      report["warnings"][0])

        code, _, err = self.run_cli("set", "--clear-axis", "disclosure", "--reason", "prepare downgrade")
        self.assertEqual(code, 0, err)
        report = self.show()
        self.assertEqual((report["disclosure"], report["disclosure_source"]), ("strict", "default"))
        self.assertIn("NetOps 1.0.19", report["warnings"][0])
        for name in ("core-sw-1", "lab-fw-1"):
            code, _, err = self.run_cli("set", "--clear-axis", "disclosure", "--device", name,
                                       "--reason", "remove device disclosure")
            self.assertEqual(code, 0, err)
        report = self.show()
        self.assertEqual(report["warnings"], [])
        self.assertEqual(json.loads((self.gateway / security_modes.CONFIG_NAME).read_text()), {
            "schema": security_modes.SCHEMA, "admin_gate": "warn",
            "devices": {"core-sw-1": {"admin_gate": "enforce", "reason": "operating policy"}},
        })
        records = audit_records(self.gateway)
        self.assertEqual(len(records), 8)
        self.assertEqual([record["source"] for record in records], ["cli"] * 8)
        self.assertEqual(records[2]["reason"], "operating policy")
        self.assertEqual(records[2]["changes"],
                         [{"scope": "global", "axis": "disclosure", "from": None, "to": "standard"}])
        self.assertEqual(records[5]["command"], "set --clear-axis disclosure")
        self.assertEqual(records[5]["reason"], "prepare downgrade")
        self.assertEqual(records[5]["changes"],
                         [{"scope": "global", "axis": "disclosure", "from": "standard", "to": None}])
        self.assertEqual(records[6]["reason"], "remove device disclosure")
        self.assertEqual(records[6]["changes"],
                         [{"scope": "device:core-sw-1", "axis": "disclosure", "from": "strict", "to": None}])
        for before, after in zip(records, records[1:]):
            self.assertEqual(after["config_sha256_before"], before["config_sha256_after"])

    def test_clear_disclosure_requires_a_reason_in_each_scope(self):
        for value, scope in (("standard", ()), ("strict", ("--device", "core-sw-1"))):
            code, _, err = self.run_cli("set", "--disclosure", value, *scope, "--reason", "operating policy")
            self.assertEqual(code, 0, err)

        path = self.gateway / security_modes.CONFIG_NAME
        before = path.read_bytes()
        records = audit_records(self.gateway)
        for scope in ((), ("--device", "core-sw-1")):
            for reason, message in (((), "mode set requires --reason"),
                                    (("--reason", " "), "reason must be non-empty")):
                with self.subTest(scope=scope, reason=reason):
                    code, _, err = self.run_cli("set", "--clear-axis", "disclosure", *scope, *reason)
                    self.assertEqual(code, 2)
                    self.assertIn(message, err)
                    self.assertEqual(path.read_bytes(), before)
                    self.assertEqual(audit_records(self.gateway), records)

    def test_show_audits_manual_disclosure_edits(self):
        path = self.gateway / security_modes.CONFIG_NAME
        code, _, err = self.run_cli("set", "--disclosure", "strict", "--reason", "operating policy")
        self.assertEqual(code, 0, err)
        private(path, {"schema": security_modes.SCHEMA, "disclosure": "standard"})
        report = self.show()
        self.assertEqual((report["disclosure"], report["disclosure_source"], report["source"]),
                         ("standard", "config", "file"))
        self.assertEqual(self.show(), report)
        before, after = audit_records(self.gateway)
        self.assertEqual((before["source"], after["source"]), ("cli", "file"))
        self.assertEqual(after["config_sha256_before"], before["config_sha256_after"])
        self.assertEqual(after["config_sha256_after"], report["config_sha256"])
        self.assertEqual(after["changes"],
                         [{"scope": "global", "axis": "disclosure", "from": "strict", "to": "standard"}])

    def test_show_reports_inventory_disclosure_and_strict_coverage(self):
        private(self.root / "helper" / "inventory.json", {"version": 2, "devices": [
            {"name": "ap", "platform": "ruckus_zoneflex"},
            {"name": "host", "platform": "linux"},
            {"name": "fabric", "platform": "fabric_engine"},
            {"name": "fw", "platform": "fortinet"},
            {"name": "fw-unknown", "platform": "fortios"},
        ]})
        private(self.root / "auditor" / "inventory.json", {"version": 2, "devices": [
            {"name": "audit-sw", "platform": "exos"},
            {"name": "adc-unknown", "platform": "fortiadc"},
        ]})
        private(self.root / "admin" / "config.json", {"devices": {
            "adc": {"platform": "fortiadc", "firmware": "7.6.8 build0700"},
            "admin-sw": {"platform": "iosxe"},
            "fw": {"platform": "fortios", "firmware": "7.6.8 build3744"},
            "fw-fallback": {"platform": "fortios", "firmware": "7.6.8 build3745"},
            "fw-invalid": {"platform": "fortios", "firmware": "7.6 build3744"},
        }})
        report = self.show()
        inventory = report["inventory"]
        self.assertEqual(set(inventory), {
            "ap", "host", "fabric", "audit-sw", "admin-sw", "fw", "fw-unknown", "fw-fallback", "fw-invalid",
            "adc", "adc-unknown",
        })
        self.assertEqual(report["warnings"], [])
        for name in ("ap", "host", "fw-invalid"):
            item = inventory[name]
            self.assertEqual((item["disclosure"], item["disclosure_source"], item["strict_coverage"]),
                             ("strict", "default", "none"))
            self.assertEqual(item["strict_coverage_remediation"],
                             f'netops mode set --device {name} --disclosure standard --reason "No strict allowlist for this device"')
        self.assertIn("cannot verify this firmware identity", inventory["fw-invalid"]["strict_coverage_detail"])
        for name in ("fw-unknown", "adc-unknown"):
            item = inventory[name]
            self.assertEqual((item["disclosure"], item["disclosure_source"], item["strict_coverage"]),
                             ("strict", "default", "unknown"))
            self.assertIn("firmware identity on read", item["strict_coverage_detail"])
            self.assertNotIn("strict_coverage_remediation", item)
        for name in ("fabric", "audit-sw", "admin-sw", "fw", "fw-fallback", "adc"):
            self.assertEqual(inventory[name]["strict_coverage"], "allowlist")
            self.assertNotIn("strict_coverage_remediation", inventory[name])
        self.assertEqual(inventory["fabric"]["strict_coverage_by_read"], {
            "config_read": "none",
            "ssh_read snapshot": "allowlist",
            "ssh_read snapshot_vlan": "allowlist",
        })

        for name in ("ap", "host", "typo"):
            code, out, err = self.run_cli("set", "--device", name, "--disclosure", "standard",
                                          "--reason", "keep configuration visible")
            self.assertEqual((code, err), (0, ""), out)
        report = self.show()
        for name in ("ap", "host"):
            self.assertEqual(report["inventory"][name], {
                "disclosure": "standard", "disclosure_source": "device", "strict_coverage": "none",
            })
        self.assertNotIn("typo", report["inventory"])
        self.assertEqual(len(report["warnings"]), 2)
        self.assertEqual(sum("1.0.19 cannot load this file" in warning for warning in report["warnings"]), 1)
        self.assertTrue(any("typo is in no Helper, Auditor or Admin inventory" in warning
                            for warning in report["warnings"]))

    def test_accept_firmware_refuses_an_unknown_platform_and_lists_the_valid_ones(self):
        before = sorted(item.name for item in self.gateway.iterdir())
        for platform in ("ruckus_unleashed", "ruckus-unleashed", "FortiOS"):
            with self.subTest(platform=platform):
                code, out, err = self.run_cli("accept-firmware", "--platform", platform, "--firmware",
                                              "200.15.6.212 build 27", "--device", "ap", "--reason", "lab")
                self.assertEqual((code, out), (2, ""), err)
                self.assertIn("--platform must be one of ", err)
                self.assertIn("ruckus, ruckus_zoneflex", err)
                self.assertEqual(sorted(item.name for item in self.gateway.iterdir()), before)
        code, _, err = self.run_cli("accept-firmware", "--platform", "ruckus", "--firmware",
                                    "200.15.6.212 build 27", "--device", "ap", "--reason", "lab")
        self.assertEqual(code, 0, err)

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
        for version in ("1.0.21", "1.0.22"):
            with self.subTest(version=version):
                private(self.gateway / "config.json", dict(self.settings, product_version=version))
                code, _, err = self.run_cli("set", "--admin-gate", "warn", "--reason", "x")
                self.assertEqual(code, 2)
                self.assertIn("docs/transfer.md", err)
                self.assertFalse((self.gateway / security_modes.CONFIG_NAME).exists())

    def test_old_state_show_refuses_before_recording_manual_changes(self):
        private(self.gateway / security_modes.CONFIG_NAME, {"version": 1, "admin_gate": "warn"})
        for version in ("1.0.21", "1.0.22"):
            with self.subTest(version=version):
                private(self.gateway / "config.json", dict(self.settings, product_version=version))
                code, output, err = self.run_cli("show")
                self.assertEqual(code, 2)
                self.assertFalse(output)
                self.assertIn("docs/transfer.md", err)
                self.assertFalse((self.gateway / security_modes.AUDIT_NAME).exists())

    def test_help_names_the_operator_command(self):
        code, out, _ = self.run_cli("--help")
        self.assertEqual(code, 0)
        self.assertIn("docker compose exec netops netops mode", " ".join(out.split()))
        self.assertIn("enforce", out)
        code, out, _ = self.run_cli("set", "--help")
        self.assertEqual(code, 0)
        for option in ("--disclosure {strict,standard}", "--clear-axis {disclosure}", "--reason"):
            self.assertIn(option, out)
        self.assertIn("why the mode changes (required, recorded in the audit)", " ".join(out.split()))
        self.assertIn("remove the disclosure setting at the selected scope; NetOps 1.0.19 can read the modes file "
                      "only after all disclosure settings are removed", " ".join(out.split()))


class ModesOverMcp(StateCase, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.stack.enter_context(patch.object(gateway, "STATE", self.root))
        write_private(self.gateway / "token", gateway_token(TOKEN))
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
        self.unprojected = set()
        self.worker_errors = set()

        async def transport(role, message, on_progress=None):
            # Fake worker transport: the gateway, FastMCP and the audit boundary are the real product path.
            if message["action"] == "list":
                return {"tools": self.descriptors[role]}
            self.calls.append((role, message["name"], message["arguments"]))
            self.messages.append(message)
            if message["name"] in self.unavailable:
                raise RoleUnavailable("Role is unavailable")
            name = message["name"]
            payload = {"ok": name not in self.worker_errors, "tool": name,
                       "untrusted_device_output": "{\"a\": 1}"}
            if name not in self.unprojected and name not in self.worker_errors:
                handling = HELPER_STRICT_TOOLS.get(name) if role == "helper" else None
                if (handling is not None and handling.projection == NO_DEVICE_TEXT
                        or role == "auditor" and name in NO_DEVICE_TEXT_TOOLS):
                    payload["strict_layer"] = NO_DEVICE_TEXT
                elif handling is not None or role == "auditor" and name in AUDITOR_STRICT_TOOLS:
                    payload.update(PROJECTED)
            return {"result": {"content": [{"type": "text", "text": json.dumps(payload)},
                                           {"type": "text", "text": "{\"device\": \"raw\"}"}],
                               "structuredContent": payload, "isError": name in self.worker_errors,
                               "_meta": {"test": "worker metadata"}}}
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

    def field(self, message, projection=None):
        if "error" in message:
            data = message["error"]["data"]
            self.assertEqual({key: data[key] for key in NO_PROJECTION}, NO_PROJECTION)
            return data["security_modes"]
        result = message["result"]
        texts = [json.loads(block["text"]) for block in result["content"] if block["type"] == "text"
                 and block["text"].startswith("{") and "security_modes" in json.loads(block["text"])]
        self.assertEqual(len(texts), 1, result)
        fields = (*NO_PROJECTION, "security_modes")
        for field in fields:
            self.assertIn(field, texts[0])
        if isinstance(structured := result.get("structuredContent"), dict):
            self.assertEqual({key: structured[key] for key in fields}, {key: texts[0][key] for key in fields})
        if projection is not None:
            self.assertEqual({key: texts[0][key] for key in NO_PROJECTION}, projection)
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
                    self.assertEqual(self.field(message), MCP_DEFAULT)
                    result = message.get("result") or {}
                    paths.add("error" if "error" in message else "error-result" if result.get("isError")
                              else "result")
            unknown = await self.call(client, "no_such_tool", {}, 999)
            self.assertEqual(self.field(unknown), MCP_DEFAULT)
        self.assertEqual(paths, {"error-result", "result"})
        self.assertTrue({"audit_status", "admin_status"} <= {name for _, name, _ in self.calls})
        rows = [json.loads(line) for path in (self.gateway / "audit").glob("*.jsonl")
                for line in path.read_text().splitlines()]
        responses = [row for row in rows if row["direction"] == "response"]
        self.assertGreaterEqual(len(responses), len(published) + 1)
        for row in responses:
            # A catalog answer (tools/list) is audited as its digest and length only, never as its body.
            if row["redaction"]["representation"] == "sha256":
                self.assertEqual(set(row["payload"]), {"sha256", "bytes"})
                continue
            if isinstance(row["payload"], dict) and row["payload"].get("id") not in (0, 1):
                self.assertIn("security_modes", json.dumps(row["payload"]))

    async def test_success_keeps_device_text_and_adds_the_field_to_the_structured_form(self):
        async with self.connected() as client:
            message = await self.call(client, "helper_status", {})
        result = message["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"], {"ok": True, "tool": "helper_status",
                                                       "untrusted_device_output": "{\"a\": 1}",
                                                       **NO_PROJECTION, "strict_layer": NO_DEVICE_TEXT,
                                                       "security_modes": MCP_DEFAULT})
        self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
        self.assertEqual(result["content"][1], {"type": "text", "text": "{\"device\": \"raw\"}"})

    async def test_unprojected_read_is_withheld_only_in_strict(self):
        private(self.gateway / security_modes.CONFIG_NAME, {
            "schema": security_modes.SCHEMA, "devices": {
                "lab-fw-1": {"disclosure": "standard", "reason": "lab fixture"}}})
        async with self.connected() as client:
            for name, argument in (("dns_probe", "target"), ("list_findings", "device")):
                with self.subTest(tool=name):
                    self.unprojected.add(name)
                    blocked = await self.call(client, name, {argument: "core-sw-1"})
                    self.assertTrue(blocked["result"]["isError"])
                    self.assertEqual(json.loads(blocked["result"]["content"][0]["text"])["data"]["category"],
                                     "disclosure_not_applied")
                    self.assertNotIn("worker metadata", json.dumps(blocked))
                    self.assertNotIn("untrusted_device_output", json.dumps(blocked))
                    self.assertNotIn("raw", json.dumps(blocked))
                    self.assertEqual(self.field(blocked, NO_PROJECTION), MCP_DEFAULT)

                    standard = await self.call(client, name, {argument: "lab-fw-1"})
                    self.assertFalse(standard["result"]["isError"])
                    self.assertIn("untrusted_device_output", standard["result"]["structuredContent"])
                    self.assertEqual(self.field(standard, NO_PROJECTION),
                                     {**MCP_DEFAULT, "disclosure": "standard", "disclosure_source": "device"})
                    self.unprojected.remove(name)
                    strict = await self.call(client, name, {argument: "core-sw-1"})
                    self.assertFalse(strict["result"]["isError"])
                    self.assertEqual(self.field(strict, PROJECTED), MCP_DEFAULT)

    async def test_strict_worker_error_carries_metadata_and_jsonrpc_data_keeps_its_shape(self):
        self.worker_errors.add("dns_probe")
        async with self.connected() as client:
            problem = await self.call(client, "dns_probe", {"target": "lab-fw-1"})
            self.assertTrue(problem["result"]["isError"])
            self.assertEqual(problem["result"]["structuredContent"]["tool"], "dns_probe")
            self.assertEqual(self.field(problem, NO_PROJECTION), MCP_DEFAULT)
            response = await client.post("/mcp", json={
                "jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": []}})
        problem = response.json()
        self.assertEqual(problem["error"]["code"], -32602)
        self.assertIsInstance(problem["error"]["data"], str)

    async def test_target_device_value_header_and_manual_edit(self):
        private(self.gateway / security_modes.CONFIG_NAME, {
            "schema": security_modes.SCHEMA, "admin_gate": "warn",
            "devices": {"core-sw-1": {"admin_gate": "enforce", "reason": "production"}}})
        async with self.connected() as client:
            self.assertEqual(self.field(await self.call(client, "helper_status", {})),
                             {"admin_gate": "warn", "admin_gate_source": "config", **DISCLOSURE_DEFAULT})
            for name, arguments in (("target_scope", {"target": "core-sw-1"}),
                                    ("ssh_read", {"target": "core-sw-1", "platform": "linux", "query": "kernel"}),
                                    ("admin_doctor", {"device": "core-sw-1"}),
                                    ("admin_submit", {"tool": "admin_preview", "arguments": {"device": "core-sw-1"}})):
                with self.subTest(tool=name):
                    self.assertEqual(self.field(await self.call(client, name, arguments)),
                                     {"admin_gate": "enforce", "admin_gate_source": "device", **DISCLOSURE_DEFAULT})
            self.assertEqual(self.field(await self.call(client, "target_scope", {"target": "lab-fw-1"})),
                             {"admin_gate": "warn", "admin_gate_source": "config", **DISCLOSURE_DEFAULT})
            strict = {"X-NetOps-Admin-Gate": "enforce"}
            self.assertEqual(self.field(await self.call(client, "target_scope", {"target": "lab-fw-1"}, headers=strict)),
                             {"admin_gate": "enforce", "admin_gate_source": "header", **DISCLOSURE_DEFAULT})
            # a manual edit applies to the next request without a restart and is recorded as source file
            private(self.gateway / security_modes.CONFIG_NAME, {"schema": security_modes.SCHEMA, "admin_gate": "enforce"})
            self.assertEqual(self.field(await self.call(client, "target_scope", {"target": "lab-fw-1"})),
                             {"admin_gate": "enforce", "admin_gate_source": "config", **DISCLOSURE_DEFAULT})
            (self.gateway / security_modes.CONFIG_NAME).write_text("{")
            broken = self.field(await self.call(client, "helper_status", {}))
            self.assertEqual((broken["admin_gate"], broken["admin_gate_source"]), ("enforce", "default"))
            self.assertEqual(broken["disclosure"], "strict")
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
                             {"admin_gate": "warn", "admin_gate_source": "config", **DISCLOSURE_DEFAULT})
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
                             {"admin_gate": "warn", "admin_gate_source": "config", **DISCLOSURE_DEFAULT})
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
        # the Helper resolves the disclosure mode of its target from the same input
        self.assertEqual(helper[0]["security_modes"], {"document": document, "error": None, "header": {}})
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
                    self.assertEqual(message["error"]["data"]["security_modes"], MCP_DEFAULT)
            listed = await client.post("/mcp", headers={"X-NetOps-Admin-Gate": "warn"},
                                       json={"jsonrpc": "2.0", "id": 8, "method": "tools/list"})
            self.assertEqual(listed.json()["error"]["code"], -32602)
        self.assertEqual([name for _, name, _ in self.calls], [])

    async def test_disclosure_overrides_can_only_tighten_the_target_mode(self):
        private(self.gateway / security_modes.CONFIG_NAME, {
            "schema": security_modes.SCHEMA, "disclosure": "standard",
            "devices": {"core-sw-1": {"disclosure": "strict", "reason": "production"}}})
        target = {"target": "lab-fw-1"}
        async with self.connected() as client:
            for arguments, headers, expected, source in (
                    ({"target": "core-sw-1"}, None, "strict", "device"),
                    (target, None, "standard", "config"),
                    (target, {"X-NetOps-Disclosure": "strict"}, "strict", "header"),
                    ({**target, "disclosure": "strict"}, None, "strict", "request"),
                    (target, None, "standard", "config")):
                with self.subTest(arguments=arguments, headers=headers):
                    result = await self.call(client, "target_scope", arguments, headers=headers)
                    self.assertFalse(result["result"]["isError"])
                    self.assertEqual(self.field(result), {**MCP_DEFAULT, "disclosure": expected, "disclosure_source": source})
            for arguments, headers, field in (
                    (target, {"X-NetOps-Disclosure": "standard"}, "X-NetOps-Disclosure"),
                    ({**target, "disclosure": "standard"}, None, "disclosure"),
                    ({**target, "disclosure": None}, None, "disclosure")):
                with self.subTest(arguments=arguments, headers=headers):
                    result = await self.call(client, "target_scope", arguments, 7, headers=headers)
                    self.assertEqual(result["id"], 7)
                    self.assertEqual(result["error"]["code"], -32602)
                    self.assertEqual(result["error"]["data"]["field"], field)
                    self.assertIn("netops mode set", result["error"]["message"])
                    self.assertEqual(self.field(result), {**MCP_DEFAULT, "disclosure": "standard", "disclosure_source": "config"})
        self.assertEqual([arguments for _, _, arguments in self.calls], [{"target": "core-sw-1"}] + [target] * 4)
        # the Helper gets the input with the stricter header and the validated parameter as its header value
        self.assertEqual([message["security_modes"]["header"] for message in self.messages],
                         [{}, {}, {"disclosure": "strict"}, {"disclosure": "strict"}, {}])
        self.assertTrue(all(message["security_modes"]["document"]["disclosure"] == "standard"
                            for message in self.messages))
        record, = audit_records(self.gateway)
        self.assertEqual(record["source"], "file")
        self.assertIn({"scope": "global", "axis": "disclosure", "from": None, "to": "standard"}, record["changes"])
        self.assertIn({"scope": "device:core-sw-1", "axis": "disclosure", "from": None, "to": "strict"},
                      record["changes"])

    async def test_disclosure_argument_is_forwarded_to_admin_as_a_mode_override(self):
        document = {"schema": security_modes.SCHEMA, "disclosure": "standard"}
        private(self.gateway / security_modes.CONFIG_NAME, document)
        arguments = {"device": "lab-fw-1", "table": "firewall address", "op": "create", "key": "gate-host",
                     "changes": {}, "reason": "r", "user_request": "u", "request_id": "gate-v1-0001"}
        async with self.connected() as client:
            answer = await self.call(client, "admin_preview", {**arguments, "disclosure": "strict"})
            self.assertEqual(self.field(answer)["disclosure"], "strict")
        message, = self.messages
        self.assertEqual(message["arguments"], arguments)
        self.assertEqual(message["security_modes"], {"document": document, "error": None,
                                                     "header": {"disclosure": "strict"}})

    async def test_read_tools_publish_a_strict_only_disclosure_parameter(self):
        for role, name in (("helper", "dns_probe"), ("helper", "helper_status"), ("auditor", "audit_status")):
            tool = next(item for item in self.descriptors[role] if item["name"] == name)
            property = tool["inputSchema"]["properties"]["disclosure"]
            self.assertEqual(property["enum"], ["strict"], name)
            self.assertNotIn("disclosure", tool["inputSchema"].get("required", []), name)
        for role in ("helper", "auditor"):
            # target_scope is built by the proxy and audit_collect belongs to the delegated profile
            missing = [item["name"] for item in self.descriptors[role] if item["name"] not in ("target_scope", "audit_collect")
                       and item["inputSchema"]["properties"].get("disclosure", {}).get("enum") != ["strict"]]
            self.assertEqual(missing, [], role)
        arguments = {"target": "lab-fw-1", "disclosure": "strict"}
        async with self.connected() as client:
            result = await self.call(client, "dns_probe", arguments)
            self.assertFalse(result["result"]["isError"])
            self.assertEqual(self.field(result)["disclosure"], "strict")
            for value in ("standard", None):
                rejected = await self.call(client, "dns_probe", {"target": "lab-fw-1", "disclosure": value}, 7)
                self.assertEqual(rejected["error"]["code"], -32602)
                self.assertEqual(rejected["error"]["data"]["field"], "disclosure")
            status = await self.call(client, "audit_status", {"disclosure": "strict"})
            self.assertFalse(status["result"]["isError"])
        self.assertEqual([(role, name, arguments) for role, name, arguments in self.calls],
                         [("helper", "dns_probe", {"target": "lab-fw-1"}), ("auditor", "audit_status", {})])

    async def test_refused_header_reports_the_mode_of_the_request_target(self):
        private(self.gateway / security_modes.CONFIG_NAME, {
            "schema": security_modes.SCHEMA, "admin_gate": "warn",
            "devices": {"core-sw-1": {"admin_gate": "enforce", "reason": "production"}}})
        relaxing = {"X-NetOps-Admin-Gate": "warn"}
        async with self.connected() as client:
            for number, (name, arguments, expected) in enumerate((
                    ("target_scope", {"target": "core-sw-1"}, {"admin_gate": "enforce", "admin_gate_source": "device", **DISCLOSURE_DEFAULT}),
                    ("admin_submit", {"tool": "admin_preview", "arguments": {"device": "core-sw-1"}},
                     {"admin_gate": "enforce", "admin_gate_source": "device", **DISCLOSURE_DEFAULT}),
                    ("target_scope", {"target": "lab-fw-1"}, {"admin_gate": "warn", "admin_gate_source": "config", **DISCLOSURE_DEFAULT}),
                    ("helper_status", {}, {"admin_gate": "warn", "admin_gate_source": "config", **DISCLOSURE_DEFAULT})), 20):
                with self.subTest(tool=name, arguments=arguments):
                    message = await self.call(client, name, arguments, number, headers=relaxing)
                    self.assertEqual(message["error"]["code"], -32602)
                    self.assertEqual(message["error"]["data"]["security_modes"], expected)
            listed = await client.post("/mcp", headers=relaxing,
                                       json={"jsonrpc": "2.0", "id": 30, "method": "tools/list"})
            self.assertEqual(listed.json()["error"]["data"]["security_modes"],
                             {"admin_gate": "warn", "admin_gate_source": "config", **DISCLOSURE_DEFAULT})
        self.assertEqual([name for _, name, _ in self.calls], [])


class BackupRestore(StateCase):
    """Quickstart backup (tar of the state volume with owners and modes) and restore into a clean instance
    of the same release: the modes and their audit survive unchanged."""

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
        # first start of this release on the restored state, with no child processes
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
        self.assertEqual(started.call_args.kwargs, {})
        after = self.manifest(restored)
        for name in (security_modes.CONFIG_NAME, security_modes.AUDIT_NAME):
            self.assertEqual(after["gateway/" + name], source["gateway/" + name], name)
        config = security_modes.load(restored / "gateway", os.geteuid())
        self.assertEqual((config.document, config.sha256, config.error), (expected.document, expected.sha256, None))
        self.assertEqual(audit_records(restored / "gateway"), records)
        self.assertEqual(security_modes.Store(restored / "gateway", os.geteuid()).resolve("lab-fw-1"),
                         {"admin_gate": "warn", "admin_gate_source": "config",
                          "disclosure": "strict", "disclosure_source": "default"})
        self.assertIsNotNone(security_modes.accepted(config, "fortios", "7.6.9 build3800", "lab-fw-1"))
        self.assertEqual(audit_records(restored / "gateway"), records)
        report = json.loads(ModeCommand.run_cli(self, "show")[1])
        self.assertEqual((report["admin_gate"], report["config_sha256"]), ("warn", expected.sha256))


if __name__ == "__main__":
    unittest.main()
