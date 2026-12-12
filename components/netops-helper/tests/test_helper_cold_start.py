"""Check the first public Helper call and standalone imports without a warm module cache."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from support import child_bytecode


LINUX = {"target": "linux"}
SWITCH = {"target": "switch", "platform": "extreme_exos"}
ADDRESS = "192.0.2.10"
PATH = "/fixture"
CALLS = {
    "helper_status": {},
    "read_query_catalog": {},
    "target_scope": LINUX,
    "network_overview": {"targets": ["linux"]},
    "history_capture": {"targets": ["switch"], "kinds": ["interface"]},
    "history_changes": {"since": "1h", "targets": ["switch"]},
    "topology": {"targets": ["switch"]},
    "client_inventory": {"targets": ["switch"]},
    "config_backup": SWITCH,
    "config_drift": SWITCH,
    "config_read": {**SWITCH, "section": "all", "include_all": True, "redaction": "full"},
    "config_diff": {**SWITCH, "base_snapshot": "saved", "other_snapshot": "running"},
    "dns_probe": LINUX,
    "tcp_probe": {**LINUX, "port": 22},
    "icmp_probe": LINUX,
    "tls_probe": {**LINUX, "port": 443},
    "ssh_read": {**LINUX, "platform": "linux", "query": "hostname"},
    "switch_read": {"target": "switch", "table": "interface"},
    "locate_endpoint": {"targets": ["linux"], "endpoint": ADDRESS},
    "vpc_compare": {"targets": ["linux", "switch"], "vpc_id": "1"},
    "fortios_diagnostics": {**LINUX, "recipe": "ping", "address": ADDRESS, "interface": "port1"},
    "triage_health": {"target": "switch"},
    "triage_port": {"target": "switch", "interface": "1"},
    "triage_nxos_path": {**LINUX, "interface": "Ethernet1/1", "address": ADDRESS},
    "triage_flow": {**LINUX, "src": ADDRESS, "dst": "192.0.2.12", "port": 443, "proto": "tcp"},
    "triage_routing": {**LINUX, "address": ADDRESS},
    "triage_vpn": {**LINUX, "tunnel": "fixture"},
    "wifi_triage": {**LINUX, "ip": ADDRESS},
    "wifi_clients": LINUX,
    "wifi_aps_live": LINUX,
    "fortiswitch_overview": LINUX,
    "firewall_policy_hits": LINUX,
    "wifi_rogue": LINUX,
    "schema_read": {**LINUX, "path": "system interface"},
    "snmp_get": {**LINUX, "oids": ["1.3.6.1.2.1.1.1.0"]},
    "snmp_walk": {**LINUX, "subtree": "1.3.6.1.2.1.2.2"},
    "sftp_stat": {**LINUX, "remote_path": PATH},
    "ftp_list": {**LINUX, "remote_path": PATH},
    "triage_slb": {**LINUX, "virtual_server": "fixture"},
}
POLICY_REFUSALS = {
    "dns_probe", "icmp_probe", "tls_probe", "locate_endpoint", "vpc_compare", "fortios_diagnostics",
    "triage_nxos_path", "triage_flow", "triage_routing", "triage_vpn", "wifi_triage",
    "wifi_clients", "wifi_aps_live", "fortiswitch_overview", "firewall_policy_hits",
    "wifi_rogue", "schema_read", "snmp_get", "snmp_walk", "sftp_stat", "triage_slb", "triage_port",
}
IMPORTS = (
    "netops_helper.inventory", "netops_helper.backup.backup", "netops_helper.backup.drift",
    "netops_helper.topology", "netops_helper.server",
)


def enrollment(name, platform, address, queries, **options):
    return {
        "name": name, "platform": platform, "role": "internal", "address": address,
        "port": 22, "credential": "reader", "auditor": None, "legacy_ssh": None,
        "host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "helper": {
            "account_role": "read-only", "ssh_platform": platform, "device_types": ["switch"],
            "enabled_queries": queries, **options,
            "egress": {"addresses": [address], "tcp_ports": [22], "tcp_port_ranges": [], "udp_ports": [],
                       "udp_port_ranges": [], "allow_icmp": False, "allow_dns": False, "tls_server_names": []},
        },
    }


async def first_call(name):
    from netops import worker
    from netops_core.audit import Recorder
    from netops_core.ssh import Result
    from netops_helper import audit, disclosure, engine, proxy, server
    from netops_helper.history import store

    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        directory = Path(directory)
        state = directory / "helper"
        state.mkdir()
        docs = Path(__file__).parent / "fixtures/real/exos/exosvm_33.6.1.14"
        devices = [
            enrollment("linux", "linux", ADDRESS, ["kernel", "hostname"]),
            enrollment("switch", "exos", "192.0.2.11", ["version", "switch", "ports", "mac_table", "arp_table"],
                       read_inventory={"config_access": ["read", "compare"]}),
        ]
        (state / "inventory.json").write_text(json.dumps({"version": 2, "devices": devices}))
        vault = state / "vault.json"
        vault.write_text(json.dumps({"version": 2, "credentials": {
            "reader": {"kind": "password", "login": "reader", "value": "fixture-read-credential"},
        }}))
        vault.chmod(0o600)
        stack.enter_context(patch.dict(os.environ, {
            "NETOPS_HISTORY_DIR": str(directory / "history"),
            "NETOPS_CONFIG_HISTORY_DIR": str(directory / "config"),
        }))
        # Exercise successful backup independently of the size of the test container's tmpfs.
        stack.enter_context(patch.object(store, "_filesystem", return_value=(2**32, 2**31)))
        stack.enter_context(patch.object(worker, "STATE", directory))
        # The child has no gateway input: the first call is checked in the standard view.
        stack.enter_context(patch.object(disclosure, "DEFAULT", disclosure.Input(
            {"schema": "netops-security-modes-1", "disclosure": disclosure.STANDARD})))
        stack.enter_context(patch.object(proxy, "INVENTORY", state / "inventory.json"))
        stack.enter_context(patch.object(audit, "_RECORDER", Recorder(directory / "audit.jsonl", "helper")))
        stack.enter_context(patch.object(engine, "_lane_directory", return_value=directory / "ssh-lanes"))
        stack.enter_context(patch.object(engine.core_hostkey, "scan", return_value="fixture-key"))
        stack.enter_context(patch.object(engine.socket, "create_connection", side_effect=ConnectionRefusedError))

        def transport(host, port, login, credential, pin, command, **options):
            capture = {"show version": "version.txt", "show switch": "switch.txt",
                       "show ports no-refresh": "ports.txt"}
            if command in capture:
                return Result(0, (docs / capture[command]).read_bytes(), "", "", "")
            if command == "show configuration":
                output = b"create vlan Example tag 20\nenable ssh2\n"
                options["stdout_consumer"](output)
                return Result(0, b"", "", "", "")
            if command in {"uname -a", "hostname"}:
                output = {"uname -a": b"Linux fixture 6.8 #1 SMP x86_64 GNU/Linux\n", "hostname": b"fixture\n"}
                return Result(0, output[command], "", "", "")
            return Result(1, b"", "", "", "")

        stack.enter_context(patch.object(engine.core_ssh, "run_command", transport))
        bridge = worker.HelperBridge()
        if name == "--list":
            assert {item["name"] for item in await bridge.tools(server.mcp)} == CALLS.keys()
            return
        result = await bridge.call(server.mcp, name, CALLS[name])
        if name == "ftp_list":
            assert result["isError"] and "unencrypted_protocol" in result["content"][0]["text"], result
        elif name in POLICY_REFUSALS:
            assert result["isError"], result
            failure = json.loads(result["content"][0]["text"])
            assert failure.get("data", {}).get("category") == "policy_scope", failure
        else:
            assert not result["isError"] and isinstance(result.get("structuredContent"), dict), result
            payload = result["structuredContent"]
            if name == "config_backup":
                assert payload["history_retained"] and payload["status"] == "incomplete", payload
            elif name == "config_drift":
                assert payload["error_code"] == "no_comparable_pair", payload
            elif name == "config_read":
                assert payload["capture_complete"], payload


# What the children import first; the parent loads it once so that it can hand them its bytecode.
CHILD_IMPORTS = (*IMPORTS, "netops.worker", "netops_core.audit", "netops_core.ssh", "netops_helper.audit",
                 "netops_helper.disclosure", "netops_helper.engine", "netops_helper.proxy",
                 "netops_helper.history.store")


class HelperColdStart(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Each child is still a new interpreter whose first import or call is the checked one; it reads the
        # bytecode of the parent instead of compiling the whole Helper from source again (the image has none).
        for module in CHILD_IMPORTS:
            importlib.import_module(module)
        cls.bytecode = tempfile.TemporaryDirectory()
        cls.flags = child_bytecode.flags(Path(cls.bytecode.name))

    @classmethod
    def tearDownClass(cls):
        cls.bytecode.cleanup()

    def child(self, *args):
        return subprocess.run([sys.executable, "-B", *self.flags, __file__, *args], capture_output=True, text=True,
                              timeout=90)

    def check_child(self, child):
        self.assertEqual(child.returncode, 0, child.stdout + child.stderr)

    def test_cold_imports(self):
        for module in IMPORTS:
            with self.subTest(module=module):
                self.check_child(self.child("--import", module))

    def test_each_published_tool_is_the_first_call_in_its_interpreter(self):
        self.check_child(self.child("--list"))
        with ThreadPoolExecutor(max_workers=4) as children:
            for name, result in zip(CALLS, children.map(self.child, CALLS), strict=True):
                with self.subTest(name=name):
                    self.check_child(result)


if __name__ == "__main__":
    if sys.argv[1] == "--import":
        importlib.import_module(sys.argv[2])
    else:
        asyncio.run(first_call(sys.argv[1]))
