"""Shared setup of the history tests: the real HTTPS bridge, proxy, server, engine and snapshot store.

Only the SSH transport is substituted. It answers real captured output:

* EXOS-VM 33.6.1.14 (``fixtures/real/exos/exosvm_33.6.1.14``, every command of its ``index.json``);
* FortiGate-60F 7.6.8 with one FortiSwitch-108E (``fixtures/real/fortinet/fortigate60f_7.6.8_overview_20261123``,
  ``diagnose switch-controller switch-info port-stats <serial>``) in one held FortiOS session.

Derived variants (a counter that grew, a learned MAC, a second FortiSwitch serial) are made by the tests from the
real text with ``str.replace`` and are marked as derived where they are used.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
import json
import os
from pathlib import Path
import time
from types import SimpleNamespace

import pytest

from netops_core.plugins.ft.identity import dialog as fortinet_dialog
from netops.worker import HelperBridge
from netops_core import ssh
from netops_core.audit import Recorder
from netops_helper import audit, engine, proxy, server
from netops_helper.history import capture, changes
from conftest import FORTIOS_STATUS, HOST_KEY_BLOB, HOST_KEY_PIN
from support import result_schema
from test_proxy_contracts import _device, _egress, _egress_policy, _inventory, _write

FIXTURES = Path(__file__).parent / "fixtures"
EXOS = FIXTURES / "real/exos/exosvm_33.6.1.14"
FORTIGATE = FIXTURES / "real/fortinet/fortigate60f_7.6.8_overview_20261123"
EXOS_ANSWERS = {entry["command"]: (entry["rc"], (EXOS / f"{name}.txt").read_text())
                for name, entry in json.loads((EXOS / "index.json").read_text()).items()}
PORT_STATS = (FORTIGATE / "managed_switch_port_stats.txt").read_text()
# FortiGate-80F 8.0.2 build0251 (two FortiSwitches): local ARP, routes and LLDP, FortiLink LLDP.
FG80F = FIXTURES / "real/fortinet/fortigate80f_8.0.2_build0251"
FG80F_SERIALS = ("S000SSSS00000001", "S000SSSS00000002")
FG80F_ANSWERS = {
    "get system arp": (FG80F / "captures_20261110/arp_table.txt").read_text(),
    "get router info routing-table all": (FG80F / "captures_20261110/routing_table.txt").read_text(),
    "diagnose lldp rx neighbor summary": (FG80F / "local_20261110/lldp.txt").read_text(),
    **{f"diagnose switch-controller switch-info lldp neighbors-summary {serial}":
       (FG80F / f"managed_switch_lldp_{index}.txt").read_text() for index, serial in enumerate(FG80F_SERIALS, 1)},
}
CEOS_COUNTERS = (FIXTURES / "real/arista_eos/ceos_4.36.1F_counters_20261125/interfaces_counters_errors.txt").read_text()
EOS_IDENTITY = (FIXTURES / "identity/arista_eos.txt").read_text()
SERIAL = "S108ENTQ00000001"
# Derived: the same real port statistics under a second serial (a second FortiSwitch of the same model).
SECOND_SERIAL = "S108ENTQ00000002"
SECRET = "history-fixture-credential"
EXOS_QUERIES = ("version", "switch", "ports", "ports_description", "ports_rx_errors", "ports_tx_errors",
                "mac_table", "arp_table", "lldp_neighbors_detail", "route_table", "ipv6_neighbors", "lag_summary",
                "vlan_summary")


def exos(alias, number, *, enabled=EXOS_QUERIES, requests=60, groups=None):
    address = f"192.0.2.{number}"
    egress = dict(_egress(), addresses=[address], tcp_ports=[22], allow_dns=False)
    section = {"ssh_platform": "exos", "account_role": "read-only", "enabled_queries": list(enabled),
               "device_types": ["switch"], "rate_limit": {"requests": requests, "window_seconds": 60},
               "egress": egress, "read_inventory": {}}
    if groups:
        section["inventory_groups"] = list(groups)
    return dict(_device(section, "exos"), name=alias, address=address, credential=f"reader-{number}")


def eos(alias, number, *, enabled=("version", "interfaces_counters_errors"), requests=60):
    address = f"192.0.2.{number}"
    egress = dict(_egress(), addresses=[address], tcp_ports=[22], allow_dns=False)
    section = {"ssh_platform": "arista_eos", "account_role": "read-only", "enabled_queries": list(enabled),
               "device_types": ["switch"], "rate_limit": {"requests": requests, "window_seconds": 60},
               "egress": egress, "read_inventory": {}}
    return dict(_device(section, "arista_eos"), name=alias, address=address, credential=f"reader-{number}")


def fortigate(alias, number, *, serials=(SERIAL,), enabled=("system_status", "managed_switch_port_stats"),
              requests=60, vdoms=None):
    address = f"192.0.2.{number}"
    egress = dict(_egress(), addresses=[address], tcp_ports=[22], allow_dns=False)
    section = {"ssh_platform": "fortios", "account_role": "admin-bounded", "role_boundary": "catalogue",
               "fortios_output_standard_verified": True, "enabled_queries": list(enabled),
               "device_types": ["firewall"], "rate_limit": {"requests": requests, "window_seconds": 60},
               "egress": egress, "read_inventory": {"managed_switches": list(serials)}}
    if vdoms:
        section["read_inventory"]["diagnostic_vdoms"] = list(vdoms)
    device = dict(_device(section, "fortios"), name=alias, address=address, credential=f"reader-{number}")
    device.update(host_key_fingerprint=HOST_KEY_PIN, host_key="ssh-ed25519 " + HOST_KEY_BLOB)
    return device


class Clock:
    """Wall clock of the capture and of the report (monotonic time stays real for deadlines)."""

    def __init__(self, start):
        self.now = start

    def time(self):
        return self.now

    def monotonic(self):
        return time.monotonic()

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def history(tmp_path, monkeypatch):
    bridge = HelperBridge()
    calls, answers, sessions = [], dict(EXOS_ANSWERS), []
    store_dir = tmp_path / "history"
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(store_dir))
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "config-history"))
    # The store keeps a free-space reserve of at least 256 MiB; the test tmpfs is a 100 GiB filesystem, half free.
    real_statvfs = os.statvfs

    def statvfs(path):
        if str(path).startswith(str(tmp_path)):
            return SimpleNamespace(f_blocks=100 * 1024 ** 3 // 4096, f_frsize=4096, f_bavail=50 * 1024 ** 3 // 4096)
        return real_statvfs(path)

    monkeypatch.setattr(os, "statvfs", statvfs)
    # The store measures its anchored root descriptor (H-REG r2): the same 100 GiB filesystem, half free.
    monkeypatch.setattr(os, "fstatvfs", lambda descriptor: statvfs(tmp_path))
    clock = Clock(time.time() - 2 * 86400)
    monkeypatch.setattr(capture, "time", clock)
    monkeypatch.setattr(changes, "time", clock)
    # Published by the history package; another test module may have hidden the tools of the shared server.
    server.mcp.enable(names={"history_capture", "history_changes"}, components={"tool"})

    def configure(*devices, secret=SECRET):
        inventory = _write(tmp_path / "inventory.json", _inventory(*devices))
        credentials = {entry["credential"]: {"kind": "password", "login": "reader", "value": secret}
                       for entry in devices}
        vault = _write(tmp_path / "vault.json", {"version": 2, "credentials": credentials}, 0o600)
        policy = _write(tmp_path / "egress.json", _egress_policy())
        monkeypatch.setattr(proxy, "INVENTORY", inventory)
        monkeypatch.setattr(proxy, "VAULT", vault)
        monkeypatch.setattr(proxy, "EGRESS_POLICY", policy)
        monkeypatch.setattr(bridge.proxy, "_vault", lambda names=None: proxy.Proxy._vault(bridge.proxy, names))
        monkeypatch.setattr(bridge.proxy, "_load_egress_policy",
                            lambda: proxy.Proxy._load_egress_policy(bridge.proxy))

    def transport(host, port, login, credential, pin, command, *, timeout_seconds, **options):
        calls.append((host, command))
        assert 0 < timeout_seconds
        if command not in answers:
            raise AssertionError("unexpected command " + command)
        answer = answers[command]
        if callable(answer):
            answer = answer()
        rc, text, *stderr = answer
        return ssh.Result(rc, text.encode(), "", "", "", "".join(stderr).encode())

    fortinet = {"get system status": FORTIOS_STATUS,
                f"diagnose switch-controller switch-info port-stats {SERIAL}": PORT_STATS,
                f"diagnose switch-controller switch-info port-stats {SECOND_SERIAL}":
                    PORT_STATS.replace(SERIAL, SECOND_SERIAL), **FG80F_ANSWERS}

    class Terminal:
        def run(self, command, **options):
            calls.append(("fortinet", command))
            if command not in fortinet:
                raise AssertionError("unexpected FortiOS command " + command)
            text = fortinet[command]
            return fortinet_dialog.FortinetResult(0, text.encode(), "", "", "")

    @contextmanager
    def terminal(*args, **kwargs):
        sessions.append("open")
        try:
            yield Terminal()
        finally:
            sessions.append("close")

    monkeypatch.setattr(engine.core_hostkey, "scan", lambda *args, **kwargs: "test-pinned-key")
    monkeypatch.setattr(engine.core_ssh, "run_command", transport)
    monkeypatch.setattr(engine.core_session, "fortinet_session", terminal)
    audit_path = tmp_path / "operations.jsonl"
    monkeypatch.setattr(audit, "_RECORDER", Recorder(audit_path, "helper"))

    def call(tool, args):
        return result_schema.check(tool, asyncio.run(bridge.call(server.mcp, tool, args)))

    return SimpleNamespace(configure=configure, calls=calls, answers=answers, fortinet=fortinet, sessions=sessions,
                           call=call, bridge=bridge, audit=audit_path, clock=clock, store=store_dir)


def structured(result):
    assert not result["isError"], result
    return result["structuredContent"]


def error(result):
    assert result["isError"], result
    return result["content"][0]["text"]


def rx_errors(port_one_crc):
    """Derived: the real EXOS-VM `show ports rxerrors` with the CRC counter of port 1 set to `port_one_crc`."""
    rc, text = EXOS_ANSWERS["show ports rxerrors no-refresh"]
    line = "1         A        0       0        0        0        0          0          0"
    assert line in text
    changed = "1         A        %-8d0        0        0        0          0          0" % port_one_crc
    return rc, text.replace(line, changed)


def fdb_with_learned_mac():
    """Derived: the real EXOS-VM `show fdb` with one more dynamic MAC on port 2 and the total adjusted."""
    rc, text = EXOS_ANSWERS["show fdb"]
    extra = "00:00:5e:00:53:20                              D10(0010) 0012  d m            2\n"
    anchor = "00:00:5e:00:53:04                              D10(0010) 0187  d m            1\n"
    assert anchor in text
    text = text.replace(anchor, anchor + extra).replace("Total: 7 Static: 1  Perm: 1  Dyn: 6",
                                                       "Total: 8 Static: 1  Perm: 1  Dyn: 7")
    return rc, text
