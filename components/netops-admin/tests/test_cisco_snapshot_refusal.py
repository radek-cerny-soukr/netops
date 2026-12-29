"""A partial VLAN reply during the final Cisco snapshot must finish the admitted change."""
from dataclasses import replace
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from conftest import request_bytes
from enrollment_helpers import certify
from fake_cisco_forwarding import FakeCapture
from fake_ios import FakeIos, short
from fake_nxos import FakeNxos
from test_cisco_forwarding_profiles import FLOW, ForwardingIos
from test_cisco_routing_profiles import BGP_DETAIL
from test_ios import make_runtime, steps
from test_mcp_server import call
from test_nxos import make_runtime as make_nxos_runtime

from netops_admin import cli, config, execute, mcp_server
from netops_admin.access import AccessError, DeviceAccess, SSHConnectionRefused
from netops_admin.errors import DeviceBusy
from netops_admin.request import parse_request
from netops_core.target_lock import TargetBusy, target_lock

NAME = "lab-ios"
HEADER = "VLAN Name Status Ports\n---- ---- ------ -----\n"
VLANS = HEADER + "".join(f"{n} D{n} active\n" for n in (1, 10, 20, 40, 41, 99, 1002, 1003, 1004, 1005))


class SwitchAccess(DeviceAccess):
    """Use DeviceAccess for the entire snapshot, including its extra reads and error boundary."""

    def __init__(self, runtime, switch):
        self.runtime = runtime
        self.device = runtime.config.devices[NAME]
        self.credential = SimpleNamespace(login="netops-admin")
        self.check_credential = SimpleNamespace(login="netops-ro")
        self.switch = switch
        self.capture = FakeCapture()
        self.commands = []
        self.fail_at = None
        self.error = None

    def _query(self, credential, command, *, with_status=False, **kwargs):
        self.commands.append(command)
        check = credential is self.check_credential
        if command == "show vlan brief":
            if self.commands.count(command) == self.fail_at:
                with pytest.raises(DeviceBusy), self.runtime.store.lock(NAME):
                    pytest.fail("device lock was released")
                with pytest.raises(TargetBusy), target_lock(self.device.host_key_fingerprint):
                    pytest.fail("target lock was released")
                if self.error is not None:
                    raise self.error
                return HEADER
            return VLANS
        if command.startswith(("show monitor capture ", "dir ")):
            return (self.capture.check_query_status if check else self.capture.query_status)(command)
        if command == "show startup-config":
            return 0, "Using 4096 out of 65536 bytes\n" + "\n".join(self.switch.saved[2:]) + "\n"
        if command == "show ip bgp neighbors 198.51.100.6":
            return 0, BGP_DETAIL.read_text().replace("BGP neighbor is 192.0.2.1,  remote AS 65001",
                                                     "BGP neighbor is 198.51.100.6,  remote AS 65151")
        if command == "show vlan id 40":
            return HEADER + "40 D40 active Gi8/1\n"
        if command == "show interfaces switchport":
            template = self.switch.query(f"show interfaces {self.switch.source} switchport")
            inventory = []
            for line in self.switch.lines:
                if line.startswith("interface Ethernet"):
                    port = short(line.split()[1])
                    vlan = "99 (test)" if port == "Et0/0" else "1 (default)"
                    inventory.append(template.replace("Gi8/1", port).replace("40 (test)", vlan))
            return "".join(inventory) + template + self.switch.query(f"show interfaces {self.switch.destination} switchport")
        text = (self.switch.check_query if check else self.switch.query)(command)
        return (0, text) if with_status else text

    def with_interactive_reader(self, spec, inspect, *, check=False):
        return inspect(self.check_query if check else self.query)

    def apply(self, commands, spec):
        self.commands.extend(commands)
        return self.capture.apply(commands, spec)


def scenario(tmp_path, node, action):
    if action.startswith("capture"):
        switch = ForwardingIos()
        data = request_bytes(table="packet-capture", key=switch.source, changes=FLOW, op="clear",
                             endpoint_impact=switch.source)
    else:
        switch = FakeIos(node)
        if action == "refresh":
            if node == "iolxe-l2":
                switch.lines[-1:-1] = ["interface Vlan10", " ip address 198.51.100.2 255.255.255.0", "!"]
            switch.lines[-1:-1] = ["router bgp 65150", " neighbor 198.51.100.6 remote-as 65151", "!"]
            switch.saved = list(switch.lines)
            data = request_bytes(table="bgp-neighbor-refresh", key="198.51.100.6", changes={"mode": "soft-in"},
                                 op="clear", endpoint_impact="198.51.100.6")
        else:
            switch.lines[-1:-1] = ["ip domain name test.example", "!"]
            data = request_bytes(table="startup-config", key="startup-config", changes={}, op="save")
    runtime = make_runtime(tmp_path, switch)
    if action.startswith("capture"):
        runtime.config.devices[NAME] = replace(runtime.config.devices[NAME], isolated_diagnostic_ports=(switch.source,))
    access = SwitchAccess(runtime, switch)
    runtime.access_factory = lambda device: access
    runtime.sleep = access.capture.sleep
    certify(runtime, access, NAME)
    return runtime, access, data


def apply(entry, runtime, data, digest, tmp_path, monkeypatch, capsys):
    if entry == "execute":
        return execute.apply(runtime, NAME, parse_request(data), expected_plan_sha256=digest)
    if entry == "mcp":
        return call("admin_apply", dict(json.loads(data), device=NAME, expected_plan_sha256=digest))
    monkeypatch.setattr(config, "load_config", lambda path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda config: runtime)
    path = tmp_path / "request.json"
    path.write_bytes(data)
    rc = cli.main(["apply", "--config", str(tmp_path / "config"), "--device", NAME,
                   "--request", str(path), "--expect-plan-sha256", digest])
    assert rc == 4
    return json.loads(capsys.readouterr().out)


def expected_commands(action, plan):
    snapshot = ["show running-config", "show vlan brief"]
    if action in ("save", "timeout"):
        save = ["show archive config rollback timer", "show startup-config"]
        return snapshot + ["show privilege", "show version", "show privilege", *save, "show users", *save] + snapshot
    if action == "refresh":
        return snapshot + ["show tcp brief", "show ip interface brief", "show tcp brief",
                           "show ip bgp neighbors 198.51.100.6", "show users"] + snapshot

    setup = plan["commands"][:4]
    start, export, remove, delete = plan["commands"][4:]
    base = start.removesuffix(" start")
    parameters = f"show {base} parameter"
    directory = "dir " + export.split()[-1]
    idle = [parameters, directory] * 2
    port = plan["key"]
    scope = [f"show interfaces {port} switchport", f"show interfaces {port} status", "show lldp neighbors",
             "show cdp neighbors", f"show mac address-table interface {port}"]
    preflight = ["show privilege", "show version", "show tcp brief", "show users", "show ip interface brief",
                 "show ip cef 203.0.113.252 detail", *scope, "show vlan id 40", "show interfaces switchport",
                 *scope, *idle]
    before = snapshot + preflight + ["show users"] + snapshot
    if action == "capture-before":
        return before
    return before + preflight + [*setup, parameters, start, f"show {base} buffer", directory, export, directory,
                                 parameters, remove, directory, delete, *idle] + snapshot


@pytest.mark.parametrize("entry", ["execute", "cli", "mcp"])
@pytest.mark.parametrize("node,action", [
    ("iolxe-l2", "capture-before"), ("iolxe-l2", "capture-after"),
    ("iosvl2", "save"), ("iolxe-l2", "save"),
    ("iosvl2", "refresh"), ("iolxe-l2", "refresh"),
    ("iosvl2", "timeout"), ("iolxe-l2", "timeout"),
])
def test_final_snapshot(tmp_path, monkeypatch, capsys, node, action, entry):
    runtime, access, data = scenario(tmp_path, node, action)
    if entry == "mcp":
        monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
        preview = call("admin_preview", dict(json.loads(data), device=NAME))
    else:
        preview = execute.preview(runtime, NAME, parse_request(data))
    assert preview["result"] == "ready", preview.get("reasons")
    after = action == "capture-after"
    access.commands.clear()
    access.fail_at = 3 if after else 2
    access.error = AccessError("read timed out") if action == "timeout" else None
    reply = apply(entry, runtime, data, preview["plan_sha256"], tmp_path, monkeypatch, capsys)
    assert "change_id" in reply, reply.get("reason_codes")
    record = runtime.store.operation(reply["change_id"])
    assert access.commands == expected_commands(action, record["plan"])
    assert record["plan"]["plan_sha256"] == preview["plan_sha256"]
    result = "unknown" if after else "rejected"
    reason = "the incomplete VLAN database is not recognised"
    codes = ["port_usage_unreadable"]
    expected = ["foreign_sessions"]
    if after:
        reason = "capture export or cleanup could not be verified"
        codes = []
        expected += ["change_start", "capture_export_started", "postcheck_failed"]
        assert access.capture.commands == record["plan"]["commands"]
        assert not access.capture.params and access.capture.bytes is None and not access.capture.started
        assert record["steps"][-1]["detail"] == reason
        assert record["device_blocked"] and runtime.store.blocked(NAME)["change_id"] == reply["change_id"]
    else:
        assert not access.capture.commands
        assert runtime.store.blocked(NAME) is None
        if action == "timeout":
            reason, codes = "the IOS save read timed out", ["ios_save_read_timeout"]
    for document in (reply, record):
        assert document["status"] == "finished"
        assert document["result"] == result
        assert document["reason"] == reason
        assert document.get("reason_codes", []) == codes
        assert document.get("reason_details", []) == []
    assert steps(record) == expected
    assert (reply["steps"] if entry == "mcp" else steps(reply)) == expected
    events = [json.loads(line) for line in Path(runtime.config.audit_file).read_text().splitlines()]
    events = [event for event in events if event.get("change_id") == reply["change_id"]]
    assert [event["event"] for event in events] == ["start", *(["step"] * len(expected)), "result"]
    assert [(event["step"], event["detail"]) for event in events[1:-1]] == [
        (step["step"], step["detail"]) for step in record["steps"]]
    assert events[-1]["result"] == result and events[-1]["reason"] == reason
    with runtime.store.lock(NAME), execute._target_lock(access.device):
        assert runtime.store.operation_for_request(json.loads(data)["request_id"])["change_id"] == reply["change_id"]


class RefreshNxos(FakeNxos):
    """A Nexus with one directly connected BGP peer, whose snapshot can lose the connection."""

    def __init__(self):
        super().__init__()
        text = re.sub(r"^interface Ethernet1/48\n(?: +[^\n]*\n)*", "", "\n".join(self.body) + "\n", flags=re.M)
        self.body = (text + """feature bgp
interface Ethernet1/48
  no switchport
  ip address 198.51.100.5/30
router bgp 65150
  neighbor 198.51.100.6
    remote-as 65151
    address-family ipv4 unicast""").split("\n")
        self.saved = self._config()
        self.commands = []
        self.fail_at = self.error = None

    def snapshot(self):
        self.commands.append("snapshot")
        if self.commands.count("snapshot") == self.fail_at:
            raise self.error
        return super().snapshot()

    def apply(self, commands, spec):
        self.commands.extend(commands)
        return super().apply(commands, spec)

    def check_query_status(self, command):
        assert command == "show bgp ipv4 unicast neighbors 198.51.100.6"
        return 0, (Path(__file__).parent / "fixtures/cisco_routing_profiles/nxos-peer.out").read_text()


@pytest.mark.parametrize("error", [AccessError("read timed out"), SSHConnectionRefused()], ids=["timeout", "refused"])
@pytest.mark.parametrize("node,action", [
    ("iolxe-l2", "capture-before"), ("iolxe-l2", "capture-after"), ("iosvl2", "refresh"), ("nxos", "refresh"),
])
def test_lost_connection_during_the_final_snapshot(tmp_path, node, action, error):
    name = NAME
    if node == "nxos":
        name, access = "lab-nxos", RefreshNxos()
        runtime = make_nxos_runtime(tmp_path, access)
        data = request_bytes(table="bgp-neighbor-refresh", key="198.51.100.6", changes={"mode": "soft-in"},
                             op="clear", endpoint_impact="198.51.100.6")
    else:
        runtime, access, data = scenario(tmp_path, node, action)
    preview = execute.preview(runtime, name, parse_request(data))
    assert preview["result"] == "ready", preview.get("reasons")
    after = action == "capture-after"
    access.commands.clear()
    access.fail_at, access.error = 3 if after else 2, error
    record = execute.apply(runtime, name, parse_request(data), expected_plan_sha256=preview["plan_sha256"])
    refused = [(step["step"], step["detail"]) for step in record["steps"] if step["step"] == "change_refused"]
    if after:
        expected = ("unknown", "capture export or cleanup could not be verified", [])
        assert steps(record)[-1] == "postcheck_failed"
        assert access.capture.commands == record["plan"]["commands"]
    elif action == "refresh":
        expected = ("rejected", "BGP preflight unavailable", ["clear_readback_unreadable"])
    else:
        expected = ("rejected", "capture preflight unavailable", ["capture_scope"])
    assert (record["result"], record["reason"], record.get("reason_codes", [])) == expected
    assert refused == ([("change_refused", type(error).__name__)] if action == "refresh" else [])
    assert ("change_start" in steps(record)) is after
    assert bool(set(record["plan"]["commands"]) & set(access.commands)) is after
    assert bool(runtime.store.blocked(name)) is after
    assert runtime.store.operation(record["change_id"])["status"] == "finished"
