"""Cisco port profiles through execute and the real platform safeguard drivers.

The independent CLI fixtures are described in fixtures/cisco_port_settings/PROVENANCE.md.
"""
import re
from pathlib import Path

import pytest

from fake_ios import FakeIos
from fake_nxos import FakeNxos
from netops_admin import engine, execute, plugin_host, prediction
from netops_admin.errors import Rejected
from test_ios import make_runtime as ios_runtime, request as ios_request
from test_nxos import KEY as NX_KEY, make_runtime as nxos_runtime, request as nxos_request
from netops_core.plugins.cs.adapter import exec_nxos

cisco_port_settings = plugin_host.cisco_layer("plan.cisco_port_settings")
exec_ios = plugin_host.cisco_layer("adapter.exec_ios")
ios = plugin_host.cisco_layer("plan.ios")
nxos = plugin_host.cisco_layer("plan.nxos")

FIXTURES = Path(__file__).parent / "fixtures"
SCOPED_PORT = "show running-config interface "
SCOPED_VLAN = "show running-config | include "
MTU = re.compile(r"^mtu ")
DISCOVERY = re.compile(r"^(?:no )?(?:lldp (?:transmit|receive)|cdp enable)$")
GUARD = {
    "spanning-tree portfast": re.compile(r"^spanning-tree portfast(?: |$)"),
    "spanning-tree bpduguard": re.compile(r"^spanning-tree bpduguard(?: |$)"),
    "spanning-tree guard": re.compile(r"^spanning-tree guard(?: |$)"),
    "storm-control broadcast level": re.compile(r"^storm-control broadcast level "),
    "udld port": re.compile(r"^udld port(?: |$)"),
    "speed": re.compile(r"^speed "),
    "duplex": re.compile(r"^duplex "),
}


class PortSettings:
    wrong_mtu = False
    scope_refusal = None
    operational_speed = None
    operational_duplex = None
    link_down_reads = 0
    nxos_link_up = False

    def _port_answer(self, key, *, renegotiating=False):
        template = self.detail_template
        head = template.splitlines()[0].split()[0]
        if head != key:
            template = template.replace(head, key, 1)
        if self.platform == "iosxe":
            status = "notconnect" if renegotiating else self._link(key)
            running = {
                "disabled": "administratively down, line protocol is down (disabled)",
                "notconnect": "down, line protocol is down (notconnect)",
                "connected": "up, line protocol is up (connected)",
            }[status]
            template = template.replace("administratively down, line protocol is down (disabled)", running, 1)
        elif self.platform == "ios" and renegotiating:
            template = template.replace("is up, line protocol is up", "is down, line protocol is down", 1)
        elif self.platform == "nxos" and self.nxos_link_up and not renegotiating:
            template = template.replace("is down (Link not connected)", "is up", 1)
        if self.wrong_mtu:
            return template
        mtu = next((line[4:] for line in self.interface(key) if line.startswith("mtu ")), "1500")
        speed = self.operational_speed or next(
            (line[6:] for line in self.interface(key) if line.startswith("speed ")), "1000")
        duplex = self.operational_duplex or next(
            (line[7:] for line in self.interface(key) if line.startswith("duplex ")), "full")
        template = template.replace("MTU 1500 bytes", "MTU %s bytes" % mtu, 1)
        if self.platform == "ios":
            template = template.replace("Auto Duplex, Auto Speed", "%s-duplex, %sMb/s" % (duplex.title(), speed), 1)
        elif self.platform == "nxos" and self.nxos_link_up and not renegotiating:
            template = template.replace("auto-duplex, auto-speed", "%s-duplex, %s Mb/s" % (duplex, speed), 1)
        return template.replace("Full-duplex, Auto-speed", "%s-duplex, %sMb/s" % (duplex.title(), speed))

    def check_query_status(self, command):
        self.check_queries.append(command)
        if command.startswith(SCOPED_PORT):
            if self.scope_refusal is not None:
                return self.scope_refusal
            key = command.removeprefix(SCOPED_PORT)
            sections = self.scoped_header.splitlines() + ["interface " + key]
            sections.extend(self.indent + line for line in self.interface(key))
            sections.extend(self.scoped_trailer)
            return 0, "\n".join(sections) + "\n"
        if command.startswith(SCOPED_VLAN):
            # IOS treats everything after "include " as one regex, including its trailing space.
            expression = command.removeprefix(SCOPED_VLAN)
            if self.platform == "nxos":
                if not re.fullmatch(r'"[^"]+"', expression):
                    return 1, "Invalid command"
                expression = expression[1:-1]
            return 0, "\n".join(line for line in self.snapshot().splitlines()
                               if re.match(expression, line))
        if command == self.detail_command:
            renegotiating = self.link_down_reads > 0
            if renegotiating:
                self.link_down_reads -= 1
            return 0, self._port_answer(command.split()[-1], renegotiating=renegotiating)
        return 0, self.check_query(command)


class SettingsIos(PortSettings, FakeIos):
    indent = " "
    scoped_header = "\nBuilding configuration...\n\nCurrent configuration : 110 bytes\n!"
    scoped_trailer = ["end"]
    supports_interface_mtu = True
    replay_iol_l2_image = False

    def __init__(self, node):
        super().__init__(node)
        if node == "iosvl2":
            path = "ios_ios_targeted_clear/counters-before.out"
        else:
            path = "ios_xe_targeted_clear/xe-counters-before.out"
        self.detail_template = (FIXTURES / path).read_text()
        self.detail_command = "show interfaces " + self.port

    def _line(self, line, mode):
        if mode[0].startswith("interface:"):
            key = mode[0].split(":", 1)[1]
            body = line.removeprefix("no ")
            if MTU.match(body + " "):
                if not self.supports_interface_mtu:
                    return "% Invalid input detected at '^' marker."
                self._set(key, MTU, line if not line.startswith("no ") else None)
                return ""
            if DISCOVERY.fullmatch(line):
                self._set(key, re.compile("^(?:no )?" + re.escape(body) + "$"),
                          line if line.startswith("no ") else None)
                return ""
            for command, pattern in GUARD.items():
                if body == command or body.startswith(command + " "):
                    self._set(key, pattern, line if not line.startswith("no ") else None)
                    return ""
        if mode[0] == "config":
            match = re.fullmatch(r"(no )?(ip (?:dhcp snooping|arp inspection) vlan) (\d+)", line)
            if match:
                deny, command, key = match.groups()
                for index, row in enumerate(self.lines):
                    if row.startswith(command + " "):
                        vlans = set()
                        for portion in row.removeprefix(command + " ").split(","):
                            ends = [int(value) for value in portion.split("-")]
                            vlans.update(range(ends[0], ends[-1] + 1))
                        break
                else:
                    index, vlans = self.lines.index("end"), set()
                if deny:
                    vlans.remove(int(key))
                else:
                    vlans.add(int(key))
                new = [command + " " + ios.vlan_text(vlans)] if vlans else []
                existing = self.lines[index].startswith(command + " ")
                self.lines[index:index + existing] = new
                return ""
        return super()._line(line, mode)

    def query(self, command):
        if command == "show version" and self.platform == "iosxe" and not self.replay_iol_l2_image:
            return super().query(command).replace("X86_64BI_LINUX_L2-", "CAT9K_IOSXE-")
        if command == "show interfaces switchport":
            snapshot = ios.load(self.snapshot(), self.firmware)
            return "\n".join(self._interface_query("show interfaces " + name + " switchport")
                             for name in snapshot.interfaces if ios.ETHERNET.fullmatch(name))
        if command == self.detail_command:
            return self._port_answer(self.port)
        if command == self.detail_command + " capabilities":
            if self.replay_iol_l2_image:
                return self.port
            return f"{self.port}\n  Speed: 10,100,1000,auto\n  Duplex: half,full,auto\n"
        return super().query(command)

    def check_query_status(self, command):
        if command == "show storm-control " + self.port and self.replay_iol_l2_image:
            return 0, f'Line has invalid autocommand "{command}"'
        return super().check_query_status(command)

    def with_interactive_reader(self, spec, inspect):
        def query(command):
            if command == "show ip cef 203.0.113.252 detail":
                return "0.0.0.0/0, epoch 0, flags [default route]\n  attached to Vlan99\n"
            return self.query(command)

        return inspect(query)


class SettingsNxos(PortSettings, FakeNxos):
    platform = "nxos"
    indent = "  "
    scoped_header = "!Command: show running-config interface " + NX_KEY + "\n!Time: Thu Jan 1 00:00:00 1970"
    scoped_trailer = []
    detail_command = "show interface " + NX_KEY
    detail_template = (FIXTURES / "nxos_nxos_targeted_clear/nexus9300v__show-interface-eth1-48.txt").read_text()

    def query(self, command):
        if command == 'show running-config all | include "^hostname |^system jumbomtu "':
            return f"hostname {self.hostname}\nsystem jumbomtu 9216\n"
        return super().query(command)

    def query_status(self, command):
        if command == "show cdp neighbors interface " + NX_KEY:
            return 0, "Note: CDP Neighbor entry not found"
        if command == "show lldp neighbors interface " + NX_KEY:
            if "Eth1/48" in self.lldp_extra:
                return 0, self.query("show lldp neighbors")
            return 244, "ERROR: No neighbour information\n\nCmd exec error."
        return super().query_status(command)

    def _interface_line(self, name, words, line):
        if line.startswith("mtu ") or line == "no mtu":
            self._set(name, MTU, None if line == "no mtu" else line)
            return ""
        return super()._interface_line(name, words, line)


def equipment(tmp_path, monkeypatch, platform):
    if platform == "nxos":
        device = SettingsNxos()
        monkeypatch.setattr(exec_nxos, "PAUSE", device.advance)
        return device, nxos_runtime(tmp_path, device), "lab-nxos", NX_KEY, nxos_request
    device = SettingsIos("iosvl2" if platform == "ios" else "iolxe-l2")
    return device, ios_runtime(tmp_path, device), "lab-ios", device.port, lambda **fields: ios_request(device, **fields)


def outcome(record):
    return record.get("reason"), [(step["step"], step.get("detail")) for step in record["steps"]]


def return_change(runtime, record):
    change = record["change_id"]
    preview = execute.preview_undo(runtime, change, "Restore previous port configuration", issue=True)
    assert preview["result"] == "ready", preview
    undone = execute.undo(runtime, change, "Restore previous port configuration",
                          expected_plan_sha256=preview["plan_sha256"])
    assert undone["result"] == "confirmed", outcome(undone)
    return undone


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
def test_mtu_apply_and_undo_restore_exact_port(tmp_path, monkeypatch, platform):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, platform)
    original = device.interface(key)
    mtu = 9216 if platform == "nxos" else 1600
    req = request(table="link-profile", key=key, changes={"mtu": mtu})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    assert preview["commands"] == ["configure terminal", "interface " + key, f"mtu {mtu}", "end"]
    assert preview["inverse_commands"] == 4
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", outcome(record)
    assert record["plan"]["inverse"] == ["configure terminal", "interface " + key, "no mtu", "end"]
    assert f"mtu {mtu}" in device.interface(key)
    assert return_change(runtime, record)["result"] == "confirmed"
    assert device.interface(key) == original


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
def test_failed_operational_readback_reverts_mtu(tmp_path, monkeypatch, platform):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, platform)
    original = device.interface(key)
    req = request(table="link-profile", key=key, changes={"mtu": 9216 if platform == "nxos" else 1600})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    device.wrong_mtu = True
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", outcome(record)
    assert device.interface(key) == original
    assert not any(step["step"] == "check_identity_passed" for step in record["steps"])


def test_nxos_l2_mtu_outside_system_values_is_refused_in_preview(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "nxos")
    preview = execute.preview(runtime, name, request(table="link-profile", key=key, changes={"mtu": 1600}))
    assert preview["reason_codes"] == ["mtu_value_unsupported"], preview
    assert not device.applied_blocks


def test_nxos_discovery_uses_the_port_and_distinguishes_absence_from_refusal(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "nxos")
    req = request(table="port-discovery", key=key, changes={"cdp": "disabled"})
    assert execute.preview(runtime, name, req)["result"] == "ready"
    original = device.query_status
    expected = "show lldp neighbors interface " + key

    def query(command):
        if command == expected:
            return 244, "ERROR: Authorization failed"
        return original(command)

    monkeypatch.setattr(device, "query_status", query)
    declined = execute.preview(runtime, name, req)
    assert declined["reason_details"] == [{"code": "port_usage_unreadable", "command": expected}]
    assert not device.applied_blocks


def test_ios_device_without_interface_mtu_refuses_during_apply(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "ios")
    device.supports_interface_mtu = False
    original = device.interface(key)
    req = request(table="link-profile", key=key, changes={"mtu": 1600})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", outcome(record)
    assert "change_failed" in [step["step"] for step in record["steps"]]
    assert "mtu 1600" in device.sent_lines
    assert all(not command.startswith("system mtu") for command in device.sent_lines)
    assert device.interface(key) == original


@pytest.mark.parametrize(("table", "changes", "code"), [
    ("link-profile", {"mtu": 1600}, "iosxe_iol_l2_mtu_unsupported"),
    ("l2-guard", {"broadcast": "1.25"}, "iosxe_iol_l2_storm_unsupported"),
])
def test_iosxe_iol_l2_native_capability_refuses_at_preview(tmp_path, monkeypatch, table, changes, code):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "iosxe")
    device.replay_iol_l2_image = True
    original = device.interface(key)
    refused = execute.preview(runtime, name, request(table=table, key=key, changes=changes))
    assert refused["reason_codes"] == [code], refused
    assert not device.applied_blocks
    assert device.interface(key) == original


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
@pytest.mark.parametrize(("table", "changes"), [
    ("link-profile", {"mtu": 1600}),
    ("routed-link-profile", {"mtu": 1600}),
    ("l2-guard", {"bpdu-guard": "enable"}),
    ("stp-vlan-priority", {"priority": 4096}),
    ("port-discovery", {"cdp": "disabled"}),
    ("l2-trust", {"dhcp-snooping-trust": "enabled"}),
    ("l2-vlan-security", {"dhcp-snooping": "enabled"}),
])
def test_apply_without_preview_hash_stops_before_transport(tmp_path, monkeypatch, platform, table, changes):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, platform)
    if table in cisco_port_settings.VLAN_TABLES:
        key = "10"
    req = request(table=table, key=key, changes=changes)
    before = len(device.queries) + len(device.check_queries)
    with pytest.raises(Rejected, match="approved preview") as caught:
        execute.apply(runtime, name, req)
    assert caught.value.reason_codes == ["cisco_port_preview_required"]
    assert len(device.queries) + len(device.check_queries) == before
    assert not device.applied_blocks


def test_discovery_default_removal_and_no_unconditional_writes(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "iosxe")
    device.lines.insert(device.lines.index("end"), "lldp run")
    device._set(key, re.compile("nothing"), "no lldp receive")
    device.saved = list(device.lines)
    original = device.interface(key)
    req = request(table="port-discovery", key=key, changes={"lldp-receive": "disabled", "lldp-transmit": "disabled"})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    assert preview["commands"][2:-1] == ["no lldp transmit"]
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", outcome(record)
    assert record["plan"]["inverse"][2:-1] == ["lldp transmit"]
    assert return_change(runtime, record)["result"] == "confirmed"
    assert device.interface(key) == original


def test_protected_port_refused_before_any_write(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "iosxe")
    req = request(table="link-profile", key=key, changes={"mtu": 1600}, endpoint_impact=key)
    runtime.config.devices[name].protected["interface"] = ["Et0/1"]
    refused = execute.preview(runtime, name, req)
    assert refused["reason_codes"] == ["port_protected"], refused
    assert not device.applied_blocks


@pytest.mark.parametrize(("platform", "status"), [("iosxe", 0), ("nxos", 30)])
def test_scoped_cli_refusal_names_the_command_without_output(tmp_path, monkeypatch, platform, status):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, platform)
    output = (FIXTURES / "cisco_port_settings" / (platform + "-scoped-read-refusal.txt")).read_text()
    device.scope_refusal = status, output.replace("Ethernet1/0", key)
    req = request(table="link-profile", key=key, changes={"mtu": 9216 if platform == "nxos" else 1600},
                  endpoint_impact=key)
    refused = execute.preview(runtime, name, req)
    assert refused["reason_codes"] == ["port_usage_unreadable"], refused
    assert refused["reason_details"] == [{"code": "port_usage_unreadable", "command": SCOPED_PORT + key}]
    assert all(line.strip() not in str(refused) for line in output.splitlines() if line.strip())
    assert not device.applied_blocks


def connected_iosxe(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "iosxe")
    device._set(key, re.compile(r"^shutdown$"))
    device.saved = list(device.lines)
    device.link_up.add(key)
    device.learned_macs[key] = 1
    return device, runtime, name, key, request


@pytest.mark.parametrize(("changes", "down_reads", "result"), [
    ({"speed": "100"}, 3, "confirmed"),
    ({"duplex": "half"}, 3, "confirmed"),
    ({"speed": "100"}, cisco_port_settings.LINK_SETTLE_SECONDS * 2, "reverted"),
])
def test_link_renegotiation(tmp_path, monkeypatch, changes, down_reads, result):
    device, runtime, name, key, request = connected_iosxe(tmp_path, monkeypatch)
    if "duplex" in changes:
        device._set(key, re.compile(r"^speed "), "speed 100")
        device.saved = list(device.lines)
    req = request(table="link-profile", key=key, changes=changes, endpoint_impact=key)
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    original = device.interface(key)
    setting, value = next(iter(changes.items()))
    command = f"{setting} {value}"

    def renegotiate(fake, commands):
        if command in commands:
            fake.link_down_reads = down_reads

    device.on_apply = renegotiate
    before_reads = device.check_queries.count(device.detail_command)
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == result, outcome(record)
    detail_reads = device.check_queries.count(device.detail_command) - before_reads
    if result == "confirmed":
        assert command in device.interface(key)
        assert detail_reads >= down_reads + 1
    else:
        assert device.interface(key) == original
        assert 1 < detail_reads < down_reads


def test_link_polling_leaves_the_safeguard_confirmation_margin(tmp_path, monkeypatch):
    device, runtime, name, key, _request = connected_iosxe(tmp_path, monkeypatch)
    device.link_down_reads = 20
    plan = {"table": "link-profile", "platform": "iosxe", "key": key, "cisco_link_was_up": True,
            "predicted": {"before": {}, "after": {"speed": "100"}}}
    config = runtime.config.devices[name]
    started = runtime.monotonic()
    before_reads = device.check_queries.count(device.detail_command)
    with pytest.raises(Rejected, match="the link did not return"):
        execute._postcheck_observed(runtime, exec_ios, device, plan, config,
                                    started + config.confirm_margin_seconds + 3)
    assert runtime.monotonic() - started == 2
    assert device.check_queries.count(device.detail_command) - before_reads == 3


@pytest.mark.parametrize("platform", ["ios", "nxos"])
@pytest.mark.parametrize("confirmation_limited", [False, True])
def test_link_polling_starts_after_configuration_read(tmp_path, monkeypatch, platform, confirmation_limited):
    device, runtime, name, key, _request = equipment(tmp_path, monkeypatch, platform)
    if platform == "nxos":
        device.nxos_link_up = True
    device._set(key, GUARD["speed"], "speed 100")
    config = runtime.config.devices[name]
    plan = {"table": "link-profile", "platform": platform, "key": key, "firmware": config.firmware,
            "cisco_link_was_up": True, "predicted": {"before": {}, "after": {"speed": "100"}}}
    config_read_seconds = 8
    device.link_down_reads = 10
    read = device.check_query_status

    def slow_configuration(command):
        if command == SCOPED_PORT + key:
            device.advance(config_read_seconds)
        return read(command)

    monkeypatch.setattr(device, "check_query_status", slow_configuration)
    started = runtime.monotonic()
    before_reads = device.check_queries.count(device.detail_command)
    adapter = exec_nxos if platform == "nxos" else exec_ios
    if confirmation_limited:
        due = started + config.confirm_margin_seconds + config_read_seconds + 3
        with pytest.raises(Rejected, match="the link did not return"):
            execute._postcheck_observed(runtime, adapter, device, plan, config, due)
        expected_polls = 2
    else:
        due = started + config.confirm_margin_seconds + config_read_seconds + 30
        observed = execute._postcheck_observed(runtime, adapter, device, plan, config, due)
        assert observed["speed"] == "100"
        expected_polls = 10
    assert runtime.monotonic() - started == config_read_seconds + expected_polls
    assert device.check_queries.count(device.detail_command) - before_reads == expected_polls + 1


@pytest.mark.parametrize(("field", "reported"), [("speed", "1000"), ("duplex", "half")])
def test_operational_speed_or_duplex_mismatch_reverts(tmp_path, monkeypatch, field, reported):
    device, runtime, name, key, request = connected_iosxe(tmp_path, monkeypatch)
    original = device.interface(key)
    req = request(table="link-profile", key=key, changes={"speed": "100", "duplex": "full"}, endpoint_impact=key)
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    setattr(device, "operational_" + field, reported)
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", outcome(record)
    assert device.interface(key) == original
    assert "check_identity_failed" in [step["step"] for step in record["steps"]]


def test_gigabit_half_duplex_is_an_invalid_request(tmp_path, monkeypatch):
    device, runtime, name, key, request = connected_iosxe(tmp_path, monkeypatch)
    before_queries = list(device.check_queries)
    req = request(table="link-profile", key=key, changes={"speed": "1000", "duplex": "half"}, endpoint_impact=key)
    result = execute.preview(runtime, name, req)
    assert result["reason_codes"] == ["cisco_port_request_invalid"], result
    # the prechecks read only the privilege of the check account (check_account_privilege), never the port
    assert device.check_queries == before_queries + [exec_ios.QUERY_PRIVILEGE]
    assert not device.applied_blocks


def test_l2_guard_with_two_thresholds_and_stp_write(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "iosxe")
    req = request(table="l2-guard", key=key, changes={"edge": "enabled", "bpdu-guard": "enable",
                                                   "broadcast": "12.00 9.30"})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    assert preview["commands"][2:-1] == ["spanning-tree portfast edge", "spanning-tree bpduguard enable",
                                         "storm-control broadcast level 12 9.3"]
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", outcome(record)
    assert return_change(runtime, record)["result"] == "confirmed"


def test_vlan_security_preserves_adjacent_vlans_and_undo(tmp_path, monkeypatch):
    device, runtime, name, _key, request = equipment(tmp_path, monkeypatch, "iosxe")
    device.lines[device.lines.index("end"):device.lines.index("end")] = [
        "ip dhcp snooping", "ip dhcp snooping vlan 9-11", "ip arp inspection vlan 9-11",
    ]
    device.saved = list(device.lines)
    req = request(table="l2-vlan-security", key="10", changes={"dhcp-snooping": None, "arp-inspection": None})
    assert execute.preview(runtime, name, req)["reason_codes"] == ["endpoint_impact_required"]
    req = request(table="l2-vlan-security", key="10", endpoint_impact="10",
                  changes={"dhcp-snooping": None, "arp-inspection": None})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    assert preview["commands"][1:-1] == ["no ip arp inspection vlan 10", "no ip dhcp snooping vlan 10"]
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", outcome(record)
    assert record["plan"]["inverse"][1:-1] == ["ip dhcp snooping vlan 10", "ip arp inspection vlan 10"]
    def vlan_members(prefix):
        return ios.vlan_numbers(next(line.removeprefix(prefix) for line in device.lines if line.startswith(prefix)))

    for prefix in ("ip dhcp snooping vlan ", "ip arp inspection vlan "):
        assert vlan_members(prefix) == {9, 11}
    assert return_change(runtime, record)["result"] == "confirmed"
    for prefix in ("ip dhcp snooping vlan ", "ip arp inspection vlan "):
        assert vlan_members(prefix) == {9, 10, 11}


def test_stp_priority_prediction_preserves_other_vlan_priorities():
    device = SettingsIos("iolxe-l2")
    old = device.snapshot().replace("\nend\n", "\nspanning-tree vlan 12-14 priority 4096\nend\n")
    req = ios_request(device, table="stp-vlan-priority", key="13", changes={"priority": 8192})
    plan = engine.build_plan("iosxe", old.encode(), req, firmware=device.firmware)
    predicted = prediction.snapshot_after(old, plan)
    assert "spanning-tree vlan 12,14 priority 4096" in predicted
    assert "spanning-tree vlan 13 priority 8192" in predicted
    assert engine.verify(plan, predicted.encode())["result"] == "match"
    outside = predicted.replace("12,14 priority", "12 priority")
    assert engine.verify(plan, outside.encode())["rest_matches"] is False


def test_iosxe_native_stp_previews_priority_for_an_inactive_vlan(tmp_path, monkeypatch):
    device, runtime, name, _, request = equipment(tmp_path, monkeypatch, "iosxe")
    fixture = (FIXTURES / "cisco_port_usage/iolxe_l2_stp_inactive.txt").read_text()
    device.query_override["show spanning-tree vlan 10"] = fixture.replace("901", "10")
    req = request(table="stp-vlan-priority", key="10", changes={"priority": 4096}, endpoint_impact="10")
    assert execute.preview(runtime, name, req)["result"] == "ready"
    device.query_override["show spanning-tree vlan 10"] = fixture
    result = execute.preview(runtime, name, req)
    assert result["reason_codes"] == ["port_usage_unreadable"]
    assert not device.applied_blocks


def test_routed_port_uses_its_own_profile_and_keeps_routing_mode(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "iosxe")
    device._set(key, re.compile(r"^switchport mode "), "no switchport")
    device.saved = list(device.lines)
    device.query_override["show interfaces " + key + " switchport"] = (
        (FIXTURES / "ios_xe_switchports/switchport-before.txt").read_text()
        .replace("Switchport: Enabled", "Switchport: Disabled"))
    req = request(table="link-profile", key=key, changes={"mtu": 1600})
    assert execute.preview(runtime, name, req)["reason_codes"] == ["port_routed"]
    routed = request(table="routed-link-profile", key=key, changes={"mtu": 1600})
    preview = execute.preview(runtime, name, routed)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, name, routed, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", outcome(record)
    assert "no switchport" in device.interface(key)
    assert return_change(runtime, record)["result"] == "confirmed"
    assert "no switchport" in device.interface(key)


def test_discovery_cannot_change_a_negotiating_port(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "iosxe")
    device._set(key, re.compile(r"^switchport mode "), "switchport mode dynamic auto")
    device.saved = list(device.lines)
    req = request(table="port-discovery", key=key, endpoint_impact=key, changes={"cdp": "disabled"})
    assert execute.preview(runtime, name, req)["reason_codes"] == ["port_uplink"]
    assert not device.applied_blocks


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
@pytest.mark.parametrize(("role", "code"), [
    ("trunk", "port_uplink"),
    ("lldp", "port_lldp_neighbor"),
])
def test_trust_rejects_uplinks_even_with_impact(tmp_path, monkeypatch, platform, role, code):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, platform)
    if role == "trunk":
        device._set(key, re.compile(r"^switchport mode "), "switchport mode trunk")
    else:
        device.lldp_extra.append(nxos.short_name(key) if platform == "nxos" else key)
    if platform == "nxos":
        device.body.insert(device.body.index("feature scheduler"), "feature dhcp")
        device.saved = device._config()
    else:
        device.saved = list(device.lines)
    req = request(table="l2-trust", key=key, endpoint_impact=key, changes={"dhcp-snooping-trust": "enabled"})
    preview = execute.preview(runtime, name, req)
    assert preview["reason_codes"] == [code], preview
    assert not device.applied_blocks


def test_trust_rejects_cdp_neighbor(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "iosxe")
    device.cdp_extra.append(key)
    req = request(table="l2-trust", key=key, endpoint_impact=key, changes={"arp-inspection-trust": "enabled"})
    assert execute.preview(runtime, name, req)["reason_codes"] == ["port_lldp_neighbor"]
    assert not device.applied_blocks


def test_management_vlan_rejects_trust_even_with_impact(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "iosxe")
    runtime.config.devices[name].protected["vlan"] = ["10"]
    device._set(key, re.compile(r"^switchport access vlan "), "switchport access vlan 10")
    device.saved = list(device.lines)
    req = request(table="l2-trust", key=key, endpoint_impact=key, changes={"dhcp-snooping-trust": "enabled"})
    assert execute.preview(runtime, name, req)["reason_codes"] == ["port_management_vlan"]
    assert not device.applied_blocks


def test_phone_and_pc_are_refused_with_two_macs(tmp_path, monkeypatch):
    device, runtime, name, key, request = connected_iosxe(tmp_path, monkeypatch)
    device._set(key, re.compile(r"^switchport access vlan "), "switchport access vlan 10")
    device._set(key, re.compile(r"^switchport voice vlan "), "switchport voice vlan 20")
    device.saved = list(device.lines)
    command = "show interfaces " + key + " switchport"
    device.query_override[command] = device.query(command).replace("Voice VLAN: none", "Voice VLAN: 20 (D20)")
    device.learned_macs[key] = 2
    command = "show mac address-table interface " + key
    device.query_override[command] = device.query(command).replace("  10    0000.5e00.5301", "  20    0000.5e00.5301")
    req = request(table="l2-trust", key=key, endpoint_impact=key, changes={"dhcp-snooping-trust": "enabled"})
    preview = execute.preview(runtime, name, req)
    assert preview["reason_codes"] == ["port_uplink"]
    assert any("single identifiable access endpoint" in reason for reason in preview["reasons"])


@pytest.mark.parametrize(("table", "command", "lines", "expected"), [
    ("l2-vlan-security", 'include "^hostname |^ip dhcp snooping vlan |^ip arp inspection vlan "',
     ["ip dhcp snooping vlan 9-11", "ip arp inspection vlan 10"], {"dhcp-snooping": "enabled", "arp-inspection": "enabled"}),
    ("stp-vlan-priority", 'include "^hostname |^spanning-tree vlan "',
     ["spanning-tree vlan 9-11 priority 8192"], {"priority": "8192"}),
    ("l2-vlan-security", 'include "^hostname |^ip dhcp snooping vlan |^ip arp inspection vlan "', [], {}),
])
def test_nxos_vlan_scoped_read_quotes_the_filter(table, command, lines, expected):
    device = SettingsNxos()
    device.body.extend(lines)
    assert cisco_port_settings.observe(device, {"platform": "nxos", "table": table, "key": "10"}) == expected
    assert device.check_queries == ["show running-config | " + command]


@pytest.mark.parametrize("reason", ["Administratively down", "administratively down", "ADMINISTRATIVELY DOWN"])
def test_nxos_interface_status_distinguishes_administrative_down(reason):
    detail = SettingsNxos.detail_template
    assert cisco_port_settings._interface_status(detail, NX_KEY) == "notconnect"
    shutdown = detail.replace("Link not connected", reason).replace("admin state is up", "admin state is down")
    assert cisco_port_settings._interface_status(shutdown, NX_KEY) == "disabled"


def test_nxos_interface_status_requires_exact_interface_name():
    detail = SettingsNxos.detail_template.replace(NX_KEY, NX_KEY.lower(), 1)
    with pytest.raises(Rejected, match="cannot identify the physical interface status"):
        cisco_port_settings._interface_status(detail, NX_KEY)


def test_ios_vlan_filter_preserves_regex_trailing_space():
    device = SettingsIos("iosvl2")
    device.lines.insert(device.lines.index("end"), "spanning-tree vlan 10 priority 8192")
    device.lines.insert(device.lines.index("end"), "spanning-tree vlan-list")
    plan = {"platform": "ios", "table": "stp-vlan-priority", "key": "10"}
    assert cisco_port_settings.observe(device, plan) == {"priority": "8192"}
    assert device.check_queries == [SCOPED_VLAN + "^hostname |^spanning-tree vlan "]


@pytest.mark.parametrize(("changes", "existing"), [
    ({"edge": "disabled"}, None),
    ({"edge": None}, "spanning-tree port type normal"),
    ({"udld": "enable"}, None),
    ({"udld": "disable"}, None),
    ({"udld": None}, "udld enable"),
])
def test_nxos_unverifiable_default_overrides_are_refused(changes, existing):
    device = SettingsNxos()
    device.body.insert(device.body.index("feature scheduler"), "feature udld")
    if existing is not None:
        _, end = device._block("interface " + NX_KEY)
        device.body.insert(end, "  " + existing)
    req = nxos_request(table="l2-guard", key=NX_KEY, changes=changes)
    with pytest.raises(Rejected) as caught:
        engine.build_plan("nxos", device.running().encode(), req, firmware=device.firmware)
    assert caught.value.reason_codes == ["action_unsupported"]


def test_nxos_udld_aggressive_keeps_the_existing_mode():
    device = SettingsNxos()
    device.body.insert(device.body.index("feature scheduler"), "feature udld")
    device._set(NX_KEY, re.compile("^udld "), "udld enable")
    old = device.running()
    req = nxos_request(table="l2-guard", key=NX_KEY, changes={"udld-aggressive": "enabled"})
    plan = engine.build_plan("nxos", old.encode(), req, firmware=device.firmware)
    assert plan["commands"][2:-1] == ["udld aggressive"]
    assert plan["inverse"][2:-1] == ["no udld aggressive"]
    predicted = prediction.snapshot_after(old, plan)
    assert engine.verify(plan, predicted.encode())["result"] == "match"


def test_nxos_vlan_priority_accepts_inactive_vlan_and_blocks_trunk_membership(tmp_path, monkeypatch):
    device, runtime, name, key, request = equipment(tmp_path, monkeypatch, "nxos")
    device.body.extend(["vlan 901", "  name AccessTest"])
    device._set(key, re.compile(r"^switchport access vlan "), "switchport access vlan 901")
    device.saved = device._config()
    measured = FIXTURES / "cisco_port_settings"
    original_query = device.query

    def query(command):
        if command == "show vlan id 901":
            return (measured / "nxos-vlan-901.txt").read_text()
        if command == "show spanning-tree vlan 901":
            return (measured / "nxos-vlan-no-stp-instance.txt").read_text()
        return original_query(command)

    monkeypatch.setattr(device, "query", query)
    req = request(table="stp-vlan-priority", key="901", changes={"priority": 4096}, endpoint_impact="901")
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    device._set("Ethernet1/1", re.compile(r"^switchport trunk allowed vlan "), "switchport trunk allowed vlan 10,20,901")
    device.saved = device._config()
    preview = execute.preview(runtime, name, req)
    assert preview["reason_codes"] == ["port_uplink"], preview
