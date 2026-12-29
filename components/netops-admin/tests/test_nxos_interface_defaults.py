"""NX-OS prints the admin state of a port only when it is not the default one. A routed port is down by default, a
switched port only with "system default switchport shutdown". The configuration and the check account must agree."""
from __future__ import annotations

import re

import pytest
from approved_apply import approved_apply
from fake_ios import NODES, FakeIos
from fake_nxos import FIRMWARE, FakeNxos, fixture
from test_ios import baseline, request as ios_request
from test_nxos import BASELINE, KEY, make_runtime, request, steps

from netops_admin import enrollment, execute, plugin_host, prediction
from netops_admin.engine import build_plan
from netops_admin.errors import Rejected
from netops_core import registry
from netops_core.api import Family

ios = plugin_host.cisco_layer("plan.ios")
nxos = plugin_host.cisco_layer("plan.nxos")
exec_module = registry.layer(Family.CISCO, "adapter.exec_nxos")

L2_DEFAULT = "system default switchport shutdown"
ROUTED = ("no switchport", "ip address 198.51.100.9/30")
DISABLED = {"admin-state": "disabled"}
# name: (lines of the port, the switch has L2_DEFAULT, admin state)
PORTS = {
    "routed": (ROUTED, False, DISABLED),
    "routed-no-shutdown": ((*ROUTED, "no shutdown"), False, {}),
    "routed-shutdown": ((*ROUTED, "shutdown"), False, DISABLED),
    "switched": ((), False, {}),
    "switched-shutdown": (("shutdown",), False, DISABLED),
    "switched-default-down": ((), True, DISABLED),
    "switched-default-down-no-shutdown": (("no shutdown",), True, {}),
    "switched-default-down-shutdown": (("shutdown",), True, DISABLED),
}
# what the device really prints: an explicit line equal to the default does not appear
PRINTED = [name for name in PORTS if name not in ("routed-shutdown", "switched-default-down-shutdown")]


class DefaultsNxos(FakeNxos):
    """FakeNxos with the default admin state of the port: only the other state is printed."""

    def __init__(self, name):
        super().__init__()
        lines, default_down, _state = PORTS[name]
        if default_down:
            self.body.insert(self.body.index("feature scheduler"), L2_DEFAULT)
        start, end = self._block("interface " + KEY)
        self.body[start + 1:end] = ["  " + line for line in lines]
        self.saved = self._config()

    def routed(self):
        return "no switchport" in self.interface(KEY)

    def down(self):
        lines = self.interface(KEY)
        return "shutdown" in lines or "no shutdown" not in lines and (self.routed() or L2_DEFAULT in self.body)

    def _interface_line(self, name, words, line):
        if name == KEY and words in (["shutdown"], ["no", "shutdown"]):
            self._set(name, re.compile(r"^(?:no )?shutdown$"))
            if self.down() != (words == ["shutdown"]):
                start, end = self._block("interface " + KEY)
                self.body.insert(end, "  " + line.strip())
            return ""
        return super()._interface_line(name, words, line)

    def _interface_query(self, command):
        if command == "show interface %s status" % KEY:
            table = fixture("show-interface-Eth1-48-status__baseline.txt").rstrip("\n").split("\n")
            table[-1] = "%-14s%-19s%-10s%-10sauto    auto    10g" % (
                "Eth1/48", "--", "disabled" if self.down() else "notconnec", "routed" if self.routed() else "1")
            return "\n".join(table) + "\n"
        if command == "show interface " + KEY and self.routed():
            text = fixture("show-interface-Eth1-48__routed-disabled.txt")
            if not self.down():
                text = text.replace("(Administratively down)", "(Link not connected)").replace(
                    "admin state is down", "admin state is up")
            return text
        if command == "show interface %s switchport" % KEY and self.routed():
            return fixture("show-interface-Eth1-48-switchport__routed.txt")
        return super()._interface_query(command)


@pytest.fixture
def port(monkeypatch):
    def make(name):
        fake = DefaultsNxos(name)
        monkeypatch.setattr(exec_module, "PAUSE", fake.advance)
        return fake

    return make


@pytest.mark.parametrize("name", PORTS)
def test_both_tables_read_the_same_admin_state(name):
    fake = DefaultsNxos(name)
    snapshot = nxos.load(fake.running(), FIRMWARE)
    for table in ("interface", "l3-interface", "port-bounce"):
        state = snapshot.entries(table)[KEY].attributes
        assert {key: value for key, value in state.items() if key == "admin-state"} == PORTS[name][2], table


@pytest.mark.parametrize("nested, state", [("no shutdown", DISABLED), ("shutdown", DISABLED)])
def test_the_shutdown_line_of_a_nested_block_is_not_the_state_of_the_port(nested, state):
    text = BASELINE.replace("interface %s\n" % KEY, "interface %s\n  no switchport\n  vrrpv3 1 address-family ipv4\n"
                            "    %s\n" % (KEY, nested))
    snapshot = nxos.load(text, FIRMWARE)
    assert snapshot.entries("interface")[KEY].attributes == state
    assert snapshot.entries("l3-interface")[KEY].attributes == {"mode": "routed", **state}


@pytest.mark.parametrize("name", PRINTED)
def test_enrollment_with_the_probe(tmp_path, port, name):
    device = port(name)
    before = device._config()
    runtime = make_runtime(tmp_path, device)
    runtime.notifier = lambda record: "sent"
    runtime.store.clear_enrollment("lab-nxos")
    record = enrollment.run(runtime, "lab-nxos", KEY)
    assert record["result"] == "reverted" and record["reason"] == "enrollment self-test", steps(record)
    assert record.get("enrollment") == "valid", steps(record)
    assert device._config() == before and device.clean()


@pytest.mark.parametrize("name", PRINTED)
def test_description_change_and_undo(tmp_path, port, name):
    device = port(name)
    before = device._config()
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "lab-nxos", request())
    assert record["result"] == "confirmed", (record["reason"], steps(record))
    state = PORTS[name][2]
    assert record["plan"]["predicted"] == {"before": state, "after": {**state, "description": "netops-c6b-test"}}
    assert device.applied_blocks[1] == ["configure terminal", "interface " + KEY, "description netops-c6b-test", "end"]
    undone = execute.undo(runtime, record["change_id"], "return the description")
    assert undone["result"] == "confirmed", (undone["reason"], steps(undone))
    assert undone["plan"]["commands"] == ["configure terminal", "interface " + KEY, "no description", "end"]
    assert device._config() == before and device.clean()


@pytest.mark.parametrize("table, name", [
    ("interface", "switched"), ("interface", "switched-shutdown"), ("interface", "switched-default-down"),
    ("interface", "switched-default-down-no-shutdown"),
    ("l3-interface", "routed"), ("l3-interface", "routed-no-shutdown"),
])
def test_admin_state_change_and_undo(tmp_path, port, table, name):
    device = port(name)
    before, down = device._config(), device.down()
    runtime = make_runtime(tmp_path, device)
    wanted = "enabled" if down else "disabled"
    record = approved_apply(runtime, "lab-nxos", request(table=table, changes={"admin-state": wanted}))
    assert record["result"] == "confirmed", (record["reason"], steps(record))
    lines = ["no shutdown", "shutdown"] if down else ["shutdown", "no shutdown"]
    assert record["plan"]["commands"] == ["configure terminal", "interface " + KEY, lines[0], "end"]
    assert device.down() is not down
    undone = execute.undo(runtime, record["change_id"], "return the admin state")
    assert undone["result"] == "confirmed", (undone["reason"], steps(undone))
    assert undone["plan"]["commands"] == ["configure terminal", "interface " + KEY, lines[1], "end"]
    assert device._config() == before and device.clean()


@pytest.mark.parametrize("name, wanted", [("routed", "enabled"), ("routed-no-shutdown", "disabled")])
def test_the_interface_table_still_refuses_the_admin_state_of_a_routed_port(name, wanted):
    with pytest.raises(Rejected) as caught:
        build_plan("nxos", DefaultsNxos(name).running().encode(), request(changes={"admin-state": wanted}),
                   firmware=FIRMWARE)
    assert caught.value.reason_codes == ["port_routed"]


@pytest.mark.parametrize("name", PRINTED)
def test_the_predicted_configuration_is_what_the_device_prints(name):
    device = DefaultsNxos(name)
    changes = [{"description": "netops-c6b-test"}]
    if not device.routed():
        changes.append({"admin-state": "enabled" if device.down() else "disabled"})
    for change in changes:
        text = device.running()
        plan = build_plan("nxos", text.encode(), request(changes=change), firmware=FIRMWARE)
        predicted = nxos.load(prediction.snapshot_after(text, plan), FIRMWARE)
        for line in plan["commands"][2:-1]:
            device._interface_line(KEY, line.split(), line)
        assert sorted(predicted.interface_lines(KEY)) == sorted(device.interface(KEY))


def test_bounce_refuses_a_port_that_is_down_by_default():
    with pytest.raises(Rejected) as caught:
        build_plan("nxos", DefaultsNxos("switched-default-down").running().encode(),
                   request(table="port-bounce", changes={"admin-state": "disabled"}), firmware=FIRMWARE)
    assert caught.value.reason_codes == ["port_disabled"]


@pytest.mark.parametrize("node", NODES)
@pytest.mark.parametrize("lines, state", [
    ((), {}), (("no switchport",), {}), (("shutdown",), DISABLED), (("no switchport", "shutdown"), DISABLED),
])
def test_ios_and_ios_xe_ports_are_up_without_a_shutdown_line(node, lines, state):
    device = FakeIos(node)
    header = "interface %s\n" % device.port
    text = baseline(node)
    assert header in text
    start = text.index(header) + len(header)
    end = text.index("!", start)
    text = text[:start] + "".join(" %s\n" % line for line in lines) + text[end:]
    snapshot = ios.load(text, device.firmware)
    assert snapshot.entries("interface")[device.port].attributes == state
    plan = build_plan(device.platform, text.encode(), ios_request(device), firmware=device.firmware)
    assert plan["predicted"]["before"] == state
    assert plan["commands"] == ["configure terminal", "interface " + device.port, "description netops-c45-test", "end"]
