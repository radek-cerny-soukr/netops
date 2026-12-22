"""FG-53 and FOS-12: the SD-WAN members, rules and health-check server through the Admin executor.

The simulated device holds the system sdwan section of the measured FortiGate-60F 7.6.8 show
(fixtures/fortios_7_6_8_sdwan) and applies the CLI blocks of Admin to it as FortiOS does in the measurement: show omits
the member and rule attributes at their defaults, unset returns to them, a member a health check or a rule names is
not deleted (-23). The planning, the prediction, the rendering, the readback hooks, the rest digest, the safeguard,
the journal and the undo are the production code (execute -> exec_fortios -> access.DeviceAccess over the OpenSSH test
client of fortinet_ssh_fixture).
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from enrollment_helpers import certify
from fake_fortios import DeviceRefused, FakeFortiOS
from test_fortios_tables_registry import approved, ask, runtime_for, undone  # noqa: F401

from netops_admin import plugin_host
from netops_admin import execute, profiles
from netops_core.plugins.ft.plan import fortios, fortios_path_profiles as sdwan, fortios_tables
from netops_admin.errors import Rejected
from netops_admin.prediction import fortios_text
from netops_core.plugins.ft.identity import fortios as l1_fortios

FIXTURES = Path(__file__).parent / "fixtures" / "fortios_7_6_8_sdwan"
DEFAULT_SHOW = (FIXTURES / "sdwan-default.txt").read_text()
DEFAULTS = {"members": {"zone": "virtual-wan-link", "priority": "1", "cost": "0", "status": "enable",
                        "gateway": "0.0.0.0"},
            "service": {"status": "enable"}}
VLAN = "e14r3-s"


class LabSdwan(FakeFortiOS):
    firmware = ("7.6.8", "3744")

    def __init__(self, show=DEFAULT_SHOW):
        super().__init__()
        self.sdwan = l1_fortios.parse(show).section(sdwan.TABLE)
        self.interface_lines = [
            '    edit "wan1"', "        set allowaccess ping https ssh", "    next",
            '    edit "dmz"', '        set ip 192.0.2.1 255.255.255.0', "    next",
            '    edit "%s"' % VLAN, '        set ip 198.51.100.17 255.255.255.248', "        set allowaccess ping",
            '        set interface "dmz"', "        set vlanid 3903", "    next",
            '    edit "mgmt-vlan"', '        set allowaccess ping https', '        set interface "dmz"',
            "        set vlanid 3904", "    next",
            '    edit "used-vlan"', '        set interface "dmz"', "        set vlanid 3905", "    next",
            '    edit "spare-vlan"', '        set interface "dmz"', "        set vlanid 3906", "    next",
        ]
        self.extra_static = ['config router static', '    edit 1', '        set device "used-vlan"', "    next", "end"]

    def sdwan_text(self):
        return "\n".join(["config " + sdwan.TABLE, *fortios_text(self.sdwan, "    "), "end", ""])

    def snapshot(self):
        text = super().snapshot()
        start = text.index("config system interface\n")
        end = text.index("end\n", start) + 4
        interfaces = "\n".join(["config system interface", *self.interface_lines, "end", ""])
        return text[:start] + interfaces + "\n".join(self.extra_static) + "\n" + text[end:] + self.sdwan_text()

    def _run(self, lines, automatic=False):
        if lines[0] != "config " + sdwan.TABLE:
            return super()._run(lines, automatic=automatic)
        section = entry = None
        for number, line in enumerate(lines[1:], 2):
            command, *args = l1_fortios.tokenize(line)
            if command == "config":
                section = self.sdwan.sub.setdefault(args[0], l1_fortios.Node((sdwan.TABLE, args[0]), 0))
                name = args[0]
            elif command == "edit":
                entry = section.entries.setdefault(args[0], l1_fortios.Node((sdwan.TABLE, name, args[0]), 0))
            elif command == "set":
                if DEFAULTS.get(name, {}).get(args[0]) == " ".join(args[1:]):
                    entry.attrs.pop(args[0], None)
                else:
                    entry.attrs[args[0]] = l1_fortios.Attr(tuple(args[1:]), 0)
            elif command == "unset":
                entry.attrs.pop(args[0], None)
            elif command == "delete":
                if name == "members" and sdwan._referencing(self.sdwan, args[0]):
                    raise DeviceRefused(number - 1)  # -23, the entry is used by other entries
                section.entries.pop(args[0])
            elif command == "next":
                entry = None
            elif command == "end" and section is not None:
                if name == "members" and not section.entries:
                    self.sdwan.sub.pop(name)
                section = None
        return len(lines)

    def check_query(self, command):
        if command == "show " + sdwan.TABLE:
            self._fire()
            return self.sdwan_text()
        return super().check_query(command)


@pytest.fixture
def run_sdwan(runtime_for, tmp_path):
    def make(device=None):
        device = device or LabSdwan()
        runtime = runtime_for(tmp_path, device)
        configured = replace(runtime.config.devices["lab"], opt_in=(sdwan.MEMBERS, sdwan.HEALTH, sdwan.SERVICE))
        runtime.config = replace(runtime.config, devices={"lab": configured},
                                 limits={**runtime.config.limits, "changes_per_device_per_hour": 40})
        certify(runtime, device, "lab")
        return runtime
    return make


def member(op="create", changes=None, key="-:1", **extra):
    if changes is None:
        changes = {"interface": VLAN, "gateway": "198.51.100.22"} if op == "create" else {}
    return ask(sdwan.MEMBERS, key, op, changes, **extra)


def reasons(runtime, request_):
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "rejected", preview
    return " ".join(preview["reasons"]), preview.get("reason_codes")


def test_the_sdwan_tables_are_registered_with_shipped_profiles():
    loaded = profiles.load_profiles()
    for table in (sdwan.MEMBERS, sdwan.HEALTH, sdwan.SERVICE):
        assert fortios_tables.hooks(table).parent == (sdwan.TABLE, sdwan.SECTIONS[table])
        assert ("fortios", table) in loaded
    # the SD-WAN settings themselves have no profile: Admin never enables or disables the SD-WAN
    assert ("fortios", sdwan.TABLE) not in loaded
    assert loaded[("fortios", sdwan.HEALTH)].ops == ("update",)
    assert loaded[("fortios", sdwan.SERVICE)].ops == ("update",)


def test_a_member_is_created_updated_and_deleted_with_exact_undo(run_sdwan):
    runtime = run_sdwan()
    initial = runtime.lab.device.snapshot()
    created, before_create = approved(runtime, member())
    assert created["plan"]["commands"] == [
        "config system sdwan", "config members", "edit 1", 'set interface "e14r3-s"', "set gateway 198.51.100.22",
        "next", "end", "end"]
    assert runtime.lab.device.sdwan.section("members").entries["1"].value("interface") == VLAN
    changed, before_change = approved(runtime, member("update", {
        "priority": 7, "cost": 20, "status": "disable", "comment": "e14r3 m2"}))
    assert changed["plan"]["commands"] == [
        "config system sdwan", "config members", "edit 1", "set priority 7", "set cost 20", "set status disable",
        'set comment "e14r3 m2"', "next", "end", "end"]
    assert changed["plan"]["inverse"] == [
        "config system sdwan", "config members", "edit 1", "unset comment", "unset cost", "unset priority",
        "unset status", "next", "end", "end"]
    undone(runtime, changed, before_change)
    removed, before_remove = approved(runtime, member("delete"))
    assert runtime.lab.device.snapshot() == initial
    undone(runtime, removed, before_remove)
    undone(runtime, created, before_create)
    assert runtime.lab.device.snapshot() == initial
    # FortiOS omits the empty members table again (measured): the show equals the default one
    assert runtime.lab.device.sdwan_text() == LabSdwan().sdwan_text()


@pytest.mark.parametrize("interface, expected", [
    ("wan1", "management path"),
    ("mgmt-vlan", "administrative access"),
    ("used-vlan", "is used by router static"),
    ("missing", "missing from the snapshot"),
])
def test_a_member_on_the_management_path_or_in_use_is_refused(run_sdwan, interface, expected):
    runtime = run_sdwan()
    text, _ = reasons(runtime, member(changes={"interface": interface}))
    assert expected in text
    assert runtime.lab.device.applied_blocks == []


def test_an_interface_is_a_member_once_and_a_zone_must_exist(run_sdwan):
    runtime = run_sdwan()
    approved(runtime, member())
    text, _ = reasons(runtime, member(key="-:2"))
    assert "already an SD-WAN member" in text  # FortiOS: -15 Duplicated with entry 1 (measured)
    text, _ = reasons(runtime, member(key="-:3", changes={"interface": VLAN, "zone": "nowhere"}))
    assert "zone nowhere does not exist" in text


def test_a_member_named_by_a_rule_or_health_check_is_not_deleted(run_sdwan):
    device = LabSdwan((FIXTURES / "sdwan-member-rule.txt").read_text())
    runtime = run_sdwan(device)
    text, _ = reasons(runtime, member("delete"))
    assert "used by service 1 (priority-members)" in text
    assert runtime.lab.device.applied_blocks == []


def test_an_enabled_sdwan_needs_endpoint_impact(run_sdwan):
    device = LabSdwan((FIXTURES / "sdwan-member-rule.txt").read_text())
    device.sdwan.attrs["status"] = l1_fortios.Attr(("enable",), 0)
    runtime = run_sdwan(device)
    _, codes = reasons(runtime, member("update", {"cost": 5}))
    assert codes == [sdwan.IMPACT_CODE]
    record, before = approved(runtime, member("update", {"cost": 5}, endpoint_impact="-:1"))
    undone(runtime, record, before)
    _, codes = reasons(runtime, ask(sdwan.SERVICE, "-:1", "update", {"status": "disable"}))
    assert codes == [sdwan.IMPACT_CODE]


def test_the_health_check_server_changes_and_returns_with_its_sla(run_sdwan):
    runtime = run_sdwan()
    initial = runtime.lab.device.snapshot()
    request_ = ask(sdwan.HEALTH, "-:Default_Gmail", "update", {"server": "mail.example.com 192.0.2.53"})
    record, before = approved(runtime, request_)
    assert record["plan"]["commands"] == [
        "config system sdwan", "config health-check", 'edit "Default_Gmail"', 'set server "mail.example.com" "192.0.2.53"',
        "next", "end", "end"]
    assert record["plan"]["inverse"][3] == 'set server "mail.example.com"'
    gmail = runtime.lab.device.sdwan.section("health-check").entries["Default_Gmail"]
    assert gmail.attrs["server"].values == ("mail.example.com", "192.0.2.53") and "sla" in gmail.sub
    undone(runtime, record, before)
    assert runtime.lab.device.snapshot() == initial


def test_a_health_check_with_a_space_in_its_name_is_addressed_quoted(run_sdwan):
    runtime = run_sdwan()
    record, before = approved(runtime, ask(sdwan.HEALTH, "-:Default_Google Search", "update",
                                           {"server": "www.example.com"}))
    assert record["plan"]["commands"][2] == 'edit "Default_Google Search"'
    undone(runtime, record, before)


@pytest.mark.parametrize("key, server, expected", [
    ("-:Default_DNS", "192.0.2.53", "system-dns enable"),
    ("-:Default_Gmail", "a.example b.example c.example", "server"),
])
def test_health_check_refusals(run_sdwan, key, server, expected):
    runtime = run_sdwan()
    text, _ = reasons(runtime, ask(sdwan.HEALTH, key, "update", {"server": server}))
    assert expected in text
    assert runtime.lab.device.applied_blocks == []


def test_a_health_check_with_a_password_is_out_of_scope(run_sdwan):
    device = LabSdwan()
    gmail = device.sdwan.section("health-check").entries["Default_Gmail"]
    gmail.attrs["password"] = l1_fortios.Attr(("ENC", "c2VjcmV0"), 0)
    runtime = run_sdwan(device)
    preview = execute.preview(runtime, "lab", ask(sdwan.HEALTH, "-:Default_Gmail", "update", {"server": "x.example"}))
    assert preview["result"] == "rejected"
    assert "c2VjcmV0" not in str(preview)


def test_a_rule_changes_status_and_member_order_with_exact_undo(run_sdwan):
    device = LabSdwan((FIXTURES / "sdwan-member-rule.txt").read_text())
    runtime = run_sdwan(device)
    initial = runtime.lab.device.snapshot()
    disabled, before = approved(runtime, ask(sdwan.SERVICE, "-:1", "update", {"status": "disable"}))
    assert disabled["plan"]["commands"][3] == "set status disable"
    assert disabled["plan"]["inverse"][3] == "set status enable"
    undone(runtime, disabled, before)
    second, before_second = approved(runtime, member(key="-:2", changes={"interface": "spare-vlan"}))
    order, before_order = approved(runtime, ask(sdwan.SERVICE, "-:1", "update", {"priority-members": "2 1"}))
    assert order["plan"]["commands"][3] == "set priority-members 2 1"
    assert runtime.lab.device.sdwan.section("service").entries["1"].values("priority-members") == ("2", "1")
    undone(runtime, order, before_order)
    undone(runtime, second, before_second)
    assert runtime.lab.device.snapshot() == initial
    text, _ = reasons(runtime, ask(sdwan.SERVICE, "-:1", "update", {"priority-members": "1 9"}))
    assert "do not exist: 9" in text


def test_the_rest_digest_keeps_the_sla_of_the_health_check():
    snapshot = fortios.load(LabSdwan().snapshot(), "7.6.8 build3744", requests=plugin_host.host().request)
    changed = LabSdwan()
    sla = changed.sdwan.section("health-check").entries["Default_Gmail"].section("sla").entries["1"]
    sla.attrs["latency-threshold"] = l1_fortios.Attr(("300",), 0)
    other = fortios.load(changed.snapshot(), "7.6.8 build3744", requests=plugin_host.host().request)
    assert (snapshot.rest_digest(sdwan.HEALTH, "-:Default_Gmail")
            != other.rest_digest(sdwan.HEALTH, "-:Default_Gmail"))


@pytest.mark.parametrize("request_", [member(), ask(sdwan.HEALTH, "-:Default_Gmail", "update", {"server": "x.example"})])
def test_apply_without_the_approved_preview_is_refused(run_sdwan, request_):
    runtime = run_sdwan()
    with pytest.raises(Rejected, match="plan_sha256"):
        execute.apply(runtime, "lab", request_)
    assert runtime.lab.device.applied_blocks == []


def _probing(members=None, status=None, interface=None):
    """The measured show with member 1 and its rule; the rule is left out (it would name the member too), the health
    check Default_Gmail probes the given members (set members, measured r3), the member may sit on another interface."""
    device = LabSdwan((FIXTURES / "sdwan-member-rule.txt").read_text())
    device.sdwan.sub.pop("service")
    if interface is not None:
        device.sdwan.section("members").entries["1"].attrs["interface"] = l1_fortios.Attr((interface,), 0)
    if members is not None:
        gmail = device.sdwan.section("health-check").entries["Default_Gmail"]
        gmail.attrs["members"] = l1_fortios.Attr(tuple(members.split()), 0)
    if status is not None:
        device.sdwan.attrs["status"] = l1_fortios.Attr((status,), 0)
    return device


GMAIL = {"server": "mail.example.com 192.0.2.53"}


@pytest.mark.parametrize("members, status", [("1", None), ("1", "enable"), (None, "enable"), ("0", "enable")])
def test_the_server_of_a_health_check_probing_a_management_member_is_refused(run_sdwan, members, status):
    """E14 r6 blocking 2: a failing probe server drops the SLA and, with update-static-route enable (the default),
    withdraws the static routes through the probed member. A health check that probes a member on the management path
    is not changed, also with endpoint_impact; members 0 or none of an enabled SD-WAN probe every member."""
    runtime = run_sdwan(_probing(members, status, interface="mgmt-vlan"))
    text, _ = reasons(runtime, ask(sdwan.HEALTH, "-:Default_Gmail", "update", GMAIL, endpoint_impact="-:Default_Gmail"))
    assert "interface mgmt-vlan allows administrative access (https)" in text
    assert runtime.lab.device.applied_blocks == []


def test_the_server_of_a_health_check_probing_a_protected_member_is_refused(run_sdwan):
    runtime = run_sdwan(_probing("1", "enable", interface="wan1"))
    text, _ = reasons(runtime, ask(sdwan.HEALTH, "-:Default_Gmail", "update", GMAIL, endpoint_impact="-:Default_Gmail"))
    assert "interface wan1 is on the management path" in text
    assert runtime.lab.device.applied_blocks == []


def test_a_health_check_naming_a_member_that_does_not_exist_is_refused(run_sdwan):
    runtime = run_sdwan(_probing("7"))
    text, _ = reasons(runtime, ask(sdwan.HEALTH, "-:Default_Gmail", "update", GMAIL))
    assert "names SD-WAN member 7, which does not exist" in text


@pytest.mark.parametrize("members, status", [("1", None), ("1", "enable"), (None, "enable"), (None, None)])
def test_the_server_of_a_health_check_probing_members_off_the_management_path_changes(run_sdwan, members, status):
    """The member 1 on the test VLAN is off the management path: the server changes (with endpoint_impact while the
    SD-WAN is enabled and the health check names members) and returns by its undo. Members none of a disabled SD-WAN
    probe nothing."""
    runtime = run_sdwan(_probing(members, status))
    initial = runtime.lab.device.snapshot()
    impact = {"endpoint_impact": "-:Default_Gmail"} if status == "enable" and members else {}
    record, before = approved(runtime, ask(sdwan.HEALTH, "-:Default_Gmail", "update", GMAIL, **impact))
    undone(runtime, record, before)
    assert runtime.lab.device.snapshot() == initial


def test_members_none_of_a_disabled_sdwan_probe_no_management_member(run_sdwan):
    runtime = run_sdwan(_probing(None, None, interface="mgmt-vlan"))
    record, before = approved(runtime, ask(sdwan.HEALTH, "-:Default_Gmail", "update", GMAIL))
    undone(runtime, record, before)
