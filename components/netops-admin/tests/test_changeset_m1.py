"""M1 on the measured FortiOS and ExtremeXOS transport simulators."""
from copy import deepcopy
from difflib import unified_diff
import json
import re

import pytest

from changeset_vlan_support import SwitchUnavailable, batch, document, event, lab_runtime, step
from fake_fortios_a1 import SERVER, RANGE, tables
from fake_fortios_net import FakeFortiOSNet, fixture as net_capture, parse_table
from fake_fortios_tables import TablesMixin
from netops_admin import execute
from netops_core.plugins.ft.plan import fortios
from netops_admin.access import AccessError
from netops_admin.changeset import run
from netops_admin.errors import Rejected
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.request import parse_request
from netops_core.plugins.ft.identity.fortios import tokenize
from test_execute import make_runtime as fortios_runtime
from test_execute_exos import make_runtime as exos_runtime
from test_exos_switch_rest import G43Exos
from test_fortios_firewall_commit import Lab as FirewallLab
from test_fortios_switch_vlans import SERIAL, capture
from test_fortios_switch_ports import FIXTURES as SWITCH_FIXTURES

FG, X435 = "lab", "sw"
VLAN, ISO, TARGET = "netops-m1", "netops-m1-iso", SERIAL + ":port6"
ENDPOINT = "192.0.2.1 255.255.255.0"
DHCP_ID, POLICY_ID = "63", "3913"
BACK = "Return the isolated client VLAN"
ELRP = f"configure elrp-client periodic vlan {ISO} ports 7 interval 5000 milliseconds log"


class FortiLink(TablesMixin, FakeFortiOSNet, FirewallLab):
    def __init__(self):
        FirewallLab.__init__(self)
        self.policies.pop("8")
        self.interfaces = []
        self.net = {"system interface": parse_table(net_capture("show-system-interface__baseline.txt")),
                    "router static": parse_table(net_capture("show-router-static__baseline.txt"))}
        self.net["system interface"]["test-egress"] = {
            "attrs": {"vdom": "root", "ip": "198.51.100.1 255.255.255.0", "snmp-index": "99"}, "nested": []}
        self._tables_init({SERVER: tables(server=False)[SERVER]})
        self.services["ALL"] = {}
        self.port = {"status": "down", "vlan": "_default", "allowed-vlans": "quarantine",
                     "untagged-vlans": "quarantine"}
        self.port_trunk = False
        self.port_bridge = False

    def dhcp(self):
        return self.tables_snapshot()

    def port_text(self):
        marker = '            edit "port6"\n'
        text = (SWITCH_FIXTURES / "managed-vlans.txt").read_text()
        start = text.index(marker) + len(marker)
        end = text.index("            next", start)
        fields = ("status", "vlan", "allowed-vlans", "untagged-vlans", "allowed-vlans-all", "description")
        rows = "".join("                set %s %s\n" % (
            name, self.port[name] if name in ("status", "allowed-vlans-all") else
            " ".join(f'"{token}"' for token in self.port[name].split())) for name in fields if name in self.port)
        return text[:start] + rows + text[end:]

    def snapshot(self):
        return super().snapshot() + self.port_text()

    def _run(self, lines, automatic=False):
        if automatic:
            blocks = self._blocks(lines)
            if len(blocks) > 1:
                return sum(self._run(block, automatic=True) for block in blocks)
        if lines[0] == "config " + fortios.MANAGED_SWITCH:
            for raw in lines[4:-4]:
                op, key, *values = tokenize(raw.strip())
                if op == "unset" or (key, values) == ("status", ["up"]):
                    self.port.pop(key, None)
                else:
                    self.port[key] = " ".join(values)
            return len(lines)
        count = self.tables_run(lines, automatic)
        return super()._run(lines, automatic) if count is None else count

    def check_query(self, command):
        if command == f"show {fortios.MANAGED_SWITCH} {SERIAL}":
            return self.port_text()
        if command == f"{exec_fortios.SWITCH_INFO} trunk status {SERIAL}":
            return capture("trunk").replace("port1", "port6") if self.port_trunk else capture("trunk")
        if command == f"{exec_fortios.SWITCH_INFO} mac-table {SERIAL}":
            return capture("mac")
        if command == f"{exec_fortios.SWITCH_INFO} port-stats {SERIAL} port6":
            text = capture("port5").replace("port5", "port6")
            return (text.replace("SW Admin up", "SW Admin down") if self.port.get("status") == "down"
                    else text.replace("line protocol is down", "line protocol is up"))
        if command == f"{exec_fortios.SWITCH_INFO} lldp neighbors-summary {SERIAL}":
            capabilities, med = ("B", "Network") if self.port_bridge else ("-", "-")
            return re.sub(r"(?m)^  port6 .*", f"  port6  Up  host05  120  {capabilities}  {med}  8", capture("lldp"))
        if (answer := self.tables_show(command)) is not None:
            return answer
        return super().check_query(command)


class IsolatedExtreme(G43Exos):
    def __init__(self):
        super().__init__()
        self.vlans[ISO] = {"tag": "3912"}
        self.native["7"], self.native["8"] = ISO, None

    def answer(self, command):
        answer = super().answer(command)
        if command == "show ports 8 configuration no-refresh":
            return re.sub(r"(?m)^(8\s+VR-Default\s+E\s+)R\b", r"\g<1>A", answer)
        return answer

    def snapshot(self):
        return super().snapshot() + "# Module elrp configuration.\n" + ELRP + "\n"


@pytest.fixture
def topology(tmp_path):
    fw, sw = FortiLink(), IsolatedExtreme()
    runtime, fakes = lab_runtime(
        (fortios_runtime(tmp_path / "forti", fw, protected={"system interface": ["wan1"]},
                         opt_in=(fortios.INTERFACE_TABLE, fortios.POLICY_TABLE, "router static")), fw),
        (exos_runtime(tmp_path / "extreme", sw), sw),
    )
    return runtime, fakes


def segment(identifier="m1-segment-202611270905-1"):
    return document(identifier,
                    step(FG, fortios.INTERFACE_TABLE, "create", VLAN, {
                        "vdom": "root", "interface": "fortilink", "vlanid": 3913, "ip": ENDPOINT, "allowaccess": "ping"}),
                    step(X435, "vlan", "create", VLAN, {"tag": 3913, "tagged-ports": ["8"]}))


def access():
    return document("m1-access-202611270905-1",
                    step(FG, fortios.SWITCH_PORT, "update", TARGET, {"allowed-vlans": ["quarantine", VLAN]}, TARGET),
                    step(X435, "vlan", "update", VLAN, {"tagged-ports": ["7", "8"]}))


def ordinary(runtime, item, suffix):
    req = parse_request(json.dumps(dict(item, reason="Prepare isolated VLAN", user_request="Approved simulation",
                                        request_id="m1-step-" + suffix)).encode())
    p = execute.preview(runtime, FG, req)
    assert p["result"] == "ready", p
    written = execute.apply(runtime, FG, req, expected_plan_sha256=p["plan_sha256"])
    assert written["result"] == "confirmed" and written.get("reason") is None, written
    return written


def confirm(runtime, doc):
    approved = run.preview(runtime, doc, issue=False)
    assert approved["result"] == "ready", approved
    result = run.apply(runtime, doc, approved["changeset_sha256"], ticket=False)
    assert result["result"] == "confirmed", result
    return result


def return_changeset(runtime, doc, indices):
    p = run.undo_preview(runtime, doc["changeset_id"], BACK, issue=False)
    assert p["result"] == "ready" and not p["manual_steps"], p
    assert [item["index"] for item in p["steps"]] == indices
    result = run.undo(runtime, doc["changeset_id"], BACK, p["changeset_undo_sha256"], ticket=False)
    assert result["result"] == "reverted", result


def return_ordinary(runtime, operation):
    identifier = operation["change_id"]
    p = execute.preview_undo(runtime, identifier, BACK, issue=True)
    assert p["result"] == "ready", p
    result = execute.undo(runtime, identifier, BACK, expected_plan_sha256=p["plan_sha256"])
    assert result["result"] == "confirmed" and result.get("reason") is None, result


def test_tag_only_segment_access_and_dependency_ordered_return(topology):
    runtime, fakes = topology
    fw, sw = fakes[FG], fakes[X435]
    before = (fw.snapshot(), sw.snapshot())
    activated = ordinary(runtime, step(FG, fortios.SWITCH_PORT, "update", TARGET, {"status": "up"}, TARGET), "activate")
    a = confirm(runtime, segment())
    assert sw.native["7"] == ISO and sw.native["8"] is None
    assert sw.tagged["7"] == set() and sw.tagged["8"] == {VLAN}
    assert VLAN in fw.net["system interface"]

    dhcp = ordinary(runtime, step(FG, SERVER, "create", DHCP_ID, {
        "status": "disable", "interface": VLAN, "default-gateway": "192.0.2.1", "netmask": "255.255.255.0"}), "dhcp")
    pool = ordinary(runtime, step(FG, RANGE, "create", DHCP_ID + ":1", {
        "start-ip": "192.0.2.100", "end-ip": "192.0.2.149"}), "pool")
    enabled = ordinary(runtime, step(FG, SERVER, "update", DHCP_ID, {"status": "enable"}, DHCP_ID), "enable")
    objects = batch(FG, step(FG, fortios.ADDRESS_TABLE, "create", VLAN + "-net", {
        "type": "ipmask", "subnet": "192.0.2.0 255.255.255.0"}),
        step(FG, fortios.POLICY_TABLE, "create", POLICY_ID, {
            "name": VLAN, "srcintf": [VLAN], "dstintf": ["test-egress"], "srcaddr": [VLAN + "-net"],
            "dstaddr": ["all"], "service": ["ALL"], "schedule": "always", "action": "deny", "logtraffic": "all",
            "status": "enable"}, POLICY_ID))
    policy = ordinary(runtime, objects, "policy")
    assert policy["plan"]["batch_steps"][1]["endpoint_impact"] == POLICY_ID
    b = confirm(runtime, access())
    assert (sw.native["7"], sw.native["8"], sw.tagged["7"], sw.tagged["8"]) == (ISO, None, {VLAN}, {VLAN})
    assert fw.port == {"vlan": "_default", "allowed-vlans": VLAN + " quarantine", "untagged-vlans": "quarantine"}
    assert ELRP in sw.snapshot().splitlines()
    assert [row["index"] for row in a["steps"]] == [1, 2] == [row["index"] for row in b["steps"]]

    return_changeset(runtime, access(), [2, 1])
    assert sw.tagged["7"] == set() and sw.tagged["8"] == {VLAN}
    for operation in (policy, enabled, pool, dhcp):
        return_ordinary(runtime, operation)
    return_changeset(runtime, segment(), [2, 1])
    return_ordinary(runtime, activated)
    for starting, restored in zip(before, (fw.snapshot(), sw.snapshot())):
        assert starting == restored, "\n".join(unified_diff(starting.splitlines(), restored.splitlines(), n=0))
    assert not sw.unsaved and sw.saves == 4
    for record in runtime.store.records():
        if record["device"] == X435:
            assert event(record, "configuration_saved")
            lines = record["plan"]["commands"] + record["plan"]["inverse"]
            assert not any("Default" in line or "untagged" in line for line in lines)


def test_b1_requires_fortilink_vlan_before_any_write(topology):
    runtime, fakes = topology
    answer = run.preview(runtime, access(), issue=False)
    assert answer["result"] == "rejected" and answer["steps"][0]["index"] == 1
    assert answer["reason_codes"] == ["fortiswitch_vlan_invalid"]
    assert not any(fake.applied_blocks for fake in fakes.values()) and not runtime.store.records()


@pytest.mark.parametrize("listing,expected", [
    # complete rows in the measured show vlan layout (fixtures/exos_switch_rest/x440__show-vlan.out)
    ("netops-m1-iso   3912 ---------------------------------------   ANY    1 /1   VR-Default\n"
     "Total number of VLAN(s) : 1\n", None),
    ("netops-m1-iso   3912 ---------------------------------------   ANY    1 /1   VR-Default\n"
     "netops-m1       3913 ---------------------------------------   ANY    1 /1   VR-Default\n"
     "Total number of VLAN(s) : 2\n", "exos_vlan_state_unreadable"),
    ("netops-m1-iso   3912 ---------------------------------------   ANY    1 /1   VR-Default\n"
     "Total number of VLAN(s) : 2\n", "exos_vlan_state_unreadable"),
    (None, "exos_vlan_state_unreadable"),
])
def test_x435_vlan_prefix_readback(topology, monkeypatch, listing, expected):
    runtime, fakes = topology
    switch = fakes[X435]
    answer = switch.check_query

    def resolve(command):
        if command == f"show vlan {VLAN}" and VLAN not in switch.vlans:
            # X435 acceptance readback, m1-exos-resolution.log.
            return ("VLAN Interface with name netops-m1-iso created by user\n"
                    "Admin State:\t Enabled     Tagging:\t802.1Q Tag 3912\n")
        if command == "show vlan":
            if listing is None:
                raise AccessError("simulated VLAN listing timeout")
            return "Name            VID  Protocol Addr       Flags                         Proto  Ports  Virtual\n" + listing
        return answer(command)

    monkeypatch.setattr(switch, "check_query", resolve)
    result = run.preview(runtime, segment(), issue=False)
    if expected is None:
        assert result["result"] == "ready", result
    else:
        assert result["result"] == "rejected", result
        assert result["reason_codes"] == result["steps"][1]["reason_codes"] == [expected], result
    assert not switch.applied_blocks


@pytest.mark.parametrize("risk,code", [("port_trunk", "port_protected"), ("port_bridge", "port_protected")])
def test_b1_refuses_an_uplink_or_bridge_before_write(topology, risk, code):
    runtime, fakes = topology
    fw = fakes[FG]
    ordinary(runtime, step(FG, fortios.SWITCH_PORT, "update", TARGET, {"status": "up"}, TARGET), "activate")
    confirm(runtime, segment())
    before = deepcopy(fw.applied_blocks)
    setattr(fw, risk, True)
    answer = run.preview(runtime, access(), issue=False)
    assert answer["result"] == "rejected" and answer["reason_codes"] == [code]
    assert fw.applied_blocks == before


def test_b1_refuses_a_fortiswitch_port_added_to_a_lag_after_approval(topology):
    runtime, fakes = topology
    fw = fakes[FG]
    confirm(runtime, segment())
    doc = access()
    approved = run.preview(runtime, doc, issue=False)
    assert approved["result"] == "ready", approved
    before = {name: deepcopy(fake.applied_blocks) for name, fake in fakes.items()}
    fw.port_trunk = True
    applied = run.apply(runtime, doc, approved["changeset_sha256"], ticket=False)
    assert applied["result"] == "rejected" and applied["stopped_at"] == 1, applied
    assert applied["reason_codes"] == ["port_protected"], applied
    assert applied["steps"][1]["state"] == "not-run"
    assert {name: fake.applied_blocks for name, fake in fakes.items()} == before


def test_n1_old_approval_is_refused_before_any_write(topology):
    runtime, fakes = topology
    first = segment("m1-n1-202611270905-1")
    p = run.preview(runtime, first, issue=False)
    assert p["result"] == "ready", p
    second = deepcopy(first)
    second["steps"].reverse()
    q = run.preview(runtime, second, issue=False)
    assert q["result"] == "ready" and p["changeset_sha256"] != q["changeset_sha256"], q
    with pytest.raises(Rejected) as caught:
        run.apply(runtime, second, p["changeset_sha256"], ticket=False)
    assert caught.value.reason_codes == ["changeset_plan_changed"]
    assert caught.value.reason_details[0]["first_different_step"] == "order"
    assert not runtime.store.records() and not any(fake.applied_blocks for fake in fakes.values())


@pytest.mark.parametrize("failure,code", [
    ("collision", "vlan_in_use"),
    (AccessError, "state_unreadable"),
    (OSError, "state_unreadable"),
    (EOFError, "state_unreadable"),
])
def test_n2_n3_stop_on_x435_before_write_and_only_fg_returns(topology, failure, code):
    runtime, fakes = topology
    fw, sw = fakes[FG], fakes[X435]
    before = (fw.snapshot(), sw.snapshot())
    doc = segment("m1-ns-202611270905-1")
    p = run.preview(runtime, doc, issue=False)
    assert p["result"] == "ready", p
    if failure == "collision":
        sw.vlans[VLAN] = {"tag": "3913"}
        assert not sw.unsaved
    else:
        fakes[X435] = SwitchUnavailable(failure)
    applied = run.apply(runtime, doc, p["changeset_sha256"], ticket=False)
    assert (applied["result"], applied["stopped_at"]) == ("unknown", 2), applied
    assert applied["steps"][0]["state"] == "confirmed"
    assert applied["steps"][1]["no_operation"] and applied["reason_codes"] == [code]
    assert runtime.store.request(doc["changeset_id"] + ":02") is None and sw.applied_blocks == []
    if failure == "collision":
        del sw.vlans[VLAN]
    else:
        fakes[X435] = sw
    return_changeset(runtime, doc, [1])
    assert (fw.snapshot(), sw.snapshot()) == before


def test_create_fortios_non_vlan_interface_is_refused_by_the_profile(topology):
    runtime, fakes = topology
    for changes, reason, code in [
        ({"vdom": "root", "type": "loopback", "ip": ENDPOINT}, "attribute type is not in the profile",
         "attribute_unsupported"),
        ({"vdom": "root", "ip": ENDPOINT}, "create needs interface, vlanid", "value_invalid"),
    ]:
        request = parse_request(json.dumps(dict(step(FG, fortios.INTERFACE_TABLE, "create", "lo1", changes),
                                                reason="Check the interface profile", user_request="Simulate a loopback",
                                                request_id="m1-loopback")).encode())
        answer = execute.preview(runtime, FG, request)
        assert answer["result"] == "rejected" and reason in " ".join(answer["reasons"]), answer
        assert answer["reason_codes"] == [code], answer
    assert not runtime.store.records() and not fakes[FG].applied_blocks


@pytest.mark.parametrize("vdom", ["root", "other"])
def test_a1_duplicate_vid_on_fortilink_is_refused_in_the_planner(topology, vdom):
    runtime, fakes = topology
    fw = fakes[FG]
    fw.net["system interface"]["foreign"] = {
        "attrs": {"vdom": vdom, "interface": "fortilink", "vlanid": "3913"}, "nested": []}
    p = run.preview(runtime, segment(), issue=False)
    assert p["result"] == "rejected" and p["reason_codes"] == ["vlan_in_use"], p["result"]
    assert p["steps"][0]["index"] == 1
    assert not runtime.store.records() and not (fw.applied_blocks or fakes[X435].applied_blocks)


def test_a1_same_name_on_fortilink_with_different_vid_is_refused(topology):
    runtime, fakes = topology
    fw = fakes[FG]
    existing = {"attrs": {"vdom": "root", "interface": "fortilink", "vlanid": "3912"}, "nested": []}
    fw.net["system interface"][VLAN] = deepcopy(existing)
    answer = run.preview(runtime, segment(), issue=False)
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["vlan_in_use"], answer
    assert answer["steps"][0]["index"] == 1 and "changeset_sha256" not in answer
    assert fw.net["system interface"][VLAN] == existing and VLAN not in fakes[X435].vlans
    assert not runtime.store.records() and not any(fake.applied_blocks for fake in fakes.values())


def test_a1_workspace_with_vdoms_enabled_is_refused_before_writes(topology, monkeypatch):
    runtime, fakes = topology
    fw = fakes[FG]
    snapshot = fw.snapshot
    monkeypatch.setattr(fw, "snapshot", lambda: snapshot().replace(":vdom=0:", ":vdom=1:", 1))
    item = segment()["steps"][0]
    request = parse_request(json.dumps(dict(item, reason="Check the snapshot scope", user_request="Simulate VDOMs",
                                            request_id="m1-vdom-scope")).encode())
    answer = execute.preview(runtime, FG, request)
    assert answer["result"] == "rejected"
    assert answer["reasons"] == ["snapshot has VDOMs enabled; only single-VDOM configurations are evaluated"]
    assert not runtime.store.records() and not fw.applied_blocks


def test_a1_name_of_non_vlan_interface_is_reported_as_generic_collision(topology):
    runtime, fakes = topology
    doc = segment()
    doc["steps"][0]["key"] = "test-egress"
    answer = run.preview(runtime, doc, issue=False)
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["object_exists"], answer
    assert not runtime.store.records() and not fakes[FG].applied_blocks


def test_a1_vlan_name_in_managed_switch_membership_is_already_in_use(topology):
    runtime, fakes = topology
    fakes[FG].port["allowed-vlans"] = "quarantine " + VLAN
    answer = run.preview(runtime, segment(), issue=False)
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["vlan_in_use"], answer
    assert not runtime.store.records() and not fakes[FG].applied_blocks


def test_a1_same_vid_on_another_parent_does_not_collide(topology):
    runtime, fakes = topology
    fakes[FG].net["system interface"]["foreign"] = {
        "attrs": {"vdom": "root", "interface": "internal", "vlanid": "3913"}, "nested": []}
    answer = run.preview(runtime, segment(), issue=False)
    assert answer["result"] == "ready", answer["reason_codes"] if "reason_codes" in answer else answer["result"]


def test_b1_rejects_vlan_on_another_parent(topology):
    runtime, fakes = topology
    fw = fakes[FG]
    fw.net["system interface"][VLAN] = {
        "attrs": {"vdom": "root", "interface": "internal", "vlanid": "3913"}, "nested": []}
    answer = run.preview(runtime, access(), issue=False)
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["fortiswitch_vlan_invalid"], answer
    assert not runtime.store.records() and not fw.applied_blocks


def test_b1_preserves_wildcard_and_unrelated_port_configuration(topology):
    runtime, fakes = topology
    fw = fakes[FG]
    confirm(runtime, segment())
    fw.port.update({"allowed-vlans-all": "enable", "description": "Isolated"})
    before = dict(fw.port)
    applied = confirm(runtime, access())
    plan = runtime.store.operation(applied["steps"][0]["change_id"])["plan"]
    for command in plan["commands"] + plan["inverse"]:
        assert not any(field in command for field in ("allowed-vlans-all", "description"))
    assert fw.port == before | {"allowed-vlans": VLAN + " quarantine"}
    return_changeset(runtime, access(), [2, 1])
    assert fw.port == before


def test_b1_undo_refuses_drift_in_complete_allowed_list(topology):
    runtime, fakes = topology
    fw = fakes[FG]
    confirm(runtime, segment())
    confirm(runtime, access())
    assert run.undo_preview(runtime, access()["changeset_id"], BACK, issue=False)["result"] == "ready"
    fw.port["allowed-vlans"] += " voice"
    writes = list(fw.applied_blocks)
    answer = run.undo_preview(runtime, access()["changeset_id"], BACK, issue=False)
    assert answer["result"] == "rejected" and answer["steps"][-1]["index"] == 1, answer
    assert "changeset_undo_sha256" not in answer
    assert fw.applied_blocks == writes and fw.port["allowed-vlans"].endswith(" voice")


def test_n4_webhook_firmware_refuses_interface_without_rest_inverse(topology):
    runtime, fakes = topology
    fw = fakes[FG]
    fw.firmware = ("8.0.2", "0251")
    p = run.preview(runtime, segment("m1-n4-202611270905-1"), issue=False)
    assert p["result"] == "rejected" and p["reason_codes"] == ["safeguard_no_rest_inverse"], p["reason_codes"]
    assert p["steps"][0]["index"] == 1
    assert not runtime.store.records() and not (fw.applied_blocks or fakes[X435].applied_blocks)


@pytest.mark.parametrize("case,index,code", [
    ("fg-name", 1, "vlan_in_use"),
    ("x435-name", 2, "vlan_in_use"),
    ("x435-vid", 2, "vlan_in_use"),
    ("x435-port", 2, "port_usage_unreadable"),
])
def test_l_m1_4_5_occupied_keys_and_unknown_ports_are_refused_in_the_preview(topology, case, index, code):
    runtime, fakes = topology
    fw, sw = fakes[FG], fakes[X435]
    if case == "fg-name":
        fw.net["system interface"][VLAN] = {"attrs": {"vdom": "root", "interface": "internal", "vlanid": "3999"},
                                            "nested": []}
    elif case == "x435-name":
        sw.vlans[VLAN] = {"tag": "3999"}
    elif case == "x435-vid":
        sw.vlans["netops-m1-dev"] = {"tag": "3913"}
    doc = segment("m1-free-202611270905-1")
    if case == "x435-port":
        doc["steps"][1]["changes"]["tagged-ports"] = ["17"]  # the switch reports ports 1-16
    answer = run.preview(runtime, doc, issue=False)
    refused = [item for item in answer["steps"] if item["result"] == "rejected"]
    assert answer["result"] == "rejected" and [item["index"] for item in refused] == [index], answer["steps"]
    assert refused[0]["reason_codes"] == [code], refused
    assert not runtime.store.records() and not (fw.applied_blocks or sw.applied_blocks)


def test_l_m1_6_unexpected_x435_account_refuses_the_segment_before_any_write(topology):
    runtime, fakes = topology
    fw, sw = fakes[FG], fakes[X435]
    sw.accounts.append("intruder")
    answer = run.preview(runtime, segment("m1-acct-202611270905-1"), issue=False)
    refused = [item for item in answer["steps"] if item["result"] == "rejected"]
    assert answer["result"] == "rejected" and [item["index"] for item in refused] == [2], answer["steps"]
    assert refused[0]["reason_codes"] == ["device_state_changed"], refused
    assert not runtime.store.records() and not (fw.applied_blocks or sw.applied_blocks)


@pytest.mark.parametrize("index", [1, 2])
def test_l_m1_2_7_baseline_changed_after_approval_stops_access_before_the_write(topology, index):
    runtime, fakes = topology
    fw, sw = fakes[FG], fakes[X435]
    ordinary(runtime, step(FG, fortios.SWITCH_PORT, "update", TARGET, {"status": "up"}, TARGET), "activate")
    confirm(runtime, segment())
    doc = access()
    p = run.preview(runtime, doc, issue=False)
    assert p["result"] == "ready", p
    blocks = (len(fw.applied_blocks), len(sw.applied_blocks))
    if index == 1:
        fw.port["untagged-vlans"] = "quarantine " + VLAN  # another writer changes the approved port6 baseline
    else:
        sw.tagged["8"].discard(VLAN)  # another writer removes p8 from the approved X435 VLAN
    applied = run.apply(runtime, doc, p["changeset_sha256"], ticket=False)
    assert (applied["result"], applied["stopped_at"]) == ("unknown" if index == 2 else "rejected", index), applied
    assert applied["steps"][index - 1]["no_operation"], applied["steps"]
    assert applied["reason_codes"] == ["plan_changed"], applied
    assert runtime.store.request(doc["changeset_id"] + ":%02d" % index) is None
    after = (len(fw.applied_blocks), len(sw.applied_blocks))
    assert after[1] == blocks[1] and (index == 2 or after[0] == blocks[0])


def test_l_m1_8_policy_f_to_a_protected_egress_is_refused_before_any_write(topology):
    runtime, fakes = topology
    fw = fakes[FG]
    confirm(runtime, segment("m1-egress-202611270905-1"))
    written = list(fw.applied_blocks)
    objects = batch(FG, step(FG, fortios.ADDRESS_TABLE, "create", VLAN + "-net", {
        "type": "ipmask", "subnet": "192.0.2.0 255.255.255.0"}),
        step(FG, fortios.POLICY_TABLE, "create", POLICY_ID, {
            "name": VLAN, "srcintf": [VLAN], "dstintf": ["wan1"], "srcaddr": [VLAN + "-net"],
            "dstaddr": ["all"], "service": ["ALL"], "schedule": "always", "action": "deny", "logtraffic": "all",
            "status": "enable"}, POLICY_ID))
    req = parse_request(json.dumps(dict({k: v for k, v in objects.items() if k != "device"},
                                        reason="Prepare isolated VLAN", user_request="Approved simulation",
                                        request_id="m1-step-egress")).encode())
    answer = execute.preview(runtime, FG, req)
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["port_protected"], answer
    assert fw.applied_blocks == written and runtime.store.request("m1-step-egress") is None
