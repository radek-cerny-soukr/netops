"""M2 on the measured ExtremeXOS, IOS XE, EOS and Junos transport simulators.

One changeset adds the tagged VLAN 3914 to one isolated trunk on each of the four platforms. Every step runs through
the production changeset, execute, engine, journal and adapter code; only the device side is simulated, from the
measured outputs named in fixtures/changeset_m2/PROVENANCE.md.
"""
from copy import deepcopy
from difflib import unified_diff
import json
import re

import pytest

from enrollment_helpers import certify
from changeset_vlan_support import SwitchUnavailable, batch, document, lab_runtime, step
from netops_admin import execute
from netops_admin.access import AccessError
from netops_admin.changeset import model, run
from netops_admin.errors import Rejected
from test_eos import make_runtime as eos_runtime
from test_eos_eos_port_ownership import BatchEos
from test_execute_exos import make_runtime as exos_runtime
from test_exos_switch_rest import G43Exos
from test_ios import make_runtime as ios_runtime
from test_ios_ios_port_ownership import fixture as ios_port_ownership
from test_ios_xe_switchports import VlanTransport, fixture as xe_fixture
from test_junos import make_runtime as junos_runtime
from test_junos_junos_interface_recovery import BatchJunos
from test_junos_junos_static_routing import FakeL3

EXOS, IOS, EOS, JUNOS = "sw", "lab-ios", "lab-ceos", "lab-vjunos"
ORDER = (EXOS, IOS, EOS, JUNOS)
VID, NAME = "3914", "netops-m2"
EXOS_PORT, IOS_PORT, EOS_PORT, JUNOS_PORT = "12", "Ethernet3/3", "Ethernet13", "ge-0/0/9"
BACK = "Return the isolated trunk VLAN"
JUNOS_TRUNK = (f"set interfaces {JUNOS_PORT} unit 0 family ethernet-switching interface-mode trunk",
               f"set interfaces {JUNOS_PORT} unit 0 family ethernet-switching vlan members D20")


class TrunkExtreme(G43Exos):
    """Port 12 carries only D20 (VID 20) tagged and has no untagged VLAN."""

    def __init__(self):
        super().__init__()
        self.vlans["D20"] = {"tag": "20"}
        self.native[EXOS_PORT], self.tagged[EXOS_PORT] = None, {"D20"}
        self.active_port = False
        self.lag = False

    def answer(self, command):
        answer = super().answer(command)
        if command == f"show ports {EXOS_PORT} configuration no-refresh" and self.active_port:
            return re.sub(r"(?m)^(12\s+VR-Default\s+E\s+)R\b", r"\g<1>A", answer)
        return answer

    def snapshot(self):
        text = super().snapshot()
        if self.lag:
            return text.replace("# Module vlan configuration.\n#\n",
                                "# Module vlan configuration.\n#\nenable sharing 11 grouping 11,12 lacp\n")
        return text


class TrunkIos(VlanTransport):
    """IOL-L2 17.18.2: static dot1q trunk with explicit allowed 20 and native 1 on Ethernet3/3, VTP Transparent v1.

    VTP Transparent keeps an extended VLAN as a `vlan` stanza in running-config. The `show vlan brief` answer reuses the
    measured table layout and the measured row of a created VLAN; `show vtp status` reuses the measured IOSvL2 answer
    with the operating mode of the protocol 36 node (Transparent)."""

    def __init__(self):
        super().__init__()
        start = self.lines.index("interface " + IOS_PORT)
        self.lines[start + 1:start + 1] = [" switchport trunk encapsulation dot1q",
                                           " switchport trunk allowed vlan 20", " switchport mode trunk"]
        self.saved = list(self.lines)

    def _line(self, line, mode):
        words = line.split()
        if mode[0].startswith("interface:") and words[:4] == ["switchport", "trunk", "allowed", "vlan"]:
            self._set(mode[0].split(":", 1)[1], re.compile(r"^switchport trunk allowed vlan "), line.strip())
            return ""
        if mode[0].startswith("interface:") and words[:4] == ["switchport", "trunk", "native", "vlan"]:
            self._set(mode[0].split(":", 1)[1], re.compile(r"^switchport trunk native vlan "),
                      None if words[4] == "1" else line.strip())
            return ""
        answer = super()._line(line, mode)
        # the per-VLAN answer (`show vlan id N`) follows the same VLAN table as `show vlan brief`
        self.vlans = set(self.database)
        return answer

    def _set(self, name, drop, add=None):
        # Measured IOL-L2 order (ios_xe_switchports/trunk.conf).
        super()._set(name, drop, add)
        start, end = self._block("interface %s" % name)
        rank = {" switchport trunk encapsulation": 0, " switchport trunk native vlan": 1,
                " switchport trunk allowed vlan": 2, " switchport mode": 3}
        self.lines[start + 1:end] = sorted(self.lines[start + 1:end], key=lambda line: next(
            (value for prefix, value in rank.items() if line.startswith(prefix)), -1 if "description" in line else 4))

    def snapshot(self):
        text = super().snapshot()
        anchor = "vlan internal allocation policy ascending\n"
        stanzas = "".join("vlan %s\n name %s\n!\n" % (vid, name) for vid, (name, _) in
                          sorted(self.database.items(), key=lambda item: int(item[0])) if int(vid) > 1005)
        return text.replace(anchor, anchor + "!\n" + stanzas, 1) if stanzas else text

    def switchport(self):
        """The measured IOL-L2 trunk answer for the trunk of this port (native and access VLAN 1, its allowed list)."""
        allowed = next((line.split()[-1] for line in self.interface(IOS_PORT)
                        if line.startswith("switchport trunk allowed vlan ")), "ALL")
        text = xe_fixture("switchport-trunk.txt").replace("Name: Et0/1", "Name: Et3/3")
        native = next((line.split()[-1] for line in self.interface(IOS_PORT)
                       if line.startswith("switchport trunk native vlan ")), "1")
        text = re.sub(r"(?m)^Access Mode VLAN: .*$", "Access Mode VLAN: 1 (default)", text)
        text = re.sub(r"(?m)^Trunking Native Mode VLAN: .*$",
                      f"Trunking Native Mode VLAN: {native} ({self.database[native][0]})", text)
        return text.replace("Trunking VLANs Enabled: 3780,3781", "Trunking VLANs Enabled: " + allowed)

    def query(self, command):
        if command == "show vtp status":
            self.queries.append(command)
            return ios_port_ownership("switch-vtp.txt").replace("Server", "Transparent")
        if command == f"show interfaces {IOS_PORT} switchport" and command not in self.query_override:
            self.queries.append(command)
            return self.switchport()
        return super().query(command)

    def check_query(self, command):
        if command == f"show interfaces {IOS_PORT} switchport" and not (
                self.check_override and command in self.check_override):
            super().check_query("show privilege")
            self.check_queries[-1] = command
            return self.switchport()
        if command != "show vlan brief" or (self.check_override and command in self.check_override):
            return super().check_query(command)
        self.check_queries.append(command)
        text = xe_fixture("vlan-brief-before.txt")
        measured = next(row for row in xe_fixture("vlan-created.txt").splitlines() if row.startswith("3780 "))
        layout = re.match(r"^(\S+\s+)(\S+\s+)(active.*)$", measured)

        def rows(selected):
            return "".join((vid.ljust(len(layout[1])) + name.ljust(len(layout[2])) + layout[3]).rstrip() + " \n"
                           for vid, (name, _) in sorted(self.database.items(), key=lambda item: int(item[0]))
                           if vid not in ("1", "10", "20", "99") and selected(int(vid)))
        head, tail = text[:text.index("1002 ")], text[text.index("1002 "):]
        return head + rows(lambda vid: vid < 1002) + tail.rstrip("\n") + "\n" + rows(lambda vid: vid > 1005)


class TrunkEos(BatchEos):
    """cEOS 4.36.1F: static trunk with explicit allowed 20 and the default native VLAN 1 on Ethernet13."""

    def __init__(self):
        super().__init__()
        start = self.lines.index("interface " + EOS_PORT)
        self.lines[start + 1:start + 1] = ["   switchport trunk allowed vlan 20", "   switchport mode trunk"]
        self.saved = list(self.lines)

    def _set(self, name, drop, add=None):
        # measured cEOS order (eos_4_36_1F baseline): the allowed list stands before the mode
        super()._set(name, drop, add)
        start, end = self._block("interface %s" % name)
        children = self.lines[start + 1:end]
        allowed = [line for line in children if line.strip().startswith("switchport trunk allowed vlan ")]
        rest = [line for line in children if line not in allowed]
        at = next((index for index, line in enumerate(rest) if line.strip().startswith("switchport mode ")), len(rest))
        self.lines[start + 1:end] = rest[:at] + allowed + rest[at:]

    def _interface_query(self, command):
        answer = super()._interface_query(command)
        if command == f"show interfaces {EOS_PORT} switchport":
            return answer.replace("Trunking Native Mode VLAN: tag (inactive)", "Trunking Native Mode VLAN: 1 (default)")
        return answer


class TrunkJunos(BatchJunos):
    """vJunos-switch 26.2R1.7: ge-0/0/9.0 is a trunk with the explicit member D20 only, no native and no voice VLAN."""

    def __init__(self):
        super().__init__()
        at = next(index for index, line in enumerate(self.lines) if line.startswith("set interfaces fxp0 "))
        self.lines[at:at] = list(JUNOS_TRUNK)

    def query(self, command):
        if command == "show vlans":
            # the VLAN table answer of the simulator follows the configuration in the measured layout
            return FakeL3.query(self, command)
        return super().query(command)


@pytest.fixture
def topology(tmp_path):
    devices = (TrunkExtreme(), TrunkIos(), TrunkEos(), TrunkJunos())
    runtime, fakes = lab_runtime(
        (exos_runtime(tmp_path / "exos", devices[0]), devices[0]),
        (ios_runtime(tmp_path / "ios", devices[1], seconds=300), devices[1]),
        (eos_runtime(tmp_path / "eos", devices[2]), devices[2]),
        (junos_runtime(tmp_path / "junos", devices[3]), devices[3]),
    )
    return runtime, fakes


def trunk_steps():
    return [
        step(EXOS, "vlan", "create", NAME, {"tag": int(VID), "tagged-ports": [EXOS_PORT]}),
        batch(IOS, step(IOS, "vlan", "create", VID, {"name": NAME}),
              step(IOS, "vlan-membership", "update", IOS_PORT, {"allowed-vlans": "20," + VID}, IOS_PORT)),
        batch(EOS, step(EOS, "vlan", "create", VID, {"name": NAME}),
              step(EOS, "vlan-membership", "update", EOS_PORT, {"allowed-vlans": "20," + VID}, EOS_PORT)),
        batch(JUNOS, step(JUNOS, "vlan", "create", VID, {"name": NAME}),
              step(JUNOS, "vlan-membership", "update", JUNOS_PORT, {"trunk-vlans": ["D20", NAME]})),
    ]


def trunk(identifier="m2-trunk-202611271200-1", steps=None):
    return document(identifier, *(steps or trunk_steps()))


def states(fakes):
    return {name: fakes[name].snapshot() for name in ORDER}


def same(before, after):
    for name in ORDER:
        assert before[name] == after[name], name + "\n" + "\n".join(
            unified_diff(before[name].splitlines(), after[name].splitlines(), n=0))


def writes(fake):
    return [block for block in fake.applied_blocks
            if any(VID in line or NAME in line for line in block)] if hasattr(fake, "applied_blocks") else []


def junos_writes(fake):
    return [line for line in fake.sent_lines if line.startswith(("set vlans", "set interfaces", "delete "))
            and (VID in line or NAME in line)]


def nothing_written(fakes, names=ORDER):
    for name in names:
        fake = fakes[name]
        assert not (junos_writes(fake) if name == JUNOS else writes(fake)), name


def stops(answer):
    return json.dumps([{k: item.get(k) for k in ("index", "state", "result", "reasons", "reason_codes",
                                                 "reason_details", "no_operation")}
                       for item in answer["steps"]], default=str)


def approve(runtime, doc):
    answer = run.preview(runtime, doc, issue=False)
    assert answer["result"] == "ready", json.dumps([{k: item.get(k) for k in ("index", "reasons", "reason_codes")}
                                                    for item in answer["steps"]])
    return answer


def return_all(runtime, identifier, indices):
    p = run.undo_preview(runtime, identifier, BACK, issue=False)
    assert p["result"] == "ready" and not p["manual_steps"], stops(p) + json.dumps(p["manual_steps"])
    assert [item["index"] for item in p["steps"]] == indices
    result = run.undo(runtime, identifier, BACK, p["changeset_undo_sha256"], ticket=False)
    assert result["result"] == "reverted", stops(result)
    return p, result


def membership(fakes):
    exos, ios, eos, junos = (fakes[name] for name in ORDER)
    return {
        EXOS: (exos.native[EXOS_PORT], sorted(exos.tagged[EXOS_PORT])),
        IOS: [line for line in ios.interface(IOS_PORT) if line.startswith("switchport")],
        EOS: [line for line in eos.interface(EOS_PORT) if line.startswith("switchport")],
        JUNOS: sorted(junos.interface(JUNOS_PORT)),
    }


def test_l1_l2_only_the_tagged_vlan_is_added_and_the_shared_return_restores_every_trunk(topology):
    runtime, fakes = topology
    before, members = states(fakes), membership(fakes)
    doc = trunk()
    p = approve(runtime, doc)
    assert [item["device"] for item in p["steps"]] == list(ORDER)
    nothing_written(fakes)

    applied = run.apply(runtime, doc, p["changeset_sha256"], ticket=False)
    assert applied["result"] == "confirmed", stops(applied)
    assert [item["state"] for item in applied["steps"]] == ["confirmed"] * 4
    after = membership(fakes)
    # L-M2-4: native/PVID, mode and the original member stay; only the tagged 3914 joins the trunk
    assert after[EXOS] == (None, ["D20", NAME])
    assert after[IOS] == ["switchport trunk encapsulation dot1q", "switchport trunk allowed vlan 20," + VID,
                          "switchport mode trunk"]
    assert after[EOS] == ["switchport trunk allowed vlan 20," + VID, "switchport mode trunk"]
    assert after[JUNOS] == sorted([*(line.split(f"{JUNOS_PORT} ", 1)[1] for line in JUNOS_TRUNK),
                                   f"unit 0 family ethernet-switching vlan members {NAME}"])
    assert not any("native" in line for line in after[IOS] + after[EOS] + after[JUNOS])
    assert fakes[IOS].database[VID][0] == NAME and fakes[EOS].vlan_name(VID) == NAME
    assert f"set vlans {NAME} vlan-id {VID}" in fakes[JUNOS].lines

    records = {record["device"]: record for record in runtime.store.records()}
    for name in (IOS, EOS, JUNOS):
        plan = records[name]["plan"]
        # L-M2-3: create the VLAN before the membership; the inverse first restores the list, then deletes the VLAN
        assert [item["table"] for item in plan["batch_steps"]] == ["vlan", "vlan-membership"]
        member, vlan = plan["batch_steps"][1], plan["batch_steps"][0]
        assert plan["predicted"]["before"]["2"] == member["predicted"]["before"]
        assert plan["inverse"].index(next(line for line in member["inverse"] if "vlan" in line.lower()
                                          and line not in vlan["inverse"])) < plan["inverse"].index(
            next(line for line in vlan["inverse"] if VID in line or NAME in line))
    # L-M2-7: ExtremeXOS, IOS XE and EOS record their save step; Junos persists by its final commit
    assert not fakes[EXOS].unsaved
    for name in (EXOS, IOS, EOS):
        assert any(item["step"] == "configuration_saved" for item in records[name]["steps"]), name
    assert not fakes[JUNOS].pending()

    return_all(runtime, doc["changeset_id"], [4, 3, 2, 1])
    assert membership(fakes) == members
    same(before, states(fakes))
    assert not fakes[EXOS].unsaved


def test_l_m2_4_explicit_native_state_is_preserved_across_apply_and_undo(topology):
    runtime, fakes = topology
    fakes[EXOS].native[EXOS_PORT] = "Default"
    ios, eos, junos = (fakes[name] for name in (IOS, EOS, JUNOS))
    ios._set(IOS_PORT, re.compile(r"^switchport trunk native vlan "), "switchport trunk native vlan 20")
    eos._set(EOS_PORT, re.compile(r"^switchport trunk native vlan "), "switchport trunk native vlan tag")
    ios.saved, eos.saved = list(ios.lines), list(eos.lines)
    junos.lines.append(f"set interfaces {JUNOS_PORT} native-vlan-id 20")
    before = states(fakes)
    doc = trunk()
    approved = approve(runtime, doc)
    answer = run.apply(runtime, doc, approved["changeset_sha256"], ticket=False)
    assert answer["result"] == "confirmed", stops(answer)
    assert fakes[EXOS].native[EXOS_PORT] == "Default"
    assert "switchport trunk native vlan 20" in ios.interface(IOS_PORT)
    assert "switchport trunk native vlan tag" in eos.interface(EOS_PORT)
    assert "native-vlan-id 20" in junos.interface(JUNOS_PORT)
    return_all(runtime, doc["changeset_id"], [4, 3, 2, 1])
    same(before, states(fakes))


def test_n1_reversed_order_is_refused_with_the_first_hash_before_any_operation(topology):
    runtime, fakes = topology
    first = trunk("m2-n1-202611271200-1")
    p = approve(runtime, first)
    second = deepcopy(first)
    second["steps"].reverse()
    q = approve(runtime, second)
    assert p["changeset_sha256"] != q["changeset_sha256"]
    with pytest.raises(Rejected) as caught:
        run.apply(runtime, second, p["changeset_sha256"], ticket=False)
    assert caught.value.reason_codes == ["changeset_plan_changed"]
    assert caught.value.reason_details[0]["first_different_step"] == "order"
    assert not runtime.store.records()
    nothing_written(fakes)


def test_n2_junos_vid_collision_is_refused_by_the_planner_and_steps_three_to_one_return(topology):
    runtime, fakes = topology
    before = states(fakes)
    doc = trunk("m2-n2-202611271200-1")
    p = approve(runtime, doc)
    junos = fakes[JUNOS]
    tester = "set vlans netops-m2-dev vlan-id " + VID
    junos.lines.append(tester)
    applied = run.apply(runtime, doc, p["changeset_sha256"], ticket=False)
    assert (applied["result"], applied["stopped_at"]) == ("unknown", 4), stops(applied)
    assert [item["state"] for item in applied["steps"][:3]] == ["confirmed"] * 3
    assert applied["steps"][3]["no_operation"] and applied["reason_codes"] == ["vlan_in_use"], applied
    assert runtime.store.request(doc["changeset_id"] + ":04") is None
    assert not junos_writes(junos) and not junos.pending()
    junos.lines.remove(tester)
    return_all(runtime, doc["changeset_id"], [3, 2, 1])
    same(before, states(fakes))


def test_n3_unreachable_ios_xe_stops_before_its_write_and_only_step_one_returns(topology):
    runtime, fakes = topology
    before = states(fakes)
    doc = trunk("m2-n3-202611271200-1")
    p = approve(runtime, doc)
    ios = fakes[IOS]
    fakes[IOS] = SwitchUnavailable()
    applied = run.apply(runtime, doc, p["changeset_sha256"], ticket=False)
    assert (applied["result"], applied["stopped_at"]) == ("unknown", 2), stops(applied)
    assert applied["steps"][0]["state"] == "confirmed"
    assert applied["steps"][1]["no_operation"] and applied["reason_codes"] == ["ios_batch_read_timeout"], stops(applied)
    assert [item["state"] for item in applied["steps"][2:]] == ["not-run", "not-run"]
    assert runtime.store.request(doc["changeset_id"] + ":02") is None
    nothing_written(fakes, (EOS, JUNOS))
    assert not ios.applied_blocks
    fakes[IOS] = ios
    return_all(runtime, doc["changeset_id"], [1])
    same(before, states(fakes))


def occupy(fakes, name, kind):
    """A foreign VLAN that takes the VID 3914 or the name netops-m2 in the local table of one platform."""
    vid, label = (VID, "netops-m2-dev") if kind == "vid" else ("3999", NAME)
    fake = fakes[name]
    if name == EXOS:
        fake.vlans[label] = {"tag": vid}
    elif name == IOS:
        fake.database[vid] = (label, "active")
        fake.vlans = set(fake.database)
    elif name == EOS:
        at = fake.lines.index("vlan 20") + 3
        fake.lines[at:at] = ["vlan " + vid, "   name " + label, "!"]
    else:
        fake.lines.append(f"set vlans {label} vlan-id {vid}")
    if hasattr(fake, "saved"):
        fake.saved = list(fake.lines) if isinstance(fake.saved, list) else fake.saved


@pytest.mark.parametrize("kind", ["vid", "name"])
@pytest.mark.parametrize("index,name", list(enumerate(ORDER, 1)))
def test_l_m2_2_occupied_vid_or_name_is_refused_in_the_preview_before_any_write(topology, index, name, kind):
    runtime, fakes = topology
    occupy(fakes, name, kind)
    answer = run.preview(runtime, trunk("m2-free-202611271200-1"), issue=False)
    assert answer["result"] == "rejected", stops(answer)
    refused = [item for item in answer["steps"] if item["result"] == "rejected"]
    assert [item["index"] for item in refused] == [index], stops(answer)
    assert refused[0]["reason_codes"] == ["vlan_in_use"], stops(answer)
    assert not runtime.store.records()
    nothing_written(fakes)


def test_ios_unnamed_vlan_create_is_refused_by_the_profile(topology):
    runtime, fakes = topology
    ios = fakes[IOS]
    at = ios.lines.index("vlan internal allocation policy ascending") + 1
    ios.lines[at:at] = ["!", "vlan 20", "!"]
    ios.saved = list(ios.lines)
    steps = trunk_steps()
    steps[1]["changes"][0]["changes"].pop("name")
    doc = trunk(steps=steps)
    request = model.step_input(doc, 2, doc["steps"][1])
    answer = execute.preview(runtime, IOS, request)
    assert answer["result"] == "rejected" and answer["reasons"] == ["create needs name"], answer
    assert answer["reason_codes"] == ["unspecified_refusal"], answer
    assert not runtime.store.records()
    nothing_written(fakes)


def test_ios_name_collision_with_normal_range_vlan(topology):
    runtime, fakes = topology
    name = fakes[IOS].database["20"][0]
    steps = trunk_steps()
    steps[1]["changes"][0]["changes"]["name"] = name
    answer = run.preview(runtime, trunk(steps=steps), issue=False)
    assert answer["result"] == "rejected"
    assert answer["steps"][-1]["reason_codes"] == ["vlan_in_use"], stops(answer)
    assert not runtime.store.records()
    nothing_written(fakes)


@pytest.mark.parametrize("case", ["junos-live-port", "eos-missing-port", "ios-protected-port", "ios-management-vlan"])
def test_l_m2_1_port_identity_live_port_and_management_path_are_refused_before_any_write(topology, case):
    runtime, fakes = topology
    steps = trunk_steps()
    expected = {"junos-live-port": (4, "endpoint_impact_required"), "eos-missing-port": (3, "port_usage_unreadable"),
                "ios-protected-port": (2, "port_protected"), "ios-management-vlan": (2, "port_management_vlan")}[case]
    if case == "junos-live-port":
        fakes[JUNOS].up_ports.add(JUNOS_PORT)
    elif case == "eos-missing-port":
        steps[2]["changes"][1].update(key="Ethernet99", endpoint_impact="Ethernet99")
    elif case == "ios-protected-port":
        runtime.config.devices[IOS].protected["interface"] = [IOS_PORT]
        certify(runtime, fakes[IOS], IOS)
    else:
        ios = fakes[IOS]
        ios._set(IOS_PORT, re.compile(r"^switchport trunk allowed vlan "), "switchport trunk allowed vlan 20,99")
        ios.saved = list(ios.lines)
        steps[1]["changes"][1]["changes"]["allowed-vlans"] = "20,99," + VID
    answer = run.preview(runtime, trunk("m2-port-202611271200-1", steps), issue=False)
    assert answer["result"] == "rejected", stops(answer)
    refused = [item for item in answer["steps"] if item["result"] == "rejected"]
    assert [item["index"] for item in refused] == [expected[0]], stops(answer)
    assert refused[0]["reason_codes"] == [expected[1]], stops(answer)
    assert not runtime.store.records()
    nothing_written(fakes)


def drift(fakes, name):
    """A change of the trunk baseline by another writer after the approval (an extra member VLAN)."""
    fake = fakes[name]
    if name == IOS:
        fake._set(IOS_PORT, re.compile(r"^switchport trunk allowed vlan "), "switchport trunk allowed vlan 10,20")
    elif name == EOS:
        fake._set(EOS_PORT, re.compile(r"^switchport trunk allowed vlan "), "switchport trunk allowed vlan 10,20")
    else:
        fake.lines.insert(fake.lines.index(JUNOS_TRUNK[1]), JUNOS_TRUNK[1].replace("D20", "D10"))
    fake.saved = list(fake.lines)


@pytest.mark.parametrize("index,name", [(2, IOS), (3, EOS), (4, JUNOS)])
def test_l_m2_2_extra_trunk_member_is_refused_before_preview(topology, index, name):
    runtime, fakes = topology
    drift(fakes, name)
    answer = run.preview(runtime, trunk(), issue=False)
    assert answer["result"] == "rejected" and answer["steps"][-1]["index"] == index, stops(answer)
    assert "changeset_sha256" not in answer and not runtime.store.records()
    nothing_written(fakes)


def test_create_detached_vlan_and_update_existing_allowed_and_native_vlans(topology):
    runtime, fakes = topology
    targets = [(IOS, IOS_PORT), (EOS, EOS_PORT)]
    for name, _ in targets:
        drift(fakes, name)
    before = states(fakes)
    members = membership(fakes)
    doc = trunk(steps=[
        batch(name, step(name, "vlan", "create", VID, {"name": NAME}),
              step(name, "vlan-membership", "update", port, {"allowed-vlans": "20", "native-vlan": 20}, port))
        for name, port in targets])
    approved = approve(runtime, doc)
    result = run.apply(runtime, doc, approved["changeset_sha256"], ticket=False)
    assert result["result"] == "confirmed", stops(result)
    for name, port in targets:
        fake = fakes[name]
        assert VID in (fake.database if name == IOS else fake.vlans())
        assert set(membership(fakes)[name]) == (
            set(members[name]) - {"switchport trunk allowed vlan 10,20"} |
            {"switchport trunk allowed vlan 20", "switchport trunk native vlan 20"})
        commands = [line.strip() for block in fake.applied_blocks for line in block]
        assert [line for line in commands if line.startswith("switchport trunk ")] == [
            line for line in approved["steps"][0 if name == IOS else 1]["commands"]
            if line.startswith("switchport trunk ")]
        assert "switchport trunk native vlan 20" in commands
        assert VID not in " ".join(fake.interface(port))
    assert states(fakes)[EXOS] == before[EXOS] and states(fakes)[JUNOS] == before[JUNOS]
    return_all(runtime, doc["changeset_id"], [2, 1])
    same(before, states(fakes))


@pytest.mark.parametrize("index,name,port", [(2, IOS, IOS_PORT), (3, EOS, EOS_PORT)])
@pytest.mark.parametrize("attachment", ["native", "tagged", "second-create"])
def test_creation_and_attachment_refuses_a_changed_native_vlan(topology, index, name, port, attachment):
    runtime, fakes = topology
    drift(fakes, name)
    steps = trunk_steps()
    vlan = step(name, "vlan", "create", VID, {"name": NAME})
    created = [vlan]
    changes = {"native-vlan": int(VID), "allowed-vlans": "20"}
    if attachment == "tagged":
        changes = {"native-vlan": 20, "allowed-vlans": "10,20," + VID}
    elif attachment == "second-create":
        created.append(step(name, "vlan", "create", "3915", {"name": NAME + "-2"}))
        changes = {"native-vlan": 3915, "allowed-vlans": "10,20"}
    steps[index - 1] = batch(name, *created, step(name, "vlan-membership", "update", port, changes, port))
    answer = run.preview(runtime, trunk(steps=steps), issue=False)
    assert answer["result"] == "rejected" and answer["steps"][-1]["index"] == index, stops(answer)
    assert answer["steps"][-1]["reasons"] == [
        "The trunk addition must preserve the explicit VLAN list baseline and native VLAN"]
    assert "changeset_sha256" not in answer and not runtime.store.records()
    assert not fakes[name].applied_blocks
    nothing_written(fakes)


@pytest.mark.parametrize("index,name,port", [(2, IOS, IOS_PORT), (3, EOS, EOS_PORT)])
def test_l_m2_2_implicit_all_is_refused_before_preview(topology, index, name, port):
    runtime, fakes = topology
    fake = fakes[name]
    fake._set(port, re.compile(r"^switchport trunk allowed vlan "))
    fake.saved = list(fake.lines)
    answer = run.preview(runtime, trunk(), issue=False)
    assert answer["result"] == "rejected" and answer["steps"][-1]["index"] == index, stops(answer)
    assert "changeset_sha256" not in answer and not runtime.store.records()
    nothing_written(fakes)


@pytest.mark.parametrize("source", ["group", "interface-range"])
def test_l_m2_2_junos_inherited_membership_is_refused_before_preview(topology, source):
    runtime, fakes = topology
    target = fakes[JUNOS]
    target.lines.remove(JUNOS_TRUNK[1])
    leaf = JUNOS_TRUNK[1].split(JUNOS_PORT + " ", 1)[1]
    if source == "group":
        target.lines.extend([f"set interfaces {JUNOS_PORT} apply-groups TRUNK",
                             f"set groups TRUNK interfaces {JUNOS_PORT} {leaf}"])
    else:
        target.lines.extend([f"set interfaces interface-range TRUNK member {JUNOS_PORT}",
                             f"set interfaces interface-range TRUNK {leaf}"])
    answer = run.preview(runtime, trunk(), issue=False)
    assert answer["result"] == "rejected" and answer["steps"][-1]["index"] == 4, stops(answer)
    assert "changeset_sha256" not in answer and not runtime.store.records()
    nothing_written(fakes)


@pytest.mark.parametrize("index,name", list(enumerate(ORDER, 1)))
def test_l_m2_1_lag_member_is_refused_before_preview(topology, index, name):
    runtime, fakes = topology
    fake = fakes[name]
    if name == EXOS:
        fake.lag = True
    elif name in (IOS, EOS):
        port = IOS_PORT if name == IOS else EOS_PORT
        fake._set(port, re.compile(r"^channel-group "), "channel-group 4 mode active")
        fake.saved = list(fake.lines)
    else:
        fake.lines.append(f"set interfaces {JUNOS_PORT} ether-options 802.3ad ae0")
    answer = run.preview(runtime, trunk(), issue=False)
    assert answer["result"] == "rejected" and answer["steps"][-1]["index"] == index, stops(answer)
    assert answer["steps"][-1]["reason_codes"] == ["port_lag_member"], stops(answer)
    assert not runtime.store.records()
    nothing_written(fakes)


def test_l_m2_1_live_exos_port_without_impact_is_refused(topology):
    runtime, fakes = topology
    fakes[EXOS].active_port = True
    answer = run.preview(runtime, trunk(), issue=False)
    assert answer["result"] == "rejected" and answer["steps"][-1]["index"] == 1, stops(answer)
    assert answer["steps"][-1]["reason_codes"] == ["port_uplink"], stops(answer)
    assert not runtime.store.records()
    nothing_written(fakes)


@pytest.mark.parametrize("name,port", [(IOS, IOS_PORT), (EOS, EOS_PORT)])
def test_undo_refuses_external_vlan_added_to_complete_allowed_list(topology, name, port):
    runtime, fakes = topology
    doc = trunk()
    approved = approve(runtime, doc)
    assert run.apply(runtime, doc, approved["changeset_sha256"], ticket=False)["result"] == "confirmed"
    fake = fakes[name]
    fake._set(port, re.compile(r"^switchport trunk allowed vlan "), "switchport trunk allowed vlan 10,20," + VID)
    fake.saved = list(fake.lines)
    external = states(fakes)
    writes_before = len(writes(fake))
    answer = run.undo_preview(runtime, doc["changeset_id"], BACK, issue=False)
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["plan_changed"], stops(answer)
    assert len(writes(fake)) == writes_before
    same(external, states(fakes))


@pytest.mark.parametrize("index,name", list(enumerate(ORDER, 1)))
def test_readback_lost_after_write_stops_changeset(topology, monkeypatch, index, name):
    runtime, fakes = topology
    doc = trunk()
    approved = approve(runtime, doc)
    fake = fakes[name]
    original = fake.check_query
    lost = []

    def readback(command):
        if NAME in fake.snapshot():
            lost.append(command)
            raise AccessError("device readback unavailable")
        return original(command)

    monkeypatch.setattr(fake, "check_query", readback)
    answer = run.apply(runtime, doc, approved["changeset_sha256"], ticket=False)
    assert lost, stops(answer)
    assert (answer["result"], answer["stopped_at"]) == ("unknown", index), stops(answer)
    assert answer["steps"][index - 1]["state"] in ("stopped", "unverified"), stops(answer)
    assert all(item["state"] == "not-run" for item in answer["steps"][index:])
    assert runtime.store.request(doc["changeset_id"] + ":%02d" % index)
    nothing_written(fakes, ORDER[index:])


@pytest.mark.parametrize("index,name", [(2, IOS), (3, EOS), (4, JUNOS)])
def test_l_m2_4_6_trunk_baseline_changed_after_approval_stops_before_the_write(topology, index, name):
    runtime, fakes = topology
    doc = trunk("m2-drift-202611271200-1")
    p = approve(runtime, doc)
    original = membership(fakes)
    drift(fakes, name)
    changed = membership(fakes)[name]
    applied = run.apply(runtime, doc, p["changeset_sha256"], ticket=False)
    assert (applied["result"], applied["stopped_at"]) == ("unknown", index), stops(applied)
    assert [item["state"] for item in applied["steps"][:index - 1]] == ["confirmed"] * (index - 1)
    assert applied["steps"][index - 1]["no_operation"] and applied["reason_codes"] == ["plan_changed"], stops(applied)
    assert runtime.store.request(doc["changeset_id"] + ":%02d" % index) is None
    nothing_written(fakes, ORDER[index - 1:])
    assert membership(fakes)[name] == changed != original[name]
    return_all(runtime, doc["changeset_id"], list(range(index - 1, 0, -1)))
