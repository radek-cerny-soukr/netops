"""exos-opravy-r4: regressions of the review of exos-opravy-r3 + b (findings 1-3) over the merged tree with -c."""

from __future__ import annotations

import pytest
from test_execute_exos import make_runtime, request
from fake_exos import FakeExos
from test_exos_aaa import make_runtime as aaa_runtime
from test_exos_live_defects_1018 import confirmed
from test_exos_live_fixes_1018 import SECONDARY_4220, X440_UNSAVED_VLAN, Vlans4220Exos, X440SaveWire, aaa_preview
from test_exos_switch_engine import BUILD, SavedSwitchEngine, bounce
from test_exos_switch_vlan_admin import args, preview_apply, setup
from test_mcp_server import call

from netops_admin import engine, execute, plugin_host
from netops_admin.access import AccessError
from netops_admin.errors import Rejected

exec_exos = plugin_host.xt_layer("adapter.exec_exos")


# --- finding 1: an explicit save never stores a change the preview did not show ----------------------------------------

FOREIGN = '+create vlan "netops-tfx"\n+configure vlan netops-tfx tag 3983\n'


def save_request():
    return request(table="startup-config", key="startup-config", op="save", changes={})


def outcome(runtime, change, plan_sha256):
    """The result of an apply of the save, a refusal before the record as rejected with its codes."""
    try:
        record = execute.apply(runtime, "sw", change, expected_plan_sha256=plan_sha256)
    except Rejected as exc:
        return "rejected", list(exc.reason_codes or ())
    return record["result"], record.get("reason_codes")


def x440_with_foreign_change(counted_answer):
    """X440-G2: a foreign unsaved VLAN, the prompt marked, the one-shot comparison without | count empty and the
    counted one answered by counted_answer (None: the complete comparison with its Total lines)."""
    transport = X440SaveWire("x440", "ntp-server")
    transport.unsaved = True
    transport.diff = X440_UNSAVED_VLAN.replace('+create vlan "netops-tdiff"\n+configure vlan netops-tdiff tag 3990\n',
                                               FOREIGN)
    if counted_answer is not None:
        original = transport.answer
        transport.answer = lambda command: counted_answer if command.endswith(" | count") else original(command)
    return transport


@pytest.mark.parametrize("uncounted", ["", "Total lines: 2\n"], ids=["empty-exec-answer", "count-mismatch"])
def test_an_explicit_save_with_the_marker_and_an_unproven_empty_comparison_never_sends_save(tmp_path, uncounted):
    # review r3+b finding 1: the prompt marked, a foreign VLAN and an empty comparison for both accounts. The counted
    # read (| count with its matching Total lines) is the only accepted source of the save preview; an answer that
    # does not prove itself refuses the preview and every apply before save configuration is sent
    transport = x440_with_foreign_change(uncounted)
    runtime = make_runtime(tmp_path, transport)
    preview = execute.preview(runtime, "sw", save_request())
    assert (preview["result"], preview["reason_codes"]) == ("rejected", ["exos_save_diff_unreadable"]), preview
    assert outcome(runtime, save_request(), "0" * 64)[0] == "rejected"
    assert transport.saves == 0 and not transport.applied_blocks and transport.unsaved


def test_a_save_approved_without_a_difference_is_not_sent_when_a_hidden_change_appears(tmp_path):
    # the preview proved no difference (marker after a port bounce, Total lines: 0); before the apply a foreign VLAN
    # appears and the counted read is cut: the apply is refused before the write and save configuration never leaves
    transport = X440SaveWire("x440", "ntp-server")
    transport.unsaved = True
    runtime = make_runtime(tmp_path, transport)
    preview = execute.preview(runtime, "sw", save_request())
    assert preview["result"] == "ready", preview
    before = preview["predicted"]["before"]
    assert before["prompt_dirty"] is True and before["unsaved_changes"] is False and before["diff"] == []
    hidden = x440_with_foreign_change("")
    transport.diff, transport.answer = hidden.diff, hidden.answer
    assert outcome(runtime, save_request(), preview["plan_sha256"]) == ("rejected", ["exos_save_diff_unreadable"])
    assert transport.saves == 0
    # with the complete counted read the foreign change is a changed plan, still before the write
    transport.answer = X440SaveWire.answer.__get__(transport)
    assert outcome(runtime, save_request(), preview["plan_sha256"])[0] == "rejected"
    assert transport.saves == 0


# --- finding 2: the save mode of a change is a machine field bound in plan_sha256 --------------------------------------

def test_every_exos_change_plan_binds_its_save_mode(tmp_path):
    runtime = make_runtime(tmp_path, FakeExos())
    preview, record = confirmed(runtime, request(table="vlan", key="guest", op="create"))
    assert preview[execute.EXOS_SAVE_MODE] == execute.EXOS_SAVED
    plan = record["plan"]
    assert plan[execute.EXOS_SAVE_MODE] == execute.EXOS_SAVED and engine._read_plan(plan) == plan
    assert engine.plan_digest(plan) == plan["plan_sha256"] == preview["plan_sha256"]
    # another mode is another plan: an approval of a saved change never applies as running only and back
    assert engine.plan_digest(dict(plan, **{execute.EXOS_SAVE_MODE: execute.EXOS_RUNNING_ONLY})) != plan["plan_sha256"]
    without = {name: value for name, value in plan.items() if name != execute.EXOS_SAVE_MODE}
    assert engine.plan_digest(without) != plan["plan_sha256"]
    with pytest.raises(Rejected):
        engine._read_plan(dict(plan, **{execute.EXOS_SAVE_MODE: "later"}))


@pytest.mark.parametrize("marker_at", ["preview", "apply"])
def test_the_marker_changed_between_preview_and_apply_keeps_the_approved_save_mode(monkeypatch, tmp_path, marker_at):
    # review r3+b finding 2: after a port bounce the marker stays without a changed line; it appears or disappears
    # between the preview and the apply with the same snapshot. The save mode is the field of the approved plan: the
    # hash does not change and the change is saved, as previewed
    device = SavedSwitchEngine("4220")
    if marker_at == "preview":
        bounce(device, monkeypatch, tmp_path)
    else:
        setup(monkeypatch, tmp_path, device, firmware=BUILD)
    snapshot = device.snapshot()
    request = args("vlan", {"tag": 3994}, key="netops-tnl", op="create", request_id="r4-mode-%s" % marker_at)
    preview = call("admin_preview", request)
    assert preview["result"] == "ready" and preview[execute.EXOS_SAVE_MODE] == execute.EXOS_SAVED, preview
    if marker_at == "preview":
        device.unsaved = False  # the marker disappears (a save of the same content by someone else)
    else:
        device.unsaved = True  # the marker appears without a changed line (a port bounce)
    assert device.snapshot() == snapshot
    applied = call("admin_apply", dict(request, expected_plan_sha256=preview["plan_sha256"]))
    assert applied["result"] == "confirmed", applied
    assert applied["steps"][-1] == "configuration_saved" and applied["configuration_saved"] is True
    assert "netops-tnl" in device.saved_text


def test_the_bound_save_mode_decides_the_persist_of_the_confirmed_change(monkeypatch):
    persisted = []
    monkeypatch.setattr(exec_exos, "persist", lambda _access, _spec: persisted.append(True) or True)
    monkeypatch.setattr(execute, "_spec", lambda _record: None)
    monkeypatch.setattr(execute, "_step", lambda _runtime, rec, step, *detail: rec["steps"].append(step))
    # a saved table whose plan was approved as running only stays in the running configuration
    record = {"plan": {"platform": "exos", "table": "vlan", execute.EXOS_SAVE_MODE: execute.EXOS_RUNNING_ONLY},
              "steps": []}
    assert execute._persist(None, exec_exos, None, record) is True
    assert record["steps"] == ["running_configuration_only"] and persisted == []
    # the mode of the plan, not the table, decides also the other way
    saved = {"plan": dict(record["plan"], table=sorted(exec_exos.RUNNING_ONLY)[0],
                          **{execute.EXOS_SAVE_MODE: execute.EXOS_SAVED}), "steps": []}
    assert execute._persist(None, exec_exos, None, saved) is True
    assert saved["steps"] == ["configuration_saved"] and persisted == [True]
    # a plan recorded without the field keeps the mode of its table
    legacy = {"plan": {"platform": "exos", "table": sorted(exec_exos.RUNNING_ONLY)[0]}, "steps": []}
    assert execute._persist(None, exec_exos, None, legacy) is True
    assert legacy["steps"] == ["running_configuration_only"] and persisted == [True]


# --- finding 3: an unreadable VLAN answer does not hide the client-ip of another VLAN ----------------------------------

# a second VLAN of VR-Mgmt with a primary address, listed before Mgmt (synthetic row in the column form of the measured
# 4220 listing)
ALPHA_ROW = "Alpha           4000 192.0.2.40     /24  ---------------------------   ANY    0 /0   VR-Mgmt\n"


class TwoVlansExos(Vlans4220Exos):
    """The 4220 VLANs with a second VLAN Alpha in VR-Mgmt whose answer (show vlan Alpha) times out."""

    def __init__(self, secondary=""):
        super().__init__(secondary=secondary)
        listing = self.measured["show vlan"]
        listing = listing.replace("Mgmt            4095", ALPHA_ROW + "Mgmt            4095", 1)
        self.measured["show vlan"] = listing.replace("Total number of VLAN(s) : 2", "Total number of VLAN(s) : 3")

    def check_query(self, command):
        if command == "show vlan Alpha":
            self.vlan_reads.append(command)
            raise AccessError("check query timed out")
        return super().check_query(command)


@pytest.mark.parametrize("scenario", ["radius", "tacacs"])
def test_an_unreadable_vlan_does_not_stop_the_search_for_a_secondary_client_ip(tmp_path, scenario):
    device = TwoVlansExos(secondary=SECONDARY_4220)
    preview = aaa_preview(aaa_runtime(tmp_path, device), scenario, 71, **{"client-ip": "192.0.2.31", "vr": "VR-Mgmt"})
    # before: exos_aaa_scope "the addresses of VLAN Alpha (show vlan Alpha) cannot be read completely" at the first VLAN
    assert preview["result"] == "ready", preview
    assert ("client-ip 192.0.2.31 is a secondary address of VLAN Mgmt in VR-Mgmt (show vlan Mgmt)"
            in preview["prechecks"]), preview["prechecks"]
    assert device.vlan_reads == ["show vlan Alpha", "show vlan Mgmt"]


def test_an_unreadable_vlan_without_the_address_elsewhere_is_an_incomplete_verification(tmp_path):
    device = TwoVlansExos(secondary=SECONDARY_4220)
    preview = aaa_preview(aaa_runtime(tmp_path, device), "radius", 72, **{"client-ip": "192.0.2.32", "vr": "VR-Mgmt"})
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["exos_aaa_readback_unreadable"], preview
    reason = preview["reasons"][0]
    assert "the addresses of VLAN Alpha (show vlan Alpha) cannot be read completely" in reason
    assert "incomplete verification, 1 of 2 VLANs read" in reason and "is not an address" not in reason
    assert not device.radius and not device.applied_blocks


def test_every_vlan_read_without_the_address_is_a_complete_negative_result(tmp_path):
    device = TwoVlansExos(secondary=SECONDARY_4220)
    device.measured["show vlan Alpha"] = device.measured["show vlan Mgmt"].replace("192.0.2.29/24", "192.0.2.40/24")
    device.check_query = lambda command, _base=Vlans4220Exos.check_query: (
        device.vlan_reads.append(command) or device.measured[command]) if command == "show vlan Alpha" \
        else _base(device, command)
    preview = aaa_preview(aaa_runtime(tmp_path, device), "radius", 73, **{"client-ip": "192.0.2.32", "vr": "VR-Mgmt"})
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["exos_aaa_scope"], preview
    assert "client-ip 192.0.2.32 is not an address of the switch in VR-Mgmt" in preview["reasons"][0]
    assert device.vlan_reads == ["show vlan Alpha", "show vlan Mgmt"]
