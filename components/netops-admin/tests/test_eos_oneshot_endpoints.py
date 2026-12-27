"""Arista bounce and PoE previews with captured-layout LLDP and trunk replies."""

from dataclasses import replace
import re

import pytest

from fake_eos import FakeEos
from enrollment_helpers import certify
from netops_admin import plugin_host
from oneshot_endpoint_replay import capture, identity, ready, refused, replace_endpoint_on_recheck, replay
from test_eos_eos_port_maintenance import PORT, bounce, poe_cycle, runtime_for

eos_cycle = plugin_host.family_layer("eos", "adapter.eos_cycle")


@pytest.mark.parametrize("action", [eos_cycle.BOUNCE, eos_cycle.POE])
@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_eos_endpoint_preview(tmp_path, monkeypatch, action, tagged):
    device = FakeEos()
    device.poe_ports[PORT] = "powered"
    device.lldp_extra.append("Et12")
    detail = "show lldp neighbors ethernet 12 detail"
    answers = {detail: capture("eos-lldp-ap")}
    if tagged:
        answers[f"show interfaces {PORT} switchport"] = capture("eos-trunk")
        device._set(PORT, re.compile("^switchport mode "), "switchport mode trunk")
    device.saved = list(device.lines)
    replay(monkeypatch, device, answers)
    runtime = runtime_for(tmp_path, device)
    request = bounce if action == eos_cycle.BOUNCE else poe_cycle

    def preview(impact=PORT):
        return eos_cycle.preview(runtime, "lab-ceos", action, request(endpoint_impact=impact))

    assert ready(preview(), PORT) == [identity("lldp", "0000.5e00.53a1", "lab-ap", "bridge", "wlan ap")]
    assert "neighbor_class" not in ready(preview(), PORT)[0]
    refused(preview(None), "endpoint_impact_required")
    answers[detail] = capture("eos-lldp-switch")
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")
    answers[detail] = capture("eos-lldp-ap").split("    Enabled Capabilities:")[0]
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")
    answers[detail] = capture("eos-lldp-ap")
    if tagged:
        device.lldp_extra.clear()
        refused(preview(), "port_uplink")
        device.lldp_extra.append("Et12")
        answers[f"show interfaces {PORT} switchport"] = capture("eos-trunk").replace("30,40", "30,40,99")
        target = runtime.config.devices["lab-ceos"]
        runtime.config.devices["lab-ceos"] = replace(target, audit_policy={"management_vlans": ["99"]})
        certify(runtime, device, "lab-ceos")
        refused(preview(), "port_management_vlan")
        runtime.config.devices["lab-ceos"] = target
        certify(runtime, device, "lab-ceos")
    device._set(PORT, re.compile("^channel-group "), "channel-group 12 mode active")
    device.saved = list(device.lines)
    refused(preview(), "port_lag_member")
    assert not device.applied_blocks and not runtime.store.records()


@pytest.mark.parametrize("action", [eos_cycle.BOUNCE, eos_cycle.POE])
def test_eos_apply_refuses_ap_replaced_by_switch(tmp_path, monkeypatch, action):
    device = FakeEos()
    device.poe_ports[PORT] = "powered"
    device.lldp_extra.append("Et12")
    detail = "show lldp neighbors ethernet 12 detail"
    replay(monkeypatch, device, {detail: capture("eos-lldp-ap")})
    runtime = runtime_for(tmp_path, device)
    request = (bounce if action == eos_cycle.BOUNCE else poe_cycle)(endpoint_impact=PORT)
    preview = eos_cycle.preview(runtime, "lab-ceos", action, request)
    ready(preview, PORT)

    reads = replace_endpoint_on_recheck(monkeypatch, device, detail, capture("eos-lldp-switch"))
    result = eos_cycle.apply(runtime, "lab-ceos", action, request, expected_plan_sha256=preview["plan_sha256"])

    refused(result, "port_lldp_neighbor")
    assert len(reads) == 2
    assert not device.applied_blocks
