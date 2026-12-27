"""Junos bounce and PoE previews with captured-layout LLDP and tagged VLANs."""

from dataclasses import replace

import pytest

from enrollment_helpers import certify
from fake_junos import FakeJunos
from netops_admin import plugin_host
from oneshot_endpoint_replay import capture, identity, ready, refused, replace_endpoint_on_recheck, replay
from test_junos_junos_port_maintenance import NAME, PORT, cycle_request, make_runtime

junos = plugin_host.family_layer("junos", "plan.junos")
junos_cycle = plugin_host.family_layer("junos", "adapter.junos_cycle")


@pytest.mark.parametrize("action", [junos_cycle.BOUNCE, junos_cycle.POE])
@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_junos_endpoint_preview(tmp_path, monkeypatch, action, tagged):
    device = FakeJunos()
    device.poe_capable, device.powered = True, {PORT}
    device.lldp_extra.append(PORT)
    if tagged:
        device.lines.extend(capture("junos-trunk").splitlines())
    detail = f"show lldp neighbors interface {PORT} | no-more"
    answers = {detail: capture("junos-lldp-ap")}
    replay(monkeypatch, device, answers)
    runtime = make_runtime(tmp_path, device)

    def preview(impact=PORT):
        return junos_cycle.preview(runtime, NAME, action, cycle_request(action, endpoint_impact=impact))

    assert ready(preview(), PORT) == [identity("lldp", "00:00:5e:00:53:a1", "lab-ap", "bridge", "wlan ap")]
    assert "neighbor_class" not in ready(preview(), PORT)[0]
    refused(preview(None), "endpoint_impact_required")
    answers[detail] = capture("junos-lldp-switch")
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")
    answers[detail] = capture("junos-lldp-ap").replace("        Enabled", "        Unknown")
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")
    answers[detail] = capture("junos-lldp-ap")
    if tagged:
        device.lldp_extra.clear()
        refused(preview(), "port_uplink")
        device.lldp_extra.append(PORT)
        original = device.lines[:]
        device.lines.remove("set interfaces irb unit 10 family inet address 198.51.100.6/24")
        device.lines.extend(["set vlans AP-DATA l3-interface irb.30",
                             "set interfaces irb unit 30 family inet address 198.51.100.55/24"])
        device.ssh_paths = [("192.0.2.56", "198.51.100.80")]
        refused(preview(), "port_management_interface")
        device.ssh_paths.clear()
        device.lines = original
    device.lines.append(f"set interfaces {PORT} ether-options 802.3ad ae0")
    refused(preview(), "port_lag_member")
    assert all(commands == [junos.SCREEN, "configure", junos.LEAVE] for commands in device.applied_blocks)
    assert not runtime.store.records()


@pytest.mark.parametrize("action", [junos_cycle.BOUNCE, junos_cycle.POE])
def test_junos_apply_refuses_ap_replaced_by_switch(tmp_path, monkeypatch, action):
    device = FakeJunos()
    device.poe_capable, device.powered = True, {PORT}
    device.lldp_extra.append(PORT)
    detail = f"show lldp neighbors interface {PORT} | no-more"
    replay(monkeypatch, device, {detail: capture("junos-lldp-ap")})
    runtime = make_runtime(tmp_path, device)
    request = cycle_request(action, endpoint_impact=PORT)
    preview = junos_cycle.preview(runtime, NAME, action, request)
    ready(preview, PORT)

    reads = replace_endpoint_on_recheck(monkeypatch, device, detail, capture("junos-lldp-switch"))
    result = junos_cycle.apply(runtime, NAME, action, request, expected_plan_sha256=preview["plan_sha256"])

    refused(result, "port_lldp_neighbor")
    assert len(reads) == 2
    assert all(commands == [junos.SCREEN, "configure", junos.LEAVE] for commands in device.applied_blocks)


@pytest.mark.parametrize("policy_vlan,port_member", [
    (40, "AP-GUEST"), ("40", "AP-GUEST"), (" 0040 ", "AP-GUEST"),
    ("ap-guest", "AP-GUEST"), ("ap-guest", "40"),
])
def test_junos_management_vlan_matches_name_or_id(tmp_path, monkeypatch, policy_vlan, port_member):
    device = FakeJunos()
    device.lldp_extra.append(PORT)
    device.lines.extend(capture("junos-trunk").replace("members AP-GUEST", f"members {port_member}").splitlines())
    detail = f"show lldp neighbors interface {PORT} | no-more"
    # The simulator does not resolve numeric members, and this check must use the configured membership.
    replay(monkeypatch, device, {detail: capture("junos-lldp-ap"), f"show ethernet-switching interface {PORT}": ""})
    runtime = make_runtime(tmp_path, device)
    request = cycle_request(junos_cycle.BOUNCE, endpoint_impact=PORT)

    ready(junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request), PORT)
    target = runtime.config.devices[NAME]
    runtime.config.devices[NAME] = replace(target, audit_policy={"management_vlans": [policy_vlan]})
    certify(runtime, device, NAME)
    refused(junos_cycle.preview(runtime, NAME, junos_cycle.BOUNCE, request), "port_management_interface")
    assert all(commands == [junos.SCREEN, "configure", junos.LEAVE] for commands in device.applied_blocks)
