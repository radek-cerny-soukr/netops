"""IOS and IOS XE endpoint discovery through the public port-maintenance preview."""

import re

import pytest

from netops_admin import plugin_host
from oneshot_endpoint_replay import capture, identity, ready, refused, replace_endpoint_on_recheck, replay, replay_check, safety_answers
from test_ios_ios_port_maintenance import BOUNCE, POE, PORT, cycle, device_with, runtime_for
from test_ios_xe_port_maintenance import Switch, make_runtime as xe_runtime

ios_cycle = plugin_host.cisco_layer("adapter.ios_cycle")


@pytest.mark.parametrize("platform", ["ios", "iosxe"])
@pytest.mark.parametrize("action", [BOUNCE, POE])
@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_ios_endpoint_preview(tmp_path, monkeypatch, platform, action, tagged):
    if platform == "iosxe":
        device = Switch(poe=True)
        port = device.port
        make_runtime = xe_runtime
    else:
        device = device_with("switchport mode access", poe={"device": True})
        port = PORT
        make_runtime = runtime_for
    lldp = "show lldp neighbors"
    lldp_detail = lldp + " detail"
    cdp = "show cdp neighbors"
    cdp_detail = cdp + " detail"
    answers = {lldp: capture(f"{platform}-lldp-summary"), lldp_detail: capture(f"{platform}-lldp-ap"),
               cdp: capture(f"{platform}-cdp-summary-empty")}
    if tagged:
        answers[f"show interfaces {port} switchport"] = capture(f"{platform}-trunk")
        device._set(port, re.compile("^switchport mode "), "switchport mode trunk")
    device.saved = list(device.lines)
    replay(monkeypatch, device, answers)
    replay_check(monkeypatch, device, safety_answers(
        platform, peer="203.0.113.252", interfaces=device.query("show ip interface brief")))
    runtime = make_runtime(tmp_path, device)

    def preview(impact=port):
        return ios_cycle.preview(runtime, "lab-ios", action, cycle(action, port, impact=impact))

    lldp_ap = identity("lldp", "0000.5e00.53a1", "lab-ap", "bridge", "wlan ap")
    cdp_ap = identity("cdp", "00005e0053a1", "lab-ap", "trans-bridge")
    assert ready(preview(), port) == [lldp_ap]
    assert "neighbor_class" not in ready(preview(), port)[0]
    refused(preview(None), "endpoint_impact_required")
    answers[lldp_detail] = capture(f"{platform}-lldp-switch")
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")
    answers[lldp_detail] = capture(f"{platform}-lldp-ap").replace("Enabled Capabilities: B, W", "Enabled Capabilities: B, W, ?")
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")

    answers[lldp] = capture(f"{platform}-lldp-summary-empty")
    if tagged:
        refused(preview(), "port_uplink")
    answers[cdp] = capture(f"{platform}-cdp-summary")
    answers[cdp_detail] = capture(f"{platform}-cdp-phone")
    assert ready(preview(), port) == [identity("cdp", "00005e0053a1", "lab-phone", "host", "phone")]
    refused(preview(None), "endpoint_impact_required")
    answers[cdp_detail] = capture(f"{platform}-cdp-ap")
    assert ready(preview(), port) == [cdp_ap]
    answers[cdp_detail] = capture(f"{platform}-cdp-switch")
    assert ready(preview(), port) == [identity("cdp", "00005e0053a1", "lab-switch", "igmp", "switch")]
    refused(preview(None), "endpoint_impact_required")
    answers[cdp_detail] = re.sub(r"(?m)^Peer Source MAC: .*\n", "", capture(f"{platform}-cdp-switch"))
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")
    answers[cdp_detail] = capture(f"{platform}-cdp-switch").replace("Switch IGMP", "Router Switch IGMP")
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")

    answers[lldp] = capture(f"{platform}-lldp-summary")
    answers[lldp_detail] = capture(f"{platform}-lldp-ap")
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")
    answers[cdp_detail] = capture(f"{platform}-cdp-ap")
    assert ready(preview(), port) == [cdp_ap, lldp_ap]
    distinct_mac = capture(f"{platform}-cdp-ap").replace("53a1", "53a2")
    answers[cdp_detail] = distinct_mac
    assert ready(preview(), port) == [identity("cdp", "00005e0053a2", "lab-ap", "trans-bridge"), lldp_ap]
    answers[cdp_detail] = distinct_mac.replace("GigabitEthernet0", "GigabitEthernet1")
    if tagged:
        refused(preview(), "port_uplink")
    else:
        assert ready(preview(), port) == [identity("cdp", "00005e0053a2", "lab-ap", "trans-bridge"), lldp_ap]
        refused(preview(None), "endpoint_impact_required")
    device._set(port, re.compile("^channel-group "), "channel-group 12 mode active")
    device.saved = list(device.lines)
    refused(preview(), "port_lag_member")
    assert not device.applied_blocks and not runtime.store.records()


@pytest.mark.parametrize("platform", ["ios", "iosxe"])
@pytest.mark.parametrize("action", [BOUNCE, POE])
def test_ios_apply_refuses_ap_replaced_by_switch(tmp_path, monkeypatch, platform, action):
    if platform == "iosxe":
        device = Switch(poe=True)
        port, make_runtime = device.port, xe_runtime
    else:
        device = device_with("switchport mode access", poe={"device": True})
        port, make_runtime = PORT, runtime_for
    detail = "show lldp neighbors detail"
    replay(monkeypatch, device, {"show lldp neighbors": capture(f"{platform}-lldp-summary"),
                                detail: capture(f"{platform}-lldp-ap"),
                                "show cdp neighbors": capture(f"{platform}-cdp-summary-empty")})
    runtime = make_runtime(tmp_path, device)
    request = cycle(action, port, impact=port)
    preview = ios_cycle.preview(runtime, "lab-ios", action, request)
    ready(preview, port)

    reads = replace_endpoint_on_recheck(monkeypatch, device, detail, capture(f"{platform}-lldp-switch"))
    result = ios_cycle.apply(runtime, "lab-ios", action, request, expected_plan_sha256=preview["plan_sha256"])

    refused(result, "port_lldp_neighbor")
    assert len(reads) == 2
    assert not device.applied_blocks
