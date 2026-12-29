"""NX-OS bounce preview with captured-layout LLDP, CDP and trunk replies."""

import json
import re
from dataclasses import replace

import pytest

from enrollment_helpers import certify
from netops_admin import engine, plugin_host
from netops_admin.errors import Rejected, SnapshotRejected
from netops_auditor.management import load_policy
from oneshot_endpoint_replay import capture, identity, refused, replay, replay_check, safety_answers
from test_nxos_nxos_channel_admin import BOUNCE, KEY, G101Device, capture as port_capture, configured

exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")


def endpoint_switch(tagged):
    device = G101Device()
    state = json.loads(port_capture("ethernet-up-admin.json"))
    state["TABLE_interface"]["ROW_interface"]["state"] = "up"
    lldp = "show lldp neighbors"
    lldp_detail = lldp + " detail"
    cdp = "show cdp neighbors"
    cdp_detail = cdp + " detail"
    answers = {lldp: capture("nxos-lldp-summary"), lldp_detail: capture("nxos-lldp-ap"),
               cdp: capture("nxos-cdp-summary-empty"), f"show interface {KEY} | json": json.dumps(state),
               f"show interface {KEY} status": capture("nxos-status-trunk" if tagged else "nxos-status-access")}
    if tagged:
        device._set(KEY, re.compile("^switchport mode "), "switchport mode trunk")
        device._set(KEY, re.compile("^switchport trunk allowed "), "switchport trunk allowed vlan 20,30")
        answers[f"show interface {KEY} switchport"] = capture("nxos-trunk")
    return device, answers


def bounce_request(impact=KEY, *, port=KEY):
    return exec_nxos.request(BOUNCE, "lab-nxos", port, "Restart the lab link", "Cycle the selected interface",
                             "nxos-endpoint-bounce", impact)


@pytest.mark.parametrize(("settings", "refusal"), [
    ({"protected_ports": ["Eth" + KEY.removeprefix("Ethernet")]}, "port_protected"),
    ({"protected_ports": ["Eth1/47-49"]}, "port_protected"),
    ({"management_vlans": ["0030"]}, "port_protected"),
    ({"protected_ports": ["Ethernet1/99"], "management_vlans": [99]}, None),
])
def test_nxos_precheck_uses_loaded_port_protection(tmp_path, monkeypatch, settings, refusal):
    device, answers = endpoint_switch(tagged=True)
    replay(monkeypatch, device, answers)
    runtime = configured(device, tmp_path)
    target = runtime.config.devices["lab-nxos"]
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": "nxos", **settings}))
    runtime.config.devices["lab-nxos"] = replace(target, audit_policy=load_policy(path, "nxos"))
    certify(runtime, device, "lab-nxos")

    preview = exec_nxos.preview(runtime, "lab-nxos", BOUNCE, bounce_request())
    if refusal:
        refused(preview, refusal)
    else:
        assert preview["result"] == "ready", preview
    assert not device.applied_blocks and not device.port_writes


@pytest.mark.parametrize("tagged", [False, True], ids=["access", "trunk"])
def test_nxos_endpoint_preview(tmp_path, monkeypatch, tagged):
    device, answers = endpoint_switch(tagged)
    replay(monkeypatch, device, answers)
    replay_check(monkeypatch, device, safety_answers("nxos", port=KEY))
    runtime = configured(device, tmp_path)
    lldp, cdp = "show lldp neighbors", "show cdp neighbors"
    lldp_detail, cdp_detail = lldp + " detail", cdp + " detail"

    def preview(impact=KEY):
        return exec_nxos.preview(runtime, "lab-nxos", BOUNCE, bounce_request(impact))

    def ready(endpoints="1"):
        result = preview()
        assert result["result"] == "ready", result
        assert result["cycle_state"]["lldp"] == endpoints
        assert result["port_impact"]["mode"] == ("trunk" if tagged else "access")
        return result["port_impact"]["neighbors"]

    lldp_ap = identity("lldp", "0000.5e00.53a1", "lab-ap", "bridge", "wlan ap")
    assert ready() == [lldp_ap]
    assert "neighbor_class" not in ready()[0]
    refused(preview(None), "endpoint_impact_required")
    answers[lldp_detail] = capture("nxos-lldp-switch")
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")
    answers[lldp_detail] = capture("nxos-lldp-ap").replace("Total entries displayed: 1", "Total entries displayed: 2")
    refused(preview(), "port_uplink" if tagged else "port_lldp_neighbor")
    answers[lldp] = capture("nxos-lldp-summary-empty")
    if tagged:
        refused(preview(), "port_uplink")
    answers[cdp] = capture("nxos-cdp-summary")
    answers[cdp_detail] = capture("nxos-cdp-phone")
    assert ready() == [identity("cdp", "00005e0053a1", "lab-phone", "host", "phone")]
    refused(preview(None), "endpoint_impact_required")
    answers[cdp_detail] = capture("nxos-cdp-switch")
    assert ready() == [identity("cdp", "00005e0053a1", "lab-switch", "igmp", "switch")]
    refused(preview(None), "endpoint_impact_required")
    answers[cdp_detail] = answers[cdp_detail].replace("Switch IGMP", "Router Switch IGMP")
    refused(preview(), "port_uplink" if tagged else "port_cdp_neighbor")
    answers[lldp] = capture("nxos-lldp-summary")
    answers[lldp_detail] = capture("nxos-lldp-ap")
    refused(preview(), "port_uplink" if tagged else "port_cdp_neighbor")
    answers[cdp_detail] = capture("nxos-cdp-ap")
    assert ready() == [identity("cdp", "00005e0053a1", "lab-ap", "trans-bridge"), lldp_ap]
    distinct_mac = capture("nxos-cdp-ap").replace("53a1", "53a2")
    pair = [identity("cdp", "00005e0053a2", "lab-ap", "trans-bridge"), lldp_ap]
    answers[cdp_detail] = distinct_mac
    assert ready() == pair
    answers[cdp_detail] = distinct_mac.replace("  IP address: 192.0.2.51\n", "")
    if tagged:
        refused(preview(), "port_uplink")
    else:
        assert ready("2") == pair
        refused(preview(None), "endpoint_impact_required")
    device._set(KEY, re.compile("^channel-group "), "channel-group 12 mode active")
    device.saved = device._config()
    refused(preview(), "port_lag_member")
    assert not device.port_writes and not runtime.store.records()


def test_nxos_apply_refuses_ap_replaced_by_a_switch_before_safeguard(tmp_path, monkeypatch):
    device, answers = endpoint_switch(tagged=True)
    replay(monkeypatch, device, answers)
    runtime = configured(device, tmp_path)
    request = bounce_request()
    preview = exec_nxos.preview(runtime, "lab-nxos", BOUNCE, request)
    assert preview["result"] == "ready", preview
    read = device.query
    detail_reads = 0

    def query(command):
        nonlocal detail_reads
        if command == "show lldp neighbors detail":
            detail_reads += 1
            if detail_reads == 2:
                return capture("nxos-lldp-switch").replace("53a1", "53a2")
        return read(command)

    monkeypatch.setattr(device, "query", query)
    result = exec_nxos.apply(runtime, "lab-nxos", BOUNCE, request, expected_plan_sha256=preview["plan_sha256"])
    refused(result, "port_uplink")
    assert detail_reads == 2
    assert not device.applied_blocks and not device.port_writes


@pytest.mark.parametrize("statement,code", [
    ("switchport mode dot1q-tunnel", "port_uplink"),
    ("switchport mode fex-fabric", "port_uplink"),
    ("switchport mode fex fabric", "port_uplink"),
    ("switchport mode private-vlan host", "port_uplink"),
    ("switchport mode private-vlan promiscuous", "port_uplink"),
    ("switchport mode private-vlan trunk", "port_uplink"),
    ("switchport mode monitor", "port_uplink"),
    ("switchport monitor", "port_uplink"),
    ("no switchport", "port_routed"),
])
def test_nxos_bounce_refuses_unsupported_configured_port_mode(tmp_path, monkeypatch, statement, code):
    device, answers = endpoint_switch(tagged=False)
    device._set(KEY, re.compile(r"^switchport mode "), statement)
    if statement == "no switchport":
        device._set(KEY, re.compile(r"^(?:no )?shutdown$"), "no shutdown")
    replay(monkeypatch, device, answers)
    runtime = configured(device, tmp_path)

    refused(exec_nxos.preview(runtime, "lab-nxos", BOUNCE, bounce_request()), code)
    assert not device.applied_blocks and not device.port_writes


def test_nxos_bounce_refuses_fex_host_interface(tmp_path, monkeypatch):
    device, answers = endpoint_switch(tagged=False)
    port, short = "Ethernet101/1/1", "Eth101/1/1"
    device.body[device.body.index(f"interface {KEY}")] = f"interface {port}"
    answers = {command.replace(KEY, port): answer.replace(KEY, port).replace("Eth1/48", short)
               for command, answer in answers.items()}
    answers[f"show interface {port} status"] = capture("nxos-status-access").replace("Eth1/48        ", f"{short:<15}")
    replay(monkeypatch, device, answers)
    runtime = configured(device, tmp_path)

    refused(exec_nxos.preview(runtime, "lab-nxos", BOUNCE, bounce_request(port, port=port)), "port_uplink")
    assert not device.applied_blocks and not device.port_writes


def test_nxos_bounce_refuses_operational_monitor_when_link_is_down(tmp_path, monkeypatch):
    device, answers = endpoint_switch(tagged=False)
    answers[f"show interface {KEY} status"] = capture("nxos-status-access").replace(
        "connected 20        ", "notconnec monitor   ")
    answers[f"show interface {KEY} | json"] = port_capture("ethernet-up-admin.json")
    replay(monkeypatch, device, answers)
    runtime = configured(device, tmp_path)

    refused(exec_nxos.preview(runtime, "lab-nxos", BOUNCE, bounce_request()), "port_uplink")
    assert not device.applied_blocks and not device.port_writes


@pytest.mark.parametrize("reply,code", [
    ("Trunking VLANs Allowed: 20,30,99", "port_protected"),
    ("Trunking VLANs Allowed: 20,invalid", "port_usage_unreadable"),
    ("", "port_usage_unreadable"),
])
def test_nxos_trunk_requires_readable_allowed_vlans(tmp_path, monkeypatch, reply, code):
    device, answers = endpoint_switch(tagged=True)
    command = f"show interface {KEY} switchport"
    answers[command] = capture("nxos-trunk").replace("Trunking VLANs Allowed: 20,30", reply) if reply else ""
    replay(monkeypatch, device, answers)
    runtime = configured(device, tmp_path)
    target = runtime.config.devices["lab-nxos"]
    runtime.config.devices["lab-nxos"] = replace(target, audit_policy={"management_vlans": [99]})
    certify(runtime, device, "lab-nxos")

    refused(exec_nxos.preview(runtime, "lab-nxos", BOUNCE, bounce_request()), code)
    assert not device.applied_blocks and not device.port_writes


@pytest.mark.parametrize("snapshot", ["", "unreadable config", "missing interface"])
def test_nxos_trunk_preflight_requires_snapshot(tmp_path, monkeypatch, snapshot):
    device, answers = endpoint_switch(tagged=True)
    replay(monkeypatch, device, answers)
    runtime = configured(device, tmp_path)
    target = replace(runtime.config.devices["lab-nxos"], audit_policy={"management_vlans": [99]})
    # Exercise the same preflight that preview and the before-write recheck call with an approved bounce plan.
    running = device.running()
    plan = engine.build_plan("nxos", running.encode(), bounce_request(), firmware=target.firmware)
    if snapshot == "missing interface":
        snapshot, removed = re.subn(rf"(?m)^interface {re.escape(KEY)}\n(?:[ \t]+.*\n)*", "", running)
        assert removed == 1
    with pytest.raises(Rejected) as caught:
        exec_nxos.plan_prechecks(device, target, plan, snapshot)
    if snapshot == "unreadable config":
        assert isinstance(caught.value, SnapshotRejected)
    else:
        assert caught.value.reason_codes == ["port_usage_unreadable"]
    assert not device.applied_blocks and not device.port_writes


def test_nxos_voice_vlan_requires_one_confirmed_endpoint(tmp_path, monkeypatch):
    device, answers = endpoint_switch(tagged=False)
    device._set(KEY, re.compile(r"^switchport voice vlan "), "switchport voice vlan 30")
    answers["show lldp neighbors"] = capture("nxos-lldp-summary-empty")
    replay(monkeypatch, device, answers)
    runtime = configured(device, tmp_path)

    def preview(impact=KEY):
        return exec_nxos.preview(runtime, "lab-nxos", BOUNCE, bounce_request(impact))

    refused(preview(), "port_uplink")
    answers["show cdp neighbors"] = capture("nxos-cdp-summary")
    answers["show cdp neighbors detail"] = capture("nxos-cdp-phone")
    assert preview()["result"] == "ready"
    refused(preview(None), "endpoint_impact_required")
    answers["show lldp neighbors"] = capture("nxos-lldp-summary")
    answers["show lldp neighbors detail"] = capture("nxos-lldp-ap").replace("53a1", "53a2")
    refused(preview(), "port_uplink")
    answers["show lldp neighbors"] = capture("nxos-lldp-summary-empty")
    target = runtime.config.devices["lab-nxos"]
    runtime.config.devices["lab-nxos"] = replace(target, audit_policy={"management_vlans": [30]})
    certify(runtime, device, "lab-nxos")
    refused(preview(), "port_protected")
    assert not device.applied_blocks and not device.port_writes
