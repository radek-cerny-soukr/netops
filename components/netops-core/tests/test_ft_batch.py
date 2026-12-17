"""Derived plan inputs and outputs recorded from Admin 1.0.23.

The header follows test_fortios_a1_services. Addresses and object names are synthetic.
"""
import json
from pathlib import Path
from types import SimpleNamespace as Record

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.plan import batch, fortiadc, fortios, fortios_lease
from netops_core.plugins.ft.plan import fortiadc_counter_actions as counters
from netops_core.plugins.ft.plan import fortiadc_ha_action as ha
from netops_core.profile_request import Request

HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-260420:opmode=1:vdom=0:user=x\n"
FW = "7.6.8 build3744"
IP = "192.0.2.1"
OPTIONS = dict(firmware=FW, model="FortiGate-60F", checksum="a" * 64)
ADC_FW = "7.6.7 build0676"


def clear_options(name, device):
    if device.platform == "fortiadc":
        return {"firmware": "7.6.6 build0600" if name == "arp" else ADC_FW}
    return OPTIONS


def request(table, key, op="clear", impact=None):
    return Request("unit", table, op, key, {}, "check", "test", "1" * 32, impact)


def clear_inputs(ft, adc, counters, ha, lease):
    device = Record(name="unit", platform="fortios", firmware=FW, protected={})
    key = "src:" + IP
    yield "session", device, request("sessions", key, impact=key), ft.SessionTarget(key, {"src": IP}), {"entries": [1]}
    yield "ipsec", device, request("ipsec-tunnel", "p2"), ("p2", "p1"), {"up": True, "phase1": "p1", "phase2": "p2"}
    yield "wifi", device, request("wireless-client", "client"), Record(key="client", write="disconnect"), {"entries": [1]}
    yield "lease", device, request("dhcp-lease", IP, impact=IP), lease.target("dhcp-lease", IP, {}), {
        "leases": [{"ip": IP, "interface": "lan", "mac": "00:00:5e:00:53:01", "server_id": 1, "detail": "", "expiry": 1}]}
    device = Record(name="unit", platform="fortiadc")
    yield "slb", device, request("slb-session", "vs"), adc.ClearTarget("slb-session", "vs", IP), {"entries": [1]}
    for name in ("arp", "arp_delete"):
        yield name, device, request("arp-flush", "lan", impact="lan"), counters.CounterAction("arp-flush", "lan"), {
            "entries": [[IP, "00:00:5e:00:53:01"]], "protected_entries": []}
    yield "ha", device, request("ha-return", "unit", "execute", "unit"), ha.HAAction("ha-return", "unit", "peer"), {
        "local": {"firmware": "7.6.7 build0676", "role": "secondary", "forced_standby": True},
        "peer": {"forced_standby": False}}
    yield "maintenance", device, request("reboot", "unit", "execute", "unit"), Record(
        table="reboot", key="unit", commands=["execute reboot"]), {"firmware": "7.6.7 build0676", "identity_sha256": "b" * 64}


def runtime_input(op):
    return (Record(name="unit"), request("banned-ip", IP, op, IP),
            (Record(write="action"), {"present": op == "delete"}, {"present": op == "create"}, ["inverse"]))


def batch_input():
    return Record(changes=(request("firewall address", "a", "create"), request("firewall addrgrp", "b", "update"),
                           request("firewall policy", "3", "delete")))


@pytest.fixture(scope="module")
def expected():
    return json.loads((Path(__file__).parent / "fixtures" / "ft_batch.json").read_text())


@pytest.mark.parametrize("name,device,req,target,before", tuple(clear_inputs(fortios, fortiadc, counters, ha, fortios_lease)))
def test_clear_fields(expected, name, device, req, target, before):
    maintenance = None
    if name == "maintenance":
        maintenance = {"firmware": "7.6.7 build0676", "identity_sha256": "b" * 64, "reboot_observed": True}
    assert batch.build_clear_plan(device, HEADER, req, target, before, requests=None,
                                  maintenance_after=maintenance, **clear_options(name, device)) == expected[name]


@pytest.mark.parametrize("op", ["create", "delete"])
def test_runtime(expected, op):
    assert batch.build_fortios_runtime_plan(*runtime_input(op), plan_format="netops-admin-plan/1",
                                            admin_version="1.0.23", **OPTIONS) == expected[op]


def test_batch(expected):
    req = batch_input()
    assert batch.batch_firmware(HEADER, None, requests=None) == expected["firmware"]
    assert batch.batch_firmware("", FW, requests=None) == FW
    assert batch.fortios_batch_allowed(req, FW) == expected["allowed"]
    volatile = batch.batch_volatile(req, 1)
    assert volatile == [["firewall address", "a"], ["firewall policy", "3"]]
    assert batch.batch_step_fields(b"", volatile) == {
        "batch_volatile": [["firewall address", "a"], ["firewall policy", "3"]], "secret_digest": None}


@pytest.mark.parametrize("label,case,fw", [
    ("webhook", batch_input(), "8.0.1 build0001"),
    ("policies", Record(changes=batch_input().changes * 2), FW),
    ("move", Record(changes=[request("firewall policy", "3", "move")]), FW),
])
def test_refusals(expected, label, case, fw):
    with pytest.raises(Rejected) as caught:
        batch.fortios_batch_allowed(case, fw)
    exc = caught.value
    assert [exc.reasons, exc.reason_codes, exc.reason_details] == expected[label]


def test_undo():
    plan = {"op": "update", "device": "unit", "key": "a",
            "predicted": {"before": {"comment": "old"}, "after": {"comment": "new"}}}
    assert batch.undo_arguments(plan) == {
        "op": "update", "key": "a", "changes": {"comment": "old"}, "before": {"comment": "old"},
        "device": "unit", "impact": None, "change_id": "00000000000000000000000000000000",
        "reason": "Validate inverse request"}
    assert batch.validate_fortios_undo(plan, {"predicted": {"after": {"comment": "old"}}}) is None
    with pytest.raises(Rejected) as caught:
        batch.validate_fortios_undo(plan, plan)
    assert caught.value.reasons == ["undo would not restore the original object state"]
    exc = batch.undo_refusal(Rejected(["invalid"], reason_codes=["invalid_value"], reason_details=[{"index": 1}]))
    assert exc.reasons == ["undo cannot be planned: invalid"]
    assert exc.reason_codes == ["invalid_value"]
    assert exc.reason_details == [{"index": 1}]


def test_uuid_is_the_only_allowed_difference():
    step = {"policy_uuid_generated": True}
    result = {"result": "mismatch", "differences": ["uuid: expected x", "a FortiOS-assigned firewall policy UUID"]}
    assert batch.batch_step_restored(step, result) is True
    assert batch.batch_step_restored({}, result) is False
    result["differences"].append("different policy")
    assert batch.batch_step_restored(step, result) is False
    assert batch.batch_step_restored({}, {"result": "match"}) is True


@pytest.mark.parametrize("impact,reason,code", [
    (None, "session clear requires endpoint_impact naming the request key", "endpoint_impact_required"),
    ("src:" + IP, "the FortiOS filter matches no active forwarded session", "clear_no_entry"),
])
def test_session_refusal(impact, reason, code):
    key = "src:" + IP
    with pytest.raises(Rejected) as caught:
        batch.build_clear_plan(Record(platform="fortios"), HEADER, request("sessions", key, impact=impact),
                               fortios.SessionTarget(key, {"src": IP}), {"entries": []}, requests=None, **OPTIONS)
    assert caught.value.reasons == [reason]
    assert caught.value.reason_codes == [code]
