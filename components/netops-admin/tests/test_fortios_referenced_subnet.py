"""The subnet of a firewall address that firewall policies and address groups use, through apply and undo.

The fake device answers like FortiOS 7.6.8 (cli-script safeguard); the subnet of an address that anything else
references (a local-in policy here) stays fixed, and from 8.0.1 the change is refused before any write.
"""
from __future__ import annotations

import pytest
from fake_webhook import FakeFortiOSWebhook
from test_execute import make_runtime, request
from test_firewall_service_custom import FakeFortiOS

from netops_admin import execute
from netops_core.plugins.ft.plan import fortios
from netops_admin.errors import Rejected
from approved_apply import approved_apply


def subnet_change(key="srv-web", subnet="192.0.2.40/32", **fields):
    return request(key=key, op="update", changes={"subnet": subnet}, **fields)


def refused(tmp_path, device, req, **runtime_fields):
    with pytest.raises(Rejected) as caught:
        approved_apply(make_runtime(tmp_path, device, **runtime_fields), "lab", req)
    return caught.value


def test_subnet_of_an_address_an_active_policy_uses_needs_endpoint_impact(tmp_path):
    device = FakeFortiOS()
    caught = refused(tmp_path, device, subnet_change())
    assert caught.reason_codes == ["fortios_policy_impact_required"]
    assert "active firewall policies 1" in " ".join(caught.reasons)
    assert device.addresses["srv-web"]["subnet"] == "192.0.2.20 255.255.255.255" and not device.applied_blocks


def test_subnet_change_with_endpoint_impact_is_confirmed_and_undone(tmp_path):
    device = FakeFortiOS()
    rt = make_runtime(tmp_path, device)
    record = approved_apply(rt, "lab", subnet_change(endpoint_impact="srv-web"))
    assert record["result"] == "confirmed", {name: record.get(name) for name in (
        "reason", "reasons", "differences", "steps", "reason_codes")}
    assert device.addresses["srv-web"]["subnet"] == "192.0.2.40 255.255.255.255"
    assert device.policies["1"]["dstaddr"] == "srv-web"
    back = execute.undo(rt, record["change_id"], "investigated")
    assert back["result"] == "confirmed", back
    assert device.addresses["srv-web"]["subnet"] == "192.0.2.20 255.255.255.255"


def test_a_policy_using_a_group_that_holds_the_address_counts(tmp_path):
    device = FakeFortiOS()
    device.policies["1"]["dstaddr"] = "web-group"
    device.snapshot_extra.extend(("config firewall addrgrp", '    edit "web-group"', '        set member "srv-web"',
                                  "    next", "end"))
    caught = refused(tmp_path, device, subnet_change())
    assert caught.reason_codes == ["fortios_policy_impact_required"]
    assert "srv-web" in " ".join(caught.reasons)


def test_a_disabled_policy_needs_no_endpoint_impact(tmp_path):
    device = FakeFortiOS()
    device.policies["1"]["status"] = "disable"
    record = approved_apply(make_runtime(tmp_path, device), "lab", subnet_change())
    assert record["result"] == "confirmed", record


def test_a_protected_policy_keeps_the_subnet(tmp_path):
    device = FakeFortiOS()
    caught = refused(tmp_path, device, subnet_change(endpoint_impact="srv-web"), protected={"firewall policy": ["1"]})
    assert "used by the protected firewall policies 1" in " ".join(caught.reasons)
    assert not device.applied_blocks


def test_any_other_reference_keeps_the_subnet(tmp_path):
    device = FakeFortiOS()
    device.snapshot_extra.extend(("config firewall local-in-policy", "    edit 1", '        set srcaddr "srv-web"',
                                  "    next", "end"))
    caught = refused(tmp_path, device, subnet_change(endpoint_impact="srv-web"))
    assert "cannot change on a referenced object" in " ".join(caught.reasons)
    assert not device.applied_blocks


def test_the_webhook_firmware_refuses_the_referenced_subnet_change(tmp_path):
    device = FakeFortiOSWebhook()
    caught = refused(tmp_path, device, subnet_change(endpoint_impact="srv-web"))
    assert caught.reason_codes == [fortios.NO_REST_INVERSE]
    assert not device.applied_blocks


def test_referenced_subnet_change_is_untested_on_other_builds(tmp_path):
    device = FakeFortiOS()
    device.firmware = ("7.6.7", "3704")
    preview = execute.preview(make_runtime(tmp_path, device), "lab", subnet_change(endpoint_impact="srv-web"))
    assert preview["result"] == "ready", preview
    assert preview["firmware_support"]["status"] == "untested"
    assert preview["firmware_support"]["tested_versions"] == ["7.6.8 build3744"]


def test_endpoint_impact_of_a_subnet_change_must_name_the_address(tmp_path):
    """r2 nonblocking 2: with no enabled policy the impact is not required, but one that is given names the address:
    the request itself refuses any other name (request.py), so the plan never holds one."""
    device = FakeFortiOS()
    device.policies["1"]["status"] = "disable"
    with pytest.raises(Rejected) as caught:
        subnet_change(endpoint_impact="something-else")
    assert "endpoint_impact must explicitly name the affected object (the request key)" in " ".join(
        caught.value.reasons)
    assert not device.applied_blocks
    record = approved_apply(make_runtime(tmp_path / "named", device), "lab", subnet_change(endpoint_impact="srv-web"))
    assert record["result"] == "confirmed" and record["plan"]["endpoint_impact"] == "srv-web"


def test_a_read_plan_takes_the_address_impact_only_with_a_subnet_change(tmp_path):
    """r2 nonblocking 1: the plan check accepts endpoint_impact on a FortiOS address update only when the prediction
    changes the subnet, like build_plan."""
    import copy

    from netops_admin import engine
    device = FakeFortiOS()
    record = approved_apply(make_runtime(tmp_path, device), "lab", subnet_change(endpoint_impact="srv-web"))
    assert record["result"] == "confirmed", record
    plan = record["plan"]
    assert plan["endpoint_impact"] == "srv-web"
    engine._read_plan(copy.deepcopy(plan))
    same = copy.deepcopy(plan)
    same["predicted"]["after"]["subnet"] = same["predicted"]["before"]["subnet"]
    with pytest.raises(Rejected) as caught:
        engine._read_plan(same)
    assert "invalid endpoint impact" in " ".join(caught.value.reasons)
