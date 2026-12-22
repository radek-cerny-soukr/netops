import json
from dataclasses import replace

import pytest

from conftest import request_bytes
from enrollment_helpers import certify
from fake_020 import FortiOS767, ExosMembership
from test_execute import make_runtime
from test_execute_exos import make_runtime as make_exos_runtime
from netops_admin import engine, execute, plugin_host
from netops_admin.errors import Rejected
from netops_admin.request import parse_request
from approved_apply import approved_apply

membership = plugin_host.xt_layer("plan.membership")


DHCP = "system dhcp server/reserved-address"


def _removes_from_port_10(changes) -> bool:
    """Port 10 of ExosMembership is a trunk (native users, tagged guest); a change that removes a VLAN from it names
    the port in endpoint_impact since 1.0.19 (item 7), a pure addition does not."""
    before = {("users", "untagged"), ("guest", "tagged")}
    after = {(name, "tagged") for name in changes.get("tagged", ["guest"])}
    after |= {(changes.get("untagged", "users"), "untagged")} if changes.get("untagged", "users") else set()
    return bool(before - after)


def request(table, key, changes, op="update", request_id="operation-example"):
    # Dhcp dns: a DHCP reservation change names its impact (checklist 20b)
    extra = {"endpoint_impact": key} if table == DHCP or (
        table == "vlan-membership" and _removes_from_port_10(changes)) else {}
    return parse_request(request_bytes(table=table, op=op, key=key, changes=changes, request_id=request_id, **extra))


def apply_checked(runtime, name, request_):
    """Checklist 20a: a DHCP reservation is applied only from an approved preview."""
    if request_.table != DHCP:
        return approved_apply(runtime, name, request_)
    preview = execute.preview(runtime, name, request_)
    assert preview["result"] == "ready", preview
    return execute.apply(runtime, name, request_, expected_plan_sha256=preview["plan_sha256"])


def runtime_for(tmp_path, platform):
    if platform == "fortios":
        target = FortiOS767()
        return make_runtime(tmp_path, target), target, "lab"
    target = ExosMembership()
    runtime = make_exos_runtime(tmp_path, target)
    policy = {"version": 1, "platform": "exos",
              "port_vlans": {"10": {"tagged": ["guest", "users", "staging"], "untagged": ["users", "staging", "guest"]}},
              "protected_ports": ["12", "13"], "management_vlans": ["Mgmt"]}
    device = replace(runtime.config.devices["sw"], audit_policy=policy)
    runtime.config = replace(runtime.config, devices={"sw": device})
    certify(runtime, target, "sw")
    return runtime, target, "sw"


CASES = [
    ("fortios", "firewall addrgrp", "group-example", {"member": ["srv-web"]}, "update"),
    ("fortios", "system dhcp server/reserved-address", "1:2",
     {"ip": "192.0.2.102", "mac": "00:00:5e:00:53:02", "description": "second"}, "create"),
    ("fortios", "system dhcp server/reserved-address", "1:1", {"ip": "192.0.2.103"}, "update"),
    ("fortios", "system dhcp server/reserved-address", "1:1", {}, "delete"),
    ("exos", "vlan-membership", "10", {"tagged": []}, "update"),
    ("exos", "vlan-membership", "10", {"tagged": ["guest", "staging"]}, "update"),
    ("exos", "vlan-membership", "10", {"untagged": "staging"}, "update"),
    ("exos", "vlan-membership", "10", {"untagged": "guest", "tagged": ["users"]}, "update"),
]


@pytest.mark.parametrize("platform,table,key,changes,op", CASES)
def test_execute_and_undo_restore_independent_device_model(tmp_path, platform, table, key, changes, op):
    runtime, target, name = runtime_for(tmp_path, platform)
    before = target.snapshot()
    record = apply_checked(runtime, name, request(table, key, changes, op))
    assert record["result"] == "confirmed"
    assert target.snapshot() != before
    undone = execute.undo(runtime, record["change_id"], "restore example")
    assert undone["result"] == "confirmed"
    assert engine.verify(record["plan"], target.snapshot().encode(), expect="before")["result"] == "match"


@pytest.mark.parametrize("platform,table,key,changes,op", CASES)
def test_lost_control_read_triggers_real_simulated_timer_inverse(tmp_path, platform, table, key, changes, op):
    runtime, target, name = runtime_for(tmp_path, platform)
    before = target.snapshot()
    def fail_after_change(fake, _lines):
        if len(fake.applied_blocks) == 2:
            fake.check_unreadable = True
    target.on_apply = fail_after_change
    record = apply_checked(runtime, name, request(table, key, changes, op))
    assert record["result"] == "reverted"
    assert engine.verify(record["plan"], target.snapshot().encode(), expect="before")["result"] == "match"


def test_last_group_member_is_refused_before_any_write(tmp_path):
    runtime, target, name = runtime_for(tmp_path, "fortios")
    with pytest.raises(Rejected, match="at least one"):
        approved_apply(runtime, name, request("firewall addrgrp", "group-example", {"member": []}))
    assert not target.applied_blocks


@pytest.mark.parametrize("changes", [
    {"ip": "198.51.100.20"}, {"ip": "192.0.2.1"},
    {"mac": ":".join(["ff"] * 6)}, {"mac": ":".join(["00"] * 6)},
])
def test_bad_reservation_is_refused_before_any_write(tmp_path, changes):
    runtime, target, name = runtime_for(tmp_path, "fortios")
    with pytest.raises(Rejected):
        execute.apply(runtime, name, request("system dhcp server/reserved-address", "1:1", changes),
                      expected_plan_sha256="0" * 64)
    assert not target.applied_blocks


def test_conflicting_reservation_is_refused_by_predicted_audit(tmp_path):
    runtime, target, name = runtime_for(tmp_path, "fortios")
    preview = execute.preview(runtime, name, request("system dhcp server/reserved-address", "1:2",
                              {"ip": "192.0.2.101", "mac": "00:00:5e:00:53:02"}, "create"))
    assert preview["result"] == "rejected" and "audit" in " ".join(preview["reasons"])
    assert not target.applied_blocks


def test_management_vlan_is_protected_even_when_allowlisted(tmp_path):
    runtime, target, name = runtime_for(tmp_path, "exos")
    device = runtime.config.devices[name]
    policy = dict(device.audit_policy, management_vlans=["users"])
    runtime.config = replace(runtime.config, devices={name: replace(device, audit_policy=policy)})
    certify(runtime, target, name)
    with pytest.raises(Rejected, match="management VLAN"):
        approved_apply(runtime, name, request("vlan-membership", "10", {"untagged": "staging"}))
    assert not target.applied_blocks


def test_membership_check_parser_reads_multiple_modes_and_rejects_wrong_port():
    text = "Port /Tagged VLAN Name(s)\n10 Untagged users\n Tagged guest, staging\n"
    assert membership.shown(text, "10") == {"untagged": "users", "tagged": "guest staging"}
    with pytest.raises(Rejected):
        membership.shown(text, "11")
