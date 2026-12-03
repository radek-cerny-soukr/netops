"""E15.1 FG-46: the status of a local user that is in use (1.0.16).

The real path: execute preview/apply/undo -> engine -> the production access over the OpenSSH test client -> the
simulated FortiGate (fake_fortios_af34). A user is in use when the configuration names it directly or through a
user group (also nested) in a firewall policy, a proxy policy, an IPsec phase1 (usrgrp) or the SSL VPN
authentication rules. An enabled use needs endpoint_impact naming the user; a protected policy or an administrator
refuses the change; any other table that names the user or one of its groups refuses it (fortios_reference_unknown).
"""
from __future__ import annotations

from dataclasses import replace

import pytest
from fake_fortios_af34 import GROUP, LOCAL, FakeFortiOSAF34
from test_af34_secrets import ask, keyed_enrollment, lab, no_canary, steps  # noqa: F401 (fixture)
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)

from netops_admin import execute

USER = "e15-user1"
POLICY = {"srcintf": "port1", "dstintf": "port2", "srcaddr": "all", "dstaddr": "all", "action": "accept",
          "schedule": "always", "service": "HTTP"}


def device_with_user(status="enable"):
    device = FakeFortiOSAF34()
    attrs = {"type": "password", "passwd": "ENC ZTE1LXVzZXI="}
    if status != "enable":
        attrs["status"] = status
    device.tables[LOCAL].objects[USER] = {"attrs": attrs, "children": {}}
    return device


def status_change(runtime, value, **extra):
    request = ask(LOCAL, USER, "update", {"status": value}, **extra)
    return execute.preview(runtime, "lab", request), request


def protect(runtime, policy_id):
    current = runtime.config.devices["lab"]
    runtime.config = replace(runtime.config, devices={"lab": replace(current, protected={
        **current.protected, "firewall policy": [policy_id]})})
    keyed_enrollment(runtime)


def test_an_unused_user_changes_status_without_endpoint_impact(lab, tmp_path):
    runtime = lab(device_with_user())
    preview, request = status_change(runtime, "disable")
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    assert runtime.lab.device.tables[LOCAL].objects[USER]["attrs"]["status"] == "disable"
    back = execute.preview_undo(runtime, record["change_id"], "enable again", issue=True)
    assert execute.undo(runtime, record["change_id"], "enable again", back["plan_sha256"])["result"] == "confirmed"
    assert runtime.lab.device.tables[LOCAL].objects[USER]["attrs"]["status"] == "enable"
    no_canary(runtime, tmp_path, preview)


@pytest.mark.parametrize("use", ["users", "groups", "nested"])
def test_a_user_of_an_active_policy_needs_endpoint_impact_then_changes_and_returns(lab, use):
    """RED on 1.0.15: the status of a user that an enabled policy names (directly or through groups) changed without
    endpoint_impact."""
    device = device_with_user()
    if use == "users":
        device.policies["9"] = {**POLICY, "users": USER}
    else:
        device.tables[GROUP].objects["e15-grp"] = {"attrs": {"member": USER}, "children": {}}
        if use == "nested":
            device.tables[GROUP].objects["e15-outer"] = {"attrs": {"member": "e15-grp"}, "children": {}}
        device.policies["9"] = {**POLICY, "groups": "e15-outer" if use == "nested" else "e15-grp"}
    runtime = lab(device)
    refused, _request = status_change(runtime, "disable")
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["fortios_policy_impact_required"], refused
    assert "firewall policy 9" in " ".join(refused["reasons"])
    preview, request = status_change(runtime, "disable", endpoint_impact=USER)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    back = execute.preview_undo(runtime, record["change_id"], "enable again", issue=True)
    assert back["result"] == "ready", back  # the undo needs no endpoint_impact
    assert execute.undo(runtime, record["change_id"], "enable again", back["plan_sha256"])["result"] == "confirmed"
    assert "status" not in runtime.lab.device.tables[LOCAL].objects[USER]["attrs"] or \
        runtime.lab.device.tables[LOCAL].objects[USER]["attrs"]["status"] == "enable"


def test_a_disabled_policy_needs_no_endpoint_impact(lab):
    device = device_with_user()
    device.policies["9"] = {**POLICY, "users": USER, "status": "disable"}
    runtime = lab(device)
    preview, _request = status_change(runtime, "disable")
    assert preview["result"] == "ready", preview


@pytest.mark.parametrize("extra", [
    # the explicit proxy policy (users through a group), the IPsec dial-up group, the SSL VPN authentication rules
    ["config firewall proxy-policy", "    edit 3", '        set groups "e15-grp"', "    next", "end"],
    ["config vpn ipsec phase1-interface", '    edit "e15-dialup"', '        set usrgrp "e15-grp"', "    next", "end"],
    ["config vpn ssl settings", "    config authentication-rule", "        edit 1", '            set groups "e15-grp"',
     "        next", "    end", "end"],
], ids=["proxy-policy", "phase1-usrgrp", "ssl-authentication-rule"])
def test_every_known_reference_through_a_group_needs_endpoint_impact(lab, extra):
    device = device_with_user()
    device.tables[GROUP].objects["e15-grp"] = {"attrs": {"member": USER}, "children": {}}
    device.snapshot_extra = list(extra)
    runtime = lab(device)
    refused, _request = status_change(runtime, "disable")
    assert refused["reason_codes"] == ["fortios_policy_impact_required"], refused


def test_a_user_of_a_protected_policy_is_admin_scope_even_with_endpoint_impact(lab):
    device = device_with_user()
    device.policies["9"] = {**POLICY, "users": USER}
    runtime = lab(device)
    protect(runtime, "9")
    refused, _request = status_change(runtime, "disable", endpoint_impact=USER)
    assert refused["reason_codes"] == ["fortios_admin_scope"], refused
    assert not runtime.lab.device.applied_blocks


def test_a_user_named_by_an_unknown_table_is_refused(lab):
    """A table outside the known references (here the policy table of the policy-based NGFW mode) names the user:
    Admin cannot tell what the change does there and refuses even with endpoint_impact."""
    device = device_with_user()
    device.snapshot_extra = ["config firewall security-policy", "    edit 4", '        set users "%s"' % USER,
                             "    next", "end"]
    runtime = lab(device)
    refused, _request = status_change(runtime, "disable", endpoint_impact=USER)
    assert refused["reason_codes"] == ["fortios_reference_unknown"], refused
    assert "firewall security-policy 4 (users)" in " ".join(refused["reasons"])


def test_a_group_named_by_a_proxy_policy_needs_endpoint_impact_for_a_member_change(lab):
    """RED on 1.0.15: the member change of a group an enabled proxy policy uses ran without endpoint_impact."""
    device = device_with_user()
    device.tables[LOCAL].objects["e15-user2"] = {"attrs": {"type": "password", "passwd": "ENC ZTE1LXVzZXIy"},
                                                 "children": {}}
    device.tables[GROUP].objects["e15-grp"] = {"attrs": {"member": USER}, "children": {}}
    device.snapshot_extra = ["config firewall proxy-policy", "    edit 3", '        set groups "e15-grp"', "    next",
                             "end"]
    runtime = lab(device)
    refused = execute.preview(runtime, "lab", ask(GROUP, "e15-grp", "update", {"member": [USER, "e15-user2"]}))
    assert refused["reason_codes"] == ["fortios_policy_impact_required"], refused


@pytest.mark.parametrize(("table", "attribute"), [
    ("wireless-controller vap", "usergroup"),
    ("system interface", "security-groups"),
])
def test_wifi_or_captive_portal_group_blocks_indirect_user_and_group_updates(lab, table, attribute):
    device = device_with_user()
    second = "e15-user2"
    device.tables[LOCAL].objects[second] = device.tables[LOCAL].objects[USER].copy()
    group = "e15-grp"
    device.tables[GROUP].objects[group] = {"attrs": {"member": USER}, "children": {}}
    device.snapshot_extra = [f"config {table}", '    edit "portal"', f'        set {attribute} "{group}"',
                             "    next", "end"]
    runtime = lab(device)
    refused, _request = status_change(runtime, "disable", endpoint_impact=USER)
    assert refused["reason_codes"] == ["fortios_reference_unknown"], refused
    refused = execute.preview(runtime, "lab", ask(GROUP, group, "update", {"member": [USER, second]},
                                                  endpoint_impact=group))
    assert refused["reason_codes"] == ["fortios_reference_unknown"], refused
    assert not runtime.lab.device.applied_blocks


def test_a_user_created_with_a_password_changes_status_on_the_measured_layout(lab, tmp_path):
    """RED on 1.0.15 (found by the live E15 run on FortiOS 7.6.8): a user with a password shows ``set passwd-time
    <date> <time>`` (fixtures/fortios_7_6_8_secret_readback/local-user.out); rule 7 took the timestamp for a secret
    and refused every update of the user with fortios_redacted_in_plan."""
    from test_af34_secrets import FG60FReadback, created

    runtime = lab(FG60FReadback())
    _preview, record = created(runtime, LOCAL, "af34-user",
                               {"type": "password", "status": "disable", "passwd-ref": "USER_PW_AF34"})
    assert record["result"] == "confirmed", record["reason"]
    assert "passwd-time" in runtime.lab.device.tables[LOCAL].objects["af34-user"]["attrs"]
    request = ask(LOCAL, "af34-user", "update", {"status": "enable"})
    preview = execute.preview(runtime, "lab", request)
    assert preview["result"] == "ready", preview
    applied = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", steps(applied)
    back = execute.preview_undo(runtime, applied["change_id"], "disable again", issue=True)
    assert execute.undo(runtime, applied["change_id"], "disable again", back["plan_sha256"])["result"] == "confirmed"
    no_canary(runtime, tmp_path, preview)
