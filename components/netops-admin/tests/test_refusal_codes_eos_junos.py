"""The reason codes of EOS and Junos refusals where the text alone would suggest another next step."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fake_junos import BASELINE
from test_eos_eos_static_routing import SVI, FakeL3Eos
from test_junos_junos_vlan_admin import COMPOSITE, fixture

from netops_core.plugins.ar.plan import eos, eos_l3
from netops_core.plugins.ju.adapter import exec_junos, family_junos_undo
from netops_core.plugins.ju.plan import junos
from netops_core.plugins.ju.adapter.exec_junos import Rejected, without_own_code

VLAN = "junos-vlan-admin-data"


def refusal(call, *args, **kwargs):
    with pytest.raises(Rejected) as caught:
        call(*args, **kwargs)
    assert without_own_code(caught.value)
    return caught.value.reason_codes, " ".join(caught.value.reasons)


def test_a_configuration_without_a_host_name_asks_for_the_missing_statement():
    text = "".join(line + "\n" for line in BASELINE.splitlines() if not line.startswith("set system host-name "))
    codes, reason = refusal(exec_junos.hostname, None, text)
    assert codes == ["precondition_failed"] and "set system host-name" in reason


@pytest.mark.parametrize("answer, code", [("Hostname: other-switch\n", "device_state_changed"),
                                          ("Model: vjunos\n", "device_answer_unreadable")])
def test_the_check_account_on_another_device_differs_from_an_answer_without_a_name(answer, code):
    access = SimpleNamespace(check_query=lambda command: answer)
    codes, reason = refusal(exec_junos._check_identity, access, ["set system host-name lab-switch"])
    assert codes == [code] and "the check account does not see the device" in reason


@pytest.mark.parametrize("statement", [
    "set interfaces interface-range junos-vlan-admin-rng member ge-0/0/[a-b]",
    "set interfaces interface-range junos-vlan-admin-rng member-range ge-0/0/9 to ge-0/0/8"])
def test_an_interface_range_that_admin_does_not_evaluate_is_outside_the_profile(statement):
    snapshot = junos.load(COMPOSITE + statement + "\n", None)
    codes, reason = refusal(snapshot._rename_range_ports, "junos-vlan-admin-rng", {"ge-0/0/2"})
    assert codes == ["configuration_outside_profile"] and "interface-range cannot be determined" in reason


def test_a_group_scope_that_admin_does_not_evaluate_is_outside_the_profile():
    text = COMPOSITE.replace("set apply-groups junos-vlan-admin-grp",
                             "set groups junos-vlan-admin-parent apply-groups junos-vlan-admin-grp\n"
                             "set apply-groups junos-vlan-admin-parent")
    codes, reason = refusal(junos.load(text, None).rename_ports, VLAN, {"ge-0/0/7"})
    assert codes == ["configuration_outside_profile"] and "application scope cannot be determined" in reason


def test_an_inheritance_that_admin_evaluates_otherwise_is_outside_the_profile():
    access = SimpleNamespace(query=lambda command: "\n")
    codes, reason = refusal(exec_junos._inheritance_matches, access, "ge-0/0/7", COMPOSITE)
    assert codes == ["configuration_outside_profile"] and "display inheritance" in reason


def test_a_vlan_with_ports_and_no_learned_address_is_in_use():
    answers = {"show vlans": "Routing instance        VLAN name             Tag          Interfaces\n"
                             "default-switch          %s 3901\n" % VLAN,
               "show vlans %s extensive" % VLAN: fixture("show-vlans-junos-vlan-admin-data-extensive__ro-access.txt")}
    plan = {"key": "3901", "op": "delete", "prechecks": [],
            "predicted": {"before": {"name": VLAN}, "after": None}}
    codes, reason = refusal(exec_junos._vlan_prechecks, SimpleNamespace(query=answers.__getitem__), plan)
    assert codes == ["object_in_use"] and "2 ports and 0 learned MAC addresses" in reason


def test_an_undo_that_cannot_restore_the_membership_exactly_is_not_a_damaged_plan():
    plan = {"platform": "junos", "table": "vlan-membership",
            "inverse": ["set interfaces ge-0/0/2 %s %s" % (junos.MEMBERS, junos.DEFAULT_VLAN)]}
    codes, reason = refusal(family_junos_undo.refuse_implicit_membership, plan, {})
    assert codes == ["configuration_outside_profile"] and "default VLAN membership was explicit" in reason


def test_a_gateway_on_an_svi_without_a_static_address_names_the_missing_precondition():
    device = FakeL3Eos()
    device.add_lines("interface " + SVI, "!")
    snapshot = eos.load(device.snapshot(), None)
    codes, reason = refusal(eos_l3.prechecks, snapshot, eos_l3.VRRP, SVI + ":10", "create", None,
                            {"virtual-ip": "192.0.2.1"}, None)
    assert codes == ["precondition_failed"] and "requires a static IPv4 address" in reason
