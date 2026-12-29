"""Every refusal of the CLI executors names a code, and a code function answers a shared code instead of None."""
from types import SimpleNamespace

import pytest
from test_family_stavba_3 import switch_plan

from netops_admin import engine, errors, plugin_host

exec_ios = plugin_host.cisco_layer("adapter.exec_ios")
exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")

exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")



def access(answer="", **fields):
    return SimpleNamespace(query=lambda _command: answer, check_query=lambda _command: answer, **fields)


@pytest.mark.parametrize(("call", "code"), [
    (lambda: exec_ios.parse_clock("no clock"), errors.ANSWER_UNREADABLE),
    (lambda: exec_ios.parse_timer("no timer"), errors.ANSWER_UNREADABLE),
    (lambda: exec_ios.hostname(None, "interface x"), errors.ANSWER_UNREADABLE),
    (lambda: exec_ios.pending(access("% Invalid input detected at '^' marker.")), errors.ANSWER_UNREADABLE),
    (lambda: exec_ios._login(access()), errors.ADMIN_CONFIGURATION_INVALID),
    (lambda: exec_eos.clock(access("no json")), errors.ANSWER_UNREADABLE),
    (lambda: exec_eos.clock(access("[]")), errors.ANSWER_UNREADABLE),
    (lambda: exec_eos.clock(access("{}")), errors.ANSWER_UNREADABLE),
    (lambda: exec_nxos.sessions("something else"), errors.ANSWER_UNREADABLE),
    (lambda: exec_nxos.schedule("something else", "label"), errors.ANSWER_UNREADABLE),
    (lambda: exec_nxos.persist(access("a line", apply=lambda *_arguments: None), None), errors.DEVICE_STATE_CHANGED),
])
def test_a_refusal_of_a_cisco_or_eos_executor_names_its_code(call, code):
    with pytest.raises(errors.Rejected) as refused:
        call()
    assert refused.value.reason_codes == [code]


def test_a_protected_object_that_is_no_port_is_refused_as_protected():
    with pytest.raises(errors.Rejected) as refused:
        switch_plan("vlan", "users", {"description": "desk"}, {"vlan": ["users"]})
    assert refused.value.reasons == ["object 'users' is protected"]
    assert refused.value.reason_codes == [errors.OBJECT_PROTECTED]


def test_configuration_outside_the_profile_seen_by_the_check_account_has_a_code():
    plan = {"platform": "ios", "table": "interface", "firmware": "15.9(3)M12", "key": "GigabitEthernet0/1"}
    with pytest.raises(errors.Rejected) as refused:
        engine.observed_state(plan, {"unmanaged": "x"})
    assert refused.value.reasons == ["the check account sees configuration outside the profile: unmanaged"]
    assert refused.value.reason_codes == [errors.OUTSIDE_PROFILE]


@pytest.mark.parametrize(("platform", "code"), [("exos", "exos_audit_findings"), ("ios", errors.PRECONDITION_FAILED)])
def test_a_predicted_audit_finding_has_a_code_on_every_platform(platform, code):
    assert plugin_host.xt_layer("adapter.prepare_extreme").audit_codes(platform) == [code]
