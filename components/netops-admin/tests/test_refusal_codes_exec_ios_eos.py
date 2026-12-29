"""exec_ios.py and exec_eos.py replace a refusal without a code of its own, whichever shared code it carries."""
from types import SimpleNamespace

import pytest
from netops_admin import plugin_host
from netops_admin.errors import SHARED_CODES, Rejected
from netops_core.host import role_callback
from netops_core.plugins.ar.adapter import exec_eos as exec_eos_module
from netops_core.plugins.ar.plan import eos, eos_acl
from netops_core.plugins.cs.adapter import exec_ios as exec_ios_module, ios_save
from netops_core.plugins.cs.plan import ios

exec_ios = plugin_host.cisco_layer("adapter.exec_ios")

exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")

REPLACED = [None, ["unspecified_refusal"], *([code] for code in SHARED_CODES)]
KEPT = [["port_uplink"], ["state_unreadable"]]  # state_unreadable as the own code of a check (a plain text)


def raising(codes):
    def call(*_arguments, **_options):
        raise Rejected(["text"], **({} if codes is None else {"reason_codes": codes}))
    return call


def codes_of(call):
    with pytest.raises(Rejected) as caught:
        call()
    return caught.value.reason_codes


def ios_prechecks(monkeypatch, codes, **options):
    monkeypatch.setattr(exec_ios_module, "_identity_prechecks", role_callback(raising(codes)))
    return codes_of(lambda: exec_ios.prechecks(None, None, "", None, **options))


def ios_management(monkeypatch, codes, table, state):
    monkeypatch.setattr(ios, "load", lambda *_arguments: None)
    monkeypatch.setattr(exec_ios_module, "_management", role_callback(raising(codes)))
    plan = {"table": table, "key": "x", "predicted": {"before": {}, "after": state}}
    return codes_of(lambda: exec_ios.plan_prechecks(None, SimpleNamespace(firmware=None, platform="ios"), plan))


def ios_batch(monkeypatch, codes):
    monkeypatch.setattr(ios, "load", role_callback(raising(codes)))
    plan = {"table": "interface", "key": "GigabitEthernet0/1", "predicted": {"before": {}, "after": {}}}
    return codes_of(lambda: exec_ios.batch_prechecks(None, SimpleNamespace(firmware=None, platform="ios"), plan, "", ()))


def eos_cycle(monkeypatch, codes):
    monkeypatch.setattr(exec_eos_module, "_cycle_management_precheck", role_callback(raising(codes)))
    return codes_of(lambda: exec_eos._cycle_prechecks(None, None, {"key": "Ethernet1"}, "", "connected"))


def eos_attachment(monkeypatch, codes):
    monkeypatch.setattr(eos, "load", lambda *_arguments: None)
    monkeypatch.setattr(exec_eos_module, "_acl_check_account", lambda *_arguments: None)
    monkeypatch.setattr(exec_eos_module, "_observe_acl", lambda *_arguments: ("state", None, None))
    monkeypatch.setattr(exec_eos_module, "_acl_management_interfaces", role_callback(raising(codes)))
    plan = {"table": eos_acl.BINDING, "key": "Ethernet1:ipv4:in", "firmware": None, "predicted": {"before": "state"}}
    return codes_of(lambda: exec_eos._acl_plan_prechecks(None, None, plan, ""))


SITES = {
    "exec_ios.prechecks saving": (lambda patch, codes: ios_prechecks(patch, codes, saving=True), [ios_save.UNREADABLE]),
    "exec_ios.prechecks allow_unsaved": (lambda patch, codes: ios_prechecks(patch, codes, allow_unsaved=True),
                                         ["ios_service_read_unreadable"]),
    "exec_ios._dhcp_prechecks": (lambda patch, codes: ios_management(patch, codes, ios.DHCP_RELAY, {}),
                                 ios.dhcp_unreadable().reason_codes),
    "exec_ios.plan_prechecks services": (lambda patch, codes: ios_management(
        patch, codes, ios.ios_services.SYSTEM, {ios.ios_services.SOURCES[0]: "Loopback0"}),
        ios.unreadable("x").reason_codes),
    "exec_ios.batch_prechecks": (ios_batch, ["ios_batch_read_unreadable"]),
    "exec_eos._cycle_prechecks": (eos_cycle, eos.unreadable("x").reason_codes),
    "exec_eos._acl_plan_prechecks": (eos_attachment, exec_eos._acl_unreadable().reason_codes),
}


@pytest.mark.parametrize("codes", REPLACED + KEPT, ids=str)
@pytest.mark.parametrize("site", SITES)
def test_only_a_refusal_without_an_own_code_is_replaced(monkeypatch, site, codes):
    call, own = SITES[site]
    # a SharedCode equals its text, so the identity of the list decides what is kept
    assert call(monkeypatch, codes) == (codes if any(codes is kept for kept in KEPT) else own)
