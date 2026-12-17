"""Fortinet branches of the Admin apply/preview dispatch (plugins/ft/adapter/actions.py).

Each case of ft_actions_cases.CASES is run against the plugin function and compared with the outcome pinned in
ft_actions_expected.py. FROM_ORIGINAL contains 82 results recorded from Admin. The seven NOT_MINE cases
check when the dispatcher continues to another branch. The PoE status read uses only members of the
real AdminHost protocol and a fake runtime because the role owns the locks, audit and store."""
from contextlib import contextmanager
import re
from types import SimpleNamespace
from typing import get_protocol_members, get_type_hints

import pytest

from netops_core.api import AccessError, PluginResources, Rejected, StateUnreadable
from netops_core.domain import Operation, Role
from netops_core.host import AdminEnrollment, AdminHost, operation_context
from netops_core.plugins.ft.adapter import actions
from netops_core.profile_request import Request

from ft_actions_cases import CASES, PLAN
from ft_actions_expected import EXPECTED, FROM_ORIGINAL, NOT_MINE

OPT_IN_TABLES = ("system dns", "system ntp", "system ntp/ntpserver", "system admin")


def build(data):
    return Request(**data)


def device(case):
    return SimpleNamespace(platform=case["platform"], name="dev", vdom=None,
                           fortiadc_https_sha256=case.get("pin"), protected_device=case.get("protected", False))


def call(case):
    fn = case["fn"]
    if fn == "measurement":
        return actions.measurement_target(case["text"], case["operation"])
    if fn == "apply":
        request = build(case["request"])
        actions.fortiadc_dos_clear(case["platform"], request)
        return actions.require_preview(request, case["plan"])
    if fn == "opt_in_transaction":
        return actions.transaction_opt_in(SimpleNamespace(**case["request"]), OPT_IN_TABLES)
    if fn == "opt_in_certificate":
        return actions.fortiadc_certificate_pin(device(case), build(case["request"]))
    if fn == "action_transaction":
        return actions.transaction_action(case["platform"], SimpleNamespace(**case["request"]), case["action"])
    if fn == "action_batch":
        return actions.batch_change_action(case["platform"], SimpleNamespace(table=case["table"]))
    if fn == "action_wireless":
        return actions.wireless_client_action(build(case["request"]))
    if fn == "action_scoped":
        return actions.scoped_runtime_action(case["platform"], build(case["request"]), case["action"])
    if fn == "action_ha":
        return actions.fortiadc_execute_ha(build(case["request"]), device(case))
    if fn == "action_adc_counters":
        return actions.fortiadc_counters_clear(case["platform"], build(case["request"]))
    if fn == "action_fortios_clear":
        return actions.fortios_clear(case["platform"], build(case["request"]))
    if fn == "action_switch":
        owner = case["action"] if case["action"] in ("port-bounce", "poe-cycle") else None
        return actions.fortios_switch_action(case["platform"], build(case["request"]), case["action"], owner)
    if fn == "target_adc_counters":
        return actions.fortiadc_counters_target(case["platform"], build(case["request"]))
    if fn == "target_fortios":
        return actions.fortios_clear_target(build(case["request"]))
    if fn == "target_fortiadc":
        return actions.fortiadc_clear_target(build(case["request"]))
    raise AssertionError(fn)


def outcome(case):
    try:
        value = call(case)
    except Rejected as exc:
        return ["rejected", type(exc).__name__, exc.reasons, exc.reason_codes, getattr(exc, "category", None)]
    return ["ok", repr(value)]


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_branch_matches_pinned_outcome(case):
    assert outcome(case) == EXPECTED[case["id"]]


def test_every_case_is_pinned():
    assert set(EXPECTED) == {case["id"] for case in CASES}


def test_every_pinned_outcome_has_a_stated_origin():
    ids = {case["id"] for case in CASES}
    assert FROM_ORIGINAL | set(NOT_MINE) == ids
    assert not FROM_ORIGINAL & set(NOT_MINE)
    assert (len(FROM_ORIGINAL), len(NOT_MINE)) == (82, 7)


@pytest.mark.parametrize("name", sorted(NOT_MINE))
def test_not_mine_cases_hand_the_request_back_to_the_role(name):
    """The plugin gives no verdict (False/None); the role dispatcher goes on, as the original did (see NOT_MINE)."""
    assert EXPECTED[name] in (["ok", "False"], ["ok", "None"])


def test_counter_target_not_mine_continues_with_the_fortiadc_clear_target():
    by_id = {case["id"]: case for case in CASES}
    assert by_id["target-adc-other-table"]["request"] == by_id["target-fortiadc-waf-with-source"]["request"]
    assert EXPECTED["target-fortiadc-waf-with-source"][0] == "ok"


def test_measurement_target_values():
    assert actions.measurement_target(CASES[0]["text"], "apply") == {
        "platform": "FortiGate-60F", "version": "7.6.8 build3744", "operation": "apply"}


# --- PoE status read ---------------------------------------------------------------------------------------------

class Audit:
    def __init__(self):
        self.events = []

    def check_writable(self):
        self.events.append(("writable",))

    def event(self, name, **fields):
        self.events.append((name, fields))


class Sample:
    def readback(self):
        return {"poe": "on"}


def protocol_host():
    """A host made only of the members of the real AdminHost protocol (and its group protocols)."""
    groups = {name: SimpleNamespace(**dict.fromkeys(get_protocol_members(protocol), object()))
              for name, protocol in get_type_hints(AdminHost).items()}
    services = operation_context(Operation(Role.ADMIN, "fortios", "poe-status"), SimpleNamespace(**groups))
    return PluginResources("ft", services=services).services.host


def bind(host, group, **members):
    """Replace members of a host group; a name that is not a member of the protocol fails the test."""
    protocol = get_type_hints(AdminHost)[group]
    unknown = set(members) - get_protocol_members(protocol)
    assert not unknown, "%s is not a member of the %s protocol" % (sorted(unknown), protocol.__name__)
    vars(getattr(host, group)).update(members)


def poe_world(monkeypatch, *, enrolled=True, scoped=False, snapshot_error=None, rejection=None):
    audit = Audit()
    order = []

    class Lock:
        def __init__(self, name):
            self.name = name

        def __enter__(self):
            order.append("enter " + self.name)

        def __exit__(self, *exc):
            order.append("exit " + self.name)

    store = SimpleNamespace(lock=lambda name: Lock("store"),
                            enrollment=lambda name, oneshot=False: scoped if oneshot else enrolled)
    runtime = SimpleNamespace(
        config=SimpleNamespace(devices={"dev": SimpleNamespace(
            name="dev", platform="fortios", firmware="7.6.8 build3744")}),
        store=store, audit=audit, access_factory=lambda device: "factory")
    proofs = []

    @contextmanager
    def operation(factory):
        order.append("access " + factory)
        yield "access"

    def require(runtime_, device_, accounts, firmware, *, oneshot_proof=None):
        order.append("require %s %s" % (accounts, firmware))
        if rejection is not None:
            raise rejection
        if oneshot_proof is not None:
            proofs.append(oneshot_proof())

    host = protocol_host()
    bind(host, "profiles", find_profile=lambda platform, table, firmware: SimpleNamespace(
        key_pattern=re.compile(r"S[0-9]+:port[0-9]+")))
    bind(host, "execute", device_lock=lambda device: Lock("device"),
         check_accounts=lambda *args, **kwargs: "accounts")
    bind(host, "access", operation=operation)
    bind(host, "enrollment", require=require, verify_oneshot=lambda *args: ("proof",))
    monkeypatch.setattr(actions.exec_fortios, "snapshot_for_audit", lambda access: ("text", None))
    monkeypatch.setattr(actions.fortios, "load", lambda text, firmware, *, requests: SimpleNamespace(firmware="fw"))
    if snapshot_error is not None:
        def switch(access, key):
            raise snapshot_error
    else:
        def switch(access, key):
            return Sample()
    monkeypatch.setattr(actions.exec_fortios, "switch_poe_status", switch)
    return host, runtime, audit, order, proofs


def test_one_shot_verification_is_a_member_of_the_enrollment_contract():
    assert "verify_oneshot" in get_protocol_members(AdminEnrollment)


def test_host_without_one_shot_verification_is_refused_at_the_boundary():
    """The scoped enrollment of the PoE read needs the service; a host that lacks it never reaches the plugin."""
    groups = {name: SimpleNamespace(**dict.fromkeys(get_protocol_members(protocol), object()))
              for name, protocol in get_type_hints(AdminHost).items()}
    del groups["enrollment"].verify_oneshot
    with pytest.raises(TypeError, match="enrollment"):
        operation_context(Operation(Role.ADMIN, "fortios", "poe-status"), SimpleNamespace(**groups))


def test_poe_status_reads_the_port(monkeypatch):
    host, runtime, audit, order, proofs = poe_world(monkeypatch)
    assert actions.read_fortios_poe(host, runtime, "dev", "S1:port2") == {
        "result": "ok", "device": "dev", "key": "S1:port2", "poe": "on"}
    assert audit.events == [("writable",), ("poe-status", {"device": "dev", "key": "S1:port2", "result": "ok"})]
    assert order == ["enter store", "enter device", "access factory", "require accounts fw", "exit device",
                     "exit store"]
    assert proofs == []


def test_poe_status_scoped_enrollment_brings_the_one_shot_proof(monkeypatch):
    host, runtime, audit, order, proofs = poe_world(monkeypatch, enrolled=False, scoped=True)
    assert actions.read_fortios_poe(host, runtime, "dev", "S1:port2")["result"] == "ok"
    assert proofs == ["proof"]


@pytest.mark.parametrize("device_name,key,code", [
    ("missing", "S1:port2", "action_unsupported"), ("dev", "bad key", "clear_invalid_target")])
def test_poe_status_refuses_before_any_lock(monkeypatch, device_name, key, code):
    host, runtime, audit, order, proofs = poe_world(monkeypatch)
    with pytest.raises(Rejected) as caught:
        actions.read_fortios_poe(host, runtime, device_name, key)
    assert caught.value.reason_codes == [code]
    assert order == [] and audit.events == []


def test_poe_status_other_platform_is_refused(monkeypatch):
    host, runtime, audit, order, proofs = poe_world(monkeypatch)
    runtime.config.devices["dev"].platform = "fortiadc"
    with pytest.raises(Rejected) as caught:
        actions.read_fortios_poe(host, runtime, "dev", "S1:port2")
    assert caught.value.reasons == ["PoE status requires a configured FortiOS device"]


def test_poe_status_needs_enrollment(monkeypatch):
    host, runtime, audit, order, proofs = poe_world(monkeypatch, enrolled=False, scoped=False)
    with pytest.raises(Rejected) as caught:
        actions.read_fortios_poe(host, runtime, "dev", "S1:port2")
    assert caught.value.reason_codes == ["enrollment_required"]
    assert audit.events[-1] == ("poe-status", {"device": "dev", "key": "S1:port2", "result": "rejected",
                                              "reason_code": "enrollment_required"})
    assert order[-2:] == ["exit device", "exit store"]


def test_poe_status_unreadable_device(monkeypatch):
    host, runtime, audit, order, proofs = poe_world(monkeypatch, snapshot_error=AccessError("down"))
    with pytest.raises(StateUnreadable) as caught:
        actions.read_fortios_poe(host, runtime, "dev", "S1:port2")
    assert caught.value.reasons == ["the pinned FortiOS device could not be read"]
    assert caught.value.__cause__ is None
    assert audit.events[-1][1]["reason_code"] == "state_unreadable"


def test_poe_status_os_error_is_unreadable_too(monkeypatch):
    host, runtime, audit, order, proofs = poe_world(monkeypatch, snapshot_error=OSError("reset"))
    with pytest.raises(StateUnreadable):
        actions.read_fortios_poe(host, runtime, "dev", "S1:port2")


def test_poe_status_enrollment_refusal_is_audited_and_raised(monkeypatch):
    refusal = Rejected(["accounts differ"], reason_codes=["admin_accounts_changed"])
    host, runtime, audit, order, proofs = poe_world(monkeypatch, rejection=refusal)
    with pytest.raises(Rejected) as caught:
        actions.read_fortios_poe(host, runtime, "dev", "S1:port2")
    assert caught.value is refusal
    assert audit.events[-1][1]["reason_code"] == "admin_accounts_changed"
