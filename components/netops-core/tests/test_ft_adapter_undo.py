"""Fortinet undo and compensating-execution branches (plugins/ft/adapter/undo.py).

The expectations are pinned values taken from the 1.0.23 A/execute (post audit and raw batch prediction from a
one-off run of the original over the same scenarios, see RESULT; the other branches from its text). The test never
imports the role."""
import json
from types import SimpleNamespace

import pytest

from netops_core.api import AuditSessionLost, Rejected
from netops_core.plugins.ft.adapter import meta, undo
from netops_core.plugins.ft.plan import fortiadc_certificate_import as certificates, fortios

import ft_undo_scenarios as sc
from ft_undo_pins import POST_AUDIT


def host_for(events):
    execute = SimpleNamespace(step=lambda runtime, record, step, detail=None: events.append(["step", step, detail]),
                              finish=lambda runtime, record, result, reason=None, *a, **k:
                              events.append(["finish", result, reason]) or "finished:" + result)
    return SimpleNamespace(execute=execute, audit_gate=sc.fake_gate())


@pytest.mark.parametrize("scenario", sc.SCENARIOS)
def test_post_audit_matches_the_pinned_original(monkeypatch, scenario):
    monkeypatch.setattr(undo, "fortiadc_admin_session_scope", sc.fake_scope(scenario))
    access, record, plan, device, scope = sc.build(scenario, Rejected, AuditSessionLost)
    got = sc.trace_run(lambda compensate, events: undo.fortiadc_post_audit(
        host_for(events), None, access, record, plan, device, scope, compensate), record)
    assert json.loads(json.dumps(got)) == POST_AUDIT[scenario]


def test_raw_batch_prediction_applies_the_steps_in_order():
    from ft_plan_inputs import HEADER, Requests

    def rename(old, new):
        return dict(platform="fortios", table="firewall address", op="update", key=old,
                    firmware="7.6.8 build3744", predicted={"before": {"name": old}, "after": {"name": new}})

    raw = HEADER + 'config firewall address\n    edit "first"\n    next\nend\n'
    plan = {"batch_steps": [rename("first", "middle"), rename("middle", "last")]}
    assert undo.raw_batch_prediction(SimpleNamespace(request=Requests), raw, plan) == raw.replace("first", "last")


@pytest.mark.parametrize("kind, reason", [
    ("fortios-restore", "a FortiOS restore returns through admin fortios-restore --undo with its own approved preview"),
    (meta.ADC_ACTION_KIND, "FortiADC operational actions have no Admin undo"),
    (certificates.KIND, "certificate import has no Admin undo"),
])
def test_refuse_unreversible_kinds(kind, reason):
    with pytest.raises(Rejected) as caught:
        undo.refuse_unreversible({"kind": kind})
    assert caught.value.reasons == [reason]
    assert caught.value.reason_codes == ["undo_not_applicable"]


@pytest.mark.parametrize("record", [None, {}, {"kind": "fortios-clear"}, {"kind": "profile"}])
def test_refuse_unreversible_passes_other_records(record):
    assert undo.refuse_unreversible(record) is None


def test_compensating_write_refusal(monkeypatch):
    calls = []

    def require(access, role):
        calls.append(role)
        if access == "bad":
            raise Rejected(["not the primary"], reason_codes=["ha_secondary"])

    monkeypatch.setattr(undo.fortiadc, "require_ha_write", require)
    assert undo.compensating_write_refusal("ok", {}) is None
    assert undo.compensating_write_refusal("bad", {"fortiadc_ha_role": "primary"}) == ("not the primary", "ha_secondary")
    assert calls == ["standalone", "primary"]


def test_compensating_create_refusal(monkeypatch):
    def require(query, plan):
        if plan == "refused":
            raise Rejected(["exists"], reason_codes=["target_exists"])
        if plan == "broken":
            raise OSError("x")

    monkeypatch.setattr(undo.fortiadc_plan, "require_create_absent", require)
    access = SimpleNamespace(query=None)
    assert undo.compensating_create_refusal(access, "fine") is None
    assert undo.compensating_create_refusal(access, "refused") == ("exists", "target_exists")
    assert undo.compensating_create_refusal(access, "broken") == (
        "FortiADC create target could not be checked", "state_unreadable")


@pytest.mark.parametrize("verdict, proof, expected", [
    ("match", None, None),
    ("differ", None, ("the SNMPv3 state changed before deletion", "the SNMPv3 state changed before deletion",
                      "secret_readback_unverified")),
    ("match", Rejected(["not proved"], reason_codes=["probe"]), ("not proved", "not proved", "probe")),
    ("match", OSError("x"), (None, "the SNMPv3 state or credentials changed before deletion",
                             "secret_readback_unverified")),
])
def test_compensating_snmp_delete_refusal(monkeypatch, verdict, proof, expected):
    def prove(access, plan, *, host):
        if proof is not None:
            raise proof

    monkeypatch.setattr(undo.fortiadc_snmp, "prove_credentials", prove)
    calls = []

    def verify(plan, text, *, expect):
        calls.append((text, expect))
        return {"result": verdict}

    host = SimpleNamespace(engine=SimpleNamespace(verify=verify))
    assert undo.compensating_snmp_delete_refusal(host, None, {}, lambda: "snímek") == expected
    assert calls == [("snímek".encode("utf-8"), "before")]


def test_compensating_snmp_delete_refusal_with_an_unreadable_snapshot():
    def unreadable():
        raise OSError("x")

    assert undo.compensating_snmp_delete_refusal(SimpleNamespace(), None, {}, unreadable) == (
        None, "the SNMPv3 state or credentials changed before deletion", "secret_readback_unverified")


def test_compensating_ha_sync_and_snmp_create(monkeypatch):
    monkeypatch.setattr(undo.fortiadc, "verify_ha_sync", lambda access, sleep: (_ for _ in ()).throw(
        Rejected(["peer behind"], reason_codes=["ha_sync"])) if access == "bad" else None)
    assert undo.compensating_ha_sync_refusal("ok", None) is None
    assert undo.compensating_ha_sync_refusal("bad", None) == ("peer behind", "ha_sync")

    def prove(access, plan, *, host):
        if access == "bad":
            raise Rejected(["not proved"])

    monkeypatch.setattr(undo.fortiadc_snmp, "prove_credentials", prove)
    assert undo.compensating_snmp_create_refusal(None, "ok", {}) is None
    assert undo.compensating_snmp_create_refusal(None, "bad", {}) == "not proved"


def test_batch_undo_request_builds_the_reverse_batch_with_the_tracked_identities(monkeypatch):
    steps = [SimpleNamespace(table="firewall address", op="create", key="a", changes={"x": "1"}, endpoint_impact=None),
             SimpleNamespace(table="firewall policy", op="create", key="2", changes={}, endpoint_impact="2")]
    record = {"device": "fw-1", "change_id": "c-9",
              "batch_results": [{"fortios_object_uuid": "u-1"}]}
    undone = {id(step): SimpleNamespace(table=step.table, op="delete", key=step.key, changes={"u": step.key},
                                        endpoint_impact=step.endpoint_impact) for step in steps}
    monkeypatch.setattr(undo.normalize, "tracks_registered_fortios_uuid", lambda step, *, profiles: True)
    seen = {}
    host = SimpleNamespace(profiles="P", request=SimpleNamespace(parse_request=lambda raw: seen.setdefault("raw", raw)))
    request, identity = undo.batch_undo_request(
        host, record, {"batch_steps": steps}, "why", lambda rec, step, reason: (undone[id(step)], None))
    assert identity == {1: "u-1", 2: None} and type(identity).__name__ == "BatchUndoIdentity"
    assert json.loads(seen["raw"]) == {
        "device": "fw-1", "table": "batch", "op": "update", "key": "batch", "reason": "why",
        "user_request": "undo of operation c-9", "request_id": "undo-c-9", "changes": [
            {"table": "firewall policy", "op": "delete", "key": "2", "changes": {"u": "2"}, "endpoint_impact": "2"},
            {"table": "firewall address", "op": "delete", "key": "a", "changes": {"u": "a"}}]}
    assert request == seen["raw"]


def test_undo_key_impact_and_move():
    assert undo.undo_impact({"platform": "fortios", "table": "wireless-controller wtp"}, "ap-1", "old") == "ap-1"
    assert undo.undo_impact({"platform": "fortios", "table": "firewall address"}, "ap-1", "old") == "old"
    assert undo.undo_impact({"platform": "ruckus", "table": "wireless-controller wtp"}, "ap-1", "old") == "old"
    rename = {"platform": "fortios", "table": "firewall address", "op": "update",
              "predicted": {"before": {"name": "a"}, "after": {"name": "b"}}}
    assert undo.undo_key(rename, "a", {"name": "b"}) == "b"
    assert undo.undo_key({"platform": "fortios", "table": "firewall address", "op": "update",
                          "predicted": {"before": {"name": "a"}, "after": {"name": "a"}}}, "a", {"name": "a"}) == "a"
    plan = {"policy_order": {"before": ["10", "11", "12"]}}
    assert undo.move_undo(plan, "11") == ("move", {"before": "12"})
    assert undo.move_undo(plan, "12") == ("move", {"after": "11"})


def test_adc_snmp_undo_changes():
    changes = {"a": "1"}
    plan = {"fortiadc_snmp": {"refs": {"auth": "slot-1", "priv": "slot-2"}}}
    assert undo.adc_snmp_undo_changes(plan, changes) == {"a": "1", "auth-ref": "slot-1", "priv-ref": "slot-2"}
    assert undo.adc_snmp_undo_changes({}, {"a": "1"}) == {"a": "1"}


def profile(table, default="255.255.255.255 255.255.255.255"):
    return SimpleNamespace(table=table, attributes={"subnet": SimpleNamespace(default=default)})


def test_create_undo_changes_for_addresses():
    table = fortios.ADDRESS_TABLE
    assert undo.create_undo_changes(profile(table), "create", {"type": fortios.INTERFACE_SUBNET, "subnet": "x"}) == {
        "type": fortios.INTERFACE_SUBNET}
    assert undo.create_undo_changes(profile(table), "create", {"type": "ipmask"}) == {
        "type": "ipmask", "subnet": "255.255.255.255 255.255.255.255"}
    assert undo.create_undo_changes(profile(table), "create", {}) == {"subnet": "255.255.255.255 255.255.255.255"}
    assert undo.create_undo_changes(profile(table), "create", {"type": "fqdn"}) == {"type": "fqdn"}
    assert undo.create_undo_changes(profile(table), "delete", {"type": "ipmask"}) == {"type": "ipmask"}


def test_create_undo_changes_for_policies_requires_the_uuid():
    with pytest.raises(Rejected):
        undo.create_undo_changes(profile(fortios.POLICY_TABLE), "create", {})
    assert undo.create_undo_changes(profile("system interface"), "create", {"a": 1}) == {"a": 1}


def test_policy_restore_with_uuid():
    policy = SimpleNamespace(table=fortios.POLICY_TABLE, attributes={
        "schedule": SimpleNamespace(required_on_create=True, default="always")})
    before = {"uuid": "12345678-abcd-1234-abcd-123456789012", "action": "deny", "name": "edge"}
    assert undo.create_undo_changes(policy, "create", before) == {
        "action": "deny", "name": "edge", "schedule": "always", "logtraffic": "disable"}


def test_undo_hash_requirements():
    undo.require_snmp_undo_hash(None, None)
    undo.require_snmp_undo_hash({"fortiadc_snmp": {"refs": {}}}, "a" * 64)
    undo.require_snmp_undo_hash({}, None)
    with pytest.raises(Rejected) as caught:
        undo.require_snmp_undo_hash({"fortiadc_snmp": {"refs": {}}}, None)
    assert caught.value.reasons == ["FortiADC SNMPv3 undo requires the approved undo preview hash"]
    assert caught.value.reason_codes == ["secret_undo_hash_required"]
    undo.require_banned_ip_undo_hash({"kind": "fortiadc-action"}, None)
    undo.require_banned_ip_undo_hash({"kind": "fortios-banned-ip"}, "hash")
    with pytest.raises(Rejected) as caught:
        undo.require_banned_ip_undo_hash({"kind": "fortios-banned-ip"}, None)
    assert caught.value.reasons == ["FortiOS banned-IP undo requires the approved undo preview's plan_sha256"]
    assert caught.value.reason_codes == ["plan_changed"]
