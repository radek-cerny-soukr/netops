"""the FortiADC auditor rules in Admin before and after a change.

The exports are the real FortiADC-KVM 7.6.7 build0676 `show full-configuration` and variants derived from it
(fortiadc_audit_fixture); the device is the FortiADC simulated for the common Admin engine (fake_fortiadc_admin).
"""
from __future__ import annotations

import json

import pytest

import fortiadc_audit_fixture as fx
from fake_fortiadc_admin import FakeADC
from netops_admin import audit_gate, enrollment, execute, plugin_host, prediction, readiness
from netops_admin.fortinet_execution import exec_fortiadc
from netops_admin.access import AuditSessionLost, fortiadc_audit_rejected
from netops_admin.errors import Rejected
from netops_admin.audit_gate import checks_fortiadc
from approved_apply import approved_apply
from test_fortiadc_admin_runtime import make_runtime, request, steps

exec_ruckus = plugin_host.ru_layer("adapter.exec_ruckus")
LOGIN = "netops-rw"
FACTORY = "fortiadc.tls.factory-certificate"
TRUSTED = "fortiadc.mgmt.trusted-hosts-open"
PLAINTEXT = "fortiadc.mgmt.plaintext-admin-access"


def read(text=None, login=LOGIN):
    return fx.read(login, fx.export(login) if text is None else text)


def unreadable(exc, failure):
    assert exc.reason_codes == ["fortiadc_audit_unreadable"], exc.reason_codes
    assert exc.reason_details == [{"code": "fortiadc_audit_unreadable", "class": failure}]


# --- audit_gate --------------------------------------------------------------------------------------------------

def test_fortiadc_rules_are_registered_and_counted():
    assert audit_gate.PARSERS["fortiadc"] is audit_gate.l1_fortios
    assert audit_gate.checks_fortiadc in audit_gate.CHECKS
    assert audit_gate.rule_count("fortiadc") == 8


@pytest.mark.parametrize("call", ["baseline", "evaluate", "new_blocking", "rule_status"])
def test_text_without_its_own_context_is_never_evaluated(call):
    audited = read()
    other = read(fx.with_open_admin(fx.export(LOGIN)))
    for context in (None, other.context):
        with pytest.raises(Rejected) as caught:
            if call == "baseline":
                audit_gate.baseline("fortiadc", audited.text, "adc", None, context=context)
            elif call == "evaluate":
                audit_gate.evaluate("fortiadc", audited.text, None, "load-balance pool/pool_member", None,
                                    context=context)
            elif call == "new_blocking":
                audit_gate.new_blocking("fortiadc", {}, audited.text, "adc", None, context=context)
            else:
                audit_gate.rule_status("fortiadc", audited.text, "adc", context=context)
        unreadable(caught.value, "context-missing")


def test_baseline_keeps_findings_and_only_the_inherent_gap():
    audited = read()
    before = audit_gate.baseline("fortiadc", audited.text, "adc", None, context=audited.context)
    assert audit_gate.finding_count(before) == 2
    assert sorted(value[0] for key, value in before.items() if not key.startswith(audit_gate.UNEVALUATED)) == [
        "fortiadc.lb.pool-single-member", TRUSTED]
    assert audit_gate.unevaluated(before) == {FACTORY: "factory-provenance-unproven"}
    coverage = audit_gate.evaluate("fortiadc", audited.text, None, "load-balance pool/pool_member", before,
                                   context=audited.context)
    assert coverage == {rule: ("not-evaluated" if rule == FACTORY else "evaluated") for rule in coverage}
    assert len(coverage) == 8
    assert audit_gate.summary(before) == ("2 findings on the current configuration; 1 not evaluated before and"
                                          " after: factory-provenance-unproven")
    # live identities only: no configured name leaves the gate
    assert "user01" not in json.dumps(before) and "admin\"" not in json.dumps(before)


def test_evaluate_reads_no_management_coverage(monkeypatch):
    audited = read()
    monkeypatch.setattr(audit_gate.ManagementRules, "coverage", lambda *_a, **_k: pytest.fail("management coverage"))
    audit_gate.evaluate("fortiadc", audited.text, None, "load-balance pool/pool_member", None,
                        context=audited.context)


def test_inherent_gap_is_tolerated_when_its_bindings_change():
    audited = read()
    before = audit_gate.baseline("fortiadc", audited.text, "adc", None, context=audited.context)
    # another certificate group bound to a client SSL profile (outside Admin) changes the suffix of the reason
    text = fx.export(LOGIN)
    profiles = text.index("config load-balance client-ssl-profile\n")
    bound = text.index("    set local-certificate-group ", profiles)
    end = text.index("\n", bound)
    changed = text[:bound] + "    set local-certificate-group LOCAL_CERT_GROUP_X" + text[end:]
    after = read(changed)
    assert audit_gate.new_blocking("fortiadc", before, after.text, "adc", None, context=after.context) == []
    audit_gate.evaluate("fortiadc", after.text, None, "load-balance pool/pool_member", before, context=after.context)


@pytest.mark.parametrize("variant,rule", [(fx.with_open_admin, TRUSTED), (fx.with_plaintext_access, PLAINTEXT)])
def test_new_medium_finding_after_the_change_is_blocking(variant, rule):
    audited = read()
    before = audit_gate.baseline("fortiadc", audited.text, "adc", None, context=audited.context)
    after = read(variant(fx.export(LOGIN)))
    assert audit_gate.new_blocking("fortiadc", before, after.text, "adc", None, context=after.context) == [rule]


def test_read_account_profile_is_an_incomplete_audit():
    # a profile reading all nine areas does not see the other administrators (L1 of U1a): visibility gap
    text = fx.export("netops-audit", system_admin=False)
    text = text.replace("config system accprofile\n", "config system accprofile\nedit netops-audit\n" + "".join(
        "    set %s read\n" % area for area in sorted(checks_fortiadc.AREAS)) + "next\n", 1)
    audited = read(text, login="netops-audit")
    with pytest.raises(audit_gate.Incomplete) as caught:
        audit_gate.baseline("fortiadc", audited.text, "adc", None, context=audited.context)
    assert "visibility:admin-rows-unverified" in caught.value.reasons[0]
    assert TRUSTED in caught.value.reasons[0]


def test_second_vdom_is_an_incomplete_audit():
    audited = read(fx.with_second_vdom(fx.export(LOGIN)))
    with pytest.raises(audit_gate.Incomplete) as caught:
        audit_gate.baseline("fortiadc", audited.text, "adc", None, context=audited.context)
    # the gate rule reports the second VDOM; every other rule waits for it
    assert "(fortiadc.scope.vdom-unsupported)" in caught.value.reasons[0]


def test_check_policy_ends_at_once_for_fortiadc():
    audit_gate.check_policy({"platform": "fortiadc", "table": "load-balance pool/pool_member", "key": "x"},
                            {"required_rules": ["anything"]}, "not parsed")


# --- preview and apply through Runtime ---------------------------------------------------------------------------

def test_preview_reads_the_export_once_and_predicts_no_text(tmp_path, monkeypatch):
    monkeypatch.setattr(prediction, "snapshot_after", lambda *_a, **_k: pytest.fail("FortiADC predicted"))
    device = FakeADC()
    result = execute.preview(make_runtime(tmp_path, device), "adc", request())
    assert result["result"] == "ready", result
    assert device.audit_reads == 1
    assert result["audit_coverage"][TRUSTED] == "evaluated" and result["audit_coverage"][FACTORY] == "not-evaluated"


def test_apply_reads_before_and_after_and_undo_again(tmp_path, monkeypatch):
    monkeypatch.setattr(prediction, "snapshot_after", lambda *_a, **_k: pytest.fail("FortiADC predicted"))
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "adc", request())
    assert record["result"] == "confirmed", steps(record)
    # preview 1, apply 2 (before the write, after the postcheck)
    assert device.audit_reads == 3
    assert steps(record).index("postcheck_passed") + 1 == steps(record).index("audit_passed")
    undone = execute.undo(runtime, record["change_id"], "back in service")
    assert undone["result"] == "confirmed", steps(undone)
    assert "audit_passed" in steps(undone) and device.audit_reads == 5


@pytest.mark.parametrize("failure,code", [
    (fortiadc_audit_rejected("truncated"), "truncated"),
    (AuditSessionLost("timeout"), "timeout"),
    (AuditSessionLost(), "session-lost"),
])
def test_unreadable_export_refuses_preview_and_apply_before_the_write(tmp_path, failure, code):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    approved = execute.preview(runtime, "adc", request())["plan_sha256"]
    device.audit_failure = failure
    result = execute.preview(runtime, "adc", request())
    assert result["result"] == "rejected"
    unreadable(Rejected([], reason_codes=result["reason_codes"], reason_details=result["reason_details"]), code)
    with pytest.raises(Rejected) as applied:
        execute.apply(runtime, "adc", request(), expected_plan_sha256=approved)
    unreadable(applied.value, code)
    assert device.applied_blocks == [] and runtime.store.records() == []


def test_incomplete_export_refuses_preview(tmp_path):
    device = FakeADC()
    device.audit_text = fx.with_second_vdom(fx.export(LOGIN))
    result = execute.preview(make_runtime(tmp_path, device), "adc", request())
    assert result["result"] == "rejected" and "mandatory rules not evaluated" in result["reasons"][0]
    assert device.applied_blocks == []


def _applied(tmp_path, device):
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "adc", request())
    return runtime, record


def test_new_finding_after_the_write_is_compensated(tmp_path):
    canary = "CanaryAdm1nU1b"
    device = FakeADC()
    device.audit_text_after_apply = fx.with_open_admin(fx.export(LOGIN), name=canary)
    runtime, record = _applied(tmp_path, device)
    assert (record["result"], record["reason"]) == ("reverted", "audit finding"), steps(record)
    assert record["audit_findings"] == [TRUSTED]
    assert steps(record)[steps(record).index("postcheck_passed") + 1:][:3] == [
        "audit_failed", "compensation_start", "compensation_applied"]
    assert device.pools["pool-a"][1]["status"] == "enable" and len(device.applied_blocks) == 2
    journal = json.dumps(runtime.store.operation(record["change_id"]))
    assert canary not in journal and canary not in (tmp_path / "audit" / "audit.jsonl").read_text()


@pytest.mark.parametrize("variant,reason,step,detail", [
    ("unreadable", "audit unavailable", "audit_failed", "truncated"),
    ("incomplete", "audit incomplete", "audit_incomplete", None),
])
def test_unreadable_or_incomplete_audit_after_the_write_is_compensated(tmp_path, variant, reason, step, detail):
    device = FakeADC()
    if variant == "unreadable":
        device.audit_failure_after_apply = fortiadc_audit_rejected("truncated")
    else:
        device.audit_text_after_apply = fx.with_second_vdom(fx.export(LOGIN))
    _runtime, record = _applied(tmp_path, device)
    assert (record["result"], record["reason"]) == ("reverted", reason), steps(record)
    failed = next(item for item in record["steps"] if item["step"] == step)
    if detail is not None:
        assert failed["detail"] == detail
    assert device.pools["pool-a"][1]["status"] == "enable"


def test_lost_session_after_the_write_leaves_the_return_to_recover(tmp_path):
    device = FakeADC()
    device.audit_failure_after_apply = AuditSessionLost("timeout")
    runtime, record = _applied(tmp_path, device)
    assert record["result"] == "unknown", steps(record)
    assert steps(record)[-2:] == ["audit_failed", "compensation_recovery_pending"]
    assert record["steps"][-2]["detail"] == "timeout"
    assert runtime.store.operation(record["change_id"])["result"] == "unknown"
    # no inverse without the write session; recover returns the change in a new session
    assert len(device.applied_blocks) == 1 and device.pools["pool-a"][1]["status"] == "disable"
    settled = execute.recover(runtime, "adc")
    assert [item["result"] for item in settled] == ["reverted"]
    assert device.pools["pool-a"][1]["status"] == "enable"


def test_clear_reads_no_export(tmp_path):
    from test_fortiadc_adc_virtual_servers import ClearWire, SMTP, SOURCE

    wire = ClearWire("session")
    wire.fortiadc_audit_read = lambda: pytest.fail("a clear read the export")
    result = execute.preview(make_runtime(tmp_path, wire), "adc",
                             request(table="slb-session", op="clear", key=SMTP, changes=SOURCE))
    assert result["result"] == "ready", result
    assert result["audit_unevaluated"] == {"fortiadc.session-clear": plugin_host.family_layer("fortios", "adapter.dispatch_fortinet").AUDIT_CLEAR[2]}
    assert "local SHA-256 of the 4-section Admin snapshot" in plugin_host.family_layer("fortios", "adapter.dispatch_fortinet").AUDIT_CLEAR[2]


def test_enrollment_self_test_reads_before_and_after(tmp_path):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device, notifier=lambda _record: "sent", certified=False)
    record = enrollment.run(runtime, "adc", "pool-a:99:rs-new:8081")
    assert (record["result"], record.get("enrollment")) == ("reverted", "valid"), steps(record)
    assert "audit_passed" in steps(record) and device.audit_reads == 2


@pytest.mark.parametrize("failure,code", [(fortiadc_audit_rejected("pager"), "pager"),
                                          (AuditSessionLost(), "session-lost")])
def test_doctor_refuses_an_unreadable_export_with_its_code(tmp_path, failure, code):
    device = FakeADC()
    device.audit_failure = failure
    report = readiness.doctor(make_runtime(tmp_path, device), "adc")
    item = next(check for check in report["checks"] if check["check"] == "audit policy")
    assert item["status"] == readiness.REFUSED and item["reason_codes"] == ["fortiadc_audit_unreadable"]
    assert code in item["detail"] and report["ready"] is False


def test_ruckus_and_exos_acl_keep_audit_not_run():
    from netops_admin import plugin_host
    exec_exos_acl = plugin_host.xt_layer("adapter.exec_exos_acl")

    assert exec_ruckus.AUDIT_RULES is False and execute._audited_rules(exec_ruckus) is False
    assert exec_ruckus.AUDIT_NOT_RUN[0] == "ruckus.auditor"
    assert exec_exos_acl.AUDIT_NOT_RUN[0] == "exos-acl-file"
    assert exec_fortiadc.AUDIT_RULES is True and not hasattr(exec_fortiadc, "AUDIT_NOT_RUN")


# --- upgrade (DK3) ----------------------------------------------------------------------------------------------

def test_interrupted_change_journaled_before_the_upgrade_is_recovered_as_before(tmp_path):
    """A record of 1.0.13 (audit_not_run, audit_before of the retired fortiadc.auditor) recovers without an audit."""
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    original = device.check_query

    class Interrupted(BaseException):
        pass

    def interrupted(command):
        if device.applied_blocks:
            raise Interrupted()
        return original(command)

    device.check_query = interrupted
    with pytest.raises(Interrupted):
        approved_apply(runtime, "adc", request())
    device.check_query = original
    record = next(item for item in runtime.store.records() if item["status"] == "running")
    old = "Admin runs no auditor rules on FortiADC"
    record["audit_before"] = {"not-evaluated:fortiadc.auditor": ["fortiadc.auditor", "not-evaluated", old]}
    record["audit_coverage"] = {"fortiadc.auditor": "not-evaluated"}
    record["steps"] = [item for item in record["steps"] if item["step"] != "audit_passed"] + [
        {"step": "audit_not_run", "at": record["created_at"], "detail": old}]
    runtime.store.save(record)
    reads = device.audit_reads
    settled = execute.recover(runtime, "adc")
    assert [(item["result"], item["reason"]) for item in settled] == [("reverted", "interrupted")]
    assert device.pools["pool-a"][1]["status"] == "enable" and device.audit_reads == reads
    # after the upgrade a change passes the audit gate without a new enrollment
    assert approved_apply(runtime, "adc", request(request_id="req-adc-0002"))["result"] == "confirmed"


def test_host_preserves_incomplete_before_general_refusal():
    from netops_admin import plugin_host
    from netops_core import api

    gate = plugin_host.host().audit_gate
    audited = read(fx.with_second_vdom(fx.export(LOGIN)))
    with pytest.raises(gate.Incomplete) as caught:
        gate.evaluate("fortiadc", audited.text, None, "system status", context=audited.context)
    assert isinstance(caught.value, api.Rejected)
    restored = plugin_host.to_role(caught.value)
    assert type(restored) is audit_gate.Incomplete
    assert restored.summary == caught.value.summary
