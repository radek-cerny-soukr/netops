"""Scenarios of the FortiADC post-write audit (A/execute._fortiadc_post_audit), shared by the pinned test and the
one-off parity run against the 1.0.23 original. No product import here."""
from types import SimpleNamespace

SCENARIOS = ["passed", "passed_unverified_enc", "session_lost", "incomplete", "rejected_detail", "rejected_plain",
             "other_error", "findings", "digest_changed", "target_mismatch"]


class Incomplete(Exception):
    def __init__(self, summary):
        super().__init__(summary)
        self.summary = summary


def fake_gate():
    def evaluate(platform, text, policy, tables, before, context=None):
        if text == "INCOMPLETE":
            raise Incomplete("2 rules not evaluated")
        return {"rule-a": "evaluated", "tables": list(tables)}

    return SimpleNamespace(
        Incomplete=Incomplete, NOT_EVALUATED="not-evaluated", AUDIT_UNREADABLE="audit_unreadable",
        evaluate=evaluate, plan_tables=lambda plan: [plan["table"]],
        new_blocking=lambda platform, before, text, device, policy, context=None: ["finding-x"] if text == "FINDING" else [],
        rule_count=lambda platform: 7, finding_count=lambda before: len(before), unevaluated_note=lambda before: "; note")


def fake_scope(scenario):
    def fingerprint(after, plan, side="before"):
        return ("changed" if scenario == "digest_changed" else "d1"), {"host": "x"}

    return SimpleNamespace(
        fingerprint=fingerprint,
        unverified_fields=lambda before, encrypted: ["snmp-secret"] if scenario == "passed_unverified_enc" else [],
        target_matches=lambda after, plan, **kw: scenario != "target_mismatch")


def build(scenario, rejected, lost):
    """(access, record, plan, device, adc_scope, text); rejected/lost are the error classes of the side under test."""
    text = {"incomplete": "INCOMPLETE", "findings": "FINDING"}.get(scenario, "export")

    def read():
        if scenario == "session_lost":
            raise lost("read-closed")
        if scenario == "rejected_detail":
            raise rejected(["unreadable"], reason_codes=["audit_unreadable"],
                           reason_details=["junk", {"code": "other"}, {"code": "audit_unreadable", "class": "Timeout"}])
        if scenario == "rejected_plain":
            raise rejected(["unreadable"])
        if scenario == "other_error":
            raise KeyError("x")
        return SimpleNamespace(text=text, context="ctx")

    access = SimpleNamespace(fortiadc_audit_read=read)
    record = {"audit_before": {"r1": "x", "r2": "y"}, "audit_coverage": {"old": "kept"}}
    plan = {"table": "system admin", "op": "update", "fortiadc_audit_rest_sha256": "d1"}
    device = SimpleNamespace(platform="fortiadc", name="adc-1")
    return access, record, plan, device, {"fields": 1}


def trace_run(call, record):
    """Run call(compensate) and return the pinned shape: events, result and the record parts the function writes."""
    events = []

    def compensate(reason):
        events.append(["compensate", reason])
        return "compensated:" + reason

    result = call(compensate, events)
    return {"events": events, "result": result, "coverage": record["audit_coverage"],
            "findings": record.get("audit_findings")}
