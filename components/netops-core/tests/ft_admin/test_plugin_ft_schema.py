"""Compare the FortiOS plugin with Admin using the same pinned schema and catalog."""

import dataclasses
import json
from importlib.resources import files
from types import SimpleNamespace

import pytest

from ft_admin_pins import pin, uncoded

from netops_admin import audit_gate, errors, gate
from netops_core import api, domain_schema, rules, schema
from netops_core.plugins.ft.audit import checks_fortios, scoped_fortios
from netops_core.plugins.ft.plan import schema_plan, schema_request as requests, schema_runtime as runtime
from ft_admin_host import configuration_service
from test_schema_plan import TEXT, op
from test_schema_runtime import setup


@pytest.fixture
def host():

    def redaction_changed():
        error = errors.redaction_changed()
        return api.Rejected(error.reasons, reason_codes=error.reason_codes, reason_details=error.reason_details)

    return SimpleNamespace(configuration=configuration_service(), gate=gate,
                           errors=SimpleNamespace(require_current_plan=errors.require_current_plan,
                                                  redaction_changed=redaction_changed))


def raw_request(operations, **overrides):
    return json.dumps(dict(dict(device="lab", operations=operations, reason="operator request",
                                user_request="perform the transaction", request_id="schema-req-12345"),
                           **overrides)).encode()


@pytest.mark.parametrize("raw", [b'{"private-field":1,"private-field":2}', b'\xff', b'"\\ud800"',
                                 raw_request([]), raw_request([op()], reason=" "),
                                 raw_request([op()], user_request=None)])
def test_request_refusal(raw):
    with pytest.raises(api.Rejected) as new:
        requests.parse(raw)
    pin(new.value.reasons)
    assert "private-field" not in str(new.value)


def test_plan_readback_and_reverse(tmp_path, host):
    library, device = setup(tmp_path)
    raw = raw_request([op(), op("router bgp", [], changes={"as": 64513})])
    plan = runtime.build(device, requests.parse(raw), TEXT, host=host)
    pin(plan)
    after = runtime.snapshot_after(TEXT, plan, host=host)
    pin(after)
    for text, side in [(TEXT, "before"), (after, "after"), (TEXT, "after")]:
        result = runtime.verify(plan, text.encode(), side, host=host)
        pin(result)
        assert schema_plan.verify(library, plan["schema_plan"], text, side, host=host)["result"] == result["result"]
    changed = TEXT.replace("config system global", "config system global\n  set password changed")
    observed = runtime.fortios_redact.public_text(changed, b"x" * 32, configuration=host.configuration)
    result = runtime.verify(plan, observed.encode("utf-8"), "before", host=host)
    pin(result)
    assert result["secrets"] == "changed"
    record = dict(plan=plan, device=device.name, change_id="a"*32)
    reverse, expected = runtime.undo_request(record, "operator undo", host=host)
    pin((dataclasses.asdict(reverse), expected))
    undo = runtime.build(device, reverse, after, host=host)
    pin(undo)
    assert undo["predicted"]["before"] == expected
    restored = runtime.snapshot_after(after, undo, host=host)
    assert runtime.verify(plan, restored.encode(), "before", host=host)["result"] == "match"


@pytest.mark.parametrize("operation,code", [
    pytest.param(op(owners=["absent"]), api.OBJECT_MISSING, id="operation0"),
    pytest.param(op(changes={"comment": "source text"}), api.OBJECT_EXISTS, id="operation1"),
    pytest.param(op(owners=["netops-enroll-reserved"]), api.OBJECT_PROTECTED, id="operation2"),
    pytest.param(op(scope="other"), api.OBJECT_MISSING, id="operation3"),
])
def test_refusals(tmp_path, host, operation, code):
    _, device = setup(tmp_path)
    raw = raw_request([operation])
    with pytest.raises(api.Rejected) as new:
        runtime.build(device, requests.parse(raw), TEXT, host=host)
    pin(new.value.reasons)
    assert new.value.reason_codes == [code]     # unspecified_refusal in the 1.0.23 recording


def test_protection_and_journal(tmp_path, host):
    _, device = setup(tmp_path)
    request = requests.parse(raw_request([op()]))
    guarded = dataclasses.replace(device, protected={"firewall address": ["SOURCE"]})
    with pytest.raises(api.Rejected, match="protected"):
        runtime.build(guarded, request, TEXT, host=host)
    plan = runtime.build(device, request, TEXT, host=host)
    plan["security_modes"] = {"admin_gate": "warn", "gate_basis": "not-applied"}
    plan["plan_sha256"] = runtime.digest(plan)
    assert runtime.read_plan(plan, host=host) is plan
    with pytest.raises(api.Rejected, match="digest"):
        runtime.read_plan(dict(plan, key="modified"), host=host)
    with pytest.raises(api.StateUnreadable):
        runtime.read_plan(dict(plan, snapshot_input="unknown"), host=host)
    with pytest.raises(api.Rejected) as caught:
        runtime.read_plan(dict(plan, snapshot_input="redacted-v1"), host=host)
    assert caught.value.reason_codes == ["redaction_version_changed"]


def audit_engine():
    path = files("netops_core.plugins.ft.audit") / "fortios.json"
    catalog = rules.Catalog(path, legacy=True, scope_markers=checks_fortios.SCOPE_MARKERS)
    return rules.RuleEngine({"fortios": catalog}, checks_fortios.checks(), domain_schema)


def test_mandatory_coverage(tmp_path, host):
    _, device = setup(tmp_path)
    plan = runtime.build(device, requests.parse(raw_request([op()])), TEXT, host=host)
    engine = audit_engine()
    with pytest.raises(runtime.Incomplete) as new:
        runtime.audit_snapshot(plan, TEXT, None, engine=engine)
    pin(uncoded(new.value, api.ANSWER_UNREADABLE))
    with pytest.raises(runtime.Incomplete) as new:
        runtime.after_audit(plan, {}, TEXT, None, engine=engine)
    pin(uncoded(new.value, api.ANSWER_UNREADABLE))
    key = '[null,"fortios.mgmt.example"]'
    item = dict(status=rules.NOT_EVALUATED, reason="section-missing: example")
    prior = {runtime.UNEVALUATED + key: (key, item["status"], item["reason"])}
    assert runtime.summary(prior) == audit_gate.summary(prior)
    for before in (runtime.BASELINE, prior, {}):
        assert runtime.tolerated(before, key, item) == audit_gate.tolerated(before, key, item)


def test_incomplete_preserves_explicit_refusal():
    error = audit_gate.Incomplete(["coverage"], {"rule": "missing"})
    error.reason_codes = ["snapshot_incomplete"]
    error.reason_details = [{"code": "snapshot_incomplete", "class": "missing"}]
    actual = runtime.Incomplete(error.reasons, {"rule": "missing"}, reason_codes=error.reason_codes,
                                reason_details=error.reason_details)
    assert vars(actual) == vars(error)


def test_after_audit_new_finding(tmp_path, host):
    # Extend the planner fixture with the primary paths of Auditor's scoped library.
    library, device = setup(tmp_path)
    plan = runtime.build(device, requests.parse(raw_request([op()])), TEXT, host=host)
    document = library._document
    for path in set(scoped_fortios.PRIMARY_PATHS.values()):
        document["config"].setdefault(path, dict(kind="table", scope="vdom", available=True, attrs={}))
    for path in ("system admin", "system auto-install", "system password-policy", "log fortianalyzer setting"):
        document["config"][path]["scope"] = "global"
    document["config"]["system interface"].update(scope="global+vdom", attrs={"vdom": dict(type="string", default="root")})
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(document))
    binding = dict(library=str(path), schema_sha256=schema.load(path).sha256)
    plan = dict(plan, schema_binding=binding)
    baseline, _ = runtime.audit_snapshot(plan, TEXT, None, prior=runtime.BASELINE, engine=audit_engine())
    after = TEXT.replace("config system global", "config system global\n  set strong-crypto disable")
    pin(runtime.after_audit(plan, baseline, after, None, engine=audit_engine()))
