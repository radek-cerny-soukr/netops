"""A rule driven by the audit intent reads and checks nothing when the intent does not request it.

An Auditor run reports it not-evaluated with reason policy-not-configured (never an evaluated pass);
with the intent the same rule is evaluated. One rule per platform, on the fixtures of its own tests.
"""
import pytest

from netops_auditor import cli, engine, platforms, state
from netops_auditor.plugin_host import xt_layer

from netops_core.plugins.ft.identity import fortios as l1_fortios

import test_arista_eos_taxonomy as eos
import test_cisco_ios_taxonomy as ios
import test_cisco_nxos_taxonomy as nxos
import test_exos_taxonomy as exos
import test_fabric_engine_auditor as fabric
import test_fortios_taxonomy as fortios
import test_fortiswitch_auditor as fortiswitch
import test_juniper_junos_taxonomy as junos
import test_linux_auditor as linux

l1_fabric_engine = xt_layer("audit.l1_fabric_engine")
NOT_REQUESTED = (engine.NOT_EVALUATED, "policy-not-configured")


def _ios(intent):
    body = ios.framed((ios.R / ios.RULES["l2.storm-control"].id / "negative.conf").read_text())
    return ios.evaluate("l2.storm-control", body, intent=intent)[1]


def _nxos(intent):
    body = (nxos.FIXTURE_RULES / nxos.RULES["time.ntp-auth"].id / "negative.conf").read_bytes()
    return nxos.audit("time.ntp-auth", body, intent=intent, full=nxos.FULL.get("time.ntp-auth", ()))[1]


def _eos(intent):
    body = eos._fixture(eos.RULES["l2.dhcp-snooping"], "negative")
    return eos._evaluate("l2.dhcp-snooping", body, intent=intent, proof=True)[1]


def _exos(intent):
    rule_id = "exos.ports.unused-up"
    return exos.audit(rule_id, exos.example(rule_id, "negative"), intent=intent)[1]


def _junos(intent):
    metadata, _ = junos.replay(junos.fixture("l2.bpdu-guard", "negative"))
    return junos.evaluate("l2.bpdu-guard", metadata, verified=True, intent=intent)[1]


def _fortios(intent):
    rule = next(rule for rule in engine.load_catalog("fortios") if rule.id == "fortios.time.ntp-auth")
    tree = l1_fortios.parse((fortios.FIXTURES / "rules" / rule.id / "negative.conf").read_text())
    return fortios.evaluate(rule, tree, intent)[1]


FABRIC_RULE = "fabric-engine.l2.mlt-membership"


def _fabric(intent, **context):
    rule = next(rule for rule in fabric.RULES if rule.id == FABRIC_RULE)
    tree = l1_fabric_engine.parse((fabric.FIXTURES / "rules" / rule.id / "negative.conf").read_text(), verified=True)
    metadata = platforms.SnapshotMetadata("fabric_engine", auxiliary={"identity": {"role": "ro"}})
    audit = platforms.AuditContext(intent, metadata, False, fabric.POLICY, **context)
    return engine.evaluate(tree, fabric.TENANT, fabric.DEVICE, (rule,), context=audit)[1][rule.id]


def _fortiswitch(intent):
    snapshot = fortiswitch.project(fortiswitch.F60 / "good" / "sa", fortiswitch.SN108)
    declared = fortiswitch.intent(fortiswitch.SN108, **intent)
    rule = fortiswitch.PREFIX + "dhcp.snooping-disabled"
    states = engine.evaluate(snapshot, "example", "fsw-a", fortiswitch.rules(),
                             context=platforms.AuditContext(intent=declared))[1]
    return states[rule]


def _linux(intent):
    tree = linux._live("debian-13.7.snapshot")
    return linux._all(tree, intent)[1]["linux.services.unexpected-listener"]


CASES = {
    "cisco-ios": (_ios, ios.INTENTS["l2.storm-control"]),
    "cisco-nxos": (_nxos, nxos.INTENT["time.ntp-auth"]),
    "arista-eos": (_eos, eos.INTENTS["l2.dhcp-snooping"]),
    "exos": (_exos, exos.INTENTS["ports.unused-up"]),
    "juniper-junos": (_junos, junos.INTENTS["l2.bpdu-guard"]),
    "fortios": (_fortios, {"ntp_auth_required": True}),
    "fabric-engine": (_fabric, {"mlt_members": fabric.INTENT["mlt_members"]}),
    "fortiswitch": (_fortiswitch, {"dhcp_snooping_vlans": [1]}),
    "linux": (_linux, {"allowed_listeners": ["tcp/22"]}),
}


@pytest.mark.parametrize("platform", sorted(CASES))
def test_rule_without_intent_is_not_evaluated_and_with_intent_is_evaluated(platform):
    state, intent = CASES[platform]
    assert state({}) == NOT_REQUESTED
    assert state(intent) == (engine.EVALUATED, "")


def test_every_intent_rule_is_not_requested_and_not_required_without_intent():
    for platform in platforms.PLATFORMS:
        rules = engine.load_catalog(platform)
        context = platforms.AuditContext()
        for rule in rules:
            if engine.rule_engine().checks[rule.check].applies is not None:
                findings, states = engine.evaluate(None, "tenant", "device", (rule,), context=context)
                # NOT_REQUESTED pins both the evaluation state and the policy-not-configured reason.
                assert not findings and states[rule.id] == NOT_REQUESTED, rule.id
                assert engine.is_required(rule, context) is False, rule.id


@pytest.mark.parametrize("context", [None, {"intent_read": False}], ids=["no-context", "intent-not-read"])
def test_admin_gate_without_intent_keeps_the_rule_evaluated(context):
    # The Admin audit gate reads no intent: it passes no context (or one with intent_read False).
    rule = next(rule for rule in engine.load_catalog("exos") if rule.id == "exos.ports.unused-up")
    tree = exos.l1_exos.parse(exos.example(rule.id, "negative"))
    if context is None:
        states = engine.evaluate(tree, exos.TENANT, exos.DEVICE, [rule])[1]
        assert states[rule.id] == (engine.EVALUATED, "")
    assert _fabric({}, **context or {"intent_read": False}) == (engine.EVALUATED, "")


def test_rule_status_reports_the_rule_optional_and_outside_the_score():
    rule = next(rule for rule in engine.load_catalog("exos") if rule.id == "exos.ports.unused-up")
    context = platforms.AuditContext()
    statuses = cli._rule_status("exos", (rule,), {rule.id: NOT_REQUESTED}, None, context)
    assert statuses[rule.id] == {"status": "not-evaluated", "reason": "policy-not-configured", "required": False}
    coverage = state.coverage((), statuses)
    assert coverage["complete"] is True and coverage["outcomes"]["not_evaluated"] == 1
    assert coverage["outcomes"]["pass"] == 0 and "score" not in coverage
