"""Run the FortiSwitch catalog through Core and compare with the Auditor of release 1.0.23 (pinned)."""
import pytest

from netops_core import domain_schema, rules
from netops_core.plugins.ft.audit import checks_fortiswitch as checks
from netops_core.plugins.ft.audit import fortiswitch_audit as audit
from netops_core.plugins.ft.audit import l1_fortiswitch as l1
from ft_parity import digest, rule_ids
from ft_parity_expected import FORTISWITCH
from test_ft_fortiswitch_projection import FIXTURES, SERIAL, captured, collect_until

INTENTS = ({}, {
    "fortiswitch_uplink_ports": {SERIAL: {"ports": ["port1"], "complete": True}},
    "loop_guard_required": True, "dot1x_required": True, "ip_source_guard_required": True,
    "lldp_access_tx": False, "voice_ports": [], "dhcp_snooping_vlans": [1],
    "syslog_severity": "notice", "unused_ports": [SERIAL + ":port3"],
    "minimum_firmware": {"FortiSwitch-108E": {"version": "7.4.9", "build": 946}},
})


@pytest.fixture
def engine():
    catalog, contributions = checks.contribution()
    return rules.RuleEngine({"fortiswitch": catalog}, contributions, domain_schema)


def test_catalog_and_check_names(engine):
    catalog, digest_of_catalog = engine.load_catalog_digest("fortiswitch")
    assert digest_of_catalog == FORTISWITCH["catalog_digest"]
    assert len(catalog) == FORTISWITCH["catalog_rules"] == 27
    assert engine.registered_checks() == tuple(sorted(rule.check for rule in catalog))
    assert sorted(rule.check for rule in catalog) == FORTISWITCH["checks"]


@pytest.mark.parametrize("session", ["good/sa", "bad/sa", "good/ro"])
@pytest.mark.parametrize("intent", range(len(INTENTS)))
def test_findings_and_states_match_auditor(engine, session, intent):
    expected = FORTISWITCH["evaluations"]["%s|%d" % (session, intent)]
    data = captured(FIXTURES / "fg60f-7.6.9" / session)
    answers = {step.section: data[step.command] for step in audit.ssh_steps(SERIAL) if step.command in data}
    tree = l1.project(answers, SERIAL)
    assert tree.fact("controller.version")
    actual = engine.evaluate(tree, "example", "fsw-a", engine.load_catalog("fortiswitch"),
                             context=rules.AuditContext(intent=INTENTS[intent]))
    assert rule_ids(actual[0]) == expected["findings"]
    assert digest(actual) == expected["digest"]


def test_interrupted_snapshot_never_passes_offline(engine):
    snapshot, _ = collect_until(1)
    assert not snapshot.metadata.complete
    hits, states = engine.evaluate(l1.parse(snapshot.text), "example", "fsw-a", engine.load_catalog("fortiswitch"),
                                   context=rules.AuditContext())
    assert not hits
    assert states and all(state == rules.NOT_EVALUATED and reason for state, reason in states.values())
    assert not engine.evaluation_complete([{"rule_id": "fortiswitch.snapshot.incomplete"}])
