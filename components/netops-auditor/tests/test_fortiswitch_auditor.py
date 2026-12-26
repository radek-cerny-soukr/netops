"""FortiSwitch catalog and checks over the projection of the captured lab sessions.

The checks run on :func:`l1_fortiswitch.project` of the recorded bytes of the lab captures
(``good``/``bad`` pairs); files under ``fixtures/fortiswitch/derived`` are marked derived fixtures
for states the lab did not produce (enabled overrides, guard flags, a cut record, a foreign serial).
The catalog is loaded through the platform registry (``platforms.PLATFORMS["fortiswitch"]``).
"""
import functools
import hashlib
import json
from pathlib import Path

import pytest

from netops_auditor import engine, platforms
from netops_core.plugins.ft.audit import l1_fortiswitch as l1
from netops_core.plugins.ft.audit import fortiswitch_audit as audit
from netops_auditor.management import FORTISWITCH_INTENT, PolicyError, validate_intent
from netops_auditor.state import is_not_applicable
from support.check_gates import SNAPSHOT_FACT_PATHS
from test_fortiswitch_contract import CATALOG, F60, F80, R60, R80, SN108, SN224, SN224B, derived, session
from test_fortiswitch_contract import F80_324, SN324, SN324B
from test_fortiswitch_contract import two_neighbor_summary
from test_fortiswitch_contract import extend_custom_command

HERE = Path(__file__).parent
RULE_FIXTURES = HERE / "fixtures" / "rules"
PREFIX = "fortiswitch."
# Uplink/ISL ports of the lab switches (FortiLink to the controller, the auto ICL between the 224E-POE units).
UPLINKS = {SN108: ["port1"], SN224: ["port2", "port13", "port14", "port23"], SN224B: ["port1", "port13", "port14", "port24"]}
FULL = {
    "dot1x_required": True, "ip_source_guard_required": True, "loop_guard_required": True, "lldp_access_tx": False,
    "dhcp_snooping_vlans": [1], "syslog_severity": "notice", "voice_ports": [],
    "minimum_firmware": {"FortiSwitch-108E": {"version": "7.4.9", "build": 946}},
}


@functools.cache
def rules():
    return engine.load_catalog("fortiswitch")


def intent(serial=SN108, complete=True, **fields):
    document = {"fortiswitch_uplink_ports": {serial: {"ports": UPLINKS[serial], "complete": complete}}, **fields}
    return validate_intent(document, "fortiswitch")


def outcomes(snapshot, declared=None):
    """Rule -> sorted object keys of the findings (evaluated: [] is pass) or the not-evaluated reason."""
    hits, states = engine.evaluate(snapshot, "example", "fsw-a", rules(),
                                   context=platforms.AuditContext(intent=declared or {}))
    result = {}
    for rule_id, (state, reason) in states.items():
        keys = sorted(hit.object_key for hit in hits if hit.rule_id == rule_id)
        assert state == "evaluated" or not keys
        result[rule_id[len(PREFIX):]] = keys if state == "evaluated" else reason
    return result


def project(directory, serial, replace=None, **options):
    answers = session(directory, serial)
    answers.update(replace or {})
    return l1.project(answers, serial, known_switches=(SN224, SN224B), **options)


def findings(snapshot, declared):
    return engine.evaluate(snapshot, "example", "fsw-a", rules(),
                           context=platforms.AuditContext(intent=declared))[0]


# Catalog


def test_catalog_is_the_frozen_contract():
    catalog = rules()
    assert [rule.id[len(PREFIX):] for rule in catalog] == list(CATALOG)
    assert {rule.id for rule in catalog} == set(l1.RULES) and len(catalog) == 27
    assert "fortiswitch" not in engine.LEGACY_CATALOGS
    assert {rule.id.split(".")[1] for rule in catalog} <= platforms.TAXONOMY
    assert {"stp", "lldp", "nac", "dhcp", "poe"} <= platforms.TAXONOMY
    checks = {name for name in engine.registered_checks() if name.startswith("fsw_")}
    assert checks == {rule.check for rule in catalog} and len(checks) == 27
    document = json.loads((engine.catalog_path("fortiswitch")).read_text(encoding="utf-8"))
    assert document["platform"] == "fortiswitch" and len(document["rules"]) == 27
    for rule in catalog:
        assert not (rule.rule_class == "usudek" and rule.severity == "high"), rule.id
        assert rule.severity in ("low", "medium", "high") and rule.sections == () and rule.version == 1
        assert rule.refs and all(ref.startswith("https://docs.fortinet.com/document/") for ref in rule.refs)
        assert len(set(rule.refs)) == len(rule.refs)
        # Credentials never; the custom-command body is evidence with its credential values masked.
        assert not {"community", "password", "secret", "key"} & set(rule.evidence_fields)
        assert "body" not in rule.evidence_fields or rule.id == PREFIX + "scope.custom-command"


def test_judgement_rules_follow_the_design():
    judgement = {rule.id[len(PREFIX):] for rule in rules() if rule.rule_class == "usudek"}
    assert judgement == {
        "aaa.local-password-unmanaged", "logging.severity", "stp.edge-without-bpdu-guard", "stp.loop-guard-missing",
        "l2.storm-control-off", "l2.idle-port-enabled", "l2.access-default-vlan", "lldp.auto-isl-on-access",
        "lldp.tx-on-access", "lldp.med-outside-voice-ports", "dhcp.snooping-disabled", "dhcp.ip-source-guard-off",
        "poe.pre-standard-detection",
    }


FIXTURE_INTENT = {
    **FULL, "unused_ports": [f"{SN108}:port6"], "voice_ports": [f"{SN108}:port5"], "syslog_severity": "info",
    "fortiswitch_uplink_ports": {SN108: {"ports": ["port1"], "complete": True}},
}


def test_fixture_gate_reads_only_the_snapshot_fact_paths_as_non_hosts():
    # The privacy gate would read `controller.vdom` or `switch.serial` as host names.
    assert SNAPSHOT_FACT_PATHS == {path for path in l1.FACTS if "." in path}


@pytest.mark.parametrize("kind", ["positive", "negative", "not-evaluated"])
@pytest.mark.parametrize("identifier", sorted(PREFIX + name for name in CATALOG))
def test_catalog_fixtures(identifier, kind):
    rule, = (rule for rule in rules() if rule.id == identifier)
    snapshot = l1.parse((RULE_FIXTURES / identifier / f"{kind}.conf").read_text())
    hits, states = engine.evaluate(snapshot, "example", "fsw-a", (rule,),
                                   context=platforms.AuditContext(intent=validate_intent(FIXTURE_INTENT, "fortiswitch")))
    assert [hit.rule_id for hit in hits] == ([identifier] if kind == "positive" else [])
    state, reason = states[identifier]
    assert state == ("not-evaluated" if kind == "not-evaluated" else "evaluated")
    assert kind != "not-evaluated" or reason in l1.GAP_REASONS


# good/bad pairs over the D1 captures


@pytest.mark.parametrize("directory,serial", ((F60, SN108), (F80, SN224), (F80, SN224B)))
def test_good_and_bad_controller_objects(directory, serial):
    good = outcomes(project(directory / "good" / "ro", serial), intent(serial))
    bad = outcomes(project(directory / "bad" / "sa", serial), intent(serial))
    expected = {
        "scope.custom-command": ["custom-command/fswd1-cc"],
        "mgmt.cleartext-access": ["local-access/internal-allowaccess/http", "local-access/mgmt-allowaccess/http"],
        "snmp.legacy-community": ["snmp-community/1"],
        "snmp.community-any-host": ["snmp-community/1"],
        "snmp.v3-below-authpriv": ["snmp-user/fswd1canaryuser"],
    }
    for rule, keys in expected.items():
        assert (good[rule], bad[rule]) == ([], keys), rule
    # The test objects changed nothing else on the controller: logging stays enabled towards the FortiGate.
    assert good["logging.no-destination"] == bad["logging.no-destination"] == []


def test_good_and_bad_ports_of_the_108e():
    declared = intent(SN108, unused_ports=[f"{SN108}:port6"])
    good = outcomes(project(F60 / "good" / "sa", SN108), declared)
    bad = outcomes(project(F60 / "bad" / "sa", SN108), declared)
    assert (good["l2.unused-port-enabled"], bad["l2.unused-port-enabled"]) == ([], ["port/port6"])
    assert (good["dhcp.trusted-access-port"], bad["dhcp.trusted-access-port"]) == ([], ["port/port7"])
    # No PoE hardware on the 108E (`poe-capable 0`).
    for state in (good, bad):
        assert state["poe.unused-port-powered"] == state["poe.pre-standard-detection"] == "not-applicable: no-poe-hardware"


@pytest.mark.parametrize("serial", (SN224, SN224B))
def test_good_and_bad_ports_of_the_224e(serial):
    declared = intent(serial)
    good = outcomes(project(F80 / "good" / "ro", serial), declared)
    bad = outcomes(project(F80 / "bad" / "sa", serial), declared)
    assert (good["poe.pre-standard-detection"], bad["poe.pre-standard-detection"]) == ([], ["port/port10"])
    assert (good["dhcp.trusted-access-port"], bad["dhcp.trusted-access-port"]) == ([], ["port/port10"])
    # `good` is not a clean audit: unused ports keep the vendor defaults (PoE enabled, auto-ISL profile).
    unused = intent(serial, unused_ports=[f"{serial}:port10"])
    assert outcomes(project(F80 / "good" / "ro", serial), unused)["poe.unused-port-powered"] == ["port/port10"]
    assert "port/port10" in bad["lldp.auto-isl-on-access"] and "port/port10" in good["lldp.auto-isl-on-access"]


def test_status_of_port6_is_the_only_unused_port_difference_on_the_108e():
    declared = intent(SN108, unused_ports=[f"{SN108}:port{number}" for number in range(2, 11)])
    good = outcomes(project(F60 / "good" / "sa", SN108), declared)["l2.unused-port-enabled"]
    bad = outcomes(project(F60 / "bad" / "sa", SN108), declared)["l2.unused-port-enabled"]
    assert set(bad) - set(good) == {"port/port6"} and set(good) <= set(bad)


def test_platform_is_registered_with_its_parser_checks_and_collector():
    registration = platforms.PLATFORMS["fortiswitch"]
    assert registration.parser is platforms.SwitchParser
    assert registration.channels == ("ssh",) and registration.aliases == ()
    assert platforms.has_collector("fortiswitch")
    assert "fortiswitch" in engine.available_platforms(require_all=True)


CREDENTIALS = ("community-redacted", "enc-redacted", "ENC", '"*"', "login-passwd", "auth-pwd")


@pytest.mark.parametrize("directory,serial", ((F60, SN108), (F80, SN224), (F80, SN224B)))
def test_network_values_pass_unchanged_and_credentials_nowhere(directory, serial):
    # Maintainer rule: no network information is sanitized; only the value of a credential is masked.
    raw = b"".join(session(directory / "bad" / "sa", serial).values()).decode()
    snapshot = project(directory / "bad" / "sa", serial)
    text = snapshot.text()
    evidence = [dict(finding.evidence) for finding in findings(snapshot, intent(serial, **FULL))]
    surfaces = text + json.dumps(evidence)
    for credential in CREDENTIALS:
        assert credential not in surfaces, credential
    # Port descriptions, profile names, SNMP hosts and LLDP neighbours as printed by the controller.
    ports = snapshot.fact("ports")
    described = {port: record["description"] for port, record in ports.items() if record.get("description")}
    assert described and all(f'set description "{value}"' in raw for value in described.values())
    assert snapshot.fact("mgmt.access_profile") == "fswd1-la" and snapshot.fact("aaa.switch_profile") == "default"
    assert snapshot.fact("snmp.communities")[0]["hosts"] == [{"id": "1", "ip": "0.0.0.0 0.0.0.0"}]
    neighbours = [row for row in snapshot.fact("ops.lldp").values() if row["neighbor"] != "none"]
    assert neighbours and all(row["system_name"] in raw and row["port_id"] in raw for row in neighbours)
    # The findings carry the same values: description, profile, hosts and the custom-command body.
    body = next(item["body"] for item in evidence if "body" in item)
    assert body == snapshot.fact("controller.custom_command_bodies")["fswd1-cc"] and "%0a" in body
    assert any(item.get("profile") == "fswd1-la" and item.get("attribute") for item in evidence)
    assert any(item.get("hosts") == "1:0.0.0.0 0.0.0.0" for item in evidence)
    with_description = [item for item in evidence if "description" in item]
    assert with_description and all(item["description"] == described[item["port"]] for item in with_description)


# Derived fixtures: states the lab did not produce


def test_enabled_or_missing_overrides_leave_the_rules_not_evaluated():
    # Derived: `override-snmp-community enable`, `switch-log local-override enable`, override-snmp-user
    # and the storm-control block removed.
    cut = {audit.MANAGED_SWITCH: derived("fg60f-7.6.9/managed_switch_serial2_overrides.txt")}
    state = outcomes(project(F60 / "good" / "sa", SN108, cut), intent(SN108, syslog_severity="notice"))
    for rule in ("snmp.legacy-community", "snmp.community-any-host", "snmp.v3-below-authpriv",
                 "logging.no-destination", "logging.severity", "l2.storm-control-off"):
        assert state[rule] == "effective-value-unresolved", rule
    good = outcomes(project(F60 / "good" / "sa", SN108), intent(SN108, syslog_severity="notice"))
    assert good["l2.storm-control-off"] != "effective-value-unresolved"
    assert good["logging.severity"] == []


def test_guard_flags_fail_only_from_the_derived_replay():
    # Derived: BG, LP and RG appended on port6, port7 and port8 (not triggered live).
    flags = {audit.D_STP: derived("fg60f-7.6.9/stp_serial2_0_guard_flags.txt")}
    assert outcomes(project(F60 / "good" / "ro", SN108))["stp.guard-triggered"] == []
    assert outcomes(project(F60 / "good" / "ro", SN108, flags))["stp.guard-triggered"] == [
        "port/port6/BG", "port/port7/LP", "port/port8/RG"]


def test_cut_and_foreign_records_are_never_evaluated():
    # Derived: the managed-switch record cut short, and answers about the other 224E-POE.
    cut = outcomes(project(F60 / "good" / "ro", SN108,
                           {audit.MANAGED_SWITCH: derived("fg60f-7.6.9/managed_switch_serial2_cut.txt")}), intent())
    foreign = outcomes(project(F80 / "good" / "ro", SN224, {
        audit.MANAGED_SWITCH: derived("fg80f-ha-8.0.3/managed_switch_serial3_foreign.txt"),
        audit.D_STATUS: derived("fg80f-ha-8.0.3/status_serial3_foreign.txt")}),
        intent(SN224, minimum_firmware={"FortiSwitch-224E-POE": {"version": "8.0.2", "build": 107}}))
    for state in (cut, foreign):
        for rule in ("scope.custom-command", "mgmt.cleartext-access", "stp.access-port-stp-off",
                     "dhcp.trusted-access-port", "poe.pre-standard-detection", "nac.open-auth"):
            assert state[rule] == "truncated", rule
    assert foreign["services.firmware-below-minimum"] == "truncated"


# Gap classes of the contract


@pytest.mark.parametrize("directory,serial", ((F60, SN108), (F80, SN224)))
def test_read_only_super_admin_hides_the_operational_state(directory, serial):
    declared = intent(serial, **{**FULL, "minimum_firmware": {"FortiSwitch-108E": {"version": "7.4.9", "build": 946},
                                                             "FortiSwitch-224E-POE": {"version": "8.0.2", "build": 107}}})
    state = outcomes(project(directory / "good" / "ro-sa", serial), declared)
    for rule in ("stp.guard-triggered", "l2.idle-port-enabled", "services.firmware-below-minimum"):
        assert state[rule] == "permission-denied", rule
    # A complete uplink list proves the access ports without LLDP; the configuration is evaluated.
    assert state["dhcp.trusted-access-port"] == [] and isinstance(state["stp.access-port-stp-off"], list)
    without = outcomes(project(directory / "good" / "ro-sa", serial), intent(serial, complete=False))
    assert without["dhcp.trusted-access-port"] == "permission-denied"


def test_ha_secondary_evaluates_the_configuration_only():
    state = outcomes(project(F80 / "ha-secondary" / "sa", SN224),
                     intent(SN224, complete=False, minimum_firmware={
                         "FortiSwitch-224E-POE": {"version": "8.0.2", "build": 107}}))
    for rule in ("stp.guard-triggered", "l2.idle-port-enabled", "services.firmware-below-minimum",
                 "dhcp.trusted-access-port", "stp.access-port-stp-off"):
        assert state[rule] == "ha-secondary", rule
    assert state["scope.custom-command"] == [] and state["poe.pre-standard-detection"] == []
    # The secondary session read no controller-wide tables.
    assert state["snmp.legacy-community"] == "not-collected"


def test_offline_run_and_missing_steps():
    answers = {section: data for section, data in session(F60 / "good" / "sa", SN108).items()
               if section not in audit.OPERATIONAL}
    declared = intent(SN108, **FULL)
    offline = outcomes(l1.project(answers, SN108, offline=True), declared)
    for rule in ("services.firmware-below-minimum", "stp.guard-triggered", "l2.idle-port-enabled"):
        assert offline[rule] == "offline-no-operational-state"
    assert offline["dhcp.trusted-access-port"] == []
    assert outcomes(l1.project(answers, SN108), declared)["services.firmware-below-minimum"] == "not-collected"


def test_ip_source_guard_is_absent_on_the_108e():
    state = outcomes(project(F60 / "good" / "sa", SN108), intent(SN108, **FULL))
    assert state["dhcp.ip-source-guard-off"] == "field-absent"
    kit = outcomes(project(F80 / "bad" / "sa", SN224), intent(SN224, **FULL))
    assert "port/port10" in kit["dhcp.ip-source-guard-off"]


def test_unverified_vdom_blocks_every_rule():
    snapshot = project(F60 / "good" / "sa", SN108)
    facts = {key: value for key, value in snapshot.facts.items() if key != "controller.vdom"}
    blocked = l1.Snapshot(facts, {**snapshot.gaps, "controller.vdom": "vdom-unverified"})
    declared = intent(SN108, **FULL, unused_ports=[SN108 + ":port9"])
    assert set(outcomes(blocked, declared).values()) == {"vdom-unverified"}


def test_undeclared_intent_is_not_requested_never_a_gap():
    # A rule the intent does not request reads nothing: not evaluated and not required, never a pass.
    state = outcomes(project(F60 / "good" / "sa", SN108))
    for rule in ("stp.loop-guard-missing", "l2.unused-port-enabled", "poe.unused-port-powered", "lldp.tx-on-access",
                 "lldp.med-outside-voice-ports", "nac.access-port-unauthenticated", "dhcp.snooping-disabled",
                 "dhcp.ip-source-guard-off", "logging.severity"):
        assert state[rule] == "policy-not-configured", rule
    # The firmware rule keeps its own contract: without a declared minimum it is not applicable.
    assert state["services.firmware-below-minimum"] == "not-applicable"
    # `lldp_access_tx: true` allows transmission: the intent does not request the rule either.
    assert outcomes(project(F60 / "good" / "sa", SN108), intent(lldp_access_tx=True))["lldp.tx-on-access"] == "policy-not-configured"
    # A model without a declared minimum is not applicable; the declared one is compared with the build.
    kit = outcomes(project(F80 / "good" / "sa", SN224), intent(SN224, **FULL))
    assert kit["services.firmware-below-minimum"] == "not-applicable"


@pytest.mark.parametrize("version,build,expected", (
    ("7.4.9", 946, []), ("7.4.8", 9999, []), ("7.4.9", 947, ["firmware"]), ("7.4.10", 1, ["firmware"]),
    ("8.0.0", 1, ["firmware"]),
))
def test_firmware_compares_version_and_build(version, build, expected):
    declared = intent(minimum_firmware={"FortiSwitch-108E": {"version": version, "build": build}})
    assert outcomes(project(F60 / "good" / "ro", SN108), declared)["services.firmware-below-minimum"] == expected


def test_port_roles_follow_the_policy_or_lldp():
    snapshot = project(F60 / "good" / "sa", SN108)
    assert outcomes(snapshot)["dhcp.trusted-access-port"] == "port-role-unproven"
    assert outcomes(snapshot, intent(complete=False))["dhcp.trusted-access-port"] == "port-role-unproven"
    assert outcomes(snapshot, intent())["dhcp.trusted-access-port"] == []
    # A complete list that leaves out the FortiLink port contradicts LLDP: that port stays unproven,
    # the proven access ports are still evaluated.
    contradicted = validate_intent({"fortiswitch_uplink_ports": {SN108: {"ports": [], "complete": True}}}, "fortiswitch")
    bad = outcomes(project(F60 / "bad" / "sa", SN108), contradicted)
    assert bad["dhcp.trusted-access-port"] == ["port/port7"]
    assert outcomes(snapshot, contradicted)["dhcp.trusted-access-port"] == "port-role-unproven"


def test_every_reason_is_a_contract_reason():
    reasons = set(l1.GAP_REASONS)
    for directory, serial in ((F60 / "good" / "ro", SN108), (F60 / "good" / "ro-sa", SN108),
                              (F80 / "ha-secondary" / "ro-sa", SN224), (F80 / "bad" / "sa", SN224B)):
        for value in outcomes(project(directory, serial), intent(serial, **FULL)).values():
            assert (isinstance(value, list) or value in reasons or is_not_applicable(value)
                    or value == "policy-not-configured"), value


def _edited(snapshot, facts=None, gaps=None, drop=()):
    kept = {key: value for key, value in snapshot.facts.items() if key not in drop}
    return l1.Snapshot({**kept, **(facts or {})}, {**snapshot.gaps, **(gaps or {})})


def test_reference_to_a_missing_object_leaves_the_value_unresolved():
    snapshot = project(F60 / "good" / "sa", SN108)
    ports = snapshot.fact("ports")
    edited = {port: {**record, "lldp_profile": "missing-profile", "vlan": "missing-vlan",
                     "port_security_policy": "missing-policy"} for port, record in ports.items()}
    state = outcomes(_edited(snapshot, {"ports": edited}),
                     intent(SN108, voice_ports=[f"{SN108}:port5"], dot1x_required=True))
    for rule in ("lldp.auto-isl-on-access", "lldp.med-outside-voice-ports", "l2.access-default-vlan", "nac.open-auth"):
        assert state[rule] == "effective-value-unresolved", rule
        assert "effective-value-unresolved" in l1.RULES[PREFIX + rule].reasons, rule


def test_enabled_switch_log_without_severity_is_a_field_gap():
    snapshot = project(F60 / "good" / "sa", SN108)
    edited = _edited(snapshot, {"logging.switch_log": {"status": True}},
                     {"logging.switch_log.severity": "field-absent"})
    assert l1.parse(edited.text()) == edited
    state = outcomes(edited, intent(SN108, syslog_severity="notice"))
    assert state["logging.severity"] == "field-absent" and state["logging.no-destination"] == []
    # A disabled switch-log without severity needs none: no-destination still decides.
    disabled = _edited(snapshot, {"logging.switch_log": {"status": False}})
    assert outcomes(disabled, intent(SN108, syslog_severity="notice"))["logging.severity"] == []


def test_revised_projection_states_reach_the_rule_outcomes():
    # Derived: status secondary under Primary prompts (HA conflict), and an enabled remote-log without a server.
    conflict = {audit.STATUS: derived("fg80f-ha-8.0.3/status_mode_secondary_under_primary_prompt.txt")}
    state = outcomes(project(F80 / "good" / "sa", SN224, conflict),
                     intent(SN224, complete=False, minimum_firmware={
                         "FortiSwitch-224E-POE": {"version": "8.0.2", "build": 107}}))
    for rule in ("stp.guard-triggered", "l2.idle-port-enabled", "services.firmware-below-minimum",
                 "dhcp.trusted-access-port"):
        assert state[rule] == "ha-role-conflict", rule
        assert rule == "dhcp.trusted-access-port" or "ha-role-conflict" in l1.RULES[PREFIX + rule].reasons
    assert isinstance(state["scope.custom-command"], list)
    remote = {audit.REMOTE_LOG: derived("fg60f-7.6.9/remote_log_enabled_no_server.txt"),
              audit.SWITCH_LOG: derived("fg60f-7.6.9/switch_log_disabled_no_severity.txt")}
    logging_state = outcomes(project(F60 / "good" / "sa", SN108, remote), intent(SN108, syslog_severity="notice"))
    assert logging_state["logging.no-destination"] == logging_state["logging.severity"] == "field-absent"
    # A complete empty managed-switch table: the switch is not managed by this controller.
    empty = {audit.MANAGED_SWITCH: derived("fg60f-7.6.9/managed_switch_empty_table.txt")}
    unmanaged = outcomes(project(F60 / "good" / "sa", SN108, empty), intent(SN108))
    for rule in ("scope.custom-command", "mgmt.cleartext-access", "dhcp.trusted-access-port", "snmp.legacy-community"):
        assert unmanaged[rule] == "switch-not-managed", rule


def test_every_policy_key_of_the_contract_is_an_intent_key():
    keys = {key for dependency in l1.RULES.values() for key in dependency.policy}
    assert keys == FORTISWITCH_INTENT | {"syslog_severity", "dhcp_snooping_vlans"}


# management-policy (audit_intent) keys


def test_fortiswitch_intent_is_validated():
    document = {
        **FULL, "unused_ports": [f"{SN108}:port6"], "voice_ports": [f"{SN224}:port5"],
        "fortiswitch_uplink_ports": {SN108: {"ports": ["port1"]}, SN224: {"ports": ["port2", "port23"], "complete": True}},
    }
    assert validate_intent(json.loads(json.dumps(document)), "fortiswitch") == document
    for field, value in (
        ("unused_ports", ["port6"]), ("unused_ports", [f"{SN108}:port0"]), ("unused_ports", [f"{SN108}:port6"] * 2),
        ("unused_ports", [f"{SN108}:port1/1"]), ("voice_ports", ["s000ssss00000002:port5"]),
        ("dot1x_required", "yes"), ("lldp_access_tx", 0), ("loop_guard_required", None),
        ("fortiswitch_uplink_ports", {SN108: ["port1"]}), ("fortiswitch_uplink_ports", {SN108: {"complete": True}}),
        ("fortiswitch_uplink_ports", {SN108: {"ports": ["port1"], "complete": "yes"}}),
        ("fortiswitch_uplink_ports", {SN108: {"ports": ["port1", "port1"]}}),
        ("fortiswitch_uplink_ports", {"FGT60F": {"ports": ["port1"]}}),
        ("fortiswitch_uplink_ports", {SN108: {"ports": ["port1"], "extra": 1}}),
        ("minimum_firmware", {"FortiSwitch-108E": {"version": "7.4", "build": 946}}),
        ("minimum_firmware", {"FortiSwitch-108E": {"version": "7.4.9", "build": "0946"}}),
        ("minimum_firmware", {"FortiSwitch-108E": {"version": "7.4.9", "build": 0}}),
        ("minimum_firmware", {"FortiSwitch-108E": "7.4.9"}), ("minimum_firmware", {"FS-108E": {"version": "7.4.9", "build": 1}}),
        ("minimum_firmware", {}), ("dhcp_snooping_vlans", [0]), ("syslog_severity", "notification"),
    ):
        with pytest.raises(PolicyError):
            validate_intent({field: value}, "fortiswitch")


@pytest.mark.parametrize("platform", ("fortios", "exos", "ruckus", "linux"))
def test_fortiswitch_intent_requires_fortiswitch(platform):
    with pytest.raises(PolicyError, match="FortiSwitch"):
        validate_intent({"dot1x_required": True}, platform)
    # Shared fields stay available to the other platforms.
    assert validate_intent({"dhcp_snooping_vlans": [10], "syslog_severity": "info"}, platform)


# Offline run: the controller configuration file and the serial (no operational state)

HEADERS = {F60: "#config-version=FGT60F-7.6.9-FW-build3752-260122:opmode=0:vdom=0:user=admin",
           F80: "#config-version=FGT80F-8.0.3-FW-build0253-261120:opmode=0:vdom=0:user=admin"}


def configuration(directory, serials, header=None):
    """A controller configuration file built from the complete show answers of one captured session.

    Derived in the test: the lab captured the tables one by one, a configuration file holds them in
    one text after its `#config-version` header; the managed-switch table holds every listed switch."""
    release = R60 if directory.parent.parent == F60 else R80
    parts = [HEADERS[directory.parent.parent] if header is None else header]
    for serial in serials:
        answers = session(directory, serial)
        sections = audit.SHOW_SECTIONS if serial == serials[0] else (audit.MANAGED_SWITCH,)
        parts += [audit.classify(section, answers[section], serial=serial, controller_release=release).body
                  for section in sections]
    return "\n".join(parts) + "\n"


CONFIGURATION_FACTS = tuple(fact for fact in l1.FACTS
                            if not fact.startswith("controller.") or fact.startswith("controller.custom_command"))


@pytest.mark.parametrize("directory,serials", ((F60 / "bad" / "sa", (SN108,)), (F80 / "bad" / "sa", (SN224, SN224B)),
                                               (F80 / "good" / "sa", (SN224B, SN224))))
def test_offline_configuration_projects_like_the_collected_tables(directory, serials):
    serial = serials[0]
    offline = l1.offline(configuration(directory, serials), serial)
    collected = l1.project(session(directory, serial), serial, known_switches=serials[1:])
    for fact in CONFIGURATION_FACTS:
        if fact in l1.OPERATIONAL_FACTS:
            assert offline.gap(fact) == "offline-no-operational-state", fact
            continue
        assert (offline.fact(fact), offline.gap(fact)) == (collected.fact(fact), collected.gap(fact)), fact
    assert offline.fact("controller.vdom") == "disabled" and offline.gap("controller.ha_role") == "not-collected"
    assert (offline.fact("controller.version"), offline.gap("controller.model")) == (
        collected.fact("controller.version"), "not-collected")
    assert l1.parse(offline.text()) == offline


def test_offline_configuration_proves_the_vdom_state_and_the_managed_switch():
    directory = F60 / "good" / "sa"
    for header in ("#config-version=FGT60F-7.6.9-FW-build3752-260122:opmode=0:vdom=1:user=admin", "#conf_file_ver=1"):
        assert l1.offline(configuration(directory, (SN108,), header), SN108).gap("controller.vdom") == "vdom-unverified"
    scoped = configuration(directory, (SN108,)) + "config global\nend\n"
    assert l1.offline(scoped, SN108).gap("controller.vdom") == "vdom-unverified"
    assert l1.offline(configuration(directory, (SN108,)), SN224).gap("switch.serial") == "switch-not-managed"
    for broken in ("", "config system interface\n", "not a configuration\n"):
        with pytest.raises(l1.ParseError):
            l1.offline(broken, SN108)


def _run(tmp_path, capsys, *arguments, text=None, policy=None):
    from netops_auditor import cli
    config = tmp_path / "controller.conf"
    if text is not None:
        config.write_text(text)
    options = []
    if policy is not None:
        (tmp_path / "policy.json").write_text(json.dumps({"audit_intent": policy}))
        options = ["--policy", str(tmp_path / "policy.json")]
    code = cli.main(["run", "--tenant", "example", "--device", "fsw-a", "--config", str(config), "--json",
                     "--store", str(tmp_path / "audit.sqlite"), *options, *arguments])
    output = capsys.readouterr()
    return code, output.out, output.err


def test_offline_run_evaluates_the_configuration_and_leaves_a_mandatory_operational_gap(tmp_path, capsys):
    from netops_auditor import cli
    declared = {**FULL, "fortiswitch_uplink_ports": {SN224: {"ports": UPLINKS[SN224], "complete": True}},
                "minimum_firmware": {"FortiSwitch-224E-POE": {"version": "8.0.2", "build": 107}}}
    code, out, err = _run(tmp_path, capsys, "--platform", "fortiswitch", "--serial", SN224,
                          text=configuration(F80 / "bad" / "sa", (SN224, SN224B)), policy=declared)
    assert code == cli.EXIT_INCOMPLETE, err
    report = json.loads(out)
    status = report["rule_status"]
    for rule in ("stp.guard-triggered", "l2.idle-port-enabled", "services.firmware-below-minimum"):
        assert (status[PREFIX + rule]["status"], status[PREFIX + rule]["reason"]) == (
            "not-evaluated", "offline-no-operational-state"), rule
        assert status[PREFIX + rule]["required"] is True
    keys = {(item["rule_id"], item["object_key"]) for item in report["findings"]}
    assert {(PREFIX + "scope.custom-command", "custom-command/fswd1-cc"),
            (PREFIX + "dhcp.trusted-access-port", "port/port10")} <= keys
    assert report["platform"] == "fortiswitch" and report["rules_version"].startswith("fortiswitch:27:")
    assert "warnings" not in report and not err
    # The snapshot digest is that of the projection: the configuration file itself is not stored.
    offline = l1.offline(configuration(F80 / "bad" / "sa", (SN224, SN224B)), SN224)
    assert report["snapshot_sha256"] == hashlib.sha256(offline.text().encode()).hexdigest()


def test_offline_run_refusals(tmp_path, capsys):
    from netops_auditor import cli
    text = configuration(F60 / "good" / "sa", (SN108,))
    code, _out, err = _run(tmp_path, capsys, "--platform", "fortiswitch", "--serial", SN224, text=text)
    assert code == cli.EXIT_ERROR and "switch-not-managed" in err and not (tmp_path / "audit.sqlite").exists()
    for arguments in (("--platform", "fortiswitch"), ("--platform", "fortios", "--serial", SN108)):
        code, _out, err = _run(tmp_path, capsys, *arguments, text=text)
        assert code == cli.EXIT_ERROR and "--serial" in err
    code, _out, err = _run(tmp_path, capsys, "--platform", "fortiswitch", "--serial", SN108, text="garbage\n")
    assert code == cli.EXIT_ERROR and "cannot parse configuration" in err


# Findings of the fsw-integ review: each case runs the parser and the checks over a captured answer
# edited in the test (stated per case); the edits are not stored.


def _in_port(record, port, old, new):
    """The managed-switch record with `old` replaced by `new` inside the block of one port."""
    start = record.index(b'edit "%s"\r\n' % port.encode())
    end = record.index(b"            next\r\n", start)
    block = record[start:end]
    assert old in block, (port, old)
    return record[:start] + block.replace(old, new) + record[end:]


ABBREVIATED_COMMUNITY = (
    # FortiSwitchOS accepts any unambiguous abbreviation of a table or field name. The values are single
    # words without quotes, like the captured body (a quote would end the quoted `set command` value).
    b'config system snmp community%0a edit 1%0a set na fswcanaryQ7na%0a',
    b'config system snmp community%0a edit 1%0a set nam fswcanaryQ7nam%0a',
    b'config system snmp community%0a edit 1%0a set n fswcanaryQ7n%0a',
    b'conf sys snmp comm%0a edit 2%0a set name fswcanaryQ7conf%0a',
    b'config system snmp community%0a edit 3%0a set na fswcanaryQ7%0a config hosts%0a edit 1%0a'
    b' set ip 192.0.2.10 255.255.255.255%0a next%0a end%0a next%0a end%0a',
    b'config system snmp user%0a edit fswd1u%0a set auth-pw fswcanaryQ7auth%0a set priv-p fswcanaryQ7priv%0a',
    b'config system admin%0a edit admin2%0a set pas fswcanaryQ7pas%0a',
    # fsw-integ-r2 finding 1: the abbreviation resolves in its table (`priv-pw` is only `priv-pwd`).
    b'config system snmp user%0a edit fswd1u%0a set priv-pw fswcanaryQ7privpw%0a',
)


@pytest.mark.parametrize("directory,serial", ((F60, SN108), (F80, SN224B)))
@pytest.mark.parametrize("commands", ABBREVIATED_COMMUNITY, ids=range(len(ABBREVIATED_COMMUNITY)))
def test_abbreviated_secret_fields_are_masked_in_snapshot_projection_and_evidence(directory, serial, commands):
    # Finding 1. Edited: the captured custom-command body of `bad/sa` extended by the commands above.
    answers = session(directory / "bad" / "sa", serial)
    original = answers[audit.CUSTOM_COMMAND]
    answers[audit.CUSTOM_COMMAND] = extend_custom_command(original, commands + b"next%0aend%0a")
    assert answers[audit.CUSTOM_COMMAND] != original
    snapshot = l1.project(answers, serial, known_switches=(SN224, SN224B))
    body = snapshot.fact("controller.custom_command_bodies")["fswd1-cc"]
    evidence = [dict(finding.evidence) for finding in findings(snapshot, intent(serial, **FULL))]
    custom, = (item for item in evidence if "body" in item)
    surfaces = (snapshot.text(), l1.step_projection(snapshot, audit.CUSTOM_COMMAND).text(), json.dumps(evidence))
    for surface in surfaces:
        assert "fswcanaryQ7" not in surface
    assert custom["body"] == body and body.count(l1.MASK) == commands.count(b"fswcanaryQ7")
    # Only the value is masked: the table, the abbreviated field, the entry and the host stay as written.
    words = commands.decode().split("%0a")
    for line in words:
        if "fswcanaryQ7" in line:
            assert line.split("fswcanaryQ7")[0].rstrip() + " " + l1.MASK in body
        elif line.strip():
            assert line in body


ABBREVIATED_NETWORK = (
    # fsw-integ-r2 finding 1: abbreviations of network fields that are also a prefix of a secret name
    # (`pri` of `priv-pwd`), next to abbreviated secrets of the same body that stay masked.
    b'config switch stp instance%0a edit 1%0a set pri 32768%0a set vlan-r 10-20%0a'
    b' config stp-port%0a edit port1%0a set pri 128%0a next%0a end%0a next%0a end%0a'
    b'config system snmp community%0a edit 4%0a set na fswcanaryR3name%0a next%0a end%0a'
    b'config system snmp user%0a edit fswd1u%0a set priv-pw fswcanaryR3priv%0a',
    b'conf sw stp inst%0a edit 2%0a set pri 4096%0a next%0a end%0a'
    b'config system snmp community%0a edit 5%0a set n fswcanaryR3n%0a',
)


@pytest.mark.parametrize("directory,serial", ((F60, SN108), (F80, SN224B)))
@pytest.mark.parametrize("commands", ABBREVIATED_NETWORK, ids=range(len(ABBREVIATED_NETWORK)))
def test_abbreviated_network_fields_stay_in_snapshot_projection_and_evidence(directory, serial, commands):
    # Finding 1 of fsw-integ-r2. Edited: the captured custom-command body of `bad/sa` extended by the
    # commands above; the STP priority stays as written, the community name and `priv-pwd` are masked.
    answers = session(directory / "bad" / "sa", serial)
    original = answers[audit.CUSTOM_COMMAND]
    answers[audit.CUSTOM_COMMAND] = extend_custom_command(original, commands + b"next%0aend%0a")
    assert answers[audit.CUSTOM_COMMAND] != original
    snapshot = l1.project(answers, serial, known_switches=(SN224, SN224B))
    body = snapshot.fact("controller.custom_command_bodies")["fswd1-cc"]
    evidence = [dict(finding.evidence) for finding in findings(snapshot, intent(serial, **FULL))]
    custom, = (item for item in evidence if "body" in item)
    assert custom["body"] == body and body.count(l1.MASK) == commands.count(b"fswcanaryR3")
    surfaces = (snapshot.text(), l1.step_projection(snapshot, audit.CUSTOM_COMMAND).text(), json.dumps(evidence))
    for surface in surfaces:
        assert "fswcanaryR3" not in surface
    kept = [line for line in commands.decode().split("%0a") if " set pri " in line or " set vlan-r " in line]
    assert kept
    for line in kept:
        assert line in body and line in custom["body"]
        for surface in surfaces:
            assert json.dumps(line)[1:-1] in surface


def test_access_mode_normal_without_a_security_policy_fails_the_dot1x_rule():
    # Finding 2. Edited: `set access-mode static` of every port of the 108E printed as `normal`.
    answers = session(F60 / "good" / "sa", SN108)
    answers[audit.MANAGED_SWITCH] = answers[audit.MANAGED_SWITCH].replace(b"set access-mode static",
                                                                          b"set access-mode normal")
    snapshot = l1.project(answers, SN108)
    assert {port["access_mode"] for port in snapshot.fact("ports").values()} == {"normal"}
    assert not any(key.endswith(".access_mode") for key in snapshot.gaps)
    declared = intent(SN108, dot1x_required=True)
    assert outcomes(snapshot, declared)["nac.access-port-unauthenticated"] == [
        f"port/port{number}" for number in (10, *range(2, 10))]
    hits = [dict(finding.evidence) for finding in findings(snapshot, declared)
            if finding.rule_id == PREFIX + "nac.access-port-unauthenticated"]
    assert len(hits) == 9 and {item["access_mode"] for item in hits} == {"normal"}


@pytest.mark.parametrize("status,voice_ports", (
    (b"rx-only", ["port3", "port5", "port6", "port7", "port8", "port9", "port10"]),
    (b"disable", ["port3", "port5", "port6", "port7", "port8", "port9", "port10"]),
))
def test_lldp_med_counts_only_ports_that_transmit(status, voice_ports):
    # Finding 3. Edited: ports 2 and 4 of the 108E use the captured `fortivoice.fortilink` profile (voice
    # policy enabled); port2 transmits (`tx-rx`), port4 only receives or has LLDP disabled.
    answers = session(F60 / "good" / "sa", SN108)
    record = answers[audit.MANAGED_SWITCH]
    for port in ("port2", "port4"):
        record = _in_port(record, port, b'set lldp-profile "default"', b'set lldp-profile "fortivoice.fortilink"')
    transmitting = l1.project({**answers, audit.MANAGED_SWITCH: record}, SN108)
    record = _in_port(record, "port4", b"set lldp-status tx-rx", b"set lldp-status " + status)
    snapshot = l1.project({**answers, audit.MANAGED_SWITCH: record}, SN108)
    assert snapshot.fact("ports")["port4"]["lldp_tx"] is False
    assert snapshot.fact("lldp.profiles")["fortivoice.fortilink"]["med_voice"] is True
    declared = intent(SN108, voice_ports=[f"{SN108}:{port}" for port in voice_ports])
    assert outcomes(transmitting, declared)["lldp.med-outside-voice-ports"] == ["port/port2", "port/port4"]
    assert outcomes(snapshot, declared)["lldp.med-outside-voice-ports"] == ["port/port2"]
    assert "ports.*.lldp_tx" in l1.RULES[PREFIX + "lldp.med-outside-voice-ports"].facts


def test_trap_only_community_with_a_wildcard_host_is_no_any_host_finding():
    # Finding 4. Edited: the captured test community of `bad/sa` with v1 and v2c queries disabled (traps stay on).
    for directory, serial in ((F60, SN108), (F80, SN224)):
        answers = session(directory / "bad" / "sa", serial)
        community = answers[audit.SNMP_COMMUNITY]
        trap_only = community.replace(b"set query-v1-status enable", b"set query-v1-status disable").replace(
            b"set query-v2c-status enable", b"set query-v2c-status disable")
        assert trap_only.count(b"status disable") == community.count(b"status disable") + 2
        snapshot = l1.project({**answers, audit.SNMP_COMMUNITY: trap_only}, serial)
        entry, = snapshot.fact("snmp.communities")
        assert (entry["any_host"], entry["query_v1"], entry["query_v2c"], entry["status"]) == (True, False, False, True)
        state = outcomes(snapshot, intent(serial))
        assert state["snmp.community-any-host"] == state["snmp.legacy-community"] == []
        # One query version is enough for the finding.
        v2c = l1.project({**answers, audit.SNMP_COMMUNITY: community.replace(
            b"set query-v1-status enable", b"set query-v1-status disable")}, serial)
        assert outcomes(v2c, intent(serial))["snmp.community-any-host"] == ["snmp-community/1"]


def test_offline_firmware_rule_without_a_minimum_is_not_evaluated():
    # Finding 6: offline, the firmware rule needs operational state whatever the policy declares.
    offline = l1.offline(configuration(F60 / "good" / "sa", (SN108,)), SN108)
    for declared in (intent(SN108), intent(SN108, minimum_firmware={
            "FortiSwitch-108E": {"version": "7.4.9", "build": 946}})):
        assert outcomes(offline, declared)["services.firmware-below-minimum"] == "offline-no-operational-state"
    # Collected without a declared minimum the rule stays not applicable.
    collected = project(F60 / "good" / "sa", SN108)
    assert outcomes(collected, intent(SN108))["services.firmware-below-minimum"] == "not-applicable"


def test_offline_run_reports_the_firmware_rule_as_a_mandatory_gap(tmp_path, capsys):
    from netops_auditor import cli
    declared = {"fortiswitch_uplink_ports": {SN108: {"ports": ["port1"], "complete": True}}}
    code, out, err = _run(tmp_path, capsys, "--platform", "fortiswitch", "--serial", SN108,
                          text=configuration(F60 / "good" / "sa", (SN108,)), policy=declared)
    assert code == cli.EXIT_INCOMPLETE, err
    status = json.loads(out)["rule_status"][PREFIX + "services.firmware-below-minimum"]
    assert (status["status"], status["reason"]) == ("not-evaluated", "offline-no-operational-state")


@pytest.mark.parametrize("serial", (SN324, SN324B))
def test_idle_ports_of_the_324g_are_evaluated(serial):
    snapshot = project(F80_324 / "good" / "ro", serial)
    link, lldp = snapshot.fact("ops.port_link"), snapshot.fact("ops.lldp")
    idle = sorted(f"port/{name}" for name, port in link.items()
                  if name in lldp and port["admin_up"] and not port["link_up"])
    assert idle
    state = outcomes(snapshot)
    assert state["l2.idle-port-enabled"] == idle
    assert state["poe.pre-standard-detection"] == "not-applicable: no-poe-hardware"


def test_idle_port_without_an_lldp_row_is_a_field_gap_of_the_contract():
    # Non-blocking finding: the check gives `field-absent` for an idle port without an LLDP row.
    snapshot = project(F60 / "good" / "sa", SN108)
    assert outcomes(snapshot)["l2.idle-port-enabled"] == [f"port/port{number}" for number in (10, 3, 4, 5, 7, 8, 9)]
    linked = {port: row for port, row in snapshot.fact("ops.lldp").items() if port in ("port1", "port2")}
    state = outcomes(_edited(snapshot, {"ops.lldp": linked}))
    assert state["l2.idle-port-enabled"] == "field-absent"
    assert "field-absent" in l1.RULES[PREFIX + "l2.idle-port-enabled"].reasons


# A port with two LLDP neighbours (the live summary of 2026-12-09, test_fortiswitch_contract.two_neighbor_summary)
# no longer leaves the summary unrecognized: the port rules that read it are evaluated.
PORT_RULES = ("dhcp.trusted-access-port", "l2.access-default-vlan", "l2.idle-port-enabled", "l2.storm-control-off",
              "lldp.auto-isl-on-access", "stp.access-port-stp-off", "stp.edge-without-bpdu-guard")


def test_port_with_two_lldp_neighbours_leaves_the_port_rules_evaluated():
    snapshot = project(F80 / "good" / "ro", SN224, {audit.D_LLDP: two_neighbor_summary()})
    assert not snapshot.gap("ops.lldp")
    # without a policy the access rules stay limited by the unproven port roles, never by the LLDP answer
    without = outcomes(snapshot)
    assert isinstance(without["l2.idle-port-enabled"], list)
    assert all(without[rule] != "unrecognized-output" for rule in PORT_RULES), without
    assert all(without[rule] == "port-role-unproven" for rule in PORT_RULES if rule != "l2.idle-port-enabled"), without
    # with the complete uplink list of the live topology (the second FortiGate on port24) every port rule is
    # evaluated, port16 with its two neighbours as an access port
    live = validate_intent({"fortiswitch_uplink_ports": {SN224: {"ports": ["port2", "port13", "port14", "port24"],
                                                                  "complete": True}}}, "fortiswitch")
    declared = outcomes(snapshot, live)
    assert all(isinstance(declared[rule], list) for rule in PORT_RULES), declared
    assert "port/port16" in declared["lldp.auto-isl-on-access"]
    assert "port/port16" not in declared["l2.idle-port-enabled"]
