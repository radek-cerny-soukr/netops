"""The doctor, the enrollment, the audit gate and the one-shot actions: the shared steps in the role, what one family
adds in P/<family>/adapter/readiness_* and family_junos_readiness."""
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import admin_accounts, audit, audit_gate, enrollment, errors, oneshot, plugin_host, profiles, readiness
from netops_core import registry
from netops_core.api import Family

ROLE = Path(audit_gate.__file__).parent
MODULES = {
    Family.FORTINET: "adapter.readiness_fortinet", Family.EXTREME: "adapter.readiness_extreme",
    Family.LINUX: "adapter.readiness_linux", Family.RUCKUS: "adapter.readiness_ruckus",
}
# Property -> the Admin platforms that declare it.
PROPERTIES = {
    "own_doctor": {"fabric_engine", "linux", "ruckus_zoneflex"},
    "own_enrollment": {"fabric_engine", "linux", "ruckus_zoneflex"},
    "listed_operations": {"linux"},
    "observed_system_type": {"exos"},
    "configured_firmware": {"exos"},
    "port_actions": {"exos"},
    "identity_context": {"fabric_engine"},
    "rule_coverage": {"fabric_engine", "fortiadc"},
    "without_policy": {"fortiadc"},
    "session_audit": {"fortiadc"},
    "tagged_accounts": {"fortios"},
    "audit_export": {"fortios"},
    "own_recheck": {"fortios"},
}
MOVED = {
    Family.FORTINET: {"verify_oneshot", "_fortiadc_baseline", "matched", "schema_doctor", "approved_port_state"},
    Family.EXTREME: {"fabric_engine_snapshot", "_fabric_engine_tree", "fabric_engine_evidence", "_fabric_engine",
                     "_fabric_engine_doctor", "check_policy", "oneshot_driver"},
    Family.LINUX: {"doctor", "enroll"},
    Family.RUCKUS: {"doctor", "enroll"},
}
# The shared functions and the platforms that they may no longer compare with.
SHARED = {
    "admin_accounts.py": ("observe", "recover"),
    "audit_gate.py": ("tolerated", "_recorded_reason", "_with_context", "_configuration_rules", "rule_status",
                      "evaluate", "check_policy"),
    "enrollment.py": ("_matched", "run", "complete"),
    "oneshot.py": ("action_adapter", "driver_for", "_observed", "_postcheck", "run", "recover"),
    "readiness.py": ("_operations", "_clear_versions", "gate_operations", "doctor", "_doctor", "_remote_checks",
                     "_prechecks", "_result"),
}
VENDORS = {"fortios", "fortiadc", "exos", "fabric_engine", "fabric-engine", "linux", "ruckus", "ruckus_zoneflex"}


def functions(path):
    return {node.name: node for node in ast.parse(path.read_text(encoding="utf-8")).body
            if isinstance(node, ast.FunctionDef)}


@pytest.mark.parametrize("family", MODULES)
def test_the_plugin_defines_what_moved_and_the_role_does_not_keep_it(family):
    layer = registry.layer(family, MODULES[family])
    defined = functions(Path(layer.__file__))
    assert MOVED[family] <= set(defined)
    for name in MOVED[family] & {"_fabric_engine_tree", "_fabric_engine", "_fabric_engine_doctor",
                                 "_fortiadc_baseline", "fabric_engine_snapshot"}:
        assert not any(name in functions(ROLE / file) for file in SHARED), name


@pytest.mark.parametrize("file", SHARED)
def test_the_shared_steps_compare_with_no_vendor_of_a_plugin(file):
    defined = functions(ROLE / file)
    for name in SHARED[file]:
        compared = {part.value for node in ast.walk(defined[name]) if isinstance(node, ast.Compare)
                    for part in ast.walk(node) if isinstance(part, ast.Constant) and isinstance(part.value, str)}
        assert not compared & VENDORS, (file, name, compared & VENDORS)


@pytest.mark.parametrize("name", PROPERTIES)
def test_a_property_holds_for_the_same_platforms_as_the_former_condition(name):
    assert {platform for platform in profiles.PLATFORMS if audit_gate.has(platform, name)} == (
        PROPERTIES[name] & set(profiles.PLATFORMS))
    assert not audit_gate.has(None, name)
    declared = set().union(*(getattr(registry.layer(family, layer), name, ()) for family, layer in MODULES.items()))
    assert declared == PROPERTIES[name]


def test_the_doctor_reports_the_clears_of_every_platform():
    nxos_clear = plugin_host.cisco_layer("adapter.nxos_clear")
    eos_clear = plugin_host.family_layer("eos", "adapter.eos_clear")
    junos_clear = plugin_host.family_layer("junos", "adapter.junos_clear")

    exos = plugin_host.xt_layer("plan.exos")
    assert readiness._clear_versions("exos") == {"clear": exos.CLEAR_FIRMWARE}
    assert readiness._clear_versions("junos") == {"clear": junos_clear.FIRMWARE}
    assert readiness._clear_versions("eos") == {"clear": eos_clear.FIRMWARE}
    assert readiness._clear_versions("nxos") == {"clear": nxos_clear.FIRMWARE}
    assert set(readiness._clear_versions("fortiadc")) == {"clear"}
    assert all(name.startswith("clear ") for name in readiness._clear_versions("fortios"))
    for platform in ("fabric_engine", "linux", "ruckus", "ruckus_zoneflex"):
        assert readiness._clear_versions(platform) == {}


@pytest.mark.parametrize(("platform", "options", "text"), [
    ("linux", {"probe": "x"}, "Linux enrollment runs its own safeguard self-test without a probe"),
    ("linux", {"fabric_engine": True}, "Linux enrollment runs its own safeguard self-test without a probe"),
    ("ruckus_zoneflex", {"oneshot": True}, "ZoneFlex enrollment records the account and identity evidence only"),
    ("fabric_engine", {"probe": "x"}, "Fabric Engine enrollment requires its own read-only scope"),
    ("exos", {"fabric_engine": True}, "Fabric Engine enrollment requires its own read-only scope"),
    ("junos", {"fabric_engine": True}, "Fabric Engine enrollment requires its own read-only scope"),
    ("fortios", {"oneshot": True, "probe": "x"}, "choose --oneshot or --probe"),
    ("eos", {"oneshot": True, "probe": "x"}, "choose --oneshot or --probe"),
])
def test_an_enrollment_with_a_foreign_option_is_refused_with_the_admin_error(platform, options, text):
    device = SimpleNamespace(name="lab", platform=platform, schema=None)
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"lab": device}))
    with pytest.raises(errors.Rejected) as refused:
        enrollment.run(runtime, "lab", options.pop("probe", None), **options)
    assert refused.value.reasons == [text]


def test_the_audit_gate_refuses_a_foreign_snapshot_context_with_the_admin_error():
    with pytest.raises(errors.Rejected) as fabric:
        audit_gate.rule_status("fabric_engine", "", "lab")
    assert fabric.value.reason_codes == ["fabric_engine_audit_unreadable"]
    with pytest.raises(errors.Rejected) as adc:
        audit_gate.rule_status("fortiadc", "", "lab")
    assert adc.value.reason_codes == [audit_gate.AUDIT_UNREADABLE]
    assert adc.value.reason_details == [{"code": audit_gate.AUDIT_UNREADABLE, "class": "context-missing"}]


def test_an_incomplete_fabric_engine_snapshot_keeps_its_class_and_summary():
    context = plugin_host.xt_layer("adapter.readiness_extreme").fabric_engine_snapshot("", SimpleNamespace(model="lab", build=None))
    assert isinstance(context, audit_gate.FabricEngineSnapshot)
    with pytest.raises(audit_gate.Incomplete) as refused:
        audit_gate.rule_status("fabric_engine", "", "lab", context=context)
    assert refused.value.summary == "1 mandatory rules: truncated"


@pytest.mark.parametrize(("table", "key", "policy", "codes"), [
    ("vrrp", "Mgmt:1", {"management_vlans": ["mgmt"]}, ["port_protected"]),
    ("vlan", "users", {"protected_ports": ["2"]}, ["port_protected"]),
])
def test_a_protected_switch_engine_object_is_refused_with_the_admin_error(table, key, policy, codes):
    plan = {"platform": "exos", "table": table, "key": key, "device": "lab", "firmware": "33.7.1.0",
            "predicted": {"before": {"tag": "10", "tagged-ports": "1", "untagged-ports": ""},
                          "after": {"tag": "10", "tagged-ports": "1 2", "untagged-ports": ""}}}
    with pytest.raises(errors.Rejected) as refused:
        audit_gate.check_policy(plan, policy, "")
    assert refused.value.reasons == ["the requested object is protected by the audit policy"]
    assert refused.value.reason_codes == codes


@pytest.mark.parametrize(("policy", "reason", "code"), [
    ({"protected_ports": ["9"]}, "the port is protected by the audit policy", "port_protected"),
    ({}, "the port has no explicit VLAN allowlist", "admin_configuration_invalid"),
    ({"port_vlans": {"8": {}, "9": {"tagged": [], "untagged": []}}}, "tagged VLAN guest outside its allowlist",
     "port_protected"),
], ids=("protected", "no-allowlist", "outside-allowlist"))
def test_the_refusal_of_an_aggregation_member_names_what_to_correct(policy, reason, code):
    plan = {"platform": "exos", "table": "vlan-membership", "key": "8", "device": "lab", "lag_members": ["9"],
            "predicted": {"before": {"tagged": ""}, "after": {"tagged": "guest"}}}
    with pytest.raises(errors.Rejected) as refused:
        audit_gate.check_policy(plan, {"port_vlans": {"8": {}}, **policy}, "")
    assert refused.value.reasons == [
        "the audit policy of link aggregation member port 9 refuses the change: " + reason]
    assert refused.value.reason_codes == [code]


def damaged_audit(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_bytes(b"{}")
    path.chmod(0o600)
    audit.AuditLog(path).lab_measurement_history()


def ruckus(module):
    return plugin_host.family_layer("ruckus", module)


SHARED_REFUSALS = {
    "damaged audit log": (damaged_audit, "state_unreadable"),
    "platform without rules": (lambda _path: audit_gate.rule_status("unknown", "", "lab"), "action_unsupported"),
    "missing --zoneflex": (lambda _path: ruckus("adapter.cli_ruckus").check_enrollment(
        SimpleNamespace(platform="ruckus_zoneflex"), SimpleNamespace(zoneflex=False)), "value_invalid"),
    "removed local user field": (lambda _path: ruckus("plan.ruckus_users").render_update("guest", {}, ["role"]),
                                 "attribute_unsupported"),
    "no SNMP agent section": (lambda _path: ruckus("plan.build_document_ruckus").add_fields(SimpleNamespace(
        platform="ruckus", profile=SimpleNamespace(table="snmp-agent"), snapshot=SimpleNamespace(management=None),
        ruckus=SimpleNamespace(management=SimpleNamespace(SNMP_TABLE="snmp-agent"))), {}), "device_answer_unreadable"),
    "incomplete audit": (lambda _path: audit_gate.rule_status("exos", "", "lab"), "device_answer_unreadable"),
}


@pytest.mark.parametrize("name", SHARED_REFUSALS)
def test_a_refusal_without_an_own_code_says_what_to_do_next(tmp_path, name):
    call, code = SHARED_REFUSALS[name]
    with pytest.raises(Exception) as refused:
        call(tmp_path)
    assert refused.value.reason_codes == [code]
    assert errors.without_own_code(refused.value)  # a caller may still replace it by its own refusal


def test_the_one_shot_adapters_are_the_views_of_the_role():
    from netops_admin.fortinet_execution import exec_fortios

    assert oneshot.action_adapter("fortios") is exec_fortios
    assert oneshot.action_adapter("exos") is plugin_host.xt_layer("plan.exos_poe")
    for platform in ("fortiadc", "fabric_engine", "linux", "ruckus", "ruckus_zoneflex", "nxos"):
        assert oneshot.action_adapter(platform) is None
    assert isinstance(oneshot.driver_for({"platform": "exos"}), oneshot.OffOn)
    assert oneshot.driver_for({"platform": "fabric_engine"}) is None


def test_only_a_fortios_port_bounce_records_samples():
    fortinet = plugin_host.family_layer("fortios", MODULES[Family.FORTINET])
    cycle = {}
    options = fortinet.wait_options({"platform": "fortios", "oneshot": {"action": "port-bounce"}}, cycle, "down")
    assert options["samples"] is cycle["samples"]["down"]
    assert fortinet.wait_options({"platform": "fortios", "oneshot": {"action": "poe-cycle"}}, {}, "down") is None
    assert fortinet.observation_failure(None, None) is None
    assert fortinet.observation_failure(None, options) == "not_observed"


def test_an_unversioned_certificate_asks_for_the_baseline_only_when_it_needs_it():
    fortinet = plugin_host.family_layer("fortios", MODULES[Family.FORTINET])
    device = SimpleNamespace(management_sources=None, rescue_admin=None)
    accounts = admin_accounts.Fingerprints("new", "trust", "old")

    def matched(accounts, certificate, stored=None):
        return fortinet.matched(device, accounts, certificate, admin_accounts.Fingerprints,
                                baseline=lambda: stored, match=admin_accounts.match,
                                legacy_binding=lambda legacy: "binding of " + legacy)

    assert matched(accounts, {"binding": "binding of old"}, {"accounts": "old"}) is True
    assert matched(accounts, {"binding": "another"}, {"accounts": "old"}) is None
    assert matched(accounts, {"binding": "binding of old"}, {"accounts": "changed"}) is None
    assert matched(accounts, {"binding": "binding of old"}) is None
    assert matched("plain", {"binding": "binding of old"}, {"accounts": "plain"}) is None
    assert matched(accounts, {"binding": "binding of old", "fp_version": 2}, {"accounts": "old"}) is None
