from datetime import datetime, timezone
import json

import pytest

from netops_auditor import engine, management
from test_multiplatform_collect import (
    Transport, install_catalog, invoke, payload, sample_hit,
)
from netops_auditor.collect import RUNNING


@pytest.mark.parametrize("invalid", [
    {"unknown": True}, {"external_aaa_required": 1}, {"syslog_severity": "unknown"},
    {"management_prefixes": ["192.0.2.5/24"]},
    {"ports": {"Ethernet1/1": {"native_vlan": 10}}},
    {"ports": {"Ethernet1/1": {"role": "trunk", "native_vlan": True}}},
    {"account_lockout_required": ["example"]},
])
def test_intent_is_strict(invalid):
    with pytest.raises(management.PolicyError):
        management.validate_intent(invalid, "cisco-ios")


def test_intent_only_keeps_history_when_visibility_changes(tmp_path, monkeypatch, capsys):
    def status(tree, context):
        visibility = context.visibility("snmp users")
        if visibility.state == "visible":
            return engine.EVALUATED, ""
        return engine.NOT_EVALUATED, visibility.reason

    rule = install_catalog(tmp_path, monkeypatch, "cisco-ios", sample_hit, status,
                           applies=lambda intent: intent.get("external_aaa_required", False))
    transport = Transport(RUNNING, payload("cisco_ios"))
    transport.install(monkeypatch)
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"audit_intent": {"external_aaa_required": True}}))
    assert invoke(tmp_path, transport, extra=("--policy", str(policy), "--baseline-accept", "--accepted-by", "operator",
                                               "--note", "baseline")) == 0
    first = json.loads(capsys.readouterr().out)
    policy.write_text(json.dumps({"audit_intent": {"external_aaa_required": True, "ntp_auth_required": True}}))
    transport.answers["show snmp user"] = None
    assert invoke(tmp_path, transport, extra=("--policy", str(policy))) == 3
    second = json.loads(capsys.readouterr().out)
    assert first["rules_version"] == second["rules_version"]
    assert second["coverage"]["counts"]["not_evaluated"] == 1
    assert second["gone"] == []
    assert [item["rule_id"] for item in second["not_evaluated"]] == [rule]


def test_audit_intent_excluded_from_legacy_policy(tmp_path):
    path = tmp_path / "policy.json"
    baseline = {"platform": "fortios", "version": 1, "required_rules": ["address-policy"],
                "address_networks": ["192.0.2.0/24"]}
    path.write_text(json.dumps({**baseline, "audit_intent": {"external_aaa_required": True}}))
    policy, intent = management.load_audit_policy(path, "fortios")
    assert policy == baseline
    assert intent == {"external_aaa_required": True}
    assert management.policy_digest(policy) == management.policy_digest(baseline)


@pytest.mark.parametrize("platform", ["eos", "ios", "iosxe", "nxos", "junos"])
def test_load_admin_port_protection_policy(tmp_path, platform):
    path = tmp_path / "policy.json"
    port = "ge-0/0/4" if platform == "junos" else "Ethernet1/4"
    vlans = [40, "MGMT"] if platform == "junos" else [40, "0041"]
    expected = ["40", "mgmt"] if platform == "junos" else ["40", "41"]
    data = {"version": 1, "platform": platform, "protected_ports": [port], "management_vlans": vlans}
    path.write_text(json.dumps(data))

    assert management.load_policy(path, platform) == {**data, "management_vlans": expected}
    for invalid in ({"required_rules": ["port-policy"]}, {"management_vlans": [True]},
                    {"management_vlans": [4095]}, {"management_vlans": [40, "0040"]},
                    {"protected_ports": ["bad port"]}, {"port_vlans": {}}):
        path.write_text(json.dumps({**data, **invalid}))
        with pytest.raises(management.PolicyError):
            management.load_policy(path, platform)


def test_load_fortios_port_protection_policy(tmp_path):
    path = tmp_path / "policy.json"
    data = {"version": 1, "platform": "fortios", "protected_ports": ["S000000000000001:port3", "s000000000000002:PORT5"]}
    path.write_text(json.dumps(data))

    assert management.load_policy(path, "fortios") == data


@pytest.mark.parametrize("interface", ["wan1", "port3"])
def test_load_fortios_policy_refuses_bare_interface_names(tmp_path, interface):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": "fortios", "protected_ports": [interface]}))

    with pytest.raises(management.PolicyError, match="FortiOS protected_ports.*FortiSwitch SERIAL:portN"):
        management.load_policy(path, "fortios")


@pytest.mark.parametrize("ports", [
    "wan1", [1], ["S000000000000001:port3"] * 2, ["bad port"], ["Ethernet1/4"], ["SWITCH:port3"],
    ["S000000000000001:3"], ["S000000000000001:port0"], ["S000000000000001:port03"],
    ["S000000000000001:port1000"], ["S000000000000001:port3:port4"],
])
def test_load_fortios_policy_refuses_invalid_protected_ports(tmp_path, ports):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": "fortios", "protected_ports": ports}))

    with pytest.raises(management.PolicyError, match="invalid protected port list"):
        management.load_policy(path, "fortios")


def test_load_fortios_policy_refuses_management_vlans(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": "fortios", "management_vlans": [40]}))

    with pytest.raises(management.PolicyError, match="unknown policy fields"):
        management.load_policy(path, "fortios")


@pytest.mark.parametrize(("platform", "field", "values"), [
    ("eos", "protected_ports", ["Etherent1/4"]),
    ("ios", "protected_ports", ["Etherent1/4"]),
    ("iosxe", "protected_ports", ["GigabitEthernet1//4"]),
    ("nxos", "protected_ports", ["Etherent1/4"]),
    ("nxos", "protected_ports", ["Eth1/4-2/8"]),
    ("junos", "protected_ports", ["ge-0/0/4.bad"]),
    ("exos", "protected_ports", ["2:04"]),
    ("exos", "management_vlans", ["management:40"]),
    ("junos", "management_vlans", ["management:40"]),
    ("fortios", "protected_ports", ["S000000000000001:port03"]),
    ("fortios", "protected_ports", []),
    ("eos", "protected_ports", []),
    ("nxos", "management_vlans", []),
    ("exos", "management_vlans", []),
])
def test_audit_policy_loader_refuses_unmatchable_or_empty_protection(tmp_path, platform, field, values):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": platform, field: values}))

    with pytest.raises(management.PolicyError, match="invalid (protected port|management VLAN)"):
        management.load_audit_policy(path, platform)


def test_live_partial_check_preserves_hidden_objects_and_cannot_accept_baseline(tmp_path, monkeypatch, capsys):
    from netops_auditor import query
    from netops_auditor.store import Store
    from test_channel_events_on_failure import DEVICE, TENANT

    def status(tree, context):
        answer = context.visibility("snmp users")
        return (engine.EVALUATED, "") if answer.state == "visible" else (engine.NOT_EVALUATED, answer.reason)

    def known_objects(tree, context):
        yield from sample_hit(tree, context)
        if context.visibility("snmp users").state == "visible":
            yield {"object_key": "supplemental", "section": "snmp users", "line": 1, "evidence": {"count": 1}}

    install_catalog(tmp_path, monkeypatch, "cisco-ios", known_objects, status, partial=True)
    transport = Transport(RUNNING, payload("cisco_ios"))
    transport.install(monkeypatch)
    assert invoke(tmp_path, transport) == 0
    capsys.readouterr()
    transport.answers["show snmp user"] = None
    assert invoke(tmp_path, transport) == 3
    report = json.loads(capsys.readouterr().out)
    assert [item["object_key"] for item in report["findings"]] == ["management"]
    assert [item["object_key"] for item in report["not_evaluated"]] == ["supplemental"]
    assert report["gone"] == []
    with Store(tmp_path / "audit.sqlite") as store:
        listing = query.list_findings(store, TENANT, DEVICE, now=datetime.now(timezone.utc))
        assert {item["object_key"]: item["state"] for item in listing["findings"]} == {
            "management": "new", "supplemental": "not-evaluated",
        }
        last, first = store.runs_for_device(TENANT, DEVICE)
        with pytest.raises(query.QueryError, match="unevaluated"):
            query.compare(store, TENANT, DEVICE, first["id"], last["id"])
    assert invoke(tmp_path, transport, extra=("--baseline-accept", "--accepted-by", "operator", "--note", "baseline")) == 2
    assert "cannot accept a baseline from an unevaluated audit" in capsys.readouterr().err
