"""Admin engine integration, including the snapshot and rejection fields of the released planner."""
import json
from pathlib import Path

import pytest

from engine_plan_cases import replay
from netops_admin import engine, errors, gate, plugin_host
from netops_admin.fortinet_execution import exec_fortiadc
from netops_core import admin_gate
from test_fortiadc_admin_runtime import Stub, request


def test_released_engine_results(monkeypatch):
    import netops_admin

    # The release number is part of every recorded plan. Keep this input stable at version bumps.
    monkeypatch.setattr(netops_admin, "__version__", "1.0.23")
    # dbb0bece, components tree add81f08d5d379300d7de7bb520c2d64d24f209c.
    pins = Path(__file__).with_name("fixtures") / "engine_plan_1_0_23.json"
    assert replay() == json.loads(pins.read_text())


@pytest.mark.parametrize("kind", ["cli:apply", "mcp:admin_preview"])
def test_core_gate_with_admin_classification(kind):
    """Call Core directly with the command map that Admin passes to check and doctor."""
    support = {"status": "tested", "device_version": "7.6.8"}
    modes = {"admin_gate": "enforce"}
    # Negative control without the role classification, followed by the production map.
    assert admin_gate.check(kind, support, modes, None)["gate"] == admin_gate.REFUSED
    assert admin_gate.check(kind, support, modes, None, commands=gate.CLASSIFICATION)["gate"] == admin_gate.ALLOWED
    report = admin_gate.doctor("fortios", "edge", "7.6.8", {}, {"preview": (kind, support)},
                               commands=gate.CLASSIFICATION)
    assert report["gate_operations"]["preview"] == admin_gate.ALLOWED


@pytest.mark.parametrize("empty,category", [(True, errors.SNAPSHOT_UNREADABLE), (False, errors.SNAPSHOT_INCOMPLETE)])
def test_adc_plan_translates_snapshot_refusal(empty, category):
    raw = b"" if empty else exec_fortiadc.snapshot(Stub()).splitlines()[0].encode()
    with pytest.raises(errors.SnapshotRejected) as refused:
        engine.build_plan("fortiadc", raw, request())
    assert refused.value.category == category
    assert refused.value.reason_codes == ["device_answer_unreadable"]
    assert refused.value.reason_details == []


def test_adc_planning_errors_cross_the_registry_boundary():
    from netops_core import api

    with pytest.raises(errors.SnapshotRejected) as refused:
        engine.build_plan("fortiadc", b"", request())
    assert isinstance(refused.value.__cause__, api.SnapshotRejected)
    with pytest.raises(errors.Rejected) as refused:
        engine.adapter_for("fortiadc").firmware_of("")
    assert isinstance(refused.value.__cause__, api.Rejected)
    assert refused.value.reasons == refused.value.__cause__.reasons


@pytest.mark.parametrize("platform", ["fortios", "fortiadc"])
def test_private_attributes_never_reach_difference(platform, monkeypatch):
    from engine_plan_cases import community_change, VALUE
    from netops_core import plan_state
    from test_fortiadc_snmp_lifecycle import FIXTURE, KEY, MANAGER, request as snmp_request

    if platform == "fortios":
        raw, change = community_change()
        plan = engine.build_plan(platform, raw, change)
        forbidden = {"name"}
        marker = VALUE
    else:
        change = request(**snmp_request("create", "preview"))
        base = exec_fortiadc.snapshot(Stub())
        section = "config system snmp user\nend\n"
        plan = engine.build_plan(platform, (base + section).encode(), change, live_fortiadc_snmp=True)
        refs = plan["fortiadc_snmp"]["refs"]
        plan["fortiadc_snmp"]["tags"] = dict.fromkeys(refs, "a" * 64)
        plan["plan_sha256"] = engine.plan_digest(plan)
        observed = FIXTURE.read_text().replace("user01", KEY).replace(MANAGER, "192.0.2.89")
        marker = "private-fixture-marker"
        raw = (base + observed.replace("ENC ", "ENC " + marker)).encode()
        forbidden = set(refs)
    assert marker.encode() in raw
    seen = []
    compare = plan_state._difference

    def inspect(name, wanted, actual, *, mask):
        if forbidden.intersection(wanted) or forbidden.intersection(actual) or marker in str((wanted, actual)):
            raise AssertionError("private attribute in comparison")
        seen.append(name)
        return compare(name, wanted, actual, mask=mask)

    monkeypatch.setattr(plan_state, "_difference", inspect)
    result = engine.verify(plan, raw)
    assert seen == (["status"] if platform == "fortios" else ["manager"])
    assert result["result"] == "mismatch"
    assert marker not in str(result["differences"])


def test_action_tables_match_the_digest_and_batch_adapters():
    adc = plugin_host.capability("plan.digest", "fortiadc")
    counters = plugin_host.capability("plan.counters", "fortiadc")
    execute_tables = (plugin_host.capability("plan.ha", "fortiadc").TABLES
                      | plugin_host.capability("plan.maintenance", "fortiadc").TABLES)
    assert execute_tables | counters.TABLES == adc.ADC_ACTIONS
    assert set(counters.TLS) == adc.ADC_TLS
    assert plugin_host.family_layer("fortios", "plan.state_fortinet").REST_SCOPE == adc.REST_SCOPE
    # Action sets recorded from dbb0bece, independent of the current plugin.
    assert execute_tables == {"firmware-upgrade", "ha-failover", "ha-return", "reboot"}
    assert set(engine._clear_tables()["fortios"]) == {
        "arp", "bgp-soft-reset", "dhcp-lease", "fortiguard-update", "ipsec-tunnel", "sessions", "wireless-client"}
    assert set(engine._clear_tables()["fortiadc"]) == {
        "arp-flush", "dos-counters", "slb-persistence", "slb-session", "tls-handshake-counters",
        "tls-session-counters", "waf-block-ip"}


def test_only_tls_actions_retry_the_legacy_digest(monkeypatch):
    from types import SimpleNamespace
    from test_fortiadc_e18_actions import operational_request

    digests = []
    calculate = engine.plan_digest

    def track(plan, *, legacy_adc_tls=False):
        digests.append(legacy_adc_tls)
        return calculate(plan, legacy_adc_tls=legacy_adc_tls)

    change = operational_request("tls-session-counters", "vs-a")
    device = SimpleNamespace(platform="fortiadc", name="adc")
    target = plugin_host.capability("plan.counters", "fortiadc").target(change)
    plan = engine.build_clear_plan(device, "", change, target, {"counters": {"sessions": [1]}},
                                   firmware="7.6.7 build0676")
    plan["plan_sha256"] = calculate(plan, legacy_adc_tls=True)
    assert plan["plan_sha256"] != calculate(plan)
    ordinary = engine.build_plan("fortiadc", exec_fortiadc.snapshot(Stub()).encode(), request(key="LAP_POOL_CHAR:2"))
    monkeypatch.setattr(engine, "plan_digest", track)
    engine._read_plan(plan)
    assert digests == [True, False]
    digests.clear()
    engine._read_plan(ordinary)
    assert digests == [False]


@pytest.mark.parametrize("verify", [engine.verify, engine._verify])
def test_stored_secret_attribute_is_refused_before_comparison(monkeypatch, verify):
    from engine_plan_cases import community_change

    raw, change = community_change()
    plan = engine.build_plan("fortios", raw, change)
    # The plugin owns the secret attribute list even if the role has a stale copy.
    from unittest.mock import Mock

    tables, exports = Mock(wraps=plugin_host.exports("fortios_tables")), plugin_host.exports
    monkeypatch.setattr(plugin_host, "exports",
                        lambda name, *more: tables if name == "fortios_tables" else exports(name, *more))
    monkeypatch.setattr(tables, "secret_attrs", lambda table: ())
    plan["predicted"]["after"]["name"] = "private-fixture-marker"
    plan["plan_sha256"] = engine.plan_digest(plan)
    assert engine._read_plan(plan) == plan
    with pytest.raises(errors.Rejected) as refused:
        verify(plan, raw)
    assert refused.value.reason_codes == ["fortios_redacted_in_plan"]
    assert "private-fixture-marker" not in str(refused.value)
