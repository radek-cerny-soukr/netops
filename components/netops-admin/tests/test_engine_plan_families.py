"""Plan envelope and readback outside Fortinet. Reference results from dbb0bece (1.0.23)."""
import pytest

from netops_admin import engine, errors
from test_ios import FakeIos, baseline, request as ios_request
from test_junos import BASELINE, FIRMWARE, request as junos_request
from test_port_inventory import FACTORY, TWELVE, plan as exos_plan


@pytest.fixture(params=["junos", "exos", "ios"])
def change(request):
    if request.param == "exos":
        return exos_plan(FACTORY, "vlan-membership", "5", {"tagged": ["guest"]}, TWELVE), FACTORY.encode()
    if request.param == "ios":
        device = FakeIos("iosv")
        raw = baseline("iosv").encode()
        return engine.build_plan("ios", raw, ios_request(device), firmware=device.firmware), raw
    raw = BASELINE.encode()
    return engine.build_plan("junos", raw, junos_request(), firmware=FIRMWARE), raw


@pytest.fixture
def without_ft(monkeypatch):
    from netops_admin import operation_host, plugin_host
    from netops_core import plugins, registry
    from netops_core.api import Family
    from netops_core.domain import Role

    fixed = tuple(p for p in plugins.declarations(Role.ADMIN) if p.id is not Family.FORTINET)
    # Scope the model to this registry. The process registry may already be cached.
    with monkeypatch.context() as model:
        model.setitem(vars(registry), "PLUGINS", fixed)
        view = operation_host.AdminRegistry(Role.ADMIN)
    assert {p.id for p in view.plugins} == set(Family) - {Family.FORTINET}
    assert "fortios" not in view.systems and "fortiadc" not in view.systems
    monkeypatch.setattr(plugin_host, "registry", lambda: view)


def test_read_and_verify_without_ft(without_ft, change):
    plan, raw = change
    assert engine._read_plan(plan) == plan
    assert engine.verify(plan, raw, "before")["result"] == "match"
    verdict = engine.verify(plan, raw)
    assert verdict["result"] == "mismatch"
    if plan["platform"] == "junos":
        length = len(plan["predicted"]["after"]["description"])
        assert verdict["differences"] == [f"description: expected str (length {length}), found NoneType"]


FOREIGN_FIELDS = [
    ({"target_model": "FortiGate-60F"}, "plan holds an invalid target model"),
    ({"policy_move_sha256": "a" * 64}, "plan holds an invalid move operation"),
    ({"op": "move"}, "plan holds an invalid move operation"),
    ({"op": "move", "policy_move_sha256": "a" * 64}, "plan holds an invalid move operation"),
    ({"op": "execute"}, "plan holds an invalid FortiADC execute operation"),
    ({"vdom": "root"}, "the plan has an invalid FortiOS VDOM scope"),
    *[({name: "a" * 64}, "plan holds unexpected administrator and trusthost fingerprints")
      for name in ("accounts_fp", "trust_before", "trust_after")],
    ({"service_outage": []}, "plan holds an invalid service outage"),
    ({"fortiadc_snmp": {}}, "plan holds invalid FortiADC SNMPv3 credential references"),
    *[({name: "a" * 64}, "plan holds invalid API administrator checksums")
      for name in ("api_checksum", "api_return_checksum")],
    ({"lab_measurement_pin": "pin"}, "plan holds an invalid lab measurement SSH host key fingerprint"),
    ({"batch_volatile": []}, "plan holds invalid objects of a FortiOS batch whose identity the rest ignores"),
    ({"fortiadc_audit_rest_sha256": "a" * 64}, "plan holds an invalid FortiADC configuration scope digest"),
    ({"fortiadc_ha_role": "primary"}, "plan holds an invalid FortiADC HA role"),
    ({"policy_order": {}}, "plan holds an invalid firewall policy order"),
    ({"policy_uuid_generated": "id"}, "plan holds an invalid original UUID for firewall policy recreation"),
    ({"wireless_impact": {}}, "plan holds invalid FortiAP profile impact"),
    ({"rest_scope": "other"}, "plan holds an invalid rest scope"),
    *[({name: "other"}, "the plan names a snapshot input form this Admin does not read")
      for name in ("snapshot_input", "secret_digest")],
    *[({name: "other"}, "plan holds an invalid operation of an object with a secret")
      for name in ("secret_identity", "undo_of")],
]


def test_foreign_field_cases_cover_the_plan_envelope():
    # PLAN_FIELDS contains only required keys. Classify every new optional key, too.
    shared = {
        "format", "admin_version", "platform", "firmware", "table", "op", "key", "device", "request_id",
        "request_sha256", "reason_characters", "user_request_characters", "snapshot_sha256", "rest_sha256",
        "prechecks", "commands", "inverse", "predicted", "ignored_attributes", "inverse_identity_changes",
        "rollback_evidence", "plan_sha256", "safeguard_id",
    }
    # Fortinet-only fields belong in FOREIGN_FIELDS, where a foreign plan must reject them.
    other = {
        "ports", "firmware_support", "endpoint_impact", "port_impact", "cycle_action", "member_digests",
        "cycle_state", "state_schema", "acl_attachment_links", "link_before", "lag_members", "junos_lag_capacity",
        "junos_rstp_root", "exos_acl_file_sha256", "batch_steps", "batch_snapshots", "ios_batch_step", "oneshot",
        "host_key_fingerprint", "cisco_link_was_up", "cisco_account", "ruckus_community_tag", "ruckus_rest_bound",
        "ios_nat_vfr", "snmp_generated_notify", "exos_secret", "exos_aaa_rest_sha256", "exos_factory_sysname",
        "junos_aaa", "junos_aaa_authorization", "junos_reboot_return_seconds", "junos_empty_bgp_group",
        "eos_snmp_vault", "ruckus_smart_roam_bound", "ruckus_user_login", "ruckus_user_password_tag", "exos_save_mode",
        "security_modes", "secret_operation", "secret_refs", "secret_tags",
    }
    exercised = {key for fields, _ in FOREIGN_FIELDS for key in fields} - {"op"}
    assert engine.PLAN_FIELDS == shared
    assert engine._optional_plan_fields() - other == exercised


@pytest.mark.parametrize("with_plugin", [True, False], ids=["with_ft", "without_ft"])
@pytest.mark.parametrize("fields,reason", FOREIGN_FIELDS)
def test_foreign_fields(change, fields, reason, with_plugin, request):
    if not with_plugin:
        request.getfixturevalue("without_ft")
    plan = dict(change[0], **fields)
    # A foreign SNMP field has no endpoint impact for the release digest. Reject it before hashing.
    if "fortiadc_snmp" not in fields:
        plan["plan_sha256"] = engine.plan_digest(plan)
    with pytest.raises(errors.Rejected) as refused:
        engine._read_plan(plan)
    assert refused.value.reasons == [reason]
    if "vdom" in fields:
        assert refused.value.reason_codes == ["fortios_vdom_scope"]


def test_fabric_engine_does_not_accept_a_profile_plan():
    # Fabric Engine has its own plan format and validator alongside the common snapshot adapters.
    plan = engine.build_plan("junos", BASELINE.encode(), junos_request(), firmware=FIRMWARE)
    plan.update(platform="fabric_engine", op="execute", service_outage=[])
    with pytest.raises(errors.Rejected) as refused:
        engine._read_plan(plan)
    assert refused.value.reasons == ["plan holds a value of the wrong type"]


def test_released_unicode_digest():
    plan = dict(platform="junos", device="edge", firmware="26.2R1.7", table="interface",
                commands=["příliš"], inverse=[], predicted=dict(before={}, after=dict(description="žlutý")),
                op="update", key="ge-0/0/2")
    assert engine.plan_digest(plan) == "0982c333fb9f52b97ae2101f85fc07e86f115e68a2b5719a398ae88c2edbb321"


def test_exos_clear_without_ft(without_ft):
    from types import SimpleNamespace
    from netops_admin import plugin_host
    exos = plugin_host.xt_layer("plan.exos")
    from test_exos_switch_maintenance import FIRMWARE as exos_firmware, request

    device = SimpleNamespace(platform="exos", name="edge", firmware=exos_firmware)
    change = request(op="clear", table="port-counters", key="3", changes={})
    target = exos.clear_target(change.table, change.key, change.changes)
    before = {"counters": dict.fromkeys(exos.CLEAR_COUNTER_NAMES, 1)}
    plan = engine.build_clear_plan(device, FACTORY, change, target, before)
    assert engine._read_plan(plan) == plan
