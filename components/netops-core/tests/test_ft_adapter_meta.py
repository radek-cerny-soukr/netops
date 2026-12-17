"""Fortinet execution metadata (plugins/ft/adapter/meta.py): expected values pinned from the 1.0.23 A/execute."""
from types import SimpleNamespace

import pytest

from netops_core.plugins.ft.adapter import meta

WEBHOOK_PLAN = {"firmware": "8.0.1 build0100", "table": "vpn ipsec phase1-interface"}


def host_with(steps):
    return SimpleNamespace(execute=SimpleNamespace(step=lambda *args: steps.append(args)))


def test_constants_pinned():
    assert meta.ADC_ACTION_KIND == "fortiadc-action"
    assert meta.ADC_ENC_PREVIEW == "fortiadc-enc"
    assert meta.ADC_ENC_COVERAGE == "fortiadc.configuration-scope.enc/"
    assert meta.TOKEN_REVOKED == "API user and access profile of the safeguard deleted and read back absent"
    assert meta.LOG_ACCESS_VERIFIED == (
        "no log export enabled, globally or in a VDOM; only super_admin administrators read the event"
        " log and the automation action")
    assert meta.CLEAR_KINDS == {"fortiadc": "fortiadc-clear", "fortios": "fortios-clear"}
    assert meta.IRREVERSIBLE_KINDS == ("fortiadc-clear", "fortios-clear", "fortiadc-action", "fortios-ipsec-recovery")


def test_batch_undo_identity_is_a_dict_of_uuids():
    identity = meta.BatchUndoIdentity([(1, "u-1"), (3, None)])
    assert isinstance(identity, dict) and identity == {1: "u-1", 3: None}


@pytest.mark.parametrize("platform, schema, expected", [
    ("fortios", False, "fortios"), ("fortios", True, "schema_fortios"), ("fortiadc", False, "fortiadc"),
    ("fortiadc", True, "fortiadc"), ("ios", False, None), ("exos", True, None), ("", False, None),
])
def test_adapter_key(platform, schema, expected):
    assert meta.adapter_key(platform, schema) == expected


@pytest.mark.parametrize("platform, table, expected", [
    ("fortios", "system certificate local", None),
    ("fortiadc", "system certificate local", "certificates"),
    ("fortiadc", "system certificate local_cert_group", "certificates"),
    ("fortiadc", "system certificate local_cert_group/group_member", "certificates"),
    ("fortiadc", "load_balance virtual-server", "profiles"),
    ("fortiadc", None, "profiles"),
    ("ruckus", "system certificate local", None),
])
def test_snapshot_variant(platform, table, expected):
    assert meta.snapshot_variant(platform, table) == expected


class Access:
    secret_tag_key = None


@pytest.mark.parametrize("access, platform, expected", [
    (Access(), "fortios", True), (Access(), "fortiadc", False), (Access(), "ruckus", False),
    (object(), "fortios", False), (Access(), None, False),
])
def test_secret_tag_key_applies(access, platform, expected):
    device = SimpleNamespace(platform=platform)
    assert meta.secret_tag_key_applies(access, device) is expected


def test_secret_tag_key_applies_without_platform_attribute():
    assert meta.secret_tag_key_applies(Access(), object()) is False


def test_compensating_spec_wraps_snmp_plan_in_secret_spec():
    base = SimpleNamespace(anchor=b"\nadc")
    access = SimpleNamespace(secret_bundle="bundle")
    spec = meta.compensating_spec(base, {"plan": {"fortiadc_snmp": True}}, access)
    assert spec.secret_bundle == "bundle" and spec.anchor == b"\nadc" and spec is not base


@pytest.mark.parametrize("plan", [{}, {"fortiadc_snmp": False}, {"fortiadc_snmp": None}])
def test_compensating_spec_returns_the_base_otherwise(plan):
    base = object()
    assert meta.compensating_spec(base, {"plan": plan}, SimpleNamespace()) is base


@pytest.mark.parametrize("removed, name, detail", [
    (True, "safeguard_token_revoked", meta.TOKEN_REVOKED),
    (False, "safeguard_token_revoke_unverified", None),
])
def test_token_revocation_journals_a_step(removed, name, detail):
    steps = []
    record = {"change_id": "c1"}
    meta.token_revocation(host_with(steps), "runtime", record, WEBHOOK_PLAN, removed)
    assert steps == [("runtime", record, name, detail)]


@pytest.mark.parametrize("plan", [
    {"firmware": "7.6.8 build3600", "table": "vpn ipsec phase1-interface"},
    {**WEBHOOK_PLAN, "oneshot": {"steps": []}},
    {**WEBHOOK_PLAN, "table": "system dns"},
    {},
])
def test_token_revocation_writes_nothing_without_a_log_guarded_plan(plan):
    steps = []
    meta.token_revocation(host_with(steps), "runtime", {}, plan, True)
    assert steps == []
