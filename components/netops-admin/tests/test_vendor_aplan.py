"""Plan and request contracts at the Admin boundary, using only simulated devices."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from conftest import request_bytes
from fake_exos import FIRMWARE, FakeExos
from netops_admin import engine, engine_digest, engine_values, errors, execute, family_ruckus, request
from netops_admin.changeset import model
from netops_core import firmware_warnings
from netops_core.config.policy import policy_digest
from test_admin_gate_live_builds import MODELS, SWITCH_ENGINE
from test_exos_aaa import AaaExos
from test_exos_port_admin_poe import INVENTORY, cycle_request, port_request
from test_fortios_write_scope import FIRST, HEADER, KEY, SECOND, create


def change(table, key, changes, **options):
    return request.parse_request(request_bytes(table=table, key=key, op="update", changes=changes, **options))


@pytest.mark.parametrize("platform,table,index", [
    ("fabric_engine", "vlan", 3), ("fortios", "system ntp", "3.2"),
    ("exos", sorted(execute._adapters()["exos"].RUNNING_ONLY)[0], "3.2"),
    ("exos", "ports", None), ("fortios", "firewall address", None),
])
def test_changeset_index(platform, table, index):
    device = SimpleNamespace(name="sw", platform=platform)
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"sw": device}))
    steps = [dict(table=name, op="update", key="item", changes={}) for name in ("vlan", table)]
    batch = change("batch", "batch", steps)
    if index is None:
        assert model.eligibility(runtime, device, batch, 3) is None
        return
    with pytest.raises(errors.Rejected) as refused:
        model.eligibility(runtime, device, batch, 3)
    code = "changeset_step_not_returnable"
    assert refused.value.reason_codes == [code]
    assert refused.value.reason_details == [{"code": code, "index": index}]


@pytest.mark.parametrize("side", ["commands", "inverse"])
def test_wlan_unknown_passphrase_stops_before_undo(monkeypatch, side):
    plan = dict(table="wlan", commands=[], inverse=[])
    plan[side] = [family_ruckus.planning().PASSPHRASE_TOKEN]
    undo = Mock(side_effect=AssertionError("unexpected undo"))
    monkeypatch.setattr(execute, "undo_request", undo)
    with pytest.raises(errors.Rejected, match="a WLAN passphrase cannot be returned") as caught:
        model.inverse(SimpleNamespace(name="ap", platform="ruckus"), None, plan, "")
    assert caught.value.reason_codes == [errors.OUTSIDE_PROFILE]
    undo.assert_not_called()


@pytest.mark.parametrize("platform,generated,manual", [
    ("fortios", True, False), ("fortios", False, True), ("ios", True, True),
])
def test_inverse_batch_scope(monkeypatch, platform, generated, manual):
    steps = [dict(table="vlan", op="update", key=str(i), changes={}) for i in (1, 2)]
    batch = change("batch", "batch", steps)
    original = dict(firmware=None, plan_sha256="digest", batch_steps=[{}, {}])
    if generated:
        original["batch_steps"][1]["policy_uuid_generated"] = False
    returned = {"batch_steps": [{"commands": ["one"]}, {"commands": ["two"]}]}
    rebuild = Mock(side_effect=[(original, "next"), (returned, "back")])
    monkeypatch.setattr(execute, "undo_request", lambda *_: (batch, None))
    monkeypatch.setattr(engine, "build_batch", rebuild)
    device = SimpleNamespace(name="sw", platform=platform, protected={})
    result = model.inverse(device, batch, original, "before")
    assert result == (returned["batch_steps"] if platform == "fortios" else [returned])
    assert [(call.args[1], call.kwargs["manual_policy_uuid"]) for call in rebuild.call_args_list] == [
        (b"before", manual), (b"next", manual)]


def test_vdom_snapshot_and_verification():
    section = 'config firewall address\n edit "all"\n next\nend\n'
    other = section.replace('"all"', f'"{KEY}"')
    raw = (HEADER + '\nconfig global\nconfig system global\nset vdom-mode multi-vdom\nend\nend\n'
           f'config vdom\nedit "{FIRST}"\n{section}next\nedit "{SECOND}"\n{other}next\nend\n').encode()
    plan = engine.build_plan("fortios", raw, create(), vdom=FIRST)
    assert plan["vdom"] == FIRST
    assert engine.verify(plan, raw, "before", offline=True)["result"] == "match"
    with pytest.raises(errors.Rejected) as refused:
        engine.build_plan("fortios", raw, create(), vdom=SECOND)
    assert refused.value.reason_codes == [errors.OBJECT_EXISTS]


@pytest.mark.parametrize("explicit", [True, False])
def test_operation_model_precedes_observation(monkeypatch, explicit):
    observed = Mock(return_value=MODELS["5320"])
    monkeypatch.setattr(firmware_warnings, "observed_model", observed)
    plan, selected = engine.build_plan_with_operation(
        "exos", FakeExos().snapshot().encode(), port_request(), firmware=SWITCH_ENGINE, ports=INVENTORY,
        device="sw", exos_model=MODELS["4220"] if explicit else None)
    assert selected.identity.model == MODELS["4220" if explicit else "5320"]
    assert plan["ports"] == INVENTORY
    assert observed.call_count == int(not explicit)


def test_port_update_and_legacy_verification():
    device = FakeExos()
    raw = device.snapshot().encode()
    plan = engine.build_plan("exos", raw, port_request(), firmware=FIRMWARE, ports=INVENTORY)
    assert plan["commands"] == ["disable ports 10"]
    assert plan["inverse"] == ["enable ports 10"]
    assert engine.verify(plan, raw, "before")["result"] == "match"
    del plan["state_schema"]
    plan["plan_sha256"] = engine.plan_digest(plan)
    assert engine.verify(plan, raw, "before")["object_matches"]


@pytest.mark.parametrize("changes,code", [({}, errors.VALUE_INVALID), ({"admin-state": "enabled"}, errors.OBJECT_EXISTS)])
def test_empty_and_unchanged_updates(changes, code):
    with pytest.raises(errors.Rejected) as caught:
        engine.build_plan("exos", FakeExos().snapshot().encode(), change("ports", "10", changes),
                          firmware=FIRMWARE, ports=INVENTORY)
    assert caught.value.reason_codes == [code]


def test_reference_only_update_binds_aaa_rest():
    device = AaaExos()
    device.managed["svc-backup"] = dict(role="user", token="$5$x$y")
    rotate = change("account", "svc-backup", {"password-ref": "NEXT", "previous-password-ref": "PREVIOUS"})
    plan = engine.build_plan("exos", device.snapshot().encode(), rotate, firmware=FIRMWARE)
    assert plan["predicted"]["before"] == plan["predicted"]["after"]
    assert plan["commands"] and plan["exos_aaa_rest_sha256"]
    assert engine.plan_digest(dict(plan, exos_aaa_rest_sha256="0" * 64)) != plan["plan_sha256"]


@pytest.mark.parametrize("protected,code", [(True, "port_protected"), (False, "poe_disabled")])
def test_poe_protection_precedes_disabled_state(protected, code):
    device = FakeExos()
    device.poe_disabled.add("10")
    with pytest.raises(errors.Rejected) as caught:
        engine.build_plan("exos", device.snapshot().encode(), cycle_request(), firmware=FIRMWARE,
                          ports=INVENTORY, protected={"ports": ["10"]} if protected else {})
    assert caught.value.reason_codes == [code]


@pytest.mark.parametrize("platform", ["ruckus", "linux"])
@pytest.mark.parametrize("fields", [{}, {"secret_digest": ""}, {"secret_digest": "a" * 64}])
def test_snapshot_binding(monkeypatch, platform, fields):
    data = dict(device="d", platform=platform, firmware=None, commands=[], inverse=[])
    plan = dict(data, predicted={"before": {}, "after": {}}, table="other", op="update", key="k",
                snapshot_input="public", **fields)
    expected = dict(data, before={}, after={}, snapshot_input="public")
    if platform != "ruckus":
        expected["secret_digest"] = fields.get("secret_digest")
    assert engine.plan_digest(plan) == policy_digest(expected)
    monkeypatch.setattr(engine_digest, "_digest", lambda bound: list(bound.items()))
    assert engine.plan_digest(plan) == list(expected.items())


@pytest.mark.parametrize("mode", [None, "startup-config", "running-configuration-only", "invalid"])
def test_stored_plan_modes(mode):
    assert engine_values.EXOS_SAVE_MODE == "exos_save_mode"
    assert engine_values.EXOS_SAVE_MODES == ("startup-config", "running-configuration-only")
    assert engine_values.EXOS_AAA_REST == "exos_aaa_rest_sha256"
    plan = engine.build_plan("exos", FakeExos().snapshot().encode(), port_request(), firmware=FIRMWARE, ports=INVENTORY)
    assert "exos_save_mode" not in plan
    if mode is not None:
        plan["exos_save_mode"] = mode
        plan["plan_sha256"] = engine.plan_digest(plan)
    if mode == "invalid":
        with pytest.raises(errors.Rejected) as refused:
            engine._read_plan(plan)
        assert refused.value.reason_codes == [errors.STATE_UNREADABLE]
    else:
        assert engine._read_plan(plan) is plan


@pytest.mark.parametrize("table,limit,undo", [
    ("firewall policy", 32, False), ("firewall address", 16, False),
    ("system admin", 16, False), ("system admin", 20, True),
])
@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_request_limit(table, limit, undo, delta):
    changes = {f"field-{i}": str(i) for i in range(limit + delta)}
    raw = request_bytes(table=table, op="update", changes=changes)
    if delta > 0:
        with pytest.raises(errors.Rejected) as refused:
            request.parse_request(raw, _trusthost_undo=undo)
        assert refused.value.reasons == [f"changes name more than {limit} attributes"]
        assert refused.value.reason_codes == [errors.VALUE_INVALID]
    else:
        parsed = request.parse_request(raw, _trusthost_undo=undo)
        assert list(parsed.changes.items()) == list(changes.items())
        assert parsed.fingerprint() == request.parse_request(request_bytes(
            table=table, op="update", changes=dict(reversed(changes.items()))), _trusthost_undo=undo).fingerprint()


@pytest.mark.parametrize("table", ["ha-failover", "ha-return", "reboot", "firewall policy"])
def test_execute_table(table):
    raw = request_bytes(table=table, op="execute", changes={})
    if table == "firewall policy":
        with pytest.raises(errors.Rejected) as refused:
            request.parse_request(raw)
        assert "execute" not in refused.value.reasons[0]
    else:
        assert request.parse_request(raw).op == "execute"


def test_junos_member_order_and_empty_list():
    attr = SimpleNamespace(type="name-list", name="members")
    assert request.canonical_value(attr, ["ge-0/0/2", "ge-0/0/1"], "junos") == "ge-0/0/1 ge-0/0/2"
    assert request.canonical_value(attr, [], "junos") == ""
    with pytest.raises(errors.Rejected) as refused:
        request.canonical_value(attr, ["other"], "junos")
    assert refused.value.reason_codes == [errors.VALUE_INVALID]
    assert request.canonical_value(attr, ["other"], "ios") == "other"


@pytest.mark.parametrize("platform,value,accepted", [
    ("fortios", 'site "A"', True), ("fortiadc", 'site "A"', False), ("fortios", "Přípojka", False),
    ("eos", "Přípojka", True), ("eos", "help?", False), ("junos", "Přípojka", True),
    ("eos", " leading", False), ("eos", "trailing ", False), ("eos", "tab\there", False),
])
def test_profile_text(platform, value, accepted):
    attr = SimpleNamespace(type="text", name="description", max_length=80, pattern=None, forbidden_values=())
    if accepted:
        assert request.canonical_value(attr, value, platform) == value
    else:
        with pytest.raises(errors.Rejected) as caught:
            request.canonical_value(attr, value, platform)
        assert caught.value.reason_codes == [errors.VALUE_INVALID]
