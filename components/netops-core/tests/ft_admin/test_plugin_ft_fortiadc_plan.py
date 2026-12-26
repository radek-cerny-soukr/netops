"""Compare the FortiADC plugin with the Admin planner on recorded CLI responses."""
import pytest

from ft_admin_pins import pin, uncoded

from netops_admin import engine, errors
from netops_admin.fortinet_execution import exec_fortiadc
from netops_core import api
from netops_core.plugins.ft.plan import fortiadc_plan as plugin
from test_fortiadc_admin_runtime import Stub, request
from test_fortiadc_e17_profiles import Capture, FIXTURES


@pytest.mark.parametrize("op", ["create", "update", "delete"])
def test_member_plan_and_refusal(monkeypatch, op):
    snapshot = exec_fortiadc.snapshot(Stub()).encode()
    req = {
        "create": request(op="create", key="LAP_POOL_CHAR:3", changes={
            "real-server": "SRV1", "pool-member-service-port": 2525, "status": "disable"}),
        "update": request(key="LAP_POOL_CHAR:2"),
        "delete": request(op="delete", key="LAP_POOL_CHAR:2", changes={}),
    }[op]

    def build():
        return engine.build_plan("fortiadc", snapshot, req)

    monkeypatch.setitem(engine._adapters(), "fortiadc", plugin)
    if op == "delete":
        with pytest.raises(errors.Rejected) as after:
            build()
        pin(uncoded(after.value, api.PRECONDITION_FAILED))
    else:
        plan = build()
        pin(plan)
        assert engine.verify(plan, snapshot, expect="before")["result"] == "match"


def test_health_check_plan(monkeypatch):
    table = plugin.healthcheck.HEALTH
    key = next(iter(plugin.parse_listing((FIXTURES / "health.out").read_text()).entries(table)))
    access = Capture()
    snapshot = exec_fortiadc.with_profiles(access, exec_fortiadc.snapshot(access), table).encode()
    req = request(table=table, key=key, changes={"interval": 10})
    monkeypatch.setitem(engine._adapters(), "fortiadc", plugin)
    plan = engine.build_plan("fortiadc", snapshot, req)
    # Check the added build, then compare the remaining fields to the original 1.0.23 pin.
    versions = plan["firmware_support"]["tested_versions"]
    assert versions == ["7.6.7 build0676", "7.6.8 build0711"]
    plan["firmware_support"]["tested_versions"] = versions[:1]
    pin(plan)


@pytest.mark.parametrize("category", [api.SNAPSHOT_UNREADABLE, api.SNAPSHOT_INCOMPLETE])
def test_snapshot_refusal(category):
    text = exec_fortiadc.snapshot(Stub()).splitlines()[0] if category == api.SNAPSHOT_INCOMPLETE else ""
    with pytest.raises(api.SnapshotRejected) as after:
        plugin.load(text, None)
    assert after.value.category == category
    pin(uncoded(after.value, api.ANSWER_UNREADABLE))


@pytest.mark.parametrize("operation,code", [
    pytest.param(lambda adapter: adapter.management.canonical_access("ssh ssh"), api.VALUE_INVALID, id="<lambda>0"),
    pytest.param(lambda adapter: adapter.rollout.require_impact({"key": "service"}), None, id="<lambda>1"),
    pytest.param(lambda adapter: adapter.fortiadc.parse_vs_stat(""), api.ANSWER_UNREADABLE, id="<lambda>2"),
])
def test_profile_and_runtime_refusals(operation, code):
    with pytest.raises(api.Rejected) as after:
        operation(plugin)
    pin(vars(after.value) if code is None else uncoded(after.value, code))


@pytest.mark.parametrize("capture", ["standalone", "secondary", "primary-not-sync"])
def test_ha_status(capture):
    from pathlib import Path
    from types import SimpleNamespace

    path = Path(__file__).with_name("fixtures") / "fortiadc_adc_ha_state" / (capture + ".txt")
    reader = SimpleNamespace(query=lambda command: path.read_text())
    pin(plugin.fortiadc.read_ha(reader))


@pytest.mark.parametrize("case,code", [("existing", "plan_changed"),
                                       ("route", "fortiadc_management_path_protected")])
def test_existing_key_and_ssh_route(case, code):
    from test_fortiadc_admin_session_scope import SessionCapture

    def check(module):
        if case == "existing":
            table = module.healthcheck.HEALTH
            key = next(iter(plugin.parse_listing((FIXTURES / "health.out").read_text()).entries(table)))
            module.require_create_absent(Capture().query, dict(table=table, key=key))
        else:
            state = {"destination": "0.0.0.0/0", "gateway": "192.0.2.1"}
            plan = dict(table=module.management.ROUTE, key="1", predicted=dict(before=None, after=state))
            module.management.live_prechecks(SessionCapture(), None, None, plan, None, None)

    with pytest.raises(api.Rejected) as new:
        check(plugin)
    pin(vars(new.value))
    assert new.value.reason_codes == [code]


@pytest.mark.parametrize("used", [True, False])
def test_last_member_undo(used):
    from types import SimpleNamespace

    def check(module):
        snapshot = module.load(exec_fortiadc.snapshot(Stub()), None)
        key = "LAP_POOL_CHAR:2"
        snapshot.members = {key: snapshot.members[key]}
        snapshot.members[key].attributes["status"] = "disable"
        if not used:
            snapshot.blocks[module.VIRTUAL_SERVERS].clear()
        return module.prechecks(snapshot, SimpleNamespace(table=module.TABLE), "delete", key, None, undo=True)

    pin(check(plugin))
    assert bool(check(plugin)) == used
