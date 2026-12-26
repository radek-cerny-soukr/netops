"""Plan replay on recorded ADC responses and derived FortiOS fixtures from Admin 1.0.23."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from netops_admin import engine, errors
from netops_admin.fortinet_execution import exec_fortiadc
from netops_admin import plugin_host

from netops_admin.request import BATCH, ProfileBatch
from test_fortiadc_admin_runtime import Stub, request
from test_fortiadc_e17_profiles import Capture, FIXTURES
from test_fortios_address_rename import RenamingFortiOS, rename
from test_fortios_snmp_community import COMMUNITY, ID, VALUE, existing

fortiadc_plan = plugin_host.capability("planning", "fortiadc")


# Refusals recorded with unspecified_refusal in 1.0.23 and their shared code since 1.0.28.
CODES_1_0_28 = {
    "delete": errors.PRECONDITION_FAILED, "empty": errors.ANSWER_UNREADABLE, "incomplete": errors.ANSWER_UNREADABLE,
    "access": errors.VALUE_INVALID, "stat": errors.ANSWER_UNREADABLE, "bad-input": errors.STATE_UNREADABLE,
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def community_change():
    device = existing()
    device.tables[COMMUNITY].objects[ID]["attrs"].pop("status")
    change = request(table=COMMUNITY, key=ID, changes={"status": "disable"}, endpoint_impact=ID)
    return device.snapshot().encode(), change


def replay(*, released=False):
    results = {}

    def record(name, call):
        try:
            result = call()
        except errors.Rejected as exc:
            result = [type(exc).__name__, dict(vars(exc))]
            if not released and name in CODES_1_0_28:
                # Only the reason code changed in 1.0.28. Check it, then compare the rest with the recording.
                assert result[1]["reason_codes"] == [CODES_1_0_28[name]], name
                result[1]["reason_codes"] = ["unspecified_refusal"]
        if VALUE in str(result):
            raise AssertionError("private attribute in public result")
        if not released and name in ("update", "masked"):
            # Only the public diagnostic changed in 1.0.24. Check its exact new form, then
            # replay the original synthetic status message for a byte-for-byte comparison.
            differences = result[-1]["differences"]
            assert differences == ["status: expected str (length 7), found NoneType"]
            result[-1]["differences"] = ["status: expected 'disable', found None"]
        results[name] = digest(result)

    adc = exec_fortiadc.snapshot(Stub()).encode()
    results["adc-input"] = hashlib.sha256(adc).hexdigest()
    for op, change in (
        ("create", request(op="create", key="LAP_POOL_CHAR:3", changes={
            "real-server": "SRV1", "pool-member-service-port": 2525, "status": "disable"})),
        ("update", request(key="LAP_POOL_CHAR:2")),
    ):
        plan = engine.build_plan("fortiadc", adc, change)
        record(op, lambda: [plan, engine.verify(plan, adc, "before"), engine.verify(plan, adc)])
    record("delete", lambda: engine.build_plan("fortiadc", adc, request(
        op="delete", key="LAP_POOL_CHAR:2", changes={})))
    table = fortiadc_plan.healthcheck.HEALTH
    key = next(iter(fortiadc_plan.parse_listing((FIXTURES / "health.out").read_text()).entries(table)))
    access = Capture()
    snapshot = exec_fortiadc.with_profiles(access, exec_fortiadc.snapshot(access), table).encode()
    health = engine.build_plan("fortiadc", snapshot, request(table=table, key=key, changes={"interval": 10}))
    if not released:
        # Check the added build before comparing the rest of the plan to the 1.0.23 recording.
        versions = health["firmware_support"]["tested_versions"]
        assert versions == ["7.6.7 build0676", "7.6.8 build0711"]
        health["firmware_support"]["tested_versions"] = versions[:1]
    record("health", lambda: health)
    for label, text in (("empty", ""), ("incomplete", adc.decode().splitlines()[0])):
        record(label, lambda: fortiadc_plan.load(text, None))
    record("access", lambda: plugin_host.exports("fortiadc_management_profiles", "fortiadc").canonical_access("ssh ssh"))
    record("impact", lambda: plugin_host.exports("fortiadc_service_rollout", "fortiadc").require_impact({"key": "service"}))
    record("stat", lambda: plugin_host.exports("fortiadc", "fortiadc").parse_vs_stat(""))
    record("existing", lambda: fortiadc_plan.require_create_absent(Capture().query, dict(table=table, key=key)))
    from test_fortiadc_admin_session_scope import SessionCapture
    route = dict(table=plugin_host.exports("fortiadc_management_profiles", "fortiadc").ROUTE, key="1", predicted=dict(
        before=None, after={"destination": "0.0.0.0/0", "gateway": "192.0.2.1"}))
    record("route", lambda: plugin_host.exports("fortiadc_management_profiles", "fortiadc").live_prechecks(SessionCapture(), None, None, route, None, None))
    for label in ("standalone", "secondary", "primary-not-sync"):
        path = Path(__file__).with_name("fixtures") / "fortiadc_adc_ha_state" / (label + ".txt")
        record(label, lambda: plugin_host.exports("fortiadc", "fortiadc").read_ha(SimpleNamespace(query=lambda command: path.read_text())))
    for used in (True, False):
        source = fortiadc_plan.load(adc.decode(), None)
        key = "LAP_POOL_CHAR:2"
        source.members = {key: source.members[key]}
        source.members[key].attributes["status"] = "disable"
        if not used:
            source.blocks[fortiadc_plan.VIRTUAL_SERVERS].clear()
        record("undo-" + str(used), lambda: fortiadc_plan.prechecks(
            source, SimpleNamespace(table=fortiadc_plan.TABLE), "delete", key, None, undo=True))

    raw = RenamingFortiOS().snapshot().encode()
    results["os-input"] = hashlib.sha256(raw).hexdigest()
    plan = engine.build_plan("fortios", raw, rename())
    record("rename", lambda: [plan, engine.verify(plan, raw, "before"), engine.verify(plan, raw)])
    record("bad-input", lambda: engine._read_plan(dict(plan, snapshot_input="invalid")))
    change = request(table="firewall address", op="create", key="branch", changes={"subnet": "192.0.2.99/32"})
    second = replace(change, key="office", changes={"subnet": "192.0.2.100/32"})
    batch = ProfileBatch(None, BATCH, "update", BATCH, (change, second), "batch", "create", "batch-request")
    planned, text = engine.build_batch("fortios", raw, batch)
    record("batch", lambda: [planned, engine.verify(planned, text.encode())])
    record("duplicate", lambda: engine.build_batch("fortios", raw, replace(batch, changes=(change, change))))
    raw, change = community_change()
    results["masked-input"] = hashlib.sha256(raw).hexdigest()
    plan = engine.build_plan("fortios", raw, change)
    record("masked", lambda: [plan, engine.verify(plan, raw, "before"), engine.verify(plan, raw)])
    return results


if __name__ == "__main__":
    print(json.dumps(replay(released=True), sort_keys=True, indent=2))
