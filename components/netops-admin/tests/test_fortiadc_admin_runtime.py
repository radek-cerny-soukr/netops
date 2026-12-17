"""FortiADC pool members through the common Admin engine: preview with plan_sha256, apply from a fresh plan,
readback by the check account, audit and journal through Runtime, undo, enroll, recover and the compensating return
of a platform without an on-device timer (verification)."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from conftest import request_bytes
from fake_fortiadc_admin import FakeADC, measured

from netops_admin import cli, engine, enrollment, execute, readiness
from netops_admin.fortinet_execution import exec_fortiadc
from netops_admin import plugin_host

from netops_admin.config import DEFAULT_LIMITS, Config, Device
from netops_admin.errors import Rejected
from netops_admin.profiles import find_profile, firmware_support, load_profiles
from netops_admin.request import parse_request
from approved_apply import approved_apply, preview_hash

fortiadc_plan = plugin_host.capability("planning", "fortiadc")

SECRET = "SECRET-MARKER-0306"
TABLE = "load-balance pool/pool_member"


def make_runtime(tmp_path, device, notifier=None, certified=True, **fields):
    config = Config(
        state_dir=str(tmp_path / "state"), audit_file=str(tmp_path / "audit" / "audit.jsonl"),
        export_status_file=None, notify=None, limits=dict(DEFAULT_LIMITS),
        devices={"adc": Device(
            name="adc", platform="fortiadc", address="192.0.2.40", port=22,
            host_key_fingerprint="SHA256:" + "A" * 43, vault="/nonexistent/vault.json", credential="rw",
            check_credential="ro", firmware=fields.pop("firmware", None), safeguard_seconds=180,
            confirm_margin_seconds=45, protected=fields.pop("protected", {}), **fields)},
    )
    runtime = execute.Runtime(config, lambda _device: device, notifier=notifier, sleep=lambda _seconds: None,
                              require_export=False)
    if certified:
        from enrollment_helpers import certify
        certify(runtime, device, "adc")
    return runtime


def request(**fields):
    fields.setdefault("table", TABLE)
    fields.setdefault("op", "update")
    fields.setdefault("key", "pool-a:1")
    fields.setdefault("changes", {"status": "disable"})
    fields.setdefault("user_request", "take member 1 out, token %s" % SECRET)
    fields.setdefault("reason", "maintenance of rs-1")
    fields.setdefault("request_id", "req-adc-0001")
    return parse_request(request_bytes(**fields))


def steps(record):
    return [step["step"] for step in record["steps"]]


def audit_lines(tmp_path):
    return [json.loads(line) for line in (tmp_path / "audit" / "audit.jsonl").read_text().splitlines()]


class Stub:
    """Returns the measured answers of FortiADC-KVM 7.6.7 build0676 (fortiadc-kvm, verification, anonymized)."""

    ANSWERS = {
        "get system status": "get_system_status.txt",
        "show load-balance pool": "show_load-balance_pool.txt",
        "show load-balance virtual-server": "show_load-balance_virtual-server.txt",
        "show load-balance real-server": "show_load-balance_real-server.txt",
        "show system admin": "show_system_admin.txt",
    }

    def query(self, command):
        return measured(self.ANSWERS[command])


# --- snapshot and plan from the measured device answers ---------------------------------------------------------

def test_measured_answers_compose_a_snapshot_with_pager_and_repeated_prompts_removed():
    text = exec_fortiadc.snapshot(Stub())
    assert "--More--" not in text and "FortiADC-KVM #" not in text
    snapshot = fortiadc_plan.load(text, None)
    assert snapshot.firmware == "7.6.7 build0676"
    assert snapshot.pools == ["POOL_APP", "LAP_POOL_CHAR", "LAP_POOL_ALF", "netops-tlsca-pool"]
    members = snapshot.entries(TABLE)
    # the cookie rsN of member N is the default the device gives a member without a cookie
    assert members["LAP_POOL_CHAR:2"].attributes == {"pool-member-service-port": "25", "real-server": "SRV2"}
    assert members["POOL_APP:1"].attributes == {"real-server": "SRV1"}
    assert sorted(snapshot.virtual_servers()) == ["LAP_VS_ALF", "LAP_VS_BRAVO", "LAP_VS_CHAR", "VS_APP_HTTP",
                                                  "netops-tlsca-vs"]
    assert snapshot.virtual_servers()["LAP_VS_CHAR"]["load-balance-pool"] == "LAP_POOL_CHAR"
    assert sorted(snapshot.admins()) == ["admin", "netops-read"]
    assert sorted(snapshot.real_servers()) == ["SRV1", "SRV2", "netops-tlsca-rs"]


@pytest.mark.parametrize("pager", ["--More-- \r         \r", "--More--\n", "--More-- \n",
                                   "--More--\r\n", "x--More-- \r \r\n"])
def test_virtual_server_listing_requires_the_exact_pager_sequence(pager):
    original = "--More-- \r         \r"

    class PagedWire(Stub):
        def query(self, command):
            if command == "show load-balance virtual-server":
                capture = Path(__file__).with_name("fortiadc_vs_listing_paged_767_0676.txt")
                listing = capture.read_bytes().decode("utf-8")
                assert listing.count(original) == 1
                return listing.replace(original, pager)
            return super().query(command)

    text = exec_fortiadc.snapshot(PagedWire())
    if pager != original:
        with pytest.raises(Rejected, match="unexpected line"):
            fortiadc_plan.load(text, None)
        return
    servers = fortiadc_plan.load(text, None).virtual_servers()
    assert list(servers) == ["VS_ONE", "VS_TWO", "VS_THREE", "VS_FOUR"]
    assert servers["VS_THREE"]["port"] == "8080"
    assert servers["VS_THREE"]["load-balance-pool"] == "POOL_TWO"


def test_measured_snapshot_plans_a_status_change_with_its_inverse():
    text = exec_fortiadc.snapshot(Stub()).encode("utf-8")
    plan = engine.build_plan("fortiadc", text, request(key="LAP_POOL_CHAR:2"))
    assert plan["predicted"]["before"] == {"pool-member-service-port": "25", "real-server": "SRV2"}
    assert plan["predicted"]["after"]["status"] == "disable"
    assert plan["commands"] == ["config load-balance pool", 'edit "LAP_POOL_CHAR"', "config pool_member", "edit 2",
                                "set status disable", "next", "end", "next", "end"]
    assert plan["inverse"][4] == "set status enable"
    assert engine.verify(plan, text, expect="before")["result"] == "match"


def test_measured_snapshot_plans_an_add_and_a_remove():
    text = exec_fortiadc.snapshot(Stub()).encode("utf-8")
    add = engine.build_plan("fortiadc", text, request(op="create", key="LAP_POOL_CHAR:3", changes={
        "real-server": "SRV1", "pool-member-service-port": 2525, "status": "disable"}))
    assert add["commands"][4:7] == ['set real-server "SRV1"', "set pool_member_service_port 2525",
                                    "set status disable"]
    assert add["inverse"] == ["config load-balance pool", 'edit "LAP_POOL_CHAR"', "config pool_member",
                              "delete 3", "end", "next", "end"]
    with pytest.raises(Rejected) as enabled:
        engine.build_plan("fortiadc", text, request(key="LAP_POOL_CHAR:2", op="delete", changes={}))
    assert "status disable or maintain" in enabled.value.reasons[0]


def test_custom_cookie_is_kept_and_restored_by_the_inverse():
    text = exec_fortiadc.snapshot(Stub()).replace("set pool_member_cookie rs2", "set pool_member_cookie web-b")
    plan = engine.build_plan("fortiadc", text.encode("utf-8"), request(key="LAP_POOL_CHAR:2"))
    assert plan["predicted"]["before"]["pool-member-cookie"] == "web-b"


def test_listing_without_a_configuration_block_is_refused():
    with pytest.raises(Rejected):
        fortiadc_plan.listing("Command fail. Return code is -284 (CLI parsing error.)\n", "show load-balance pool")


def test_snapshot_without_the_firmware_line_or_a_section_is_refused():
    text = exec_fortiadc.snapshot(Stub())
    with pytest.raises(Rejected):
        fortiadc_plan.load(text.split("\n", 1)[1], None)
    with pytest.raises(Rejected):
        fortiadc_plan.load(text.replace("config system admin", "config system adminx"), None)
    with pytest.raises(Rejected) as other:
        fortiadc_plan.load(text, "7.6.6 build0600")
    assert "7.6.7 build0676" in other.value.reasons[0]


def test_profile_lists_the_tested_build_and_reports_others_untested():
    profile = load_profiles()[("fortiadc", TABLE)]
    assert profile.versions == ("7.6.7 build0676",) and profile.exact_versions
    other = find_profile("fortiadc", TABLE, "7.6.8 build0700")
    assert other.versions == profile.versions
    assert firmware_support(other, "7.6.8 build0700")["status"] == "untested"
    assert firmware_support(other, "7.6.7 build0676")["status"] == "tested"


def test_offline_plan_command_accepts_fortiadc(tmp_path, capsys):
    snapshot = tmp_path / "snapshot.txt"
    snapshot.write_text(exec_fortiadc.snapshot(Stub()))
    body = tmp_path / "request.json"
    body.write_bytes(request_bytes(table=TABLE, op="update", key="LAP_POOL_CHAR:1", changes={"status": "maintain"}))
    assert cli.main(["plan", "--platform", "fortiadc", "--snapshot", str(snapshot), "--request", str(body)]) == 0
    assert json.loads(capsys.readouterr().out)["predicted"]["after"]["status"] == "maintain"


# --- preview and apply through Runtime ------------------------------------------------------------------------------

def test_preview_changes_nothing_and_names_the_return_mechanism(tmp_path):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    result = execute.preview(runtime, "adc", request())
    assert result["result"] == "ready", result
    assert result["platform"] == "fortiadc" and result["firmware"] == "7.6.7 build0676"
    assert result["return_mechanism"] == exec_fortiadc.RETURN_MECHANISM
    # the eight rules ran on the export read before the change; only the inherent factory gap stays
    assert result["audit_unevaluated"] == {"fortiadc.tls.factory-certificate": "factory-provenance-unproven"}
    assert result["audit_findings_before"] == 3 and device.audit_reads == 1
    assert any("healthy enabled member" in check for check in result["prechecks"])
    assert len(result["plan_sha256"]) == 64
    assert device.applied_blocks == [] and runtime.store.records() == []
    assert any(command.startswith("diagnose server-load-balance vs_stat") for command in device.queries)


def test_apply_with_the_previewed_hash_is_confirmed_journaled_and_audited(tmp_path):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    approved = execute.preview(runtime, "adc", request())["plan_sha256"]
    record = execute.apply(runtime, "adc", request(), expected_plan_sha256=approved)
    assert record["result"] == "confirmed", steps(record)
    assert device.pools["pool-a"][1]["status"] == "disable"
    assert steps(record)[:3] == ["foreign_sessions_unreadable", "compensation_armed", "change_start"]
    assert steps(record)[-3:] == ["audit_passed", "check_identity_passed", "confirm_start"]
    assert record["steps"][-3]["detail"] == ("8 rules, 3 findings before, none new; 1 not evaluated before and"
                                             " after: factory-provenance-unproven")
    assert record["safeguard"]["fire_at"] == "none" and record["safeguard"]["name"].startswith("compensation-")
    assert device.check_queries[-1] == "show load-balance pool pool-a"
    assert runtime.store.operation(record["change_id"])["result"] == "confirmed"
    assert runtime.store.request("req-adc-0001")["change_id"] == record["change_id"]
    events = audit_lines(tmp_path)
    assert [event["event"] for event in events][0] == "start" and events[-1]["result"] == "confirmed"
    assert events[0]["platform"] == "fortiadc" and events[0]["plan_sha256"] == approved
    assert SECRET not in (tmp_path / "audit" / "audit.jsonl").read_text()
    assert "dGVzdC1vbmx5" not in (tmp_path / "audit" / "audit.jsonl").read_text()
    again = execute.apply(runtime, "adc", request(), expected_plan_sha256=approved)
    assert again["change_id"] == record["change_id"] and len(device.applied_blocks) == 1


def test_changed_plan_is_refused_before_any_write(tmp_path):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    approved = execute.preview(runtime, "adc", request())["plan_sha256"]
    device.pools["pool-a"][1]["status"] = "maintain"
    with pytest.raises(Rejected) as changed:
        execute.apply(runtime, "adc", request(), expected_plan_sha256=approved)
    assert changed.value.reason_codes == ["plan_changed"] and device.applied_blocks == []


def test_undo_preview_and_undo_return_the_status(tmp_path):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "adc", request())
    preview = execute.preview_undo(runtime, record["change_id"], "back in service")
    assert preview["result"] == "ready" and preview["commands"][4] == "set status enable"
    undone = execute.undo(runtime, record["change_id"], "back in service")
    assert undone["result"] == "confirmed" and device.pools["pool-a"][1]["status"] == "enable"
    with pytest.raises(Rejected) as twice:
        execute.undo(runtime, record["change_id"], "again")
    assert twice.value.reason_codes == ["undo_already_done"]


def test_add_disabled_member_and_remove_it_return_the_pool(tmp_path):
    device = FakeADC()
    before = copy.deepcopy(device.pools)
    runtime = make_runtime(tmp_path, device)
    add = approved_apply(runtime, "adc", request(op="create", key="pool-a:9", request_id="req-adc-add-1", changes={
        "real-server": "rs-new", "pool-member-service-port": 8080, "status": "disable"}))
    assert add["result"] == "confirmed", steps(add)
    assert device.pools["pool-a"][9] == {"status": "disable", "real-server": "rs-new",
                                         "pool_member_service_port": "8080", "pool_member_cookie": "rs9"}
    remove = approved_apply(runtime, "adc", request(op="delete", key="pool-a:9", changes={},
                                                   request_id="req-adc-remove-1"))
    assert remove["result"] == "confirmed", steps(remove)
    assert device.pools == before


def test_undo_of_an_add_removes_the_member(tmp_path):
    device = FakeADC()
    before = copy.deepcopy(device.pools)
    runtime = make_runtime(tmp_path, device)
    add = approved_apply(runtime, "adc", request(op="create", key="pool-a:9", request_id="req-adc-add-2", changes={
        "real-server": "rs-new", "pool-member-service-port": 8080, "status": "disable"}))
    assert execute.undo(runtime, add["change_id"], "not needed")["result"] == "confirmed"
    assert device.pools == before


def test_undo_of_a_staged_member_can_empty_an_unused_pool(tmp_path):
    device = FakeADC()
    device.pools["empty-pool"] = {}
    runtime = make_runtime(tmp_path, device)
    add = approved_apply(runtime, "adc", request(op="create", key="empty-pool:1", changes={
        "real-server": "rs-new", "status": "disable"}))
    assert add["result"] == "confirmed"
    device.virtual_servers["vs-new"] = {"load-balance-pool": "empty-pool", "status": "disable"}
    preview = execute.preview_undo(runtime, add["change_id"], "return staged pool")
    assert preview["result"] == "rejected"
    assert len(device.applied_blocks) == 1
    del device.virtual_servers["vs-new"]
    assert execute.undo(runtime, add["change_id"], "return staged pool")["result"] == "confirmed"
    assert device.pools["empty-pool"] == {}


def test_undo_of_a_remove_recreates_the_member_with_its_settings(tmp_path):
    device = FakeADC()
    before = copy.deepcopy(device.pools)
    runtime = make_runtime(tmp_path, device)
    removed = approved_apply(runtime, "adc", request(op="delete", key="pool-a:2", changes={},
                                                    request_id="req-adc-remove-2"))
    assert removed["result"] == "confirmed" and 2 not in device.pools["pool-a"]
    assert execute.undo(runtime, removed["change_id"], "still needed")["result"] == "confirmed"
    recreated = dict(device.pools["pool-a"][2])
    assert recreated.pop("pool_member_cookie") == "rs2"  # the default the device gives a member without a cookie
    assert recreated == before["pool-a"][2]


@pytest.mark.parametrize(("fields", "phrase"), [
    ({"op": "create", "key": "pool-a:9", "changes": {"real-server": "rs-new", "pool-member-service-port": 8080,
                                                     "status": "enable"}}, "created with status disable"),
    ({"op": "create", "key": "pool-a:9", "changes": {"real-server": "rs-1", "pool-member-service-port": 80,
                                                     "status": "disable"}}, "already a member"),
    ({"op": "create", "key": "pool-a:9", "changes": {"real-server": "rs-none", "pool-member-service-port": 80,
                                                     "status": "disable"}}, "not configured"),
    ({"op": "create", "key": "pool-a:9", "changes": {"real-server": "rs-new", "status": "disable",
                                                     "pool-member-cookie": "rs9"}}, "by default"),
    ({"op": "delete", "key": "pool-a:1", "changes": {}}, "status disable or maintain"),
    ({"op": "delete", "key": "pool-b:1", "changes": {}}, "last member of a pool"),
    ({"op": "update", "key": "pool-a:1", "changes": {"real-server": "rs-2"}}, "cannot be updated"),
    ({"op": "update", "key": "pool-a:1", "changes": {"status": "down"}}, "must match"),
    ({"op": "update", "key": "pool-z:1", "changes": {"status": "disable"}}, "not configured"),
])
def test_refusals_write_nothing(tmp_path, fields, phrase):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    with pytest.raises(Rejected) as refused:
        approved_apply(runtime, "adc", request(**fields))
    assert any(phrase in reason for reason in refused.value.reasons), refused.value.reasons
    assert device.applied_blocks == [] and runtime.store.records() == []


def test_last_healthy_member_is_never_disabled(tmp_path):
    device = FakeADC()
    device.pools["pool-a"][4]["status"] = "disable"
    device.health["vs-a"] = {1: "UP", 2: "DOWN", 3: "DOWN", 4: "UP"}
    runtime = make_runtime(tmp_path, device)
    preview = execute.preview(runtime, "adc", request())
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["no_healthy_member"]
    with pytest.raises(Rejected) as refused:
        approved_apply(runtime, "adc", request())
    assert "without a healthy enabled member" in refused.value.reasons[0]
    assert device.applied_blocks == []


def test_unreadable_health_refuses_the_status_change(tmp_path):
    device = FakeADC()
    device.vs_stat_error = True
    with pytest.raises(Rejected) as refused:
        approved_apply(make_runtime(tmp_path, device), "adc", request())
    assert "health" in refused.value.reasons[0] and device.applied_blocks == []


def test_member_status_change_requires_healthy_alternatives_in_every_virtual_server(tmp_path):
    device = FakeADC()
    device.virtual_servers["vs-b"]["load-balance-pool"] = "pool-a"
    device.health["vs-b"] = {1: "UP", 2: "DOWN", 3: "DOWN", 4: "DOWN"}
    runtime = make_runtime(tmp_path, device)

    refused = execute.preview(runtime, "adc", request())
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["no_healthy_member"]
    assert any("vs-b" in reason for reason in refused["reasons"])
    device.health["vs-b"][4] = "UP"
    ready = execute.preview(runtime, "adc", request())
    assert ready["result"] == "ready", ready
    assert device.applied_blocks == []


def test_apply_needs_enrollment(tmp_path):
    device = FakeADC()
    with pytest.raises(Rejected) as refused:
        approved_apply(make_runtime(tmp_path, device, certified=False), "adc", request())
    assert refused.value.reason_codes == ["enrollment_required"] and device.applied_blocks == []


def test_other_administrators_refuse_and_block(tmp_path):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    device.admins["intruder"] = {"is-system-admin": "yes"}
    with pytest.raises(Rejected):
        approved_apply(runtime, "adc", request())
    assert runtime.store.blocked("adc") is not None and device.applied_blocks == []


# --- compensating return -----------------------------------------------------------------------------------------

def test_ignored_write_is_reverted_without_a_second_write(tmp_path):
    device = FakeADC()
    device.ignore_writes = True
    record = approved_apply(make_runtime(tmp_path, device), "adc", request())
    assert (record["result"], record["reason"]) == ("reverted", "prediction mismatch")
    assert "compensation_not_needed" in steps(record) and len(device.applied_blocks) == 1


def test_lost_check_account_after_the_write_is_compensated(tmp_path):
    device = FakeADC()
    original = device.apply

    def apply(steps_, spec):
        answer = original(steps_, spec)
        device.check_unreadable = True
        return answer

    device.apply = apply
    record = approved_apply(make_runtime(tmp_path, device), "adc", request())
    assert (record["result"], record["reason"]) == ("reverted", "check identity unavailable"), steps(record)
    assert steps(record)[-3:] == ["compensation_start", "compensation_applied", "compensation_verified"]
    assert device.pools["pool-a"][1]["status"] == "enable"
    assert device.applied_blocks[1][4] == "set status enable"


def test_refused_write_is_compensated_and_verified(tmp_path):
    device = FakeADC()
    device.fail_after_write = {1}
    record = approved_apply(make_runtime(tmp_path, device), "adc", request())
    assert (record["result"], record["reason"]) == ("reverted", "change failed")
    assert device.pools["pool-a"][1]["status"] == "enable"


def test_unreadable_state_after_the_write_is_unknown_and_blocks(tmp_path):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    approved = preview_hash(runtime, "adc", request())
    device.fail_snapshot_after = device.snapshots + 1
    record = execute.apply(runtime, "adc", request(), expected_plan_sha256=approved)
    assert record["result"] == "unknown" and runtime.store.blocked("adc") is not None
    with pytest.raises(Rejected) as blocked:
        approved_apply(runtime, "adc", request(request_id="req-adc-0002"))
    assert blocked.value.reason_codes == ["device_blocked"]


def test_failed_compensation_is_revert_failed(tmp_path):
    device = FakeADC()
    original = device.apply
    calls = []

    def apply(steps_, spec):
        calls.append(1)
        if len(calls) == 1:
            answer = original(steps_, spec)
            device.check_unreadable = True
            return answer
        raise RuntimeError("refused")

    device.apply = apply
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "adc", request())
    assert record["result"] == "revert-failed" and "compensation_failed" in steps(record)
    assert runtime.store.blocked("adc") is not None


class Interrupted(BaseException):
    pass


def test_recover_returns_an_interrupted_change(tmp_path):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    original = device.check_query

    def check_query(command):
        if device.applied_blocks:
            raise Interrupted()
        return original(command)

    device.check_query = check_query
    with pytest.raises(Interrupted):
        approved_apply(runtime, "adc", request())
    assert device.pools["pool-a"][1]["status"] == "disable"
    device.check_query = original
    settled = execute.recover(runtime, "adc")
    assert [(item["result"], item["reason"]) for item in settled] == [("reverted", "interrupted")]
    assert device.pools["pool-a"][1]["status"] == "enable"


# --- enroll, doctor, MCP, legacy commands ------------------------------------------------------------------------

def test_enroll_creates_and_returns_a_disabled_probe_member(tmp_path):
    device = FakeADC()
    before = copy.deepcopy(device.pools)
    runtime = make_runtime(tmp_path, device, notifier=lambda _record: "sent", certified=False)
    record = enrollment.run(runtime, "adc", "pool-a:99:rs-new:8081")
    assert (record["result"], record["reason"], record.get("enrollment")) == (
        "reverted", "enrollment self-test", "valid"), steps(record)
    assert device.applied_blocks[0][4:7] == ['set real-server "rs-new"', "set pool_member_service_port 8081",
                                             "set status disable"]
    assert device.applied_blocks[1][3] == "delete 99"
    assert device.pools == before
    assert approved_apply(runtime, "adc", request())["result"] == "confirmed"


def test_enroll_without_notification_needs_no_channel(tmp_path):
    """Without a notification channel the self-test sends nothing and records notification not-required."""
    device = FakeADC()
    before = copy.deepcopy(device.pools)
    record = enrollment.run(make_runtime(tmp_path, device, certified=False), "adc", "pool-a:99:rs-new:8081")
    assert (record["result"], record.get("enrollment"), record["notification"]) == (
        "reverted", "valid", "not-required"), steps(record)
    assert device.pools == before


@pytest.mark.parametrize("probe", ["pool-a:99:rs-new", "pool-a::rs-new:80", "192.0.2.0/30"])
def test_malformed_enroll_probe_is_refused(tmp_path, probe):
    with pytest.raises(Rejected):
        enrollment.run(make_runtime(tmp_path, FakeADC(), notifier=lambda _r: "sent", certified=False), "adc", probe)


def test_doctor_reads_identity_rights_and_enrollment(tmp_path):
    device = FakeADC()
    report = readiness.doctor(make_runtime(tmp_path, device), "adc")
    found = {item["check"]: item for item in report["checks"]}
    for name in ("write account and host key", "firmware", "administrator accounts", "check account",
                 "write account rights", "check account rights", "leftover safeguards", "device prechecks",
                 "enrollment"):
        assert found[name]["status"] == readiness.OK, (name, found[name])
    assert found["check account"]["detail"] == "reads system status hostname"
    # doctor evaluates the eight rules on the export of the write account
    assert found["audit policy"]["status"] == readiness.OK
    assert found["audit policy"]["detail"] == ("3 findings on the current configuration; 1 not evaluated before and"
                                               " after: factory-provenance-unproven")
    assert device.audit_reads == 1
    assert report["firmware"] == "7.6.7 build0676"
    assert report["operations"] == {TABLE: "create update delete",
                                    fortiadc_plan.REAL_SERVERS: "create update",
                                    fortiadc_plan.VIRTUAL_SERVERS: "update",
                                    "system health-check": "create update",
                                    "load-balance pool": "create update",
                                    "load-balance virtual-server/rollout": "create update",
                                    "system interface": "update", "router static": "create delete",
                                    "system dns": "update", "system time ntp": "update",
                                    "log setting global_remote": "create update", "system snmp user": "update",
                                    "system snmp user/lifecycle": "create delete"}
    assert device.applied_blocks == []


def test_doctor_reports_shared_fortiadc_allowlist_for_another_model_and_build(tmp_path):
    device = FakeADC()
    device.status_text = measured("get_system_status.txt").replace(
        "FortiADC-KVM v7.6.7,build0676", "FortiADC-200F v7.6.8,build0700")
    report = readiness.doctor(make_runtime(tmp_path, device, certified=False), "adc")
    assert report["firmware"] == "7.6.8 build0700"
    assert report["firmware_support"][TABLE]["status"] == "untested"
    assert (report["disclosure"], report["strict_coverage"]) == ("strict", "allowlist")
    assert "strict_coverage_remediation" not in report
    assert device.applied_blocks == []


def test_mcp_preview_and_apply_accept_fortiadc(tmp_path, monkeypatch):
    pytest.importorskip("fastmcp")
    from test_mcp_server import call
    from netops_admin import mcp_server

    device = FakeADC()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda *_args, **_kwargs: runtime)
    body = {"device": "adc", "table": TABLE, "op": "update", "key": "pool-a:1", "changes": {"status": "disable"},
            "reason": "maintenance", "user_request": "take member 1 out", "request_id": "req-adc-mcp-1"}
    preview = call("admin_preview", body)
    assert preview["result"] == "ready" and device.applied_blocks == []
    answer = call("admin_apply", dict(body, expected_plan_sha256=preview["plan_sha256"]))
    assert answer["result"] == "confirmed" and answer["table"] == TABLE
    assert call("admin_status", {"request_id": "req-adc-mcp-1"})["result"] == "confirmed"
    undo = call("admin_undo_preview", {"change_id": answer["change_id"], "reason": "back"})
    assert undo["result"] == "ready" and undo["undo_of"] == answer["change_id"]
    doctor = call("admin_doctor", {"device": "adc"})
    assert doctor["platform"] == "fortiadc"
    assert (doctor["disclosure"], doctor["strict_coverage"]) == ("strict", "allowlist")
    assert "strict_coverage_remediation" not in doctor
    assert "FortiADC" in mcp_server.INSTRUCTIONS


def test_accounts_inventory_mismatch_refuses_enrollment_with_its_code_without_blocking(tmp_path):
    # the same configuration error as on FortiOS (live): the inventory differs from the administrators the write
    # account sees, the enrollment has read only, so it names the mismatch with its code and does not block the device
    device = FakeADC()
    before = copy.deepcopy(device.pools)
    visible = sorted(device.admins)
    runtime = make_runtime(tmp_path, device, certified=False, accounts=(visible[0], "netops-missing"))
    with pytest.raises(Rejected) as caught:
        enrollment.run(runtime, "adc", "pool-a:99:rs-new:8081")
    assert caught.value.reason_codes == ["accounts_inventory_mismatch"]
    assert caught.value.reasons == ["the write account sees other administrators than the configured ones: "
                                    "not configured: %s; not visible: netops-missing" % ", ".join(visible[1:])]
    assert runtime.store.blocked("adc") is None
    assert device.applied_blocks == [] and device.pools == before
    assert runtime.store.enrollment("adc") is None
    # the corrected inventory enrolls at once, without admin unblock
    corrected = runtime.config.devices["adc"]
    from dataclasses import replace
    runtime.config = replace(runtime.config, devices={"adc": replace(corrected, accounts=tuple(visible))})
    record = enrollment.run(runtime, "adc", "pool-a:99:rs-new:8081")
    assert record["result"] == "reverted" and record["enrollment"] == "valid"


def test_accounts_inventory_mismatch_after_enrollment_still_blocks_a_fortiadc_change(tmp_path):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device, accounts=tuple(sorted(device.admins)))
    device.admins["intruder"] = {"is-system-admin": "yes"}
    with pytest.raises(Rejected) as caught:
        approved_apply(runtime, "adc", request())
    assert caught.value.reason_codes == ["accounts_inventory_mismatch"]
    assert runtime.store.blocked("adc") is not None and device.applied_blocks == []
