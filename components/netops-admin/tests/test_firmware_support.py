"""Per-operation firmware_support and plan digests are independent of connection warnings.

The golden digests were computed by private measurement record on the unchanged dev-1.0.12 tree,
where the same plans had no firmware_support: a tested plan keeps the plan_sha256 of 1.0.10/1.0.11.
"""
from __future__ import annotations

import json

import pytest
from conftest import request_bytes
from fake_fortios import FakeFortiOS
from test_execute import audit_lines, make_runtime, request

from netops_admin import engine, execute, mcp_server, notify, readiness
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.errors import Rejected
from netops_admin.request import parse_request

# A FortiOS plan also binds snapshot_input and secret_digest, so its digest differs from
# the one of 1.0.10-1.0.13 on purpose (a preview of 1.0.13 is never approvable after the upgrade: plan_changed)
FORTIOS_1013 = "72f85c581357136f1e2f9f457cb42555b76d78e06c2edaa3685fee3873858823"
# FortiOS plans in 1.0.14–1.0.17 bound snapshot_input "redacted-v1". Version 1.0.18 binds "redacted-v2",
# which intentionally changes the digest while preserving the other bound content. A redacted-v1 plan
# ends with redaction_version_changed.
FORTIOS_REDACTED_V1 = "b9d8269c081cdeb629b0b5e100d1939f764d4c66f6446e2e60cfed8b66a438b7"
GOLDEN = {
    ("fortios", None): "fa0b4f4e46b5ef7ca877563143c8a4bc13d8e6398bbda5bf48c133e0a3e820e8",
    ("exos", "33.7.1.6"): "ca1f629e4945153c5122ffe462354ab79cfb6db008f9ad8ea266b4d20d4c95ba",
    ("exos", "33.6.1.14"): "4a54b93d07e0e0d6e0c8f59d843d456c8e6838d33c19eae3cb2b1d44fc2efae9",
}


def _plan(platform, snapshot, firmware=None):
    fields = {} if platform == "fortios" else {"table": "vlan", "key": "guest", "changes": {"tag": 3000}}
    return engine.build_plan(platform, snapshot, parse_request(request_bytes(**fields)), firmware=firmware,
                             device="lab")


def _content_1011(plan, snapshot_input="redacted-v2"):
    """The digest of 1.0.10 and 1.0.11, written out independently of engine.plan_digest (a FortiOS plan of 1.0.14 adds
    its snapshot input form and its secret digest, None for a file without a key)."""
    bound = {"device": plan["device"], "platform": plan["platform"], "firmware": plan["firmware"],
             "commands": plan["commands"], "inverse": plan["inverse"],
             "before": plan["predicted"]["before"], "after": plan["predicted"]["after"]}
    if plan["platform"] == "fortios":
        bound.update(snapshot_input=snapshot_input, secret_digest=plan["secret_digest"])
    return engine._digest(bound)


@pytest.mark.parametrize(("platform", "firmware"), sorted(GOLDEN, key=str))
def test_tested_plans_keep_the_golden_digest(platform, firmware, fortios_snapshot, exos_snapshot):
    plan = _plan(platform, fortios_snapshot if platform == "fortios" else exos_snapshot, firmware)
    assert plan["firmware_support"]["status"] == "tested"
    assert plan["firmware_support"]["message"] is None
    assert plan["plan_sha256"] == GOLDEN[(platform, firmware)] == _content_1011(plan)
    assert plan["plan_sha256"] != FORTIOS_1013


def test_the_redacted_v1_form_differs_only_in_its_snapshot_input(fortios_snapshot):
    """The golden FortiOS digest changed only by the switch to redaction version 2: the same content with
    snapshot_input redacted-v1 has the digest of 1.0.14-1.0.17, and such a plan needs a new preview."""
    plan = _plan("fortios", fortios_snapshot)
    assert plan["snapshot_input"] == fortios_redact.SNAPSHOT_INPUT == "redacted-v2"
    assert _content_1011(plan, "redacted-v1") == FORTIOS_REDACTED_V1
    old = dict(plan, snapshot_input="redacted-v1", plan_sha256=FORTIOS_REDACTED_V1)
    with pytest.raises(Rejected) as caught:
        engine._read_plan(old)
    assert caught.value.reason_codes == ["redaction_version_changed"]


@pytest.mark.parametrize("firmware", ["33.7.2", "33.6.1", "32.6.2.68"])
def test_untested_plan_binds_its_status_in_the_digest(firmware, exos_snapshot):
    plan = _plan("exos", exos_snapshot, firmware)
    support = plan["firmware_support"]
    assert support["status"] == "untested" and support["device_version"] == firmware
    # the profile versions and the builds with live Admin evidence of the table (live_admin_builds, 1.0.19)
    assert support["tested_versions"] == ["33.7.1.6", "33.6.1.14", "33.7.1.6-patch1-11",
                                          "4220-12P-4X-SwitchEngine 33.7.1.6-patch1-32"]
    assert support["message"] is None  # No qualifying sentence
    content = _content_1011(plan)
    assert plan["plan_sha256"] != content
    unbound = json.loads(json.dumps(plan))
    unbound["firmware_support"] = dict(support, status="tested", message=None)
    assert engine.plan_digest(unbound) == content
    assert plan["plan_sha256"] == engine.plan_digest(plan)
    assert engine._read_plan(plan) is plan


def test_untested_plan_without_its_support_status_is_not_accepted(exos_snapshot):
    plan = _plan("exos", exos_snapshot, "33.7.2")
    stripped = {name: value for name, value in plan.items() if name != "firmware_support"}
    with pytest.raises(Rejected) as caught:
        engine._read_plan(stripped)
    assert caught.value.reasons == ["plan content does not match its plan_sha256"]
    forged = dict(plan, firmware_support=dict(plan["firmware_support"], status="tested", message=None))
    with pytest.raises(Rejected):
        engine._read_plan(forged)
    malformed = dict(plan, firmware_support={"status": "untested"})
    with pytest.raises(Rejected) as caught:
        engine._read_plan(malformed)
    assert caught.value.reasons == ["plan holds a value of the wrong type"]


def test_a_journaled_plan_of_1011_without_firmware_support_stays_readable(exos_snapshot):
    plan = _plan("exos", exos_snapshot, "33.7.1.6")
    old = {name: value for name, value in plan.items() if name != "firmware_support"}
    assert engine._read_plan(old) is old
    assert engine.verify(old, exos_snapshot, expect="before")["result"] == "match"


def test_preview_and_apply_on_a_tested_build_report_tested(tmp_path):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    preview = execute.preview(runtime, "lab", request())
    assert preview["firmware_support"]["status"] == "tested"
    record = execute.apply(runtime, "lab", request(), expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed"
    assert mcp_server.summary(record)["firmware_support"]["status"] == "tested"
    start = next(event for event in audit_lines(tmp_path) if event["event"] == "start")
    assert start["firmware_tested"] is True
    title, body = notify.message(record)
    assert "warning" not in body


def test_untested_build_preview_hash_approves_the_apply(tmp_path):
    device = type("Untested", (FakeFortiOS,), {"firmware": ("8.0.0", "0168")})()
    runtime = make_runtime(tmp_path, device)
    preview = execute.preview(runtime, "lab", request())
    assert preview["result"] == "ready" and preview["firmware_support"]["status"] == "untested"
    tested_preview = execute.preview(make_runtime(tmp_path / "tested", FakeFortiOS()), "lab", request())
    assert tested_preview["commands"] == preview["commands"]
    assert tested_preview["plan_sha256"] != preview["plan_sha256"]
    record = execute.apply(runtime, "lab", request(), expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record
    summary = mcp_server.summary(record)
    assert summary["firmware_support"] == preview["firmware_support"]
    status = runtime.store.operation(record["change_id"])
    assert mcp_server.summary(status)["firmware_support"]["status"] == "untested"
    title, body = notify.message(record)
    assert "warning" not in body and "tested" not in body
    assert not any("tested" in check or "verification" in check for check in preview["prechecks"])


def test_doctor_lists_untested_operations_and_the_t1_limit():
    operations = readiness._operations("fortios", "8.0.2 build0251")
    assert operations["firewall address"] == "create update delete"
    assert operations["firewall addrgrp"] == "create update delete"
    # The webhook safeguard has a REST inverse for DHCP reservations (the T1 limit applies to no table now)
    assert operations["system dhcp server/reserved-address"] == "create update delete"
    assert operations["system dns-database/dns-entry"] == "create update delete"
    support = readiness._firmware_support("fortios", "8.0.2 build0251")
    assert support["firewall address"]["status"] == "tested"
    assert support["firewall addrgrp"]["status"] == "untested"
    assert support["system dhcp server/reserved-address"]["status"] == "untested"
    older = readiness._operations("fortios", "7.6.9 build4000")
    assert older["system dhcp server/reserved-address"] == "create update delete"


def test_doctor_preserves_the_legacy_platform_operations():
    from netops_admin.profiles import load_profiles

    from netops_admin import oneshot, plugin_host
    cisco_routing = plugin_host.cisco_layer("plan.cisco_routing")
    profiles = load_profiles()
    routing = cisco_routing.profile_keys()
    listed = {}  # the whole platform list of each (platform, firmware) once; every table of it is still checked

    def operations_of(platform, firmware):
        if (platform, firmware) not in listed:
            listed[platform, firmware] = readiness._operations(platform, firmware)
        return listed[platform, firmware]

    assert profiles[("ios", "l2-guard")].measured is False
    assert profiles[("iosxe", "vrf")].measured is True
    for (platform, table), profile in sorted(profiles.items()):
        if platform == "fabric_engine":
            continue
        operations = profile.action or " ".join(profile.ops)
        action = oneshot.kind(profile, platform)
        for firmware in (profile.versions[0], "99.9.9"):
            shown = operations_of(platform, firmware)[table]
            for text in ("untested", "live verification", "automated tests only", "profile_not_measured"):
                assert text not in shown, (platform, table, shown)
            if action:
                assert shown == f"{operations} (one-shot, without a safeguard)"
            elif (platform, table) == ("nxos", "port-bounce"):
                assert shown == f"{operations} (with a safeguard)"
            elif (platform, table) in routing or not profile.measured:
                assert shown == operations, (platform, table, shown)
    assert readiness._operations("fortios", "7.6.8 build3744")["system admin"] == "update"
    assert "safeguard_no_rest_inverse" in readiness._operations("fortios", "8.0.2 build0251")["system admin"]
    assert readiness._operations("junos", "26.2R1.7")["inline-power"] == "poe-cycle (one-shot, without a safeguard)"


@pytest.mark.parametrize("firmware", ["9.3.1.0", "9.3.3.0"])
def test_doctor_lists_available_fabric_engine_operations(firmware):
    from netops_admin.profiles import load_profiles

    live = {
        "isis": "update",
        "local-account": "create",
        "smlt": "update (paired approval)",
        "snmpv3-user": "create",
        "spbm": "update",
        "startup-config": "save (separate approval)",
        "system-name": "update",
        "virtual-ist": "create update delete (paired approval)",
        "vlan": "create delete",
    }
    unavailable = {table: "automated tests only" for platform, table in load_profiles()
                    if platform == "fabric_engine" and table not in live}
    assert unavailable["bgp-neighbor"] == "automated tests only"
    assert readiness._operations("fabric_engine", firmware) == {
        **live, **unavailable,
        "fabric-engine-restore": "guarded running restore or maintenance preview (operator CLI)",
    }


def test_doctor_report_carries_firmware_support(tmp_path):
    report = readiness.doctor(make_runtime(tmp_path, FakeFortiOS()), "lab")
    assert report["firmware"] == "8.0.0 build0167"
    assert report["firmware_support"]["firewall address"]["status"] == "tested"
    assert set(report["firmware_support"]) == set(report["operations"])


def test_tool_descriptions_omit_operation_qualification():
    import asyncio

    fastmcp = pytest.importorskip("fastmcp")

    async def run():
        async with fastmcp.Client(mcp_server.mcp) as client:
            return {tool.name: tool for tool in await client.list_tools()}

    tools = asyncio.run(run())
    # The field is named, but no instruction or description qualifies a firmware or function
    qualifying = ("untested", "show the warning", "tested version", "live verification", "verified scope",
                  "is not among the versions", "may or may not", "firmware outside", "measur", "qualif",
                  "unverified function", "without a live")
    for name in ("admin_preview", "admin_apply", "admin_status", "admin_doctor"):
        assert "firmware_support" in tools[name].description, name
        assert not any(text in tools[name].description.lower() for text in qualifying), name
    assert not any(text in mcp_server.INSTRUCTIONS.lower() for text in qualifying)
    assert "Unmeasured operations are refused" not in tools["admin_schema_apply"].description


def test_profile_operation_uses_the_snapshot_and_keeps_identity_out_of_the_plan(fortios_snapshot):
    from netops_admin import config, profiles
    from netops_core import platforms

    catalog = profiles.load_profiles()
    expected = ("fortios", "exos", "eos", "ios", "iosxe", "fortiadc", "nxos", "junos", "ruckus",
                "fabric_engine", "ruckus_zoneflex", "linux")
    assert tuple(platforms.ADMIN_PROFILES) == profiles.PLATFORMS == config.ADMIN_PLATFORMS == expected
    assert (len(catalog), sum(len(p.ops) for p in catalog.values())) == (461, 949)
    change = parse_request(request_bytes())
    plan, selected = engine.build_plan_with_operation("fortios", fortios_snapshot, change, device="lab")
    assert selected.profile.table == change.table and selected.operation == change.op
    assert selected.identity == platforms.device_identity("fortios", "8.0.0 build0167", "FortiGate-80F")
    assert plan == _plan("fortios", fortios_snapshot)
    assert plan["plan_sha256"] == GOLDEN["fortios", None]


@pytest.mark.parametrize("firmware", [None, "", b"unreadable"])
def test_profile_operation_unknown_firmware(firmware):
    from netops_admin.profiles import profile_operation

    selected = profile_operation("fortios", "firewall address", firmware, "create")
    assert selected.support()["status"] == "unknown"
    assert selected.support()["device_version"] is None


@pytest.mark.parametrize("firmware", ["garbage", "v?"])
@pytest.mark.parametrize("platform", ["fortios", "exos", "eos", "ios", "iosxe", "fortiadc", "nxos", "junos", "ruckus",
                                      "fabric_engine", "ruckus_zoneflex", "linux"])
def test_profile_operation_unreadable_version_text(platform, firmware):
    """An unreadable version string never raises. It is a mismatch, as firmware_support of 1.0.22 reports it for the
    same profile (netops_core.tested: only a missing or non-text version is unknown)."""
    from netops_admin.profiles import firmware_support, load_profiles, profile_operation

    table = sorted(table for name, table in load_profiles() if name == platform)[0]
    selected = profile_operation(platform, table, firmware, "update")
    support = selected.support()
    assert support == firmware_support(selected.profile, firmware)
    assert support["status"] == "untested" and support["device_version"] == firmware
    assert selected.identity.version == firmware
    assert selected.identity.build is None or selected.identity.build.value == "not_applicable"


# -- the Ruckus gate: only a measured profile passes it without an accepted version ------------------------------------
@pytest.mark.parametrize(("platform", "firmware", "table", "status"), [
    ("ruckus_zoneflex", "104.0.0.0.1347", "ntp", "tested"),
    ("ruckus_zoneflex", "104.0.0.0.1347", "management-access", "tested"),
    ("ruckus", "200.15.6.212 build 27", "aaa-server", "untested"),
    ("ruckus", "200.15.6.212 build 27", "wlan-tuning", "tested")])
def test_the_ruckus_gate_passes_only_measured_tables(platform, firmware, table, status):
    from netops_core import admin_gate

    support = readiness._firmware_support(platform, firmware)[table]
    assert (support["status"], support["device_version"]) == (status, firmware)
    enforce = {"admin_gate": "enforce", "admin_gate_source": "default"}
    answer = admin_gate.check(admin_gate.CHANGE, support, enforce, None, platform=platform)
    if status == "tested":
        assert answer == {"gate": "allowed", "gate_basis": "tested"}
    else:
        assert answer["gate"] == "refused (firmware_not_verified)" and answer["gate_basis"] is None


def test_aaa_server_of_the_r610_is_refused_without_an_accepted_version(tmp_path):
    from netops_admin import gate
    from test_ruckus_e23 import change, lab

    runtime, device = lab(tmp_path)
    with gate.use(gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "enforce"})):
        answer = execute.preview(runtime, "ap", change("aaa-server", "radius-auth", port=1645))
    assert answer["result"] == "refused" and answer["reason_codes"] == ["firmware_not_verified"]
    assert "plan_sha256" not in answer and answer["firmware_support"]["status"] == "untested"
    assert device.sent == []
