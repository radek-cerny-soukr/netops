"""Synthetic inputs and pinned Admin 1.0.23 results, including the original refusal details."""
from dataclasses import asdict
import json
from pathlib import Path
from types import SimpleNamespace as Record

import pytest

from netops_core import admin_gate as gate, readiness
from netops_core.api import Rejected
from netops_core.plugins.ft.plan import fortios, readiness as ft
from netops_core.profile_support import LiveBuilds

EXPECTED = json.loads(Path(__file__).with_name("readiness_expected.json").read_text())
ENROLL = json.loads(Path(__file__).with_name("enrollment_expected.json").read_text())
FW = "7.6.8 build3744"
NEW = "8.0.2 build0251"
SUPPORT = {"status": "untested", "device_version": FW}


def refused(name, function, *args, **kwargs):
    with pytest.raises(Rejected) as caught:
        function(*args, **kwargs)
    exc = caught.value
    assert [exc.reasons, exc.reason_codes, exc.reason_details] == EXPECTED[name]


@pytest.mark.parametrize("raw", ['{"document":{"schema":"netops-security-modes-1","admin_gate":"warn"}}', "{"])
def test_mode(raw):
    value = gate.requested(gate.environment_input(raw), "enforce")
    assert gate.modes("edge", value) == EXPECTED[raw]


def test_parameter():
    with pytest.raises(gate.InvalidParameter) as caught:
        gate.check_parameter("warn")
    assert str(caught.value) == EXPECTED["invalid"]


@pytest.mark.parametrize("kind,support,accept", [
    ("change", SUPPORT, None), ("clear", SUPPORT, True), ("undo", None, None),
    ("other", None, None), ("action", {"status": "tested"}, None),
])
def test_gate(kind, support, accept):
    assert gate.check(kind, support, {}, accept) == EXPECTED[kind]


def test_doctor():
    ops = {"op": ("clear", {"status": "tested"})}
    assert gate.doctor("fortios", "edge", FW, {"t": SUPPORT}, ops) == EXPECTED["doctor"]
    assert gate.doctor("fortios", "edge", None, {}) == EXPECTED["unknown"]


def test_support():
    assert readiness._listed_support("fortios", FW, (FW,)) == EXPECTED["listed"]
    assert readiness._listed_support("fortios", None, ()) == EXPECTED["empty"]
    for platform in ("fortios", "fortiadc"):
        assert ft._clear_versions(platform) == {k: tuple(v) for k, v in EXPECTED[platform].items()}


def test_checks():
    report = readiness._Report()
    for args in (({"reason": "review"}, (), ()), (None, ["a"], ()), (None, (), [1]), (None, (), ())):
        readiness._device_state(report, *args)

    def refuse():
        raise Rejected(["no"], reason_codes=["denied"], reason_details=[{"a": 1}])

    report.attempt("probe", refuse)
    report.rights("rights", refuse)
    report.attempt("read", lambda: 1, str)
    report.skip("next")
    assert report.checks == EXPECTED["checks"]
    refused("identity", readiness._identity, None, "t", "k")
    refused("leftovers", readiness._no_leftovers, ["a", "b"])


def test_operations():
    profiles = {}
    for table, action in (("firewall address", None), ("port-bounce", "port-bounce"), ("example", None)):
        profiles["fortios", table] = Record(table=table, platform="fortios", ops=("create", "delete"),
                                            action=action, measured=True, versions=(FW,))
    ops = ft._operations("fortios", NEW, readiness._profiles("fortios", profiles))
    assert ops == EXPECTED["ops"]
    support = readiness._firmware_support("fortios", FW, profiles, name="FortiOS", builds=LiveBuilds({}, {}))
    assert support == EXPECTED["support"]
    device = Record(platform="fortios", vdom="root")
    assert ft._result(device, NEW, ops, support) == tuple(EXPECTED["scope"])


def test_probes():
    assert ft.fortiadc_probe("pool:99:rs:80") == tuple(EXPECTED["pool:99:rs:80"])
    refused("bad", ft.fortiadc_probe, "bad")
    for probe in ("certificate/group:1:new", "pool:99:rs:80"):
        assert ft.run("fortiadc", probe) == tuple(ENROLL[probe])
    device = Record(name="edge", schema={"vdoms": ["root"]})
    calibration = Record(objects={"firewall address": {"vdom": {"operations": {"create": ["subnet", "comment"]}}}})
    assert asdict(ft.schema_probe(device, calibration, "192.0.2.1/32", "abc", "abc")) == ENROLL["schema"]


STATUS = "Version: FortiGate-60F v7.6.8,build3744\nSerial-Number: FGTEXAMPLE0000001\nCurrent virtual domain: root\n"
TEXT = """#config-version=FGT60F-7.6.8-FW-build3744-000000:opmode=0:vdom=0
config system interface
 edit "port1"
  set ip 192.0.2.1 255.255.255.0
  set allowaccess ssh
 next
end
"""


def test_oneshot_proof():
    access = Record(fortios_version_record=lambda _: ("FortiGate-60F", "7.6.8", "3744"))
    snapshot = fortios.Snapshot(TEXT, requests=None)
    paths = ft.management_paths(snapshot, ["192.0.2.1"], None)
    identity = ft.identity(STATUS, FW, access=access)
    ft.verify_oneshot("w", "c", identity, identity)
    proof = ft.oneshot_proof(EXPECTED["binding"], "t", "w", "c", identity, paths)
    assert [proof(), paths] == EXPECTED["verified"]
    refused("same", ft.verify_oneshot, "w", "w", identity, identity)
    refused("vdom", ft.identity, STATUS.replace("root", "other"), FW, access=access)
    denied = fortios.Snapshot(TEXT.replace("allowaccess ssh", "allowaccess ping"), requests=None)
    refused("path", ft.management_paths, denied, ["192.0.2.1"], None)


def test_enrollment():
    assert readiness.profile_manifest([("a.json", b"{}"), ("notes.txt", b"ignored")]) == ENROLL["manifest"]
    assert ft.oneshot_certificate("proof", FW, "abc", "now") == ENROLL["certificate"]
    assert ft.oneshot_notice("edge", "abc") == ENROLL["notice"]
    report = {"ready": True, "firmware": FW}
    for result in ("sent", "failed"):
        assert ft._run_oneshot(report, "abc", notification_required=True, notification=result) == ENROLL[result]


def test_scope_and_legacy_match():
    expected = json.loads(Path(__file__).with_name("readiness_scope_expected.json").read_text())
    device = Record(management_sources=None, rescue_admin=None)
    assert ft._matched(device, {"binding": "legacy"}, "legacy") is expected["legacy"]
    assert ft._matched(device, {"binding": "other"}, "legacy") is expected["mismatch"]
    report = readiness._Report()
    readiness._local(report, "blocked", "unavailable", require_export=True, notify=None)
    assert report.checks == expected["local"]
    for role in ("standalone", "primary"):
        assert ft._prechecks(role) == expected[role]
    result = {"operations": {"port-bounce": "a", "b": "c"}, "firmware_support": {"poe-cycle": 1, "d": 2}}
    assert ft.oneshot_report(result) == expected["scope"]


ACCEPTANCE = {"document": {"schema": "netops-security-modes-1", "admin_gate_accept": [
    {"platform": "fortios", "firmware": FW, "devices": ["edge"], "reason": "reviewed", "accepted": "2025-01-01"}]}}
LOCAL = [("not-configured", False), ("not-configured", True), ("ok", True)]
MANIFEST = {"a.json": "one", "fortios-admin-trusthost.json": "two"}


def test_environment_limits_and_doctor():
    assert gate.environment_input(None) is ENROLL["absent"]
    assert gate.environment_input("{}" + " " * gate.MAX_INPUT).error == ENROLL["oversize"]
    missing = gate.parse(None)
    assert missing.error == ENROLL["missing"]
    assert gate.doctor("fortios", "edge", FW, {"t": SUPPORT}, value=missing) == ENROLL["error"]
    value = gate.parse(ACCEPTANCE)
    assert gate.doctor("fortios", "edge", FW, {"t": SUPPORT}, value=value) == ENROLL["accepted"]
    accept = gate.accepted("fortios", FW, "edge", value)
    assert gate.check("change", SUPPORT, gate.modes("edge", value), accept) == ENROLL["decision"]


def test_local_status_and_unexpected_errors():
    for (state, required), checks in zip(LOCAL, ENROLL["local"], strict=True):
        report = readiness._Report()
        readiness._local(report, state, None, require_export=required, notify=None)
        assert report.checks == checks

    def fail():
        raise ValueError("private fixture text")

    report = readiness._Report()
    report.attempt("probe", fail)
    report.rights("rights", fail)
    assert report.checks == ENROLL["masked"]


def test_oneshot_boundaries():
    for legacy in (False, True):
        assert list(ft.binding(MANIFEST, legacy_fortios=legacy)) == ENROLL["binding-" + str(legacy)]
    assert ft.require_oneshot(Record(platform="fortios", schema=None)) is None
    with pytest.raises(Rejected) as caught:
        ft.require_oneshot(Record(platform="fortios", schema={}))
    for error, name in [(caught.value, "schema-device"), (ft.management_read_refusal(), "management")]:
        assert [error.reasons, error.reason_codes, error.reason_details] == ENROLL[name]
    write, *checks = ENROLL["skipped"]
    assert list(ft.skipped_checks(write, ["firmware", "audit policy"])) == checks
    assert ft._run_oneshot({"ready": False, "firmware": FW}) == ENROLL["not-ready"]
    assert ft._run_oneshot({"ready": True, "firmware": FW}, "abc", notification_required=False) == ENROLL["optional"]


def test_role_supplies_command_classification():
    commands = {"cli:inspect": gate.NOT_GATED, "mcp:update": gate.GATED}
    assert gate.check("cli:inspect", None, {}, None, commands=commands) == EXPECTED["undo"]
    assert gate.check("mcp:update", SUPPORT, {}, None, commands=commands) == EXPECTED["change"]
    assert gate.classification("cli:missing", commands=commands) is None
    assert gate.classification("change", commands=commands) == gate.GATED
