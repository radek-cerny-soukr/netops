"""Audit projection and Helper ledger through actual files and locks."""
from datetime import datetime, timezone
import fcntl
import json
import os
from types import SimpleNamespace

import pytest

from netops_admin import audit_projection
from netops_admin.audit import AuditLog
from netops_helper.backup import ledger

PIN = "SHA256:" + "a" * 43
IDENTITY = ["192.0.2.1", 22, PIN]
ID = "1" * 32
CANARY = "sensitive-detail-from-audit"


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(autouse=True)
def small_store(monkeypatch):
    """publication sees a small fixed filesystem, not the test tmpfs."""
    from netops_helper.history import store

    monkeypatch.setattr(store, "BUDGET_BYTES", 64 * 1024 * 1024)
    monkeypatch.setattr(store, "FREE_MINIMUM_BYTES", 4 * 1024 * 1024)
    monkeypatch.setattr(store, "_filesystem", lambda _: (512 * 1024 * 1024, 256 * 1024 * 1024))


@pytest.fixture
def audit(tmp_path, monkeypatch):
    directory = tmp_path / "admin"
    directory.mkdir(mode=0o700)
    path = directory / "operations.jsonl"
    path.touch(mode=0o640)
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(tmp_path / "history"))
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "config-history"))
    edits = iter(range(1, 1000))

    def config(identity=IDENTITY):
        address, port, pin = identity
        config_file = directory / "config.json"
        config_file.touch(mode=0o600)
        config_file.write_text(json.dumps({"version": 1, "audit_file": str(path), "devices": {
            "switch": {"address": address, "port": port, "host_key_fingerprint": pin},
        }}))
        # An administrator's later edit has a later modification time. Two rewrites of equal size within one tick
        # of the kernel's file clock (4 ms at HZ=250) would keep the configuration revision unchanged.
        stamp = config_file.stat().st_mtime_ns + next(edits) * 1_000_000_000
        os.utime(config_file, ns=(stamp, stamp))

    config()
    return SimpleNamespace(directory=directory, path=path, config=config, identities={"switch": IDENTITY},
                           auth=SimpleNamespace(alias="switch", host=IDENTITY[0], port=22, host_key_fingerprint=PIN))


def project(audit, when, expected=None):
    expected = expected or ledger.read_cursor()
    return audit_projection.read_projection(audit.directory, expected.size, clock=lambda: when, owner=os.geteuid())


def publish(audit, when):
    expected = ledger.read_cursor()
    return ledger.publish(project(audit, when, expected), expected, audit.identities)


def event(audit, kind, at, **fields):
    data = {"at": iso(at), "event": kind, "device": "switch", "change_id": ID, **fields}
    with audit.path.open("ab") as out:
        fcntl.flock(out, fcntl.LOCK_EX)
        out.write(json.dumps(data).encode() + b"\n")


def correlate(audit, base, other):
    return ledger.correlate(audit.auth, iso(base), iso(other))


def test_lab_change_event_survives_projection_and_ledger_publication(audit, monkeypatch):
    publish(audit, 100)
    event(audit, "start", 120, op="create")
    monkeypatch.setattr("netops_admin.audit.now_utc", lambda: iso(121))
    AuditLog(audit.path).event("change", device="switch", change_id=ID, request_id=CANARY,
                               plan_sha256="a" * 64, lab_measurement=True)
    event(audit, "result", 125, status="finished", result="confirmed")
    raw = project(audit, 160)
    assert CANARY.encode() not in raw
    change = json.loads(raw)["events"][1]
    assert change == {"event": "change", "at": iso(121), "device": "switch", "change_id": ID}
    assert publish(audit, 160) == {"status": "enabled", "continuity": True}
    assert correlate(audit, 110, 140) == {
        "status": "admin_operation_in_window", "admin_operation_in_window": [ID]}


def test_recovery_reopens_original_change_id_and_intersects_window(audit):
    publish(audit, 100)
    event(audit, "start", 106, op="apply", key=CANARY)
    event(audit, "result", 111, status="finished", result="applied")
    event(audit, "step", 120, step="recovery_start", detail=CANARY)
    event(audit, "step", 127, step="appears-restored")
    assert CANARY.encode() not in project(audit, 150)
    assert publish(audit, 150)["continuity"]
    assert correlate(audit, 130, 141)["reason"] == "operation_unfinished"
    event(audit, "result", 158, status="finished", result="recovered")
    assert publish(audit, 170)["continuity"]
    assert correlate(audit, 135, 147) == {
        "status": "admin_operation_in_window", "admin_operation_in_window": [ID]}
    assert correlate(audit, 165, 175)["reason"] == "ledger_stale"
    assert correlate(audit, 163, 164)["reason"] == "time_ambiguous"


def test_truncation_rotation_and_alias_reassignment_reset_coverage(audit):
    assert publish(audit, 100) == {"status": "enabled", "continuity": False}
    event(audit, "administrative", 105, action="observed")
    assert publish(audit, 150)["continuity"]
    assert correlate(audit, 120, 130)["status"] == "no_admin_operation"
    audit.path.write_bytes(b"")
    assert not publish(audit, 160)["continuity"]
    assert correlate(audit, 120, 130)["reason"] == "coverage_after_base"
    audit.config(["192.0.2.9", 22, PIN])
    assert not publish(audit, 180)["continuity"]
    assert correlate(audit, 170, 175)["reason"] == "identity_mismatch"
    audit.config()
    assert not publish(audit, 200)["continuity"]
    assert correlate(audit, 170, 175)["reason"] == "coverage_after_base"
    audit.path.rename(audit.path.with_suffix(".old"))
    audit.path.touch(mode=0o640)
    assert not publish(audit, 220)["continuity"]


def test_shared_lock_and_concurrent_publication(audit):
    expected = ledger.read_cursor()

    def checked_clock():
        with audit.path.open("rb") as contender:
            with pytest.raises(BlockingIOError):
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return 100

    older = audit_projection.read_projection(audit.directory, expected.size, clock=checked_clock, owner=os.geteuid())
    newer = project(audit, 110, expected)
    assert ledger.publish(newer, expected, audit.identities)["status"] == "enabled"
    assert ledger.publish(older, expected, audit.identities)["status"] == "superseded"
    assert publish(audit, 160)["continuity"]
    assert correlate(audit, 114, 140)["reason"] == "coverage_after_base"
    assert correlate(audit, 120, 140)["status"] == "no_admin_operation"


def test_partial_tail_symbolic_links_and_bad_owner_are_unavailable(audit, tmp_path, monkeypatch):
    publish(audit, 100)
    audit.path.write_bytes(b'{"incomplete":')
    assert json.loads(project(audit, 125))["complete_tail"] is False
    assert publish(audit, 125)["status"] == "unavailable"
    assert correlate(audit, 110, 118)["reason"] == "audit_unreadable"
    audit.path.unlink()
    external = tmp_path / "external"
    external.touch(mode=0o600)
    audit.path.symlink_to(external)
    assert json.loads(project(audit, 150))["admin"] == "unavailable"
    audit.path.unlink()
    audit.path.touch(mode=0o600)
    assert json.loads(audit_projection.read_projection(audit.directory, owner=os.geteuid() + 1))["admin"] == "unavailable"
    (audit.directory / "config.json").unlink()
    assert publish(audit, 170)["status"] == "disabled"
    assert correlate(audit, 110, 118)["reason"] == "admin_disabled"


def test_rotation_during_audit_projection_cannot_publish_coverage(audit):
    publish(audit, 100)

    def rotate_clock():
        audit.path.rename(audit.path.with_suffix(".archive"))
        audit.path.touch(mode=0o640)
        return 130

    cursor = ledger.read_cursor()
    raw = audit_projection.read_projection(audit.directory, cursor.size, clock=rotate_clock, owner=os.geteuid())
    assert json.loads(raw)["admin"] == "unavailable"
    assert ledger.publish(raw, cursor, audit.identities)["status"] == "unavailable"
    assert correlate(audit, 110, 120)["reason"] == "audit_unreadable"


def test_window_opens_when_the_base_read_starts(audit):
    """an Admin change while the base backup is read lies inside the window."""
    publish(audit, 50)
    event(audit, "start", 120, op="apply")
    event(audit, "result", 125, status="finished", result="applied")
    assert publish(audit, 300)["continuity"]
    in_window = {"status": "admin_operation_in_window", "admin_operation_in_window": [ID]}
    # The base read started at 100 and was stored at 160; the change at 120-125 may be missing from it.
    assert ledger.correlate(audit.auth, iso(100), iso(200), base_captured_at=iso(160)) == in_window
    # A window opened at the stored time misses the operation; this was the false finding.
    assert ledger.correlate(audit.auth, iso(160), iso(200))["status"] == "no_admin_operation"
    assert ledger.correlate(audit.auth, None, iso(200), base_captured_at=iso(160)) == {
        "status": "admin_correlation_unavailable", "reason": "time_ambiguous"}
    assert ledger.correlate(audit.auth, iso(100), iso(200), base_captured_at=iso(90))["reason"] == "time_ambiguous"
    assert ledger.correlate(audit.auth, iso(100), iso(200), base_captured_at=iso(200))["reason"] == "time_ambiguous"
    # Coverage must reach back before the start of the read, not only before it was stored.
    assert ledger.correlate(audit.auth, iso(52), iso(200), base_captured_at=iso(160))["reason"] == "coverage_after_base"
    assert ledger.correlate(audit.auth, iso(117), iso(200), base_captured_at=iso(160))["reason"] == "time_ambiguous"


def test_admin_audit_emitters_survive_projection_and_ledger_publication(audit, monkeypatch):
    import ast
    from pathlib import Path

    from netops_admin import plugin_host
    exos_maintenance = plugin_host.xt_layer("adapter.exos_maintenance")
    exos_restore = plugin_host.xt_layer("adapter.exos_restore")
    from netops_admin.audit import EVENT_FIELDS

    exos_events = {exos_maintenance.KIND, exos_restore.KIND}
    kinds = set(exos_events)
    # Admin also emits audit events inside its Fortinet plugin operations.
    from netops_core import plugins
    roots = (Path(audit_projection.__file__).parent, Path(plugins.__file__).parent / "ft")
    for path in (path for root in roots for path in root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        constants = {target.id: statement.value for statement in tree.body if isinstance(statement, ast.Assign)
                     for target in statement.targets if isinstance(target, ast.Name)}
        for call in ast.walk(tree):
            if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute)
                    or call.func.attr != "event"):
                continue
            kind = call.args[0]
            if isinstance(kind, ast.Name):
                if path.stem == "exos_maintenance" and kind.id == "event":
                    continue  # Exercise both call paths of the maintenance emitter below.
                kind = constants[kind.id]
            kinds.add(ast.literal_eval(kind))
    assert kinds == EVENT_FIELDS.keys()

    sample = {"device": "switch", "change_id": ID, "changeset_id": "example-change", "run": "1" * 16,
              "phase": "apply", "state": "confirmed", "result": "confirmed", "status": "finished",
              "step": "readback", "op": "create", "table": "firewall address", "platform": "fortios",
              "reason_code": "reference_unavailable", "action": "observed", "request_id": CANARY,
              "reason_codes": [CANARY], "steps": [{"reason": CANARY}], "notification": CANARY}
    monkeypatch.setattr("netops_admin.audit.now_utc", lambda: iso(120))
    log = AuditLog(audit.path)
    for kind in sorted(kinds - exos_events):
        log.event(kind, **{field: sample[field] for field in EVENT_FIELDS[kind] & sample.keys()})
    runtime = SimpleNamespace(audit=log)
    device = SimpleNamespace(name="switch")
    exos_maintenance._audit(runtime, device, "restart", "0" * 64, "started")
    exos_maintenance._audit(runtime, device, "restore", "0" * 64, "started", event=exos_restore.KIND)

    raw = project(audit, 160)
    assert CANARY.encode() not in raw
    events = json.loads(raw)["events"]
    # Approval is private to Admin and does not describe a device operation.
    assert "approval" in kinds
    assert {item["event"] for item in events} == kinds - {"approval"}
    assert next(item for item in events if item["event"] == "changeset-start") == {
        "event": "changeset-start", "at": iso(120), "device": None, "change_id": None,
        "changeset_id": "example-change", "phase": "apply", "run": "1" * 16,
    }
    assert publish(audit, 160)["status"] == "enabled"
    assert ledger.read_cursor().size == audit.path.stat().st_size


def test_exos_maintenance_audit_preserves_the_operation_window(audit, monkeypatch):
    from netops_admin import plugin_host
    exos_maintenance = plugin_host.xt_layer("adapter.exos_maintenance")

    runtime = SimpleNamespace(audit=AuditLog(audit.path))
    device = SimpleNamespace(name="switch")
    assert publish(audit, 100)["status"] == "enabled"
    monkeypatch.setattr("netops_admin.audit.now_utc", lambda: iso(120))
    exos_maintenance._audit(runtime, device, "restart", "0" * 64, "started")
    assert publish(audit, 180)["status"] == "enabled"
    assert ledger.correlate(audit.auth, iso(140), iso(160))["reason"] == "operation_unfinished"
    monkeypatch.setattr("netops_admin.audit.now_utc", lambda: iso(150))
    exos_maintenance._audit(runtime, device, "restart", "0" * 64, "restarting")
    assert publish(audit, 190)["status"] == "enabled"
    assert ledger.correlate(audit.auth, iso(140), iso(170)) == {
        "status": "admin_operation_in_window", "admin_operation_in_window": []}
