"""Configuration policies at the Helper boundary, replayable against the previous source tree."""
from contextlib import nullcontext
from dataclasses import replace
import hashlib
import json
from types import SimpleNamespace

import pytest

from netops_core import audit_fields
from netops_helper import configuration, engine, plugin_host
from netops_helper.backup import backup, drift, ledger
from test_engine_config_parity import ADC_CONFIG, FORTIADC_STATUS
from test_error_branches_helper_config_read import (  # noqa: F401
    CONFIG, STATUS, _device, _fortiadc, _fortios, _no_snapshots, _sent,
)

BASE = "cfg_" + "1" * 32
OTHER = "cfg_" + "2" * 32
AT = "2024-01-02T03:04:05Z"


def fingerprint(record_property, *values):
    """Include key order in the replay receipt without publishing the captured text."""
    data = json.dumps(values, separators=(",", ":")).encode()
    record_property("ordered_sha256", hashlib.sha256(data).hexdigest())


@pytest.mark.parametrize("platform,enabled", [("fortiadc", False), ("fortiadc", True), ("exos", False)])
def test_archive_access_precedes_lock_and_read(monkeypatch, platform, enabled, record_property):
    calls = []
    auth = SimpleNamespace(alias="fixture")

    def require(target, requested, right):
        assert target is auth
        calls.append((requested, right))

    def capture(target, stored, section, include_all, **options):
        assert target is auth
        calls.append(("read", stored, section, include_all, options))
        return dict(history_retained=True, configuration_complete=True, snapshot_id=BASE, captured_at=AT)

    monkeypatch.setattr(configuration, "require", require)
    monkeypatch.setattr(configuration, "fortiadc_history_enabled", lambda target: calls.append("key") or enabled)
    monkeypatch.setattr(configuration, "_history_directory", lambda *args: calls.append("directory") or "archive")
    monkeypatch.setattr(backup, "_capture_slot", lambda directory: calls.append("lock") or nullcontext())
    monkeypatch.setattr(configuration, "backup_started", lambda: calls.append("started") or nullcontext())
    monkeypatch.setattr(engine, "_config_read", capture)
    result = backup.capture(auth, {"platform": platform})
    prefix = [(platform, "read"), (platform, "compare")]
    if platform == "fortiadc":
        prefix.append("key")
    if platform == "fortiadc" and not enabled:
        assert type(result) is backup.RefusedBackup
        assert calls == prefix
        assert result["error_code"] == "fortiadc_backup_key_missing"
        assert result["status"] == "failed" and result["history_retained"] is False
    else:
        assert calls == [*prefix, "directory", "lock", "started",
                         ("read", platform, "all", True, dict(limit=1, redaction="full",
                                                             include_defaults=enabled, persist=True))]
        assert result["status"] == "complete" and result["snapshot_id"] == BASE
    fingerprint(record_property, result, calls)


@pytest.mark.parametrize("platform,reason,code", [
    ("fortiadc", "visibility", "config_snapshot_incomparable"),
    ("fortiadc", "storage", "backup_unavailable"),
    ("exos", "scope", "config_snapshot_incomparable"),
    ("exos", "storage", "backup_unavailable"),
])
def test_drift_failure_withholds_details(monkeypatch, platform, reason, code, record_property):
    auth = SimpleNamespace(alias="fixture", configuration_limits=None)
    calls = []

    def compare(target, left, right, **options):
        calls.append((left, right, options["platform"], options["disk_only"]))
        if reason == "storage":
            raise OSError("private archive detail")
        raise ValueError(configuration.FORTIADC_VISIBILITY_MISMATCH if reason == "visibility"
                         else configuration.INCOMPARABLE)

    monkeypatch.setattr(configuration, "require", lambda target, requested, right: calls.append(right))
    monkeypatch.setattr(configuration, "scope", lambda *args: ())
    monkeypatch.setattr(configuration, "capture", lambda *args, **kwargs: nullcontext())
    monkeypatch.setattr(configuration, "compare", compare)
    result = drift.compare(auth, dict(platform=platform, base_snapshot=BASE, other_snapshot=OTHER))
    assert calls == ["read", "compare", (BASE, OTHER, platform, True)]
    expected = dict(target="fixture", platform=platform, device_output_trust="untrusted",
                    ok=False, status="incomplete", error_code=code)
    assert list(result.items()) == list(expected.items())
    fingerprint(record_property, result, calls)


@pytest.mark.parametrize("kind", ["exos-maintenance", "exos-restore"])
def test_operation_intervals_and_projected_fields(kind, record_property):
    start = dict(event=kind, device="fixture", change_id=None, at=AT, action="save", status="started")
    end = dict(start, at="2024-01-02T03:04:07Z", status="confirmed")
    for event in (start, end):
        ledger._event(event)
    at = ledger._timestamp(AT)
    intervals = ledger._intervals([start, end], at + 2)
    assert intervals == (([(at, at + 2, None)], [at, at + 2]), None)
    for field in ("action", "status"):
        partial = {key: value for key, value in start.items() if key != field}
        ledger._event(partial)
        assert ledger._intervals([partial], at) == (None, "audit_unreadable")
    for invalid in (dict(start, op="foreign"), dict(start, event="delivery"), dict(start, event="unknown")):
        with pytest.raises(ValueError, match="^invalid ledger event$"):
            ledger._event(invalid)
    fingerprint(record_property, intervals)


def test_versions_identity_and_scope(record_property):
    modules = configuration._VERSION_MODULES
    assert modules["exos"] == ("config_exos_adapter", "config_exos")
    assert modules["fabric_engine"] == ("config_fabric_engine_adapter",)
    assert modules["ruckus_unleashed"] == ("ruckus_profile",)
    versions = [configuration.profile_redaction_version(platform, profile) for platform, profile in (
        ("ruckus_unleashed", "ruckus_unleashed-allowlisted-1"), ("ruckus_unleashed", "ruckus_unleashed-full-2"),
        ("fortios", configuration.PROFILE), ("fortios", "fortios-full-3:" + "a" * 64), ("exos", "current"))]
    assert versions == [1, 2, 1, 2, 2]
    snapshot = SimpleNamespace(section="all", firmware=("model", "build"), include_defaults=False,
                               profile="current", metadata=(("config_scope", "global"), ("unverified_count", 1)))
    identity = configuration._comparable_identity(snapshot, "exos")
    assert identity[-1] == (("config_scope", "global"),)
    snapshot.metadata = (("config_scope", "global"), ("unverified_count", 2))
    assert configuration._comparable_identity(snapshot, "exos") == identity
    snapshot.metadata = (("config_scope", "local"),)
    assert configuration._comparable_identity(snapshot, "exos") != identity
    with pytest.raises(configuration.RedactionVersionChanged):
        configuration._compare_pair(None, BASE, OTHER, tuple(SimpleNamespace(redaction_version=v) for v in versions[:2]),
                                    "ruckus_unleashed", None, True, None)
    fingerprint(record_property, modules, versions, identity, engine._diff_platforms())


def test_diff_aliases_without_registered_reader(monkeypatch, record_property):
    engine._diff_platforms.cache_clear()
    try:
        assert engine._diff_platform("fortinet") == engine._diff_platform("fortios") == "fortios"
        assert engine._diff_platform("fortiadc") == "fortiadc"
        engine._diff_platforms.cache_clear()
        monkeypatch.setattr(plugin_host, "registry", lambda: SimpleNamespace(systems={}))
        platforms = engine._diff_platforms()
        assert "fortinet" not in platforms and "fortios" not in platforms and "fortiadc" not in platforms
        assert platforms["exos"] == "exos"
        fingerprint(record_property, platforms)
    finally:
        engine._diff_platforms.cache_clear()


@pytest.mark.parametrize("platform", ["fortios", "fortinet", "fortiadc"])
def test_live_read_page_approval_and_audit(wire, monkeypatch, platform, record_property):
    adc = platform == "fortiadc"
    auth = replace(_fortiadc() if adc else _fortios(), read_inventory={"config_access": ("read", "compare")})
    stored = "fortiadc" if adc else "fortios"
    _device(wire, {"get system status": [0, FORTIADC_STATUS if adc else STATUS],
                   "show": [0, ADC_CONFIG if adc else CONFIG]})
    events = []
    operations = iter(range(1, 10))
    monkeypatch.setattr(audit_fields, "secrets", SimpleNamespace(token_hex=lambda n: f"{next(operations):032x}"))
    monkeypatch.setattr(configuration, "secrets", SimpleNamespace(token_hex=lambda n: BASE[4:]))
    monkeypatch.setattr(engine, "record", lambda event, **fields: events.append((event, fields)))
    monkeypatch.setattr(configuration, "retain_history", lambda *a, **kw: {"captured_at": AT})
    approvals = []

    def approve(target, identity, section, digest, *, platform, strict_view):
        approvals.append((identity, section, digest, platform, strict_view))
        return {"baseline_approved": True, "baseline_approved_at": AT}

    monkeypatch.setattr(configuration, "approve_baseline", approve)
    first = engine.config_read(auth, platform, "all", True, limit=17)
    assert first["snapshot_id"] == BASE and first["platform"] == stored
    assert first["next_offset"] == 17
    page = engine.config_read(auth, platform, "all", True, snapshot_id=BASE, offset=first["next_offset"],
                              content_sha256=first["content_sha256"])
    assert page["next_offset"] is None and page["redaction_profile"] == first["redaction_profile"]
    approved = engine.config_read(auth, platform, "all", True, snapshot_id=BASE, approve_baseline=True,
                                  content_sha256=first["content_sha256"])
    assert approvals == [(BASE, "all", first["content_sha256"], stored, None)]
    assert approved["baseline_approved"] is True
    with pytest.raises(ValueError) as caught:
        engine.config_read(auth, platform, "all", True, redaction="minimal")
    assert "full" in str(caught.value)
    assert _sent(wire) == ["get system status", "show"]
    assert events[0][1]["status"] == "started" and events[-1][1]["status"] == "failed"
    fingerprint(record_property, first, page, approved, approvals, str(caught.value), events, _sent(wire))


@pytest.mark.parametrize("platform,visibility,translated", [
    ("fortiadc", True, True), ("fortiadc", False, False), ("fortios", False, True),
])
def test_diff_error_depends_on_snapshot_platform(monkeypatch, platform, visibility, translated, record_property):
    auth = replace(_fortiadc() if platform == "fortiadc" else _fortios(),
                   read_inventory={"config_access": ("read", "compare")})
    message = configuration.FORTIADC_VISIBILITY_MISMATCH if visibility else configuration.INCOMPARABLE
    dispatch = engine._fortinet_configuration
    calls = []

    def observe(name, **options):
        calls.append(name)
        return dispatch(name, **options)

    def compare(*args, **options):
        raise ValueError(message)

    monkeypatch.setattr(engine, "_fortinet_configuration", observe)
    monkeypatch.setattr(configuration, "compare", compare)
    monkeypatch.setattr(engine, "record", lambda event, **fields: calls.append((event, fields["status"])))
    with pytest.raises((engine.SnapshotIncomparable, ValueError)) as caught:
        engine.config_diff(auth, platform, BASE, OTHER)
    assert type(caught.value) is (engine.SnapshotIncomparable if translated else ValueError)
    assert str(caught.value) == message
    assert getattr(caught.value, "code", None) == ("config_snapshot_incomparable" if translated else None)
    middle = ["visibility_mismatch"] if platform == "fortiadc" else []
    assert calls == [("config_diff", "started"), *middle, ("config_diff", "failed")]
    fingerprint(record_property, calls, type(caught.value).__name__, str(caught.value))


def test_exos_live_comparison_or_stored_pair(record_property):
    live = configuration.family_rule("exos", "live_diff")
    calls = []
    services = SimpleNamespace(exos_live_diff=lambda *args: calls.append(args) or {"origin": "device"})
    assert live("target", BASE, OTHER, 0, 0, services) is None
    assert not calls
    assert live("target", "saved", "running", 0, 0, services) == {"origin": "device"}
    assert calls == [("target", "saved", 0, 0)]
    fingerprint(record_property, calls)
