import json
import time
from dataclasses import replace

import pytest

from fake_fortios import FakeFortiOS
from fake_exos import FakeExos
from test_execute import make_runtime, request
from test_execute_exos import make_runtime as make_exos_runtime
from netops_admin import enrollment, execute
from netops_admin.errors import Rejected
from approved_apply import approved_apply, plan_hash


def ready(tmp_path, platform="fortios"):
    target = FakeFortiOS() if platform == "fortios" else FakeExos()
    runtime = make_runtime(tmp_path, target) if platform == "fortios" else make_exos_runtime(tmp_path, target)
    name = "lab" if platform == "fortios" else "sw"
    runtime.store.clear_enrollment(name)
    status = tmp_path / "export.json"
    status.write_text(json.dumps({"updated_at": time.time(), "pending": 0}))
    runtime.config = replace(runtime.config, export_status_file=str(status))
    runtime.notifier = lambda record: "sent"
    return runtime, target, name


def test_apply_without_enrollment_cannot_install_a_safeguard(tmp_path):
    runtime, target, name = ready(tmp_path)
    with pytest.raises(Rejected, match="enroll"):
        approved_apply(runtime, name, request())
    assert target.applied_blocks == []


@pytest.mark.parametrize("platform,probe", [("fortios", "192.0.2.254/32"), ("exos", "3998")])
def test_enrollment_requires_observed_change_then_actual_timer_return(tmp_path, platform, probe):
    runtime, target, name = ready(tmp_path, platform)
    before = target.snapshot()
    record = enrollment.run(runtime, name, probe)
    assert record["result"] == "reverted"
    assert record["enrollment"] == "valid"
    assert runtime.store.enrollment(name)["change_id"] == record["change_id"]
    assert target.snapshot() == before
    steps = [item["step"] for item in record["steps"]]
    assert "check_identity_passed" in steps and "confirm_start" not in steps


def test_successful_enrollment_allows_a_normal_change(tmp_path):
    runtime, target, name = ready(tmp_path)
    enrollment.run(runtime, name, "192.0.2.254/32")
    assert approved_apply(runtime, name, request())["result"] == "confirmed"


def test_enrollment_is_refused_when_the_export_status_covers_another_audit_file(tmp_path):
    runtime, target, name = ready(tmp_path)
    with open(runtime.config.export_status_file, "w") as handle:
        json.dump({"updated_at": time.time(), "pending": 0, "audit_file": "/var/lib/netops-admin-audit/audit.jsonl"}, handle)
    with pytest.raises(Rejected, match="another audit file"):
        enrollment.run(runtime, name, "192.0.2.254/32")
    assert target.applied_blocks == []
    assert runtime.store.enrollment(name) is None


def test_failed_notification_prevents_probe_write_and_invalidates_previous_result(tmp_path):
    runtime, target, name = ready(tmp_path)
    runtime.notifier = lambda record: "failed"
    record = enrollment.run(runtime, name, "192.0.2.254/32")
    assert record["result"] == "rejected"
    assert runtime.store.enrollment(name) is None
    assert target.applied_blocks == []


def test_new_policy_requires_new_enrollment(tmp_path):
    runtime, target, name = ready(tmp_path)
    enrollment.run(runtime, name, "192.0.2.254/32")
    changed = replace(runtime.config.devices[name], audit_policy={"version": 1, "platform": "fortios"})
    runtime.config = replace(runtime.config, devices={name: changed})
    with pytest.raises(Rejected, match="enroll"):
        approved_apply(runtime, name, request())


def test_changed_build_invalidates_enrollment_binding(tmp_path):
    runtime, target, name = ready(tmp_path)
    enrollment.run(runtime, name, "192.0.2.254/32")
    device = runtime.config.devices[name]
    old = runtime.store.enrollment(name)
    assert old["binding"] != enrollment.binding(device, "accounts", "7.6.8 build9999", runtime.config)


def test_lost_check_account_during_probe_does_not_certify(tmp_path):
    runtime, target, name = ready(tmp_path)
    def hook(fake, lines):
        if len(fake.applied_blocks) == 2:
            fake.check_unreadable = True
    target.on_apply = hook
    record = enrollment.run(runtime, name, "192.0.2.254/32")
    assert record.get("enrollment") is None
    assert runtime.store.enrollment(name) is None


def test_probe_namespace_cannot_be_requested_over_normal_apply(tmp_path):
    runtime, target, name = ready(tmp_path)
    with pytest.raises(Rejected, match="reserved"):
        approved_apply(runtime, name, request(key="netops-enroll-example"))
    assert target.applied_blocks == []

@pytest.mark.parametrize("platform,probe", [("fortios", "192.0.2.254/32"), ("exos", "3998")])
def test_unified_context_enrolls_with_local_operation_audit_without_claiming_export(tmp_path, platform, probe):
    from netops_admin import readiness
    from netops_admin.config import Notify
    runtime, target, name = ready(tmp_path, platform)
    runtime.require_export = False
    runtime.config = replace(runtime.config, export_status_file=None,
                             notify=Notify("https://notify.example.invalid", str(tmp_path / "topic"), 10.0, True))
    before = target.snapshot()
    record = enrollment.run(runtime, name, probe)
    assert record["enrollment"] == "valid" and record["result"] == "reverted"
    assert record["audit_delivery"] == "not-configured" and record["notification"] == "sent"
    assert target.snapshot() == before
    report = readiness.doctor(runtime, name)
    assert report["ready"] is True
    checks = {item["check"]: item for item in report["checks"]}
    assert checks["operation audit configuration"]["status"] == readiness.OK
    assert "no independent export delivery claimed" in checks["operation audit configuration"]["detail"]
    assert "audit export" not in checks


@pytest.mark.parametrize("failure", ["stale", "missing"])
def test_unified_context_keeps_configured_export_failures_blocking(tmp_path, failure):
    from netops_admin import readiness
    runtime, target, name = ready(tmp_path)
    runtime.require_export = False
    if failure == "stale":
        with open(runtime.config.export_status_file, "w") as stream:
            json.dump({"updated_at": time.time() - 10000, "pending": 0}, stream)
    else:
        __import__("pathlib").Path(runtime.config.export_status_file).unlink()
    with pytest.raises(Rejected, match="audit export is blocked"):
        enrollment.run(runtime, name, "192.0.2.254/32")
    assert target.applied_blocks == []
    assert readiness.doctor(runtime, name)["ready"] is False


def test_unified_context_keeps_local_audit_failure_blocking(tmp_path, monkeypatch):
    runtime, target, name = ready(tmp_path)
    runtime.require_export = False
    runtime.config = replace(runtime.config, export_status_file=None)
    def unavailable():
        raise Rejected(["synthetic operation audit unavailable"])
    monkeypatch.setattr(runtime.audit, "check_writable", unavailable)
    with pytest.raises(Rejected, match="operation audit unavailable"):
        enrollment.run(runtime, name, "192.0.2.254/32")
    assert target.applied_blocks == []


def test_unified_context_still_requires_actual_notification_before_probe(tmp_path):
    runtime, target, name = ready(tmp_path)
    runtime.require_export = False
    runtime.config = replace(runtime.config, export_status_file=None)
    runtime.notifier = lambda record: "failed"
    record = enrollment.run(runtime, name, "192.0.2.254/32")
    assert record["result"] == "rejected" and record.get("enrollment") is None
    assert target.applied_blocks == []


@pytest.mark.parametrize("legacy", [None, "scoped", "regular"])
@pytest.mark.parametrize("clear_first", ["lab", "lab.oneshot"])
def test_scoped_enrollment_and_alias_with_oneshot_suffix_are_independent(tmp_path, legacy, clear_first):
    from netops_admin.enrollment import ONESHOT_PROTOCOL
    from netops_admin.state import Store, write_atomic

    store = Store(tmp_path)
    scoped = {"protocol": ONESHOT_PROTOCOL, "binding": "scoped-proof"}
    regular = {"binding": "regular-proof"}
    old_path = store.enrollments / "lab.oneshot.json"
    if legacy == "scoped":
        write_atomic(old_path, scoped)
        assert store.enrollment("lab", oneshot=True) == scoped
        assert store.enrollment("lab.oneshot") is None
    if legacy == "regular":
        write_atomic(old_path, regular)
        assert store.enrollment("lab.oneshot") == regular
        assert store.enrollment("lab", oneshot=True) is None

    if legacy != "scoped":
        store.save_enrollment("lab", scoped, oneshot=True)
    if legacy != "regular":
        store.save_enrollment("lab.oneshot", regular)

    assert store.enrollment("lab", oneshot=True) == scoped
    assert store.enrollment("lab.oneshot") == regular
    store.clear_enrollment(clear_first)
    assert store.enrollment("lab", oneshot=True) == (None if clear_first == "lab" else scoped)
    assert store.enrollment("lab.oneshot") == (None if clear_first == "lab.oneshot" else regular)



def test_cli_enroll_audits_transition_before_the_probe(tmp_path, monkeypatch, capsys):
    from netops_admin import cli, config

    runtime, target, name = ready(tmp_path)
    runtime.config.lab_measurement[name] = runtime.config.devices[name].host_key_fingerprint
    monkeypatch.setattr(config, "load_config", lambda path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda config, **kwargs: runtime)
    before = target.snapshot()
    rc = cli.main(["enroll", "--device", name, "--probe", "192.0.2.254/32", "--config", "unused"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["enrollment"] == "valid"
    events = [json.loads(line) for line in runtime.audit.path.read_text().splitlines()]
    assert events[0]["action"] == "lab-measurement: enabled"
    assert events[-1]["action"] == "enrolled"
    assert target.snapshot() == before


def test_interrupted_clear_does_not_restore_an_obsolete_scoped_enrollment(tmp_path, monkeypatch):
    from pathlib import Path

    from netops_admin.enrollment import ONESHOT_PROTOCOL
    from netops_admin.state import Store, write_atomic

    store = Store(tmp_path)
    old = store.enrollments / "lab.oneshot.json"
    certificate = {"protocol": ONESHOT_PROTOCOL, "binding": "current-proof"}
    write_atomic(old, {**certificate, "binding": "previous-proof"})
    store.save_enrollment("lab", certificate, oneshot=True)
    unlink = Path.unlink

    def blocked_unlink(path, *args, **kwargs):
        if path == old:
            raise PermissionError("legacy record cannot be removed")
        return unlink(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", blocked_unlink)
        with pytest.raises(Rejected, match="lab.oneshot.json"):
            store.clear_enrollment("lab")
    assert store.enrollment("lab", oneshot=True) == certificate
    store.clear_enrollment("lab")
    assert store.enrollment("lab", oneshot=True) is None


@pytest.mark.parametrize(("legacy", "alias"), [(False, "lab"), (True, "lab"), (True, "l" * 64)])
def test_secret_tag_migration_detects_scoped_enrollment(tmp_path, legacy, alias):
    from netops_admin.enrollment import ONESHOT_PROTOCOL
    from netops_admin.errors import StateUnreadable
    from netops_admin.state import Store, write_atomic

    store = Store(tmp_path)
    certificate = {"protocol": ONESHOT_PROTOCOL, "binding": "scoped-proof", "fp_version": 2}
    if legacy:
        write_atomic(store.enrollments / (alias + ".oneshot.json"), certificate)
    else:
        store.save_enrollment(alias, certificate, oneshot=True)
    with pytest.raises(StateUnreadable, match="restore secret-tag.key"):
        store.secret_tag_key()
    if alias == "lab":
        store.save_enrollment("lab.oneshot", {"binding": "regular-proof"})
        with pytest.raises(StateUnreadable, match="restore secret-tag.key"):
            store.secret_tag_key()
    assert not (tmp_path / "secret-tag.key").exists()
    store.clear_enrollment(alias)
    if alias == "lab":
        assert store.enrollment("lab.oneshot") == {"binding": "regular-proof"}
    assert len(store.secret_tag_key()) == 32


def test_accounts_inventory_mismatch_refuses_enrollment_with_its_code_without_blocking(tmp_path):
    # live, FortiGate-60F 7.6.9 build3752: the mismatch was read before any write, yet it
    # came back as unspecified_refusal and blocked the device, so the next enrollment answered device_blocked
    runtime, target, name = ready(tmp_path)
    target.admins = ["netops-rw", "netops-check", "netops-ro"]
    device = runtime.config.devices[name]
    runtime.config = replace(runtime.config, devices={name: replace(device, accounts=("netops-rw", "netops-test-ro-sa"))})
    before = target.snapshot()
    with pytest.raises(Rejected) as caught:
        enrollment.run(runtime, name, "192.0.2.254/32")
    assert caught.value.reason_codes == ["accounts_inventory_mismatch"]
    assert caught.value.reasons == ["the write account sees other administrators than the configured ones: "
                                    "not configured: netops-check, netops-ro; not visible: netops-test-ro-sa"]
    assert runtime.store.blocked(name) is None
    assert target.applied_blocks == [] and target.snapshot() == before
    assert runtime.store.enrollment(name) is None
    # the corrected inventory enrolls at once, without admin unblock
    runtime.config = replace(runtime.config, devices={name: replace(device, accounts=("netops-check", "netops-ro", "netops-rw"))})
    record = enrollment.run(runtime, name, "192.0.2.254/32")
    assert record["result"] == "reverted" and record["enrollment"] == "valid"


def test_accounts_inventory_mismatch_after_enrollment_still_blocks_a_change(tmp_path):
    runtime, target, name = ready(tmp_path)
    enrollment.run(runtime, name, "192.0.2.254/32")
    change = request()
    approved, _ = plan_hash(runtime, name, change)
    target.admins = ["netops-rw", "intruder"]
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, name, change, expected_plan_sha256=approved)
    assert caught.value.reason_codes == ["accounts_inventory_mismatch"]
    assert runtime.store.blocked(name)["reason"] == "administrator table"
