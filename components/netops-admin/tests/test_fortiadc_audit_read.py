"""Access.fortiadc_audit_read through the actual Core Fortinet session.

The fake OpenSSH client of the Auditor (components/netops-auditor/tests/fortiadc_fake.py) plays the FortiADC terminal:
Core verifies the pin, logs in through its askpass and frames every command; the answers are the real FortiADC-KVM
7.6.7 build0676 captures (fixtures/fortiadc-collect/PROVENANCE.md) and variants derived from them.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

import fortiadc_audit_fixture
from netops_admin import access, plugin_host
from netops_admin.access import AuditSessionLost, DeviceAccess
from netops_admin.errors import Rejected
from netops_core.plugins.ft.identity import dialog

_SPEC = importlib.util.spec_from_file_location(
    "u1b_fortiadc_fake", Path(__file__).resolve().parents[2] / "netops-auditor" / "tests" / "fortiadc_fake.py")
fake = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fake)

WRITE = "netops-rw"
CHECK = "netops-check"
STATUS = "get system status"
EXPORT = "show full-configuration"


def device():
    return SimpleNamespace(name="adc", platform="fortiadc", address=fake.HOST, port=22,
                           host_key_fingerprint=fake.KEY_PIN, host_key=fake.PUBLIC_KEY, legacy_ssh=None,
                           vault="/nonexistent/vault.json", credential="rw", check_credential="ro",
                           check_address=None)


@pytest.fixture
def wired(tmp_path, monkeypatch):
    credentials = {"rw": fake.Credential(login=WRITE), "ro": fake.Credential(login=CHECK)}
    monkeypatch.setattr(access.vault, "load",
                        lambda *_args, **_kw: SimpleNamespace(credential=credentials.__getitem__))
    runs = []
    original = dialog._FortinetSession.run

    def spy(self, command, **kwargs):
        runs.append((command, kwargs, self.seen_bytes))
        return original(self, command, **kwargs)

    monkeypatch.setattr(dialog._FortinetSession, "run", spy)

    def install(answers=None, **options):
        answers = {STATUS: fake.status_body(), EXPORT: fortiadc_audit_fixture.export(WRITE), **(answers or {})}
        return fake.install(tmp_path, monkeypatch, answers, **options)

    return SimpleNamespace(install=install, runs=runs, path=tmp_path)


def logins(log):
    return log.read_text().splitlines().count("ssh") if log.exists() else 0


def unreadable(caught):
    exc = caught.value
    assert exc.reason_codes == ["fortiadc_audit_unreadable"], exc.reason_codes
    assert exc.reason_details[0]["code"] == "fortiadc_audit_unreadable"
    return exc.reason_details[0]["class"]


def test_read_logs_in_once_and_returns_the_validated_export_with_its_context(wired):
    log = wired.install()
    reader = DeviceAccess(device())
    with reader.operation():
        audited = reader.fortiadc_audit_read()
        assert not reader.write_session_lost()
    assert fake.commands(log) == [STATUS, EXPORT] and logins(log) == 1
    assert audited.integrity_reason == "" and audited.context.live and audited.context.complete
    assert audited.identity == ("FortiADC-KVM", "7.6.7", "0676")
    assert audited.context.sha256 == __import__("hashlib").sha256(audited.text.encode()).hexdigest()
    # neither the text nor the context enters repr
    assert "config system" not in repr(audited) and audited.sha256 not in repr(audited)


def test_read_reuses_the_write_session_and_counts_only_its_own_bytes(wired):
    log = wired.install()
    reader = DeviceAccess(device())
    with reader.operation():
        reader.query(STATUS)
        before = reader._fortinet_shells[WRITE].seen_bytes
        audited = reader.fortiadc_audit_read()
    assert audited.context.complete and logins(log) == 1
    assert fake.commands(log) == [STATUS, STATUS, EXPORT]
    (_, identity, at_identity), (_, export, at_export) = wired.runs[-2:]
    assert at_identity == before
    # the per-call limits bind the borrowed session: pages 0 then 1024, idle 30 s, the remaining time and bytes
    assert identity["max_pages"] == 0 and export["max_pages"] == 1024
    assert identity["capture_max_bytes"] == plugin_host.family_layer("fortios", "adapter.device_access_fortinet").FORTIADC_AUDIT_BYTES
    assert export["capture_max_bytes"] == plugin_host.family_layer("fortios", "adapter.device_access_fortinet").FORTIADC_AUDIT_BYTES - (at_export - at_identity)
    assert identity["idle_timeout_seconds"] == 30.0
    assert 0 < export["timeout_seconds"] <= identity["timeout_seconds"] <= access.SNAPSHOT_TIMEOUT_SECONDS


def test_read_follows_the_terminal_pager_of_the_account(wired):
    log = wired.install(page_lines=40)
    reader = DeviceAccess(device())
    with reader.operation():
        audited = reader.fortiadc_audit_read()
    assert audited.context.complete and fake.commands(log) == [STATUS, EXPORT]


def test_refused_export_keeps_the_session_and_names_its_class(wired):
    log = wired.install(behaviour={EXPORT: "refuse"})
    reader = DeviceAccess(device())
    with reader.operation():
        with pytest.raises(Rejected) as caught:
            reader.fortiadc_audit_read()
        assert not reader.write_session_lost()
    assert unreadable(caught) == "command-refused"
    assert "-284" not in str(caught.value) and "Parsing" not in str(caught.value)
    assert fake.commands(log) == [STATUS, EXPORT]


@pytest.mark.parametrize("status,code", [
    ((Path(fake.__file__).parents[2] / "netops-admin/tests/fixtures/fortiadc_767_0676/get_system_status.txt")
     .read_bytes(), "identity-prompt-in-data"),
    (b"Version: FortiGate-60F v7.6.8,build3600,251212 (GA.M)\n", "identity-not-fortiadc"),
    (b"Hostname: adc\n", "identity-no-version"),
])
def test_unverified_identity_stops_before_the_export(wired, status, code):
    log = wired.install({STATUS: status})
    reader = DeviceAccess(device())
    with reader.operation():
        with pytest.raises(Rejected) as caught:
            reader.fortiadc_audit_read()
    assert unreadable(caught) == code
    assert fake.commands(log) == [STATUS]


@pytest.mark.parametrize("variant,reason", [
    (lambda text: fortiadc_audit_fixture.truncated(text).encode(), "truncated"),
    (lambda text: text.replace("config system vdom\n", "config system vdom\n\x07", 1).encode(), "truncated"),
    (lambda text: text.replace("config system vdom\n", "config system vdom\n", 1).encode()[:-40] + b"\xff\n",
     "invalid-utf8"),
    (lambda text: text.replace("end\nconfig system vdom\n", "config system vdom\n", 1).encode(), "truncated"),
])
def test_malformed_export_is_unreadable_with_its_integrity_reason(wired, variant, reason):
    canary = "CANARY-U1B-0001"
    text = variant(fortiadc_audit_fixture.export(WRITE).replace("set hostname FortiADC-KVM",
                                                                "set hostname " + canary))
    wired.install({EXPORT: text})
    reader = DeviceAccess(device())
    with reader.operation():
        with pytest.raises(Rejected) as caught:
            reader.fortiadc_audit_read()
        assert not reader.write_session_lost()
    assert unreadable(caught) == reason
    assert canary not in repr(caught.value.__dict__)


def test_export_beyond_the_byte_budget_closes_the_session_with_its_class(wired, monkeypatch):
    monkeypatch.setattr(plugin_host.native("admin.fortiadc_audit", "fortiadc"), "MAX_BYTES", 40_000)
    wired.install()
    reader = DeviceAccess(device())
    with reader.operation():
        with pytest.raises(AuditSessionLost) as caught:
            reader.fortiadc_audit_read()
        assert reader.write_session_lost()
    assert caught.value.failure == "output-limit"


def test_pager_beyond_the_continuation_limit_closes_the_session_with_its_class(wired, monkeypatch):
    fortiadc_audit = plugin_host.native("admin.fortiadc_audit", "fortiadc")
    monkeypatch.setattr(fortiadc_audit, "MAX_PAGES", 8)
    wired.install(page_lines=40)
    reader = DeviceAccess(device())
    with reader.operation():
        with pytest.raises(AuditSessionLost) as caught:
            reader.fortiadc_audit_read()
    assert caught.value.failure == "pager"


def test_disconnect_during_the_export_is_a_lost_session_without_a_new_login(wired):
    log = wired.install(behaviour={EXPORT: "disconnect"})
    reader = DeviceAccess(device())
    with reader.operation():
        with pytest.raises(AuditSessionLost) as caught:
            reader.fortiadc_audit_read()
        assert reader.write_session_lost()
        # a second read in the same operation never logs in again
        with pytest.raises(AuditSessionLost) as again:
            reader.fortiadc_audit_read()
    assert caught.value.failure == "transport-error" and again.value.failure == "session-lost"
    assert logins(log) == 1


def test_failed_first_login_is_unreadable_and_a_later_read_does_not_log_in(wired):
    log = wired.install(password="another-password")
    reader = DeviceAccess(device())
    with reader.operation():
        with pytest.raises(Rejected) as caught:
            reader.fortiadc_audit_read()
        with pytest.raises(AuditSessionLost):
            reader.fortiadc_audit_read()
        # write_session_lost() names a closed shell only; the failed login is held as None in the operation
        assert not reader.write_session_lost()
    assert unreadable(caught) == "authentication-failed"
    assert logins(log) == 1 and fake.commands(log) == []


def test_login_failed_earlier_in_the_operation_is_a_lost_session(wired):
    log = wired.install(password="another-password")
    reader = DeviceAccess(device())
    with reader.operation():
        with pytest.raises(access.AccessError):
            reader.query(STATUS)
        with pytest.raises(AuditSessionLost) as caught:
            reader.fortiadc_audit_read()
    assert caught.value.failure == "session-lost" and logins(log) == 1


def test_host_key_rejected_by_the_client_sends_no_password_and_no_command(wired):
    other = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    log = wired.install(device_key="ssh-ed25519 " + other)
    reader = DeviceAccess(device())
    with reader.operation():
        with pytest.raises(Rejected) as caught:
            reader.fortiadc_audit_read()
    assert unreadable(caught) == "host-key-mismatch"
    assert log.read_text().splitlines() == ["ssh"]


def test_missing_pin_is_refused_locally_without_a_client(wired):
    log = wired.install()
    target = device()
    target.host_key = None
    reader = DeviceAccess(target)
    with reader.operation():
        with pytest.raises(Rejected) as caught:
            reader.fortiadc_audit_read()
    assert unreadable(caught) == "host-key-pin"
    assert not log.exists()


class _Shell:
    """A held shell whose answer leaves the CLI context (the continuation branch, not reachable by the fake client)."""

    def __init__(self, result):
        self.context, self.seen_bytes, self._closed, self.result = "", 0, False, result

    def run(self, command, **_kwargs):
        return self.result

    def close(self):
        self._closed = True


@pytest.mark.parametrize("continuation,context", [(True, ""), (False, "(pool)")])
def test_answer_outside_the_original_context_closes_the_shell(wired, continuation, context):
    reader = DeviceAccess(device())
    result = dialog.FortinetResult(2 if continuation else 0, fake.status_body(), "", None, None,
                                    context=context, continuation=continuation)
    shell = _Shell(result)
    with reader.operation():
        reader._fortinet_shells[WRITE] = shell
        with pytest.raises(AuditSessionLost) as caught:
            reader.fortiadc_audit_read()
        assert shell._closed and reader.write_session_lost()
    assert caught.value.failure == "transport-error"


# --- the whole operation through the held session (FakeADC behind the OpenSSH fixture of Admin) ------------------

from test_fortinet_ssh_operation import count, wired as operation_wired  # noqa: E402,F401


def _device_state(path, **changes):
    import pickle

    state = path / "device"
    current = pickle.loads(state.read_bytes())
    for name, value in changes.items():
        setattr(current, name, value)
    state.write_bytes(pickle.dumps(current))
    return current


@pytest.mark.parametrize("operation_wired", ["fortiadc"], indirect=True)
@pytest.mark.parametrize("entry", ["preview", "apply", "doctor"])
@pytest.mark.parametrize(("fault", "failure"), [
    ("refuse-write-login", "authentication-failed"),
    ("disconnect-on-snapshot", "transport-error"),
])
def test_snapshot_write_session_failure_is_reported_before_audit_or_write(operation_wired, entry, fault, failure):
    from netops_admin import execute, readiness

    runtime, name, change, _, path = operation_wired
    if entry == "apply":
        approved = execute.preview(runtime, name, change())
        assert approved["result"] == "ready", approved
        count(operation_wired, "approval")

    before_reads = _device_state(path).audit_reads
    (path / fault).touch()
    if entry == "apply":
        with pytest.raises(Rejected) as caught:
            execute.apply(runtime, name, change(), expected_plan_sha256=approved["plan_sha256"])
        assert unreadable(caught) == failure
    else:
        if entry == "doctor":
            doctor = readiness.doctor(runtime, name)
            assert not doctor["ready"]
            report = next(check for check in doctor["checks"] if check["check"] == "audit policy")
            assert report["status"] == "refused"
        else:
            report = execute.preview(runtime, name, change())
            assert report["result"] == "rejected"
        assert report["reason_codes"] == ["fortiadc_audit_unreadable"]
        assert report["reason_details"] == [{"code": "fortiadc_audit_unreadable", "class": failure}]

    assert count(operation_wired, entry, maximum=1) == (1, 0)
    after = _device_state(path)
    assert after.audit_reads == before_reads
    assert after.applied_blocks == []


@pytest.mark.parametrize("operation_wired", ["fortiadc"], indirect=True)
def test_apply_and_undo_audit_the_paged_export_in_the_held_sessions(operation_wired):
    from netops_admin import execute

    runtime, name, change, _, path = operation_wired
    _device_state(path, audit_page_lines=40)
    preview = execute.preview(runtime, name, change())
    assert preview["result"] == "ready", preview
    assert preview["audit_unevaluated"] == {"fortiadc.tls.factory-certificate": "factory-provenance-unproven"}
    count(operation_wired, "preview")
    applied = execute.apply(runtime, name, change(), expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied["steps"]
    assert "audit_passed" in [step["step"] for step in applied["steps"]]
    count(operation_wired, "apply")
    undone = execute.undo(runtime, applied["change_id"], "restore fixture")
    assert undone["result"] == "confirmed", undone["steps"]
    count(operation_wired, "undo")
    # preview 1, apply 2, undo 2 reads of the export, each through the write session of its operation
    assert _device_state(path).audit_reads == 5


@pytest.mark.parametrize("operation_wired", ["fortiadc"], indirect=True)
def test_new_finding_after_the_write_is_returned_in_the_same_sessions(operation_wired):
    from netops_admin import execute

    runtime, name, change, _, path = operation_wired
    current = _device_state(path)
    _device_state(path, audit_text_after_apply=fortiadc_audit_fixture.with_open_admin(
        fortiadc_audit_fixture.export(current.credential.login)))
    preview = execute.preview(runtime, name, change())
    count(operation_wired, "preview")
    applied = execute.apply(runtime, name, change(), expected_plan_sha256=preview["plan_sha256"])
    assert (applied["result"], applied["reason"]) == ("reverted", "audit finding"), applied["steps"]
    assert applied["audit_findings"] == ["fortiadc.mgmt.trusted-hosts-open"]
    count(operation_wired, "apply")
    assert len(_device_state(path).applied_blocks) == 2


@pytest.mark.parametrize("operation_wired", ["fortiadc"], indirect=True)
def test_incomplete_pre_export_refuses_preview_and_apply_without_writing(operation_wired):
    from netops_admin import execute

    runtime, name, change, _, path = operation_wired
    valid = execute.preview(runtime, name, change())
    assert valid["result"] == "ready", valid
    count(operation_wired, "approval")
    device = _device_state(path)
    _device_state(path, audit_text=fortiadc_audit_fixture.truncated(device.audit_export()))

    refused = execute.preview(runtime, name, change())
    assert refused["result"] == "rejected"
    assert refused["reason_codes"] == ["fortiadc_audit_unreadable"]
    assert refused["reason_details"] == [{"code": "fortiadc_audit_unreadable", "class": "truncated"}]
    assert count(operation_wired, "preview", maximum=1) == (1, 0)
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, name, change(), expected_plan_sha256=valid["plan_sha256"])
    assert unreadable(caught) == "truncated"
    assert count(operation_wired, "apply", maximum=1) == (1, 0)
    after = _device_state(path)
    assert after.audit_reads == device.audit_reads + 2
    assert after.applied_blocks == [] and runtime.store.records() == []


@pytest.mark.parametrize("operation_wired", ["fortiadc"], indirect=True)
@pytest.mark.parametrize(("fault", "failure", "result"), [
    ("refuse-post-audit", "command-refused", "reverted"),
    ("disconnect-post-audit", "transport-error", "unknown"),
])
def test_unreadable_post_export_compensates_or_blocks_without_confirming(operation_wired, fault, failure, result):
    from netops_admin import execute

    runtime, name, change, _, path = operation_wired
    preview = execute.preview(runtime, name, change())
    assert preview["result"] == "ready", preview
    count(operation_wired, "approval")
    original = _device_state(path)
    (path / fault).touch()
    applied = execute.apply(runtime, name, change(), expected_plan_sha256=preview["plan_sha256"])
    assert (applied["result"], applied["reason"]) == (result, "audit unavailable"), applied["steps"]
    journal = runtime.store.operation(applied["change_id"])
    assert journal["result"] == result
    steps = [step["step"] for step in journal["steps"]]
    assert "audit_passed" not in steps and "confirm_start" not in steps
    at = steps.index("audit_failed")
    assert steps[at - 1] == "postcheck_passed" and journal["steps"][at]["detail"] == failure
    assert count(operation_wired, "apply") == (2, 0)

    after = _device_state(path)
    assert after.audit_reads == original.audit_reads + 2
    if result == "reverted":
        assert "compensation_applied" in steps[at + 1:]
        assert len(after.applied_blocks) == 2 and after.snapshot() == original.snapshot()
        assert runtime.store.blocked(name) is None
    else:
        assert steps[at + 1:] == ["compensation_recovery_pending"]
        assert len(after.applied_blocks) == 1 and after.snapshot() != original.snapshot()
        assert runtime.store.blocked(name)["change_id"] == applied["change_id"]
