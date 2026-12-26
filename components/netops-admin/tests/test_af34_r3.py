"""FortiOS vault-backed operation regressions through Admin, the PTY client and the simulated FortiOS device."""
from __future__ import annotations

import errno
import secrets

import pytest
from fake_fortios_af34 import LOCAL, PHASE1, SNMP, FakeFortiOSAF34
from test_af34_r2 import LOCAL_CHANGES, SNMP_CHANGES, _exception_texts
from test_af34_secrets import GATEWAY, PHASE1_CHANGES, PSK, Crash, ask, created, everything, lab, steps  # noqa: F401
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)

from netops_admin import access, execute
from netops_core.plugins.ft.plan import fortios
from netops_core.plugins.ft.identity import dialog


class TargetReply(FakeFortiOSAF34):
    """Inject a CLI reply or a concurrent change on the targeted read, after the full snapshot."""

    target = None
    failure = None
    enable_snmp = None
    check_failure = False

    def query(self, command):
        if self.enable_snmp and command == f'show {SNMP} "{self.enable_snmp}"':
            self.tables[SNMP].objects[self.enable_snmp]["attrs"]["status"] = "enable"
        answer = super().query(command)
        return self.fault(command, answer)

    def check_query(self, command):
        answer = super().check_query(command)
        return self.fault(command, answer) if self.check_failure else answer

    def fault(self, command, answer):
        if command != self.target:
            return answer
        if self.failure == "status":
            return fortios.NOT_FOUND + "\nCommand fail. Return code -61\n"
        if self.failure == "ambiguous":
            return "read incomplete\n" + fortios.NOT_FOUND + "\n"
        if self.failure == "present-with-error":
            return answer + "Command fail. Return code -61\n"
        return answer


@pytest.mark.parametrize(("table", "key", "changes", "target", "fault"), [
    (LOCAL, "r3-user", LOCAL_CHANGES, LOCAL, "status"),
    (LOCAL, "r3-user", LOCAL_CHANGES, LOCAL, "ambiguous"),
    (PHASE1, GATEWAY, PHASE1_CHANGES, "system interface", "status"),
])
def test_b31_create_requires_proven_absence(lab, table, key, changes, target, fault):
    runtime = lab(TargetReply())
    request = ask(table, key, "create", changes)
    preview = execute.preview(runtime, "lab", request)
    assert preview["result"] == "ready"
    device = runtime.lab.device
    device.target, device.failure = f'show {target} "{key}"', fault
    runtime.lab.store(device)

    record = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert not runtime.lab.device.applied_blocks
    assert record["result"] == "rejected"
    assert record["reason_codes"] == ["secret_target_read_unreadable"]


def test_b31_edit_refuses_a_target_reply_with_a_failure_status(lab):
    runtime = lab(TargetReply())
    created(runtime)
    request = ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"})
    preview = execute.preview(runtime, "lab", request)
    assert preview["result"] == "ready"
    device = runtime.lab.device
    device.target = f'show {PHASE1} "{GATEWAY}"'
    device.failure = "present-with-error"
    device.check_failure = True
    runtime.lab.store(device)

    with pytest.raises(execute.Rejected) as exc:
        execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert exc.value.reason_codes == ["secret_target_read_unreadable"]
    assert len(runtime.lab.device.applied_blocks) == 1


def test_b31_remove_refuses_a_target_reply_with_a_failure_status(lab):
    runtime = lab(TargetReply())
    _, original = created(runtime)
    preview = execute.preview_undo(runtime, original["change_id"], "remove", issue=True)
    assert preview["result"] == "ready"
    device = runtime.lab.device
    device.target = f'show {PHASE1} "{GATEWAY}"'
    device.failure = "present-with-error"
    runtime.lab.store(device)

    record = execute.undo(runtime, original["change_id"], "remove", preview["plan_sha256"])
    assert len(runtime.lab.device.applied_blocks) == 1
    assert record["result"] == "rejected"
    assert record["reason_codes"] == ["secret_target_read_unreadable"]
    assert "change_start" not in steps(record)
    assert runtime.store.blocked("lab") is None


def test_b32_remove_refuses_an_enabled_snmp_user_with_unchanged_tags(lab):
    runtime = lab(TargetReply())
    key = "r3-snmp"
    _, original = created(runtime, SNMP, key, SNMP_CHANGES)
    preview = execute.preview_undo(runtime, original["change_id"], "remove", issue=True)
    assert preview["result"] == "ready"
    device = runtime.lab.device
    device.enable_snmp = key
    before = dict(device.tables[SNMP].objects[key]["attrs"])
    assert before["status"] == "disable"
    runtime.lab.store(device)

    record = execute.undo(runtime, original["change_id"], "remove", preview["plan_sha256"])
    after = runtime.lab.device
    assert len(after.applied_blocks) == 1
    unchanged_secrets = all(after.tables[SNMP].objects[key]["attrs"][name] == before[name]
                            for name in ("auth-pwd", "priv-pwd"))
    assert unchanged_secrets
    assert after.tables[SNMP].objects[key]["attrs"]["status"] == "enable"
    assert record["result"] == "rejected" and record["reason_codes"] == ["secret_object_changed"]
    assert "change_start" not in steps(record)


def assert_no_value(runtime, tmp_path, *outputs):
    text = everything(runtime, tmp_path, *outputs, *(repr(item) for item in outputs))
    if PSK in text or PSK[:10] in text:
        pytest.fail("Admin exposed the test vault value or its ten-character prefix", pytrace=False)


def recreate(runtime):
    _, first = created(runtime)
    device = runtime.lab.device
    del device.tables[PHASE1].objects[GATEWAY]
    del device.derived[GATEWAY]
    runtime.lab.store(device)
    _, second = created(runtime)
    assert first["result"] == second["result"] == "confirmed"
    return first, second


def update_dh_groups(runtime):
    # 1.0.21: a gateway update changes only proposal and dhgrp
    request = ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"})
    preview = execute.preview(runtime, "lab", request)
    assert preview["result"] == "ready"
    result = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed"
    return result["change_id"]


def versions(runtime, create):
    record = runtime.store.operation(create["change_id"])
    return [item["change_id"] for item in record["identity"]["versions"]]


@pytest.mark.parametrize("timestamp", ["tied", "missing"])
def test_n4_update_finds_the_newest_create_without_distinct_creation_epochs(lab, monkeypatch, timestamp):
    ids = iter((1, 2, 3))
    token_hex = secrets.token_hex
    monkeypatch.setattr(secrets, "token_hex",
                        lambda count=None: f"{next(ids):032x}" if count == 16 else token_hex(count))
    runtime = lab()
    first, second = recreate(runtime)
    for record in (first, second):
        if timestamp == "missing":
            record.pop("created_at_epoch")
        else:
            record["created_at_epoch"] = first["created_at_epoch"]
        runtime.store.save(record)
    updated = update_dh_groups(runtime)
    assert versions(runtime, first) == [first["change_id"]]
    assert versions(runtime, second) == [second["change_id"], updated]


def test_n4_a_removed_newer_create_keeps_shadowing_an_older_create(lab):
    runtime = lab()
    first, second = recreate(runtime)
    device = runtime.lab.device
    preview = execute.preview_undo(runtime, second["change_id"], "remove", issue=True)
    removed = execute.undo(runtime, second["change_id"], "remove", preview["plan_sha256"])
    assert removed["result"] == "removed"
    after = runtime.lab.device
    after.tables[PHASE1].objects[GATEWAY] = device.tables[PHASE1].objects[GATEWAY]
    after.derived[GATEWAY] = device.derived[GATEWAY]
    runtime.lab.store(after)
    update_dh_groups(runtime)
    assert versions(runtime, first) == [first["change_id"]]
    assert versions(runtime, second) == [second["change_id"]]


def test_a_literal_vault_value_in_comments_is_refused_at_preview(lab, tmp_path):
    runtime = lab()
    request = ask(PHASE1, GATEWAY, "create", dict(PHASE1_CHANGES, comments="operator text " + PSK))
    preview = execute.preview(runtime, "lab", request)
    assert_no_value(runtime, tmp_path, preview)
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["secret_ref_unusable"]
    assert not runtime.store.records()
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("disconnect", ["during-send", "after-write"])
@pytest.mark.parametrize("finish", [True, False], ids=["finished", "recover-running"])
def test_secret_create_ssh_disconnect_is_safe(lab, tmp_path, monkeypatch, disconnect, finish):
    runtime = lab()
    request = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", request)
    assert preview["result"] == "ready"

    written = disconnect == "after-write"
    if written:
        # The SSH fixture persists the block and exits before printing its final prompt.
        (runtime.lab.directory / "disconnect-after-write").touch()

    os_write = dialog.os.write
    secret_line = b'set psksecret "' + PSK.encode() + b'"\n'
    prefix_end = len(b'set psksecret "') + 10
    partial_fd = None
    remainder = b""

    def write(fd, data):
        nonlocal partial_fd, remainder
        if fd == partial_fd and data == remainder:
            raise OSError(errno.EIO, PSK[:10])
        if data.lstrip() == secret_line:
            size = os_write(fd, data[:len(data) - len(secret_line) + prefix_end])
            partial_fd, remainder = fd, data[size:]
            return size
        return os_write(fd, data)

    errors = []
    real_apply = access.DeviceAccess.apply

    def observe_apply(self, commands, spec):
        try:
            return real_apply(self, commands, spec)
        except access.AccessError as exc:
            errors.append(exc)
            if not finish:
                # Also cover a worker interruption before Admin can settle the running record.
                raise Crash() from None
            raise

    result = None
    with monkeypatch.context() as patch:
        if not written:
            patch.setattr(dialog.os, "write", write)
        patch.setattr(access.DeviceAccess, "apply", observe_apply)
        if finish:
            result = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
        else:
            with pytest.raises(Crash):
                execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])

    error, = errors
    assert_no_value(runtime, tmp_path, preview, result, *_exception_texts(error))
    expected_error = "disconnected before a prompt" if written else "could not send terminal input"
    assert expected_error in str(error)

    before = runtime.lab.device
    assert len(before.applied_blocks) == int(written)
    assert (GATEWAY in before.tables[PHASE1].objects) == written
    record, = runtime.store.records()
    assert "change_start" in steps(record)
    assert "identity_journaled" not in steps(record)
    if finish:
        assert result["result"] == "unknown" and "change_failed" in steps(record)
    else:
        assert record["status"] == "running"

    settled = execute.recover(runtime, "lab")
    final = runtime.store.operation(record["change_id"])
    assert_no_value(runtime, tmp_path, settled, final, *_exception_texts(error))
    if finish:
        assert settled == [] and final["result"] == "unknown"
    else:
        assert settled == [final] and "recovery_start" in steps(final)
        assert final["result"] == ("unknown" if written else "rejected")
        if not written:
            assert final["reason_codes"] == ["interrupted_before_mutation"]

    blocked = runtime.store.blocked("lab")
    assert (blocked is not None) == (finish or written)
    if blocked is not None:
        assert blocked["change_id"] == record["change_id"]
    after = runtime.lab.device
    assert len(after.applied_blocks) == int(written)
    assert (GATEWAY in after.tables[PHASE1].objects) == written
