"""Encrypted restore, timed verification, and return through the Admin MCP handlers."""

import hashlib
import json
from pathlib import Path

import pytest

from netops.files import write_private
from netops_admin import backup, execute, mcp_server, plugin_host
from netops_admin.access import AccessError
from netops_admin.request import parse_request
from test_eos import make_runtime
from test_mcp_server import call
from test_eos_boot_operation import BootDevice

backup_eos = plugin_host.family_layer("eos", "adapter.backup_eos")
eos = plugin_host.family_layer("eos", "plan.eos")
restore = plugin_host.family_layer("eos", "adapter.eos_maintenance")

ROOT = Path(__file__).parent / "fixtures" / "eos_e21_maintenance"
ARCHIVE_KEY = bytes(range(32))


class RestoreDevice(BootDevice):
    def __init__(self, *, break_check=False):
        super().__init__()
        start, _ = self._block("interface Management0")
        self.lines.insert(start + 1, "   ip address 192.0.2.53/24")
        self.saved = list(self.lines)
        self.staged = None
        self.break_check = break_check

    def resolve_addresses(self, address):
        assert address == "192.0.2.53"
        return {address}

    def eos_stage_restore(self, label, config, spec):
        self.apply(["configure session " + label], spec)
        self.staged = [eos.COMMAND_LINE, *config.splitlines()]
        header = (ROOT / "show-session-config-header__ceos.txt").read_text().strip()
        return "\n".join([header.replace("SESSION", label), *self.staged[1:]])

    def apply(self, steps, spec):
        result = super().apply(steps, spec)
        if steps[-1] == f"commit timer {restore.TIMER}":
            self.lines = list(self.staged)
        return result

    def check_query(self, command):
        if self.break_check and self.timer is not None and command == restore.VERSION_JSON:
            raise AccessError("check login refused")
        return super().check_query(command)


def encrypted_archive(tmp_path, device, monkeypatch, *, target="192.0.2.53:22", extra=b"", interface_extra=b""):
    directory = tmp_path / "backup"
    directory.mkdir(mode=0o700)
    monkeypatch.setenv("NETOPS_BACKUP_KEY", ARCHIVE_KEY.hex())
    configuration = backup_eos._configuration(device.snapshot().encode(), "cEOSLab", "4.36.1F")
    configuration = configuration.replace(b"interface Ethernet12\n",
                                          b"interface Ethernet12\n   description restored\n" + interface_extra)
    if extra:
        configuration = configuration.replace(b"end\n", extra + b"!\nend\n")
    metadata = dict(model="cEOSLab", version="4.36.1F", build="4.36.1F", created_at="2026-01-02T03:04:05Z",
                    target_id=hashlib.sha256(target.encode()).hexdigest()[:32], bytes=len(configuration))
    path = directory / "sample.netops-backup"
    data = json.dumps(metadata, sort_keys=True).encode() + b"\n" + configuration
    write_private(path, backup._seal(data, ARCHIVE_KEY, backup_eos.MAGIC))
    return path


def restore_args(path):
    return {
        "device": "lab-ceos", "table": "config-restore", "key": "config-restore", "op": "update",
        "changes": {"archive": str(path), "console-confirmed": "yes"}, "endpoint_impact": "config-restore",
        "request_id": "eos-restore-test", "reason": "restore test", "user_request": "Restore the approved archive.",
    }


@pytest.mark.parametrize(("break_check", "wrong_target", "result"), [
    (False, False, "confirmed"),
    (True, False, "reverted"),
    (False, True, "rejected"),
])
def test_restore_via_mcp(tmp_path, monkeypatch, break_check, wrong_target, result):
    device = RestoreDevice(break_check=break_check)
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    before = restore.config_hash(device.snapshot())
    path = encrypted_archive(tmp_path, device, monkeypatch, target="192.0.2.1:22" if wrong_target else "192.0.2.53:22")
    args = restore_args(path)
    preview = call("admin_preview", args)
    assert not device.applied_blocks
    if wrong_target:
        assert preview["result"] == "rejected", preview
        assert preview["reason_codes"] == ["eos_restore_identity_mismatch"]
        return
    assert preview["result"] == "ready", preview
    assert str(path) not in json.dumps(preview)
    assert call("admin_apply", args)["reason_codes"] == ["plan_changed"]
    applied = call("admin_apply", {**args, "expected_plan_sha256": preview["plan_sha256"]})
    assert applied["result"] == result, applied
    assert device.timer is None and not device.sessions and device.saved_while_pending == 0
    assert device.saves == int(not break_check)
    if break_check:
        assert before == restore.config_hash(device.snapshot())
    else:
        assert "   description restored" in device.lines and device.lines == device.saved
    assert call("admin_status", {"change_id": applied["change_id"]})["result"] == result


@pytest.mark.parametrize("extra", [
    b"system control-plane\n   ip access-group example in\n",
    b"control-plane\n   service-policy input example\n",
])
def test_restore_refuses_access_policy_changes(tmp_path, monkeypatch, extra):
    device = RestoreDevice()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    path = encrypted_archive(tmp_path, device, monkeypatch, extra=extra)
    preview = call("admin_preview", restore_args(path))
    assert preview["result"] == "rejected", preview
    assert preview["reason_codes"] == ["eos_restore_management_path"]
    assert not device.applied_blocks


@pytest.mark.parametrize(("policy", "permitted"), [
    (b"ip access-group example in", False),
    (b"service-policy type pbr input example", False),
    (b"service-policy type qos input example", True),
])
def test_restore_compares_access_policy_on_an_existing_interface(tmp_path, monkeypatch, policy, permitted):
    device = RestoreDevice()
    assert "interface Ethernet12" in device.lines
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    path = encrypted_archive(tmp_path, device, monkeypatch, interface_extra=b"   " + policy + b"\n")
    preview = call("admin_preview", restore_args(path))
    if permitted:
        assert preview["result"] == "ready", preview
    else:
        assert preview["reason_codes"] == ["eos_restore_management_path"]
        assert "an interface access policy differs" in json.dumps(preview)
    assert not device.applied_blocks


@pytest.mark.parametrize(("phase", "expiry", "expected"), [
    ("timer_active", False, "reverted"), ("timer_active", True, "reverted"),
    ("confirm_started", False, "reverted"), ("saved", False, "confirmed"),
])
def test_recover_interrupted_restore(tmp_path, monkeypatch, phase, expiry, expected):
    class Interrupted(BaseException):
        pass

    device = RestoreDevice()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    before = restore.config_hash(device.snapshot())
    args = restore_args(encrypted_archive(tmp_path, device, monkeypatch))
    preview = call("admin_preview", args)
    assert preview["result"] == "ready", preview
    step, apply = execute._step, device.apply

    def interrupt_step(run, record, name, detail=None):
        step(run, record, name, detail)
        if name == phase:
            raise Interrupted

    def interrupt_after_save(commands, spec):
        count = apply(commands, spec)
        if phase == "saved" and commands == ["write memory"]:
            raise Interrupted
        return count

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", interrupt_step)
        patch.setattr(device, "apply", interrupt_after_save)
        with pytest.raises(Interrupted):
            execute.apply(runtime, args["device"], parse_request(json.dumps(args).encode()),
                          expected_plan_sha256=preview["plan_sha256"])
    if expiry:
        device.advance(device.timer["expire"] - device.epoch + 1)
    [record] = execute.recover(runtime, "lab-ceos")
    assert record["result"] == expected, record
    assert device.timer is None and not device.sessions and device.lines == device.saved
    assert (restore.config_hash(device.snapshot()) == before) == (expected == "reverted")


def test_terminal_restore_accepts_captured_configuration_comments(monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace
    from netops_admin.access import DeviceAccess
    from netops_core.plugins.ar.adapter.exec_eos import prompt_spec

    label = "netops-restore-" + "0" * 12
    device = RestoreDevice()
    payload = backup_eos._configuration(device.snapshot().encode(), "cEOSLab", "4.36.1F").decode().rstrip("\n")
    header = (ROOT / "show-session-config-header__ceos.txt").read_text().strip().replace("SESSION", label)
    spec = prompt_spec(device.hostname)

    class Terminal:
        copying = False
        command = ""

        def send(self, line):
            self.command = line
            if line == "copy terminal: session-config":
                self.copying = True

        def end_input(self):
            self.copying = False
            self.command = "copy done"

        def expect(self, patterns, timeout):
            if self.copying:
                return 0, b"\r\n"
            if patterns == list(spec.ends):
                return 0, b"#"
            if self.command == "copy done":
                return 0, b"\r\nCopy completed successfully.\r\n" + spec.anchor
            if self.command == "show session-config":
                return 0, ("\r\n" + header + "\r\n" + payload).encode() + spec.anchor
            if self.command == "exit":
                return 0, b"\r\n! Session candidate remains pending.\r\n" + spec.anchor
            return 0, b"\r\n" + spec.anchor

    access = object.__new__(DeviceAccess)
    access.device = SimpleNamespace(platform="eos")
    monkeypatch.setattr(access, "_session", lambda: nullcontext(Terminal()))
    monkeypatch.setattr(access, "_login", lambda shell, prompt: None)
    candidate = access.eos_stage_restore(label, payload, spec)
    assert restore._staged_hash(candidate, label) == restore.config_hash(device.snapshot())
