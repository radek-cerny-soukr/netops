"""A cEOS flash refusal and a documented two-image boot through the Admin MCP handlers."""

import json

import pytest

from fake_eos import FakeEos
from netops_admin import execute, mcp_server
from netops_admin.access import AccessError
from netops_admin.request import parse_request
from netops_core.plugins.ar.adapter import eos_maintenance as boot
from test_eos import make_runtime
from test_mcp_server import call
from test_eos_e21_maintenance import IMAGE, SHA, fixture

OLD = "EOS-4.36.1F.swi"
OLD_SHA = "1" * 128
ARGS = {
    "device": "lab-ceos", "table": "boot-image", "op": "update", "key": "boot-image",
    "changes": {"image": IMAGE, "sha512": SHA, "console-confirmed": "yes"},
    "endpoint_impact": "boot-image", "reason": "maintenance window", "user_request": "Boot the verified image.",
    "request_id": "boot-image-test",
}


class BootDevice(FakeEos):
    def __init__(self, *, flash_available=True, boot_changed=True):
        super().__init__()
        self.flash_available = flash_available
        self.boot_changed = boot_changed
        self.image = OLD if flash_available else None
        self.release = "4.36.1F"
        self.boot_stamp = 1760000000.0
        self.reloads = 0

    def query(self, command):
        if command == boot.VERSION_JSON:
            identity = json.loads(fixture("show-version-json__ceos.json"))
            identity.update(version=self.release, bootupTimestamp=self.boot_stamp)
            return json.dumps(identity)
        if command == boot.FLASH_READ:
            if not self.flash_available:
                return fixture("dir-flash__ceos.txt")
            return fixture("dir-flash__doc.txt").replace("EOS-4.32.2F.swi", OLD)
        if command == boot.BOOT_READ:
            if self.image is None:
                return fixture("show-boot-config__ceos.txt")
            return fixture("show-boot-config__doc.txt").replace("EOS-4.32.2F.swi", self.image)
        if command == "verify /sha512 flash:" + IMAGE:
            return fixture("verify-sha512__doc.txt")
        if command == "verify /sha512 flash:" + OLD:
            return "verify /sha512 (flash:%s) = %s\n" % (OLD, OLD_SHA)
        return super().query(command)

    def check_query(self, command):
        if command == boot.VERSION_JSON:
            self.check_queries.append(command)
            return self.query(command)
        return super().check_query(command)

    def _line(self, line, mode):
        if line.startswith("boot system flash:"):
            assert mode[0] == "config"
            if self.boot_changed:
                self.image = line.removeprefix("boot system flash:")
            return ""
        return super()._line(line, mode)

    def apply(self, steps, spec):
        if steps == [boot.RELOAD]:
            self.reloads += 1
            self.release = self.image.split("-")[1].removesuffix(".swi")
            self.boot_stamp += 20
            self.lines = [line.replace("4.36.1F", self.release) if line.startswith("! device:") else line
                          for line in self.lines]
            self.saved = list(self.lines)
            raise AccessError("reboot closed the connection")
        return super().apply(steps, spec)


@pytest.mark.parametrize(("flash_available", "boot_changed", "result"), [
    (True, True, "confirmed"),
    (True, False, "reverted"),
    (False, False, "rejected"),
])
def test_boot_via_mcp(tmp_path, monkeypatch, flash_available, boot_changed, result):
    device = BootDevice(flash_available=flash_available, boot_changed=boot_changed)
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    before = boot.config_hash(device.snapshot())

    preview = call("admin_preview", ARGS)
    assert not device.applied_blocks
    if not flash_available:
        assert preview["result"] == "rejected", preview
        assert preview["reason_codes"] == ["eos_maintenance_image_missing"]
        return
    assert preview["result"] == "ready", preview
    assert call("admin_apply", ARGS)["reason_codes"] == ["plan_changed"]
    assert not device.applied_blocks
    applied = call("admin_apply", {**ARGS, "expected_plan_sha256": preview["plan_sha256"]})
    assert applied["result"] == result, applied
    assert device.image == (IMAGE if boot_changed else OLD)
    assert device.reloads == int(boot_changed)
    assert boot.config_hash(device.snapshot()) == before
    assert call("admin_status", {"change_id": applied["change_id"]})["result"] == result


@pytest.mark.parametrize("configured", [True, False])
def test_recover_boot_after_reload_started(tmp_path, monkeypatch, configured):
    class Interrupted(BaseException):
        pass

    device = BootDevice()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    preview = call("admin_preview", ARGS)
    assert preview["result"] == "ready", preview
    before = boot.config_hash(device.snapshot())
    apply, query = device.apply, device.query

    def interrupt(commands, spec):
        if commands != [boot.RELOAD]:
            return apply(commands, spec)
        with pytest.raises(AccessError):
            apply(commands, spec)
        raise Interrupted

    def returning(command):
        if command == boot.VERSION_JSON and device.uptime < 330:
            raise AccessError("reboot still underway")
        return query(command)

    with monkeypatch.context() as patch:
        patch.setattr(device, "apply", interrupt)
        with pytest.raises(Interrupted):
            execute.apply(runtime, ARGS["device"], parse_request(json.dumps(ARGS).encode()),
                          expected_plan_sha256=preview["plan_sha256"])
    monkeypatch.setattr(device, "query", returning)
    if not configured:
        runtime.config.devices.pop("lab-ceos")
        before_writes = len(device.applied_blocks)
    [record] = execute.recover(runtime, "lab-ceos")
    if not configured:
        assert record["result"] == "unknown", record
        assert record["reason_codes"] == [boot.BOOT_READ_CODE]
        assert runtime.store.blocked("lab-ceos")["change_id"] == record["change_id"]
        assert len(device.applied_blocks) == before_writes
        return
    assert record["result"] == "confirmed", record
    assert device.uptime >= 330 and device.reloads == 1
    assert boot.config_hash(device.snapshot()) == before
