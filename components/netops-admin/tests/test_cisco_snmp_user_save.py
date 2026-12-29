"""An SNMPv3 user created or deleted on Cisco IOS, IOS XE and NX-OS survives a restart of the device.

IOS and IOS XE keep these users outside the running configuration and write them with ``write memory``; NX-OS keeps them
in the running configuration. The simulated restart starts from what the device last saved.
"""
from __future__ import annotations

import json

import pytest
from fake_ios import NODES
from test_cisco_identity import IdentityIos, IdentityNxos, apply, snmp_request
from test_cisco_port_settings import outcome
from test_ios import make_runtime as ios_runtime, request as ios_request
from test_nxos import make_runtime as nxos_runtime, request as nxos_request

from netops_admin import execute, plugin_host
from netops_admin.access import AccessError
from netops_core import registry
from netops_core.api import Family

snmp = plugin_host.cisco_layer("plan.cisco_snmp_profile")
exec_module = registry.layer(Family.CISCO, "adapter.exec_nxos")

SAVE = {"ios": "write memory", "iosxe": "write memory", "nxos": "copy running-config startup-config"}
OPS = ("create", "delete")
FOREIGN = "ip host foreign 192.0.2.77"


class SavingIos(IdentityIos):
    def __init__(self, node):
        super().__init__(node)
        self.saved_users = {}

    def _exec(self, words, mode):
        answer = super()._exec(words, mode)
        if words == ["write", "memory"]:
            self.saved_users = dict(self.snmp_users)
        return answer

    def restart(self):
        self.lines, self.snmp_users = list(self.saved), dict(self.saved_users)

    def has_user(self):
        return "telemetry" in self.snmp_users

    def add_user(self):
        self.snmp_users["telemetry"] = self.saved_users["telemetry"] = "readers"

    def foreign(self):
        self.lines.insert(self.lines.index("end"), FOREIGN)


class SavingNxos(IdentityNxos):
    def restart(self):
        self._restore(self.saved)

    def has_user(self):
        return any(line.startswith("snmp-server user telemetry ") for line in self.body)

    def add_user(self):
        self.body.append("snmp-server user telemetry network-operator auth sha <auth> priv aes-128 <priv> localizedkey")
        self.saved = self._config()

    def foreign(self):
        self.body.append(FOREIGN)


@pytest.fixture(params=(*NODES, "nxos"))
def subject(request, tmp_path, monkeypatch):
    if request.param == "nxos":
        device = SavingNxos()
        monkeypatch.setattr(exec_module, "PAUSE", device.advance)
        return device, nxos_runtime(tmp_path, device), "lab-nxos", nxos_request
    device = SavingIos(request.param)
    return device, ios_runtime(tmp_path, device), "lab-ios", lambda **fields: ios_request(device, **fields)


def prepared(subject, op):
    """The request of the operation on a device whose configuration is saved."""
    create = snmp_request(subject)
    if op == "create":
        return create
    subject[0].add_user()
    return subject[3](op="delete", table=snmp.USER, key="telemetry", changes={}, request_id="remove-snmp-user")


def names(record):
    return [step["step"] for step in record["steps"]]


def on_save(device, act):
    """Run act once, when the save reaches the device."""
    def hook(fake, block):
        if block == [SAVE[device.platform]]:
            fake.on_apply = None
            act()

    device.on_apply = hook


def raises(error):
    def act():
        raise error

    return act


class Killed(BaseException):
    pass


@pytest.mark.parametrize("op", OPS)
def test_the_change_survives_a_restart(subject, op):
    device, runtime, name, _request = subject
    record = apply(subject, prepared(subject, op))
    assert (record["result"], record.get("reason")) == ("confirmed", None), outcome(record)
    assert names(record)[-2:] == ["postcheck_passed", "configuration_saved"]
    device.restart()
    assert device.has_user() is (op == "create")
    assert device.saves == 1 and not runtime.store.blocked(name)


@pytest.mark.parametrize("op", OPS)
def test_an_unsaved_foreign_change_refuses_the_operation(subject, op):
    device, runtime, name, _request = subject
    req = prepared(subject, op)
    device.foreign()
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "rejected", preview
    assert "unsaved configuration changes" in preview["reasons"][0]
    assert preview["reason_codes"] == ["unsaved_configuration"]
    assert "Admin saves the configuration after its change" in preview["reasons"][0]
    assert not device.applied_blocks and device.saves == 0


@pytest.mark.parametrize("op", OPS)
def test_a_foreign_change_during_the_write_is_not_saved(subject, op):
    device, runtime, name, _request = subject
    req = prepared(subject, op)

    def hook(fake, block):
        fake.on_apply = None
        device.foreign()

    device.on_apply = hook
    record = apply(subject, req)
    assert record["result"] == "unknown", outcome(record)
    assert device.saves == 0 and runtime.store.blocked(name)


@pytest.mark.parametrize("op", OPS)
def test_a_failed_save_is_reported_and_blocks_the_device(subject, op):
    device, runtime, name, _request = subject
    req = prepared(subject, op)
    on_save(device, raises(AccessError("the save was refused")))
    record = apply(subject, req)
    assert (record["result"], record["reason"]) == ("confirmed", "not persisted"), outcome(record)
    assert names(record)[-1] == "persist_failed" and "configuration_saved" not in names(record)
    assert runtime.store.blocked(name)
    device.restart()
    assert device.has_user() is (op == "delete")


@pytest.mark.parametrize("subject", tuple(NODES), indirect=True)
def test_ios_does_not_save_while_a_foreign_timer_is_pending(subject):
    device, runtime, name, _request = subject
    req = prepared(subject, "create")

    def hook(fake, block):
        fake.on_apply = None
        fake.foreign_timer = {"configured": fake.now, "minutes": 5, "user": "operator"}

    device.on_apply = hook
    record = apply(subject, req)
    assert (record["result"], record["reason"]) == ("confirmed", "not persisted"), outcome(record)
    assert device.saves == 0 and device.foreign_touched == [] and runtime.store.blocked(name)


@pytest.mark.parametrize("op", OPS)
def test_a_foreign_change_during_the_save_is_reported(subject, op):
    device, runtime, name, _request = subject
    req = prepared(subject, op)
    on_save(device, device.foreign)
    record = apply(subject, req)
    assert (record["result"], record["reason"]) == ("confirmed", "foreign change during save"), outcome(record)
    assert runtime.store.blocked(name)


@pytest.mark.parametrize("op", OPS)
def test_an_unreadable_state_after_the_save_is_reported(subject, op, monkeypatch):
    device, runtime, name, _request = subject
    req = prepared(subject, op)
    snapshot = device.snapshot

    def unreadable():
        if device.saves:
            raise AccessError("connection closed")
        return snapshot()

    monkeypatch.setattr(device, "snapshot", unreadable)
    record = apply(subject, req)
    assert (record["result"], record["reason"]) == ("confirmed", "saved configuration unverified"), outcome(record)
    assert runtime.store.blocked(name)


@pytest.mark.parametrize("op", OPS)
def test_recover_saves_a_verified_change_interrupted_before_the_save(subject, op):
    device, runtime, name, _request = subject
    req = prepared(subject, op)
    on_save(device, raises(Killed()))
    with pytest.raises(Killed):
        apply(subject, req)
    assert device.saves == 0
    record, = execute.recover(runtime, name)
    assert (record["result"], record["reason"]) == ("confirmed", "confirmed before the interruption"), outcome(record)
    assert names(record)[-1] == "configuration_saved"
    device.restart()
    assert device.has_user() is (op == "create")


@pytest.mark.parametrize("op", OPS)
def test_recover_reports_a_save_that_fails(subject, op):
    device, runtime, name, _request = subject
    req = prepared(subject, op)
    on_save(device, raises(Killed()))
    with pytest.raises(Killed):
        apply(subject, req)
    on_save(device, raises(AccessError("the save was refused")))
    record, = execute.recover(runtime, name)
    assert (record["result"], record["reason"]) == ("confirmed", "not persisted"), outcome(record)
    assert device.saves == 0 and runtime.store.blocked(name)


@pytest.mark.parametrize("op", OPS)
def test_recover_after_a_restart_before_the_save_finds_the_starting_state(subject, op):
    device, runtime, name, _request = subject
    req = prepared(subject, op)
    on_save(device, raises(Killed()))
    with pytest.raises(Killed):
        apply(subject, req)
    device.restart()
    record, = execute.recover(runtime, name)
    assert (record["result"], record["reason"]) == ("rejected", "the SNMP user starting state remains"), outcome(record)
    assert device.saves == 0 and "configuration_saved" not in names(record)


@pytest.mark.parametrize("op", OPS)
def test_recover_never_saves_an_unverified_change(subject, op, monkeypatch):
    device, runtime, name, _request = subject
    req = prepared(subject, op)
    write = device.apply

    def killed(steps, spec):
        write(steps, spec)
        raise Killed()

    monkeypatch.setattr(device, "apply", killed)
    with pytest.raises(Killed):
        apply(subject, req)
    monkeypatch.setattr(device, "apply", write)
    record, = execute.recover(runtime, name)
    assert record["result"] == "unknown", outcome(record)
    assert device.saves == 0 and runtime.store.blocked(name)


def test_the_secrets_stay_out_of_the_plan_the_journal_and_the_reply(subject):
    device, runtime, name, _request = subject
    req = prepared(subject, "create")
    preview = execute.preview(runtime, name, req)
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", outcome(record)
    assert record["plan"]["plan_sha256"] == preview["plan_sha256"]
    assert SAVE[device.platform] not in preview["commands"]
    public = json.dumps([preview, record]) + "".join(
        path.read_text(encoding="utf-8") for path in runtime.store.operations.glob("*.json"))
    assert all(value not in public for value in device.vault.values())


def test_the_timed_return_is_not_a_precondition(subject):
    device, runtime, name, _request = subject
    req = prepared(subject, "create")
    if device.platform == "nxos":
        device.scheduler_enabled = False
    else:
        device.query_override["show archive"] = "Archive feature not enabled\n"
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
