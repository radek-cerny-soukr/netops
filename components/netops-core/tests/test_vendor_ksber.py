"""Cross-family behavior at the Core collection, login and firmware boundaries."""

from datetime import datetime, timezone
from hashlib import sha256
from types import SimpleNamespace

import pytest

from netops_core import admin_gate, failed_login, firmware_warnings, registry, ssh_collection, tested
from netops_core.api import CollectError, Family

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
DUMP = b"# Module devmgr configuration.\n# Module vpex configuration.\n"
MODEL = b"System Type: EXOS-VM\n"
DENIED = b"This user does not have permissions for this command.\n"
SHOW, VERSION, SWITCH = "show configuration", "show version", "show switch"
COMPARE = "show configuration difference primary context 256 | count"
POE = "show inline-power info detail ports 5"
INTENT = {"compare_saved": True, "ports": {"5": {"poe_enabled": True}}}


def banner(number):
    return f"Image : ExtremeXOS version {number}.0.0.1 by builder\n".encode()


def collect(replies, intent=None):
    calls = []

    def execute(command, *, readback=False):
        calls.append((command, readback))
        status, data = replies[command]
        return SimpleNamespace(stdout=data, stderr=b"", rc=status)

    layer = registry.layer(Family.EXTREME, "audit.exos_collect")
    opened = ssh_collection.Channel(execute, "source", "reader", lambda: NOW, None)
    snapshot, events = ssh_collection._collect_steps(layer, "device", "exos", opened, intent or {})
    assert [event.request for event in events] == ["source " + command for command, _ in calls]
    for event, (command, _) in zip(events, calls, strict=True):
        data = replies[command][1]
        assert event.response_sha256 == sha256(data).hexdigest()
        assert event.response_bytes == len(data)
        assert event.started_at == event.finished_at == snapshot.collected_at
    return calls, snapshot, events


@pytest.mark.parametrize(("version", "ask_model", "complete"), [
    (b"unknown\n", False, False),
    (banner(1), True, True),
    (banner(1) * 2, True, True),
    (banner(1) + MODEL, False, True),
    (banner(1) + banner(2), False, False),
    (banner(1) + banner(2) + MODEL, False, False),
])
def test_model_requires_one_release_without_a_model(version, ask_model, complete):
    calls, snapshot, events = collect({SHOW: (0, DUMP), VERSION: (0, version), SWITCH: (0, MODEL)})
    assert calls == [(SHOW, False), (VERSION, False)] + ([(SWITCH, False)] if ask_model else [])
    assert snapshot.metadata.complete is complete
    assert snapshot.metadata.integrity_reason == ("" if complete else "unknown-end-format")
    assert snapshot.sha256 == sha256(DUMP).hexdigest()
    assert all(event.outcome == "ok" for event in events)


def test_refused_dump_still_reads_only_requested_sections():
    replies = {SHOW: (254, DENIED), SWITCH: (0, b"Config Selected: primary.cfg\n"),
               COMPARE: (0, b"Total lines: 0\n"),
               POE: (0, b"Port 5\nConfigured Admin State: enabled\nDetection: on\n")}
    calls, snapshot, events = collect(replies, INTENT)
    assert calls == [(SHOW, False), (SWITCH, True), (COMPARE, True), (POE, True)]
    assert [event.outcome for event in events] == ["failed", "ok", "ok", "ok"]
    assert snapshot.metadata.integrity_reason == "permission-denied"
    assert not snapshot.metadata.complete and snapshot.text == ""
    assert list(snapshot.metadata.sections) == ["model", "saved configuration", "PoE admin state 5"]
    assert list(snapshot.metadata.auxiliary.items()) == [("saved configuration", False), ("PoE admin state 5", True)]


@pytest.mark.parametrize(("status", "data", "intent"), [
    (254, DENIED + b"extra", INTENT), (1, DENIED, INTENT), (254, DENIED, {}),
])
def test_other_failures_stop_without_readbacks(status, data, intent):
    with pytest.raises(CollectError, match=f"exit status {status}") as caught:
        collect({SHOW: (status, data)}, intent)
    event, = caught.value.events
    assert (event.outcome, event.response_bytes) == ("failed", 0)


@pytest.mark.parametrize("header", ["Building configuration", "!", "set example", "## generated", "inactive: item"])
def test_configuration_body_diagnostics_do_not_override_stderr(header):
    data = f"> query\n{header}\npermission denied\n".encode()
    reply = SimpleNamespace(rc=0, stdout=data, stderr=b"")

    def read(configuration):
        return ssh_collection.read_exec(lambda _: reply, "query", configuration=configuration)

    assert read(True) == (data, data.decode(), "")
    assert read(False) == (data, "", "permission-denied")
    reply.stderr = b"unknown command"
    assert read(True) == (data, "", "command-unavailable")
    reply.stdout = b"unrecognized\npermission denied\n"
    assert read(True) == (reply.stdout, "", "permission-denied")


@pytest.mark.parametrize("os", ("cisco_ios", "cisco_xe", "cisco_nxos"))
def test_registry_miss_is_final(monkeypatch, os):
    monkeypatch.setattr(registry, "login_patterns", lambda _: None)
    monkeypatch.setattr(registry, "firmware_records", lambda _: None)
    assert failed_login.patterns(os) == ()
    assert not failed_login.account_names(os, "username example")
    with firmware_warnings.firmware_result() as finish:
        firmware_warnings.observe_cli("device", os, "show version", 0, "unreadable")
        assert finish({}) == {}


def test_only_linux_uses_the_registered_service_evidence():
    row = next(item for item in registry.tested_identities()
               if item.os == "linux" and (item.function or "").startswith("admin_profile:ntp-server:create@"))
    name = row.function.removeprefix("admin_profile:")
    support = tested.identity_support(row.os, row.build, row.model, row.function)
    tables = {"ntp-server": support, "other": {"status": tested.UNKNOWN}}
    for os, listed, expected in (("linux", [name], {name: "allowed"}), ("linux", [], {}), ("arista_eos", [name], {})):
        report = admin_gate.doctor(os, "device", row.build, tables, listed={"tested": listed})
        assert report["gate_operations"] == expected
        assert report["gate"]["other"] == (admin_gate.UNSUPPORTED if os == "linux" else admin_gate.REFUSED)
    unknown = admin_gate.doctor("linux", "device", None, tables)
    assert unknown["gate_firmware_unknown"] == admin_gate.REFUSED and unknown["gate"] == {}
