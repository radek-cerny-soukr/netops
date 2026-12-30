"""Synthetic transport and audit contracts shared with the reference Helper."""

from dataclasses import replace
from datetime import datetime, timezone
import json
from types import SimpleNamespace

import pytest

from conftest import HOST_KEY_BLOB, KNOWN_HOSTS_LINE, _target
from netops_helper import configuration, engine
import test_fortios_diagnostics as diagnostics
from test_fortios_diagnostics import adc_engine  # noqa: F401


@pytest.mark.parametrize("profile,enrolled,scans", [
    ("fortinet", True, 0), ("fortios", True, 0), ("fortiadc", True, 0),
    ("exos", True, 0), ("exos", False, 1), ("linux", True, 1),
])
def test_local_pin_or_one_cached_scan(monkeypatch, profile, enrolled, scans):
    auth = replace(_target(profile, "version"), host_key="ssh-ed25519 " + HOST_KEY_BLOB if enrolled else None)
    asked = []

    def scan(address, port, pin, timeout, *, legacy):
        asked.append((address, port, pin, timeout, legacy))
        return KNOWN_HOSTS_LINE

    monkeypatch.setattr(engine.core_hostkey, "scan", scan)
    for _ in range(2):
        assert engine.host_key_line(auth, auth.host) == KNOWN_HOSTS_LINE
    assert asked == [(auth.host, auth.port, auth.host_key_fingerprint, engine._HOST_KEY_SCAN_TIMEOUT_SECONDS, None)] * scans
    if not scans:
        with pytest.raises(engine.core_hostkey.HostKeyError, match="does not match"):
            engine.host_key_line(replace(auth, host_key_fingerprint="SHA256:" + "A" * 43), auth.host)
        if profile != "exos":
            with pytest.raises(engine.core_hostkey.HostKeyError, match="missing"):
                engine.host_key_line(replace(auth, host_key=None), auth.host)
        assert not asked


@pytest.mark.parametrize("profile,keep", [
    ("fortinet", True), ("fortios", True), ("fortiadc", True), ("exos", False), ("linux", False),
])
def test_sftp_failure_retains_only_mandatory_pins(monkeypatch, profile, keep):
    auth = replace(_target(profile, "version"), host_key="ssh-ed25519 " + HOST_KEY_BLOB)
    key = auth.host, auth.port, auth.host_key_fingerprint
    engine._cache_host_key_line(key, KNOWN_HOSTS_LINE)
    failure = engine.core_ssh.SshError("unavailable")

    def fail(**options):
        assert options["known_hosts_line"] == KNOWN_HOSTS_LINE
        raise failure

    monkeypatch.setattr(engine.transport_probe, "_sftp_entry", fail)
    with pytest.raises(engine.core_ssh.SshError) as error:
        engine._sftp_entry(auth, "/example")
    assert error.value is failure
    assert (engine._cached_host_key_line(key) is not None) is keep


@pytest.mark.parametrize("profile,command,receiver,allowed", [
    ("exos", "show version", "ordinary", True), ("exos", "show version", "invalid", False),
    ("fortinet", "get system status", "ordinary", True), ("fortiadc", "get system status", "ordinary", True),
    ("linux", "hostname", "ordinary", False), ("linux", "hostname", "none", True),
    ("cisco_ios", "show running-config", "ordinary", False), ("cisco_ios", "show version", "fixed", False),
    ("cisco_ios", "show running-config", "fixed", True),
])
def test_only_admitted_streams_reach_exec(monkeypatch, profile, command, receiver, allowed):
    auth = _target(profile, "version")
    calls = []
    consumer = {"fixed": configuration.bounded_consumer(bytes), "invalid": object(),
                "ordinary": bytes, "none": None}[receiver]

    def read(target, platform, text, **options):
        calls.append((platform, text, list(options.items())))
        return 0, "ok"

    monkeypatch.setattr(engine, "_exec_read", read)
    if allowed:
        assert engine.read_from_device(auth, profile, command, stdout_consumer=consumer) == (0, "ok")
        assert calls == [(profile, command, [] if consumer is None else [("stdout_consumer", consumer)])]
    else:
        with pytest.raises(ValueError, match="streaming is supported only"):
            engine.read_from_device(auth, profile, command, stdout_consumer=consumer)
        assert calls == []


def test_observations_preserve_case_and_only_wlan_excludes_all(monkeypatch):
    auth = _target("ruckus_unleashed", "system_info")
    monkeypatch.setattr(engine, "_WTP_SEEN", {})
    values = ["one", "two.2", "all", "ALL", "AlL", "a" * 35, "a" * 36, "", None, "two words", "../"]
    for category in ("wtp_ids", "wlan_names"):
        engine._remember_wtp_ids(auth, values, category)
    assert list(engine._read_inventory(auth).items()) == [
        ("wtp_ids", ("ALL", "AlL", "a" * 35, "all", "one")), ("wlan_names", ("one", "two.2"))]
    assert engine._read_inventory(replace(auth, login="other")) == {"wtp_ids": (), "wlan_names": ()}
    assert engine._read_inventory(replace(auth, ssh_platform="linux")) == {}
    with pytest.raises(KeyError):
        engine._remember_wtp_ids(auth, values, "other")


def test_identity_expires_at_the_boundary_and_does_not_cross_accounts(monkeypatch):
    clock = [10.0]
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    monkeypatch.setattr(engine, "_now", lambda: clock[0])
    monkeypatch.setattr(engine, "datetime", SimpleNamespace(now=lambda tz: now))
    auth = _target("ruckus_unleashed", "system_info")
    services = engine._RUCKUS
    services._remember_identity(auth, "model", "version")
    clock[0] = 309.999
    assert tuple(services.remembered_identity(auth)) == ("model", "version", "2026-01-02T03:04:05Z", 310.0)
    assert services.remembered_identity(replace(auth, login="other")) is None
    assert services.remembered_identity(replace(auth, host_key_fingerprint="different")) is None
    clock[0] = 310.0
    assert services.remembered_identity(auth) is None


@pytest.mark.parametrize("profile,line", [
    ("fortinet", "Command fail. Return code -61"), ("fortinet", "Unknown action 3"),
    ("fortiadc", "Command fail. Return code is -1 ((null))"), ("exos", "Error: Permission denied."),
    ("exos", "%% Invalid input detected at marker"),
])
def test_refusals_are_complete_lines(profile, line):
    assert engine._cli_refused(profile, "top\r\n" + line + "\r\nend")
    assert not engine._cli_refused(profile, "message " + line + "\r\n")
    assert not engine._cli_refused("linux", line)


@pytest.mark.parametrize("profile,recipe,expected", [
    ("fortinet", "ping", "ping"), ("fortinet", "unknown", "<invalid>"), ("fortinet", [], "<invalid>"),
    ("fortinet", "speedtest", "speedtest"), ("fortios", "speedtest", "speedtest"),
    ("fortinet", "Speedtest", "<invalid>"), ("fortinet", "speedtest ", "<invalid>"),
    ("fortiadc", "speedtest", "<invalid>"), ("linux", "speedtest", "<invalid>"),
    ("fortiadc", "ntp_status", "ntp_status"), ("fortinet", "ntp_status", "<invalid>"),
])
def test_audit_recipe_and_ordered_arguments(monkeypatch, profile, recipe, expected):
    auth = _target(profile, "system_status")
    events = []
    monkeypatch.setattr(engine, "record", lambda name, **fields: events.append((name, list(fields.items()))))
    monkeypatch.setattr(engine.audit_fields_core, "secrets", SimpleNamespace(token_hex=lambda size: "1" * (2 * size)))

    @engine._audit_device_call
    def diagnostic(auth, recipe, address, count, interface):
        return {"ok": True}

    assert diagnostic(auth, recipe, "192.0.2.1", 3, "wan") == {"ok": True}
    assert events == [("diagnostic", [
        ("operation_id", "op_" + "1" * 32), ("device", auth.alias), ("status", status),
        ("count", 3), ("recipe", expected), ("destination_address", "192.0.2.1")])
        for status in ("started", "ok")]


@pytest.mark.parametrize("case,attempts", [("ok", 2), ("busy", 0), ("echo", 1)])
def test_nested_login_charges_once_and_never_retries_a_broken_dialogue(monkeypatch, case, attempts):
    auth = _target("ruckus_unleashed", "ethernet_info")
    trace = []
    commands = engine.transport_read.PlannedCommands(2)
    budget = SimpleNamespace(sessions=0)
    monkeypatch.setattr(engine, "_active_read_budget", lambda: budget)
    monkeypatch.setattr(engine, "_read_endpoint", lambda *args: (auth.host, "pinned"))
    prompts = iter([b"Please login:", b"assword", b"ruckus>", b"ruckus#"])

    class Terminal:
        def __init__(self, *args, **kwargs):
            trace.append("open")

        def expect(self, patterns, timeout):
            if isinstance(patterns[0], bytes):
                expected = next(prompts)
                assert patterns[0] == expected
                trace.append("expect")
                if len(patterns) == 2:
                    assert patterns[1] == b"A privileged user is already logged in"
                    return int(case == "busy"), b"prompt"
                return 0, b"prompt"
            answer = b"wrong" if case == "echo" else b"show ethinfo"
            reply = answer + b"\r\nline one\r\nline two\r\nruckus# "
            assert patterns[0].search(reply)
            trace.append("reply")
            return 0, reply

        def discard(self, seen):
            assert seen == b"prompt"
            trace.append("discard")

        def send(self, value):
            trace.append("login" if value == auth.login else "credential" if value == auth.secret else value)

        def close(self):
            trace.append("close")

    monkeypatch.setattr(engine.core_session, "Session", Terminal)
    reset = engine._bind_read_context(engine._PLANNED_COMMANDS, commands)
    sources = engine._bind_read_context(engine._PLANNED_SOURCES, {})
    try:
        with engine._RUCKUS.operation(auth):
            for _ in range(2):
                if case == "ok":
                    assert engine._pty_read(auth, auth.ssh_platform, "show ethinfo") == (None, "line one\nline two")
                else:
                    error = (engine._ruckus_ssh().PrivilegedUserActive if case == "busy"
                             else engine.core_session.SessionError)
                    with pytest.raises(error):
                        engine._pty_read(auth, auth.ssh_platform, "show ethinfo")
    finally:
        sources()
        reset()
    assert trace == ["open", "expect", "discard", "login", "expect", "discard", "credential",
                     "expect", "discard", "enable", "expect", "discard"] + ["show ethinfo", "reply"] * attempts + ["close"]
    assert (budget.sessions, commands.charged, commands.sent) == (1, attempts, attempts)


def test_refusal_on_stderr_keeps_exit_code_and_normalizes_lines(monkeypatch):
    auth = _target("exos", "version")
    monkeypatch.setattr(engine, "_read_endpoint", lambda *args: (auth.host, "pinned"))
    result = engine.core_ssh.Result(7, b"payload\r\n", "", "", "", b"other\r\nError: Permission denied.\r\n")
    monkeypatch.setattr(engine, "_exec_command", lambda *args, **kw: result)
    with engine._scope_capture() as holder:
        assert engine._exec_read(auth, "exos", "show version") == (7, "Error: Permission denied.\npayload\n")
        assert holder["unexpected_stderr"] is True


def test_completed_speedtest_records_only_the_declared_recipe_and_safe_fields(adc_engine):
    use, path = adc_engine
    transport = diagnostics.SpeedtestSession()
    address, source, port = diagnostics._SPEED_ADDRESS, diagnostics._SPEED_SOURCE, diagnostics._SPEED_PORT
    auth = replace(_target("fortinet", "system_status"), read_inventory={
        "diagnostic_recipes": ("speedtest",), "interfaces": ("wan2",),
        "addresses": (address, source), "flow_ports": (str(port),)})
    result = use(transport).fortios_diagnostics(
        auth, "speedtest", address, "wan2", source_address=source, destination_port=port, timeout=5)
    assert result["ok"] and result["cleanup"] == "verified"
    assert transport.sent.count(diagnostics._SPEED_RUN) == 1
    started, finished = map(json.loads, path.read_text().splitlines())
    assert started["operation_id"] == finished["operation_id"]
    assert (started["status"], finished["status"]) == ("started", "ok")
    for record in (started, finished):
        assert record["event"] == "fortios_diagnostics" and record["recipe"] == "speedtest"
        assert (record["source_address"], record["destination_address"], record["destination_port"]) == (
            source, address, port)
        assert "interface" not in record and "untrusted_device_output" not in record
