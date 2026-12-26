"""The host key of a switch during a diagnostic over one login: through HelperBridge, proxy and engine on recorded replies;
only the SSH client (or the ACLI session), the key scan and the clock are replaced. The Helper keeps a scanned key for 600 s."""

import asyncio
import json
from threading import Event
import time

import pytest

from netops import worker
from netops_core import hostkey, ssh
from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_helper import engine, proxy, server, sources
from netops_helper.auth import EgressPolicy, TargetAuth
from test_extreme_triage_cost import CASES
from test_fabric_engine_public import HOST_KEY, PIN
from test_proxy_contracts import _device, _egress, _inventory, _write

OTHER_KEY = "ssh-ed25519 " + "AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
EXOS = [case for case in CASES if case[0] == "exos"]
EXPIRED = engine._HOST_KEY_CACHE_TTL_SECONDS + 1


class Switch:
    """The key scan and the clock of one switch; the clock passes the end of the key cache after `expire_after` commands."""

    def __init__(self, monkeypatch):
        self.key, self.scans, self.lines, self.sent, self.expire_after = HOST_KEY, 0, [], 0, None
        self.offset = 0
        monkeypatch.setattr(engine, "_now", lambda: time.monotonic() + self.offset)
        monkeypatch.setattr(engine, "_LANE_WAIT_SECONDS", 0.5)  # a read that waits for its own login fails soon
        monkeypatch.setattr(hostkey, "scan", self.scan)
        monkeypatch.setattr(hostkey, "unavailable_said", lambda *args, **options: "")

    def scan(self, host, port, pin, timeout, **options):
        self.scans += 1
        if self.key is None:
            raise hostkey.HostKeyUnavailable("no key")
        return hostkey.matching_line([f"{host} {self.key}"], pin)

    def client(self, wire):
        def run_command(host, port, login, credential, line, command, **options):
            self.lines.append(line)
            try:
                return wire(host, port, login, credential, line, command, **options)
            finally:
                self.command_sent()
        return run_command

    def command_sent(self):
        self.sent += 1
        if self.sent == self.expire_after:
            self.offset += EXPIRED


@pytest.fixture
def switch(monkeypatch):
    return Switch(monkeypatch)


@pytest.fixture
def diagnose(tmp_path, monkeypatch, switch):
    private = tmp_path / "helper"
    private.mkdir()
    _write(private / "vault.json", {"version": 2, "credentials": {
        "device-a-account": {"kind": "password", "login": "observer", "value": "fixture-password"}}}, 0o600)
    monkeypatch.setattr(worker, "STATE", tmp_path)
    monkeypatch.setattr(proxy, "INVENTORY", tmp_path / "inventory.json")
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)

    def run(platform, tool, expire_after=None):
        enabled, arguments, wire = CASES[platform, tool]
        wire = wire()
        switch.sent, switch.expire_after = 0, expire_after
        monkeypatch.setattr(ssh, "run_command", switch.client(wire))
        monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
        section = {
            "account_role": "read-only", "ssh_platform": platform, "device_types": ["switch"],
            "enabled_queries": list(enabled),
            "read_inventory": {"addresses": [arguments["address"]]} if "address" in arguments else {
                "interfaces": [arguments.get("interface", "1")], **({"services": ["s0"]} if platform == "exos" else {})},
            "egress": {**_egress(), "tcp_ports": [22]}, "rate_limit": {"requests": 60, "window_seconds": 60}}
        device = _device(section, platform)
        device.update(host_key_fingerprint=PIN, **({} if platform == "exos" else {"host_key": HOST_KEY}))
        _write(tmp_path / "inventory.json", _inventory(device))
        result = asyncio.run(worker.HelperBridge().call(server.mcp, tool, {"target": "device-a", **arguments}))
        return result.get("structuredContent", result), wire

    return run


def outcome(result):
    return {name: result.get(name) for name in ("ok", "verdict", "missing", "findings", "error_code")}


@pytest.mark.parametrize("platform, tool", EXOS)
def test_a_key_that_expires_during_the_diagnostic_does_not_stop_it(diagnose, switch, platform, tool):
    expected, complete = diagnose(platform, tool)
    assert switch.scans == 1
    engine._HOST_KEY_LINE_CACHE.clear()
    switch.scans, switch.lines = 0, []
    result, wire = diagnose(platform, tool, expire_after=2)
    assert switch.offset == EXPIRED and switch.scans == 1
    assert wire.commands == complete.commands and len(wire.commands) == {
        "triage_health": 10, "triage_port": 16, "triage_routing": 6}[tool]
    assert len(wire.sessions) == 1 and switch.lines == [f"192.0.2.10 {HOST_KEY}"] * len(wire.commands)
    assert '"timeout"' not in json.dumps(result) and outcome(result) == outcome(expected)
    assert engine._OVERVIEW_ENDPOINT.get() is None and engine._PLANNED_EXOS_EXEC.get() is None


@pytest.mark.parametrize("platform, tool", EXOS)
def test_the_next_diagnostic_checks_an_expired_key_again(diagnose, switch, platform, tool):
    diagnose(platform, tool, expire_after=2)
    _, wire = diagnose(platform, tool)
    assert switch.scans == 2 and len(wire.sessions) == 1
    switch.offset += EXPIRED
    switch.key = OTHER_KEY
    result, wire = diagnose(platform, tool)
    assert switch.scans > 2 and wire.commands == [] == wire.sessions
    assert result["ok"] is False and result["verdict"] == "incomplete" and result["findings"] == []
    assert "host_key_mismatch" in json.dumps(result)


@pytest.mark.parametrize("key, code", [(OTHER_KEY, "host_key_mismatch"), (None, "transport_failure")],
                         ids=["changed", "unavailable"])
@pytest.mark.parametrize("platform, tool", EXOS)
def test_without_a_verified_key_nothing_is_sent_and_the_scan_is_not_repeated(diagnose, switch, platform, tool, key, code):
    switch.key = key
    result, wire = diagnose(platform, tool)
    assert wire.commands == [] == wire.sessions
    assert result["ok"] is False and result["verdict"] == "incomplete" and result["findings"] == []
    assert code in json.dumps(result) and switch.scans == 1


@pytest.mark.parametrize("platform, tool", [case for case in CASES if case[0] == "fabric_engine"])
def test_fabric_engine_uses_the_enrolled_key_without_a_scan(diagnose, switch, platform, tool):
    switch.key = None
    _, wire = diagnose(platform, tool)
    assert switch.scans == 0 and wire.opened == 1 and wire.commands


def test_planned_reads_keep_one_key_over_their_logins(monkeypatch, switch):
    wire = CASES["exos", "triage_health"][2]()
    monkeypatch.setattr(ssh, "run_command", switch.client(wire))
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    auth = TargetAuth(alias="device-a", host="192.0.2.10", port=22, login="observer", secret="fixture-password",
                      host_key_fingerprint=PIN, ssh_platform="exos", enabled_queries=("version", "memory", "fans"),
                      egress=EgressPolicy(addresses=("192.0.2.10",), tcp_ports=(22,)))
    switch.expire_after = 1
    deadline = time.monotonic() + 30
    with engine.planned_reads(auth, Event(), deadline):
        for query in ("memory", "fans"):
            spec = dict(id=query, tool="ssh_read", cost=2, arguments=dict(platform="exos", query=query),
                        sources=[sources.source("exos", "version"), sources.source("exos", query)])
            result = engine.read_planned_step(auth, spec, Event(), deadline)
            assert result["ok"] and result["commands"] == 2
    assert switch.offset == EXPIRED and switch.scans == 1
    assert len(wire.commands) == 4 and len(wire.sessions) == 2
