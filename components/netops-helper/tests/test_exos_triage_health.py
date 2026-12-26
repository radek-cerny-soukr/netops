"""triage_health of Switch Engine over one login: through HelperBridge, proxy and engine on recorded replies; only the SSH
client is replaced. The replies are those of `test_extreme_triage_cost.exos_health_wire` and the recorded X440."""

import asyncio

import pytest

from netops import worker
from netops_core import ssh
from netops_helper import engine, proxy, server
from test_extreme_triage_cost import exos_health_wire
from test_fabric_engine_public import HOST_KEY, PIN
from test_proxy_contracts import _device, _egress, _inventory, _write
from test_switch_health_exos_health import HEALTH, captured

COMMANDS = list(HEALTH.values())
FACTS = ("switch", "memory", "cpu_monitoring", "temperature", "fans", "power", "mlag_peer", "ntp")


@pytest.fixture
def triage(tmp_path, monkeypatch):
    private = tmp_path / "helper"
    private.mkdir()
    _write(private / "vault.json", {"version": 2, "credentials": {
        "device-a-account": {"kind": "password", "login": "observer", "value": "fixture-password"}}}, 0o600)
    monkeypatch.setattr(worker, "STATE", tmp_path)
    monkeypatch.setattr(proxy, "INVENTORY", tmp_path / "inventory.json")
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)

    def run(enabled=tuple(HEALTH), **changed):
        wire = exos_health_wire()
        for query, reply in changed.items():
            wire.replies[HEALTH[query]] = reply
        monkeypatch.setattr(ssh, "run_command", wire)
        section = {
            "account_role": "read-only", "ssh_platform": "exos", "device_types": ["switch"],
            "enabled_queries": list(enabled), "read_inventory": {}, "egress": {**_egress(), "tcp_ports": [22]}}
        device = _device(section, "exos")
        device.update(host_key_fingerprint=PIN, host_key=HOST_KEY)
        _write(tmp_path / "inventory.json", _inventory(device))
        result = asyncio.run(worker.HelperBridge().call(server.mcp, "triage_health", {"target": "device-a"}))
        return result.get("structuredContent", result), wire

    return run


def test_the_ten_queries_use_one_login(triage):
    result, wire = triage()
    assert len(wire.sessions) == 1 and wire.sessions[0] is not None
    assert wire.commands == COMMANDS and len(COMMANDS) == 10
    assert set(FACTS) <= result.keys() and result["identity"]["model"] == "EXOS-VM"
    assert result["missing"] == [{"step": "stacking", "reason": "unsupported"}] and result["verdict"] == "incomplete"
    assert engine._PLANNED_EXOS_EXEC.get() is None


def test_a_switch_with_every_answer_has_a_complete_result_over_one_login(triage):
    result, wire = triage(**{query: (0, captured("x440-" + query)) for query in HEALTH})
    assert len(wire.sessions) == 1 and wire.commands == COMMANDS
    assert result["missing"] == [] and result["complete"] is True and result["verdict"] == "fault_found"
    assert result["findings"] == [{"query": "ntp", "rule": "ntp_disabled"}]


@pytest.mark.parametrize("failure, reason", [
    (ssh.SshError("SSH command session closed", 255, final="Connection closed"), "transport_error"),
    (TimeoutError("timed out"), "timeout")], ids=["closed", "timeout"])
def test_a_lost_session_keeps_the_answers_and_leaves_the_rest_unknown(triage, failure, reason):
    result, wire = triage(temperature=failure)
    assert wire.commands == COMMANDS[:5] and len(wire.sessions) == 1
    assert result["switch"] == {"state": "OPERATIONAL"} and result["memory"]["free_kb"] == 528276
    assert result["cpu_monitoring"]["five_minutes_percent"] == 0.1
    assert [(item["step"], item["reason"]) for item in result["missing"]] == [(query, reason) for query in list(HEALTH)[4:]]
    assert not set(FACTS[3:]) & result.keys()
    assert result["complete"] is False and result["verdict"] == "incomplete" and result["failed_step"] == "temperature"


@pytest.mark.parametrize("version", [
    (0, "Cisco IOS Software, Version 15.2(7)E\n"), (254, "Error: Permission denied\n"),
    ssh.SshError("refused", 255, final="Permission denied (password).")], ids=["other-system", "refused", "no-login"])
def test_nothing_is_read_without_a_confirmed_identity(triage, version):
    result, wire = triage(version=version)
    assert wire.commands == COMMANDS[:1]
    assert result["ok"] is False and result["findings"] == [] and result["verdict"] == "incomplete"


def test_one_answer_that_is_too_long_does_not_end_the_login(triage):
    result, wire = triage(memory=ssh.OutputLimitError(1000))
    assert wire.commands == COMMANDS and len(wire.sessions) == 1
    assert [item["step"] for item in result["missing"]] == ["memory", "stacking"]


def test_a_query_that_is_not_enabled_is_not_sent(triage):
    result, wire = triage(enabled=("version", "switch", "ntp"))
    assert wire.commands == [HEALTH[query] for query in ("version", "switch", "ntp")] and len(wire.sessions) == 1
    assert {item["reason"] for item in result["missing"]} == {"permission_denied"} and len(result["missing"]) == 7
