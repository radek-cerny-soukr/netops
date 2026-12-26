"""triage_port of Switch Engine over one login: through HelperBridge, proxy and engine on recorded replies; only the SSH
client is replaced. The replies are those of `test_extreme_triage_cost.exos_port_wire`; `derived` marks a changed one."""

import asyncio
import json

import pytest

from netops import worker
from netops_core import ssh
from netops_helper import engine, proxy, server
from test_extreme_triage_cost import CATALOGUE, EXOS_PORT, exos_port_wire
from test_exos_triage_routing import REAL
from test_fabric_engine_public import HOST_KEY, PIN
from test_proxy_contracts import _device, _egress, _inventory, _write
from test_switch_health_exos_health import HEALTH, public  # noqa: F401  (a fixture)

VERSION, SWITCH = CATALOGUE["version"].command, CATALOGUE["switch"].command
COMMAND = {query: CATALOGUE[query].command.format(interface="1", domain="s0") for query in EXOS_PORT}
# The order of the reads; the VLAN table and the port table serve two of the results.
READS = [COMMAND[query] for query in (
    "ports", "ports_description", "vlan_detail", "vlan_detail", "ports", "ports_rx_errors", "ports_tx_errors",
    "lldp_interface_details", "inline_power_port", "interface_transceiver", "lacp_member", "stp_port_detail",
    "mlag_peer", "mlag_ports")]


@pytest.fixture
def triage(tmp_path, monkeypatch):
    private = tmp_path / "helper"
    private.mkdir()
    _write(private / "vault.json", {"version": 2, "credentials": {
        "device-a-account": {"kind": "password", "login": "observer", "value": "fixture-password"}}}, 0o600)
    monkeypatch.setattr(worker, "STATE", tmp_path)
    monkeypatch.setattr(proxy, "INVENTORY", tmp_path / "inventory.json")
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)

    def run(**changed):
        wire = exos_port_wire()
        for query, reply in changed.items():
            wire.replies[CATALOGUE[query].command.format(interface="1", domain="s0")] = reply
        monkeypatch.setattr(ssh, "run_command", wire)
        section = {
            "account_role": "read-only", "ssh_platform": "exos", "device_types": ["switch"],
            "enabled_queries": list(EXOS_PORT), "read_inventory": {"interfaces": ["1"], "services": ["s0"]},
            "egress": {**_egress(), "tcp_ports": [22]}}
        device = _device(section, "exos")
        device.update(host_key_fingerprint=PIN, host_key=HOST_KEY)
        _write(tmp_path / "inventory.json", _inventory(device))
        result = asyncio.run(worker.HelperBridge().call(server.mcp, "triage_port", {"target": "device-a", "interface": "1"}))
        return result.get("structuredContent", result), wire

    return run


def without_model():
    # Derived: the recorded reply without its System Type line.
    rc, text = exos_port_wire().replies[SWITCH]
    kept = [line for line in text.splitlines(keepends=True) if "System Type" not in line]
    assert len(kept) == len(text.splitlines()) - 1
    return rc, "".join(kept)


def reads_of(wire):
    return [command for command in wire.commands if command not in (VERSION, SWITCH)]


def test_every_read_uses_one_login_and_one_identity(triage):
    result, wire = triage()
    assert len(wire.sessions) == 1 and wire.sessions[0] is not None
    assert wire.commands[0] == VERSION and wire.commands.count(VERSION) == 1 and wire.commands.count(SWITCH) == 1
    assert reads_of(wire) == READS and len(wire.commands) == 16
    assert len(result["evidence"]) == 10 and result["evidence"]["interface"]["status"] == "ok"
    assert engine._PLANNED_EXOS_EXEC.get() is None


@pytest.mark.parametrize("switch", [without_model(), (254, "Error: Permission denied\n")], ids=["no-model", "refused"])
def test_the_model_is_looked_up_once_also_without_an_answer(triage, switch):
    _, wire = triage(switch=switch)
    assert wire.commands.count(VERSION) == wire.commands.count(SWITCH) == 1 and reads_of(wire) == READS


@pytest.mark.parametrize("failure, status", [
    (ssh.SshError("SSH command session closed", 255, final="Connection closed"), "transport_error"),
    (TimeoutError("timed out"), "timeout")], ids=["closed", "timeout"])
def test_a_lost_session_leaves_the_other_reads_unknown(triage, failure, status):
    result, wire = triage(lldp_interface_details=failure)
    assert reads_of(wire) == READS[:8] and wire.commands[-1] == READS[7]
    assert len(wire.sessions) == 1
    evidence = result["evidence"]
    assert evidence["interface"]["status"] == "ok" and "interface" not in result["missing"]
    lost = ["lldp_neighbor", "poe_port", "optics_port", "lacp_member", "stp_port_detail", "mlag_peer", "mlag_ports"]
    assert [name for name in result["missing"] if name in lost] == lost
    assert {evidence[name].get("status") or evidence[name]["error_code"] for name in lost} == {status}
    assert result["ok"] is False and result["verdict"] == "incomplete"


def test_a_session_lost_in_the_model_lookup_ends_the_reads(triage):
    result, wire = triage(switch=ssh.SshError("closed", 255, final="Connection closed"))
    assert wire.commands[-1] == SWITCH and reads_of(wire) == READS[:11]
    assert {"stp_port_detail", "mlag_peer", "mlag_ports"} <= set(result["missing"])


@pytest.mark.parametrize("version", [
    (0, "Cisco IOS Software, Version 15.2(7)E\n"), (254, "Error: Permission denied\n"),
    ssh.SshError("refused", 255, final="Permission denied (password).")], ids=["other-system", "refused", "no-login"])
def test_nothing_is_read_without_a_confirmed_identity(triage, version):
    result, wire = triage(version=version)
    assert wire.commands == [VERSION]
    assert len(result["missing"]) == 10 and result["findings"] == [] and result["verdict"] == "incomplete"


def test_one_answer_that_is_too_long_does_not_end_the_login(triage):
    result, wire = triage(lldp_interface_details=ssh.OutputLimitError(1000))
    assert reads_of(wire) == READS and "lldp_neighbor" in result["missing"]


def test_a_complete_table_has_no_exit_status_warning(triage):
    # Recorded: `show vlan detail` ends with exit status 250 after a complete answer.
    rc, text = exos_port_wire().replies[COMMAND["vlan_detail"]]
    assert rc == 250 and text.strip()
    result, _ = triage()
    for table in ("interface", "port_vlan"):
        assert result["evidence"][table]["coverage"]["complete"] and table not in result["missing"]
        assert "exit_status_250" not in result["evidence"][table]["warnings"]
    # Derived: a line that the table does not know.
    result, _ = triage(vlan_detail=(250, text + "An unknown line\n"))
    assert "port_vlan" in result["missing"] and "exit_status_250" in result["evidence"]["port_vlan"]["warnings"]


def test_a_switch_without_mlag_is_described_as_in_the_health_check(triage):
    # Recorded: the X440 without MLAG prints only the header.
    assert exos_port_wire().replies[COMMAND["mlag_peer"]] == (0, "Multi-switch Link Aggregation Peers:\n")
    result, _ = triage()
    peer = result["evidence"]["mlag_peer"]
    assert peer["mlag"] == {"state": "not_configured", "peers": [], "missing_fields": []}
    assert "mlag_peer" not in result["missing"]
    # The status and the coverage of the read say the same: the reply is complete and lists no peer.
    assert peer["status"] == peer["normalized"]["status"] == "empty"
    assert peer["normalized"]["coverage"]["complete"] is True and peer["normalized"]["records"] == []
    assert [source["status"] for source in peer["normalized"]["sources"]] == ["empty"]


@pytest.mark.parametrize("reply", [
    "Multi-switch Link Aggregation Pee", "Multi-switch Link Aggregation Peers:",
    "Multi-switch Link Aggregation Peers:\n\nMLAG Peer         : peer-b\nVLAN              : isc\n",
    "Multi-switch Link Aggregation Peers:\nAn unknown line\n", "Multi-switch Link Aggregation Peers:\n--More--"])
def test_a_cut_or_unknown_mlag_reply_stays_unknown(triage, reply):
    # Derived: the recorded header cut or followed by other lines.
    result, _ = triage(mlag_peer=(0, reply))
    mlag = result["evidence"]["mlag_peer"]["mlag"]
    assert mlag["state"] in ("partial", "unparsed") and mlag["missing_fields"]
    peer = result["evidence"]["mlag_peer"]
    assert peer["status"] != "empty" and peer["normalized"]["coverage"]["complete"] is False
    assert result["missing"].count("mlag_peer") == 1
    assert result["ok"] is False and result["verdict"] == "incomplete"


def assert_read(item, rows):
    """The envelope of a reply that was read whole: the rows of its summary, like every other read of the diagnostic."""
    status, normalized = "ok" if rows else "empty", item["normalized"]
    assert item["status"] == normalized["status"] == status
    assert [source["status"] for source in normalized["sources"]] == [status]
    assert normalized["coverage"]["complete"] is True and normalized["coverage"]["missing_fields"] == []
    assert normalized["records"] == [
        {key: value for key, value in row.items() if key != "missing_fields"} for row in rows]


def assert_not_read(item):
    normalized = item["normalized"]
    assert item["status"] == normalized["status"] == "unparsed"
    assert normalized["coverage"]["complete"] is False and not normalized.get("records")


RECORDED_PEERS = [
    ("switch-health/x440-mlag_peer.out", "not_configured"), ("switch-health/vm-mlag_peer.out", "measured"),
    ("triage_33.7.1.6/hw_x440g2/peer_mlag.txt", "not_configured"),
    ("triage_33.6.1.14/node_a/peer_mlag.txt", "measured"), ("triage_33.6.1.14/node_b/peer_mlag.txt", "measured"),
    ("exosvm_33.6.1.14/mlag_peer.txt", "not_configured")]


@pytest.mark.parametrize("recorded, state", RECORDED_PEERS)
def test_a_recorded_mlag_reply_leaves_no_gap(triage, recorded, state):
    expected, _ = triage()
    result, _ = triage(mlag_peer=(0, (REAL / "exos" / recorded).read_text()))
    peer = result["evidence"]["mlag_peer"]
    assert peer["mlag"]["state"] == state and "mlag_peer" not in result["missing"]
    assert_read(peer, peer["mlag"]["peers"])
    assert len(peer["mlag"]["peers"]) == (state == "measured")
    assert [result[name] for name in ("ok", "missing", "findings", "verdict")] == [
        expected[name] for name in ("ok", "missing", "findings", "verdict")]


@pytest.mark.parametrize("recorded, state", RECORDED_PEERS)
def test_the_health_check_reports_a_recorded_mlag_reply_as_read(public, recorded, state):  # noqa: F811
    ask, answers, _ = public
    answers["show mlag peer"] = (REAL / "exos" / recorded).read_text()
    result = ask("triage_health", enabled=list(HEALTH))
    assert result["mlag_peer"]["state"] == state and "mlag_peer" not in [item["step"] for item in result["missing"]]
    assert [source["status"] for source in result["sources"] if source["query"] == "mlag_peer"] == ["ok"]


@pytest.mark.parametrize("reply", [(0, "\n"), (254, "Multi-switch Link Aggregation Peers:\nError: Permission denied\n")],
                         ids=["blank", "refused"])
def test_a_refused_or_blank_mlag_reply_is_missing(triage, reply):
    # Derived: no text, and a refusal after the recorded header.
    result, _ = triage(mlag_peer=reply)
    assert result["evidence"]["mlag_peer"].get("mlag", {}).get("state") != "not_configured"
    assert "mlag_peer" in result["missing"]


MLAG_PORTS = (REAL / "exos/exosvm_33.6.1.14/mlag_ports.txt").read_text()
# Recorded on a virtual pair with one MLAG port.
MEMBER = json.loads((REAL.parent / "overview_h2/captures.json").read_text())["exos/mlag_ports/vm-pair-member"]["output"]


@pytest.mark.parametrize("reply, state", [
    (MLAG_PORTS[:MLAG_PORTS.index("Local Link State")], "partial"),
    (MLAG_PORTS[:MLAG_PORTS.rindex("Number of Multi-switch")], "partial"),
    (MEMBER.replace("Groups  : 1", "Groups  : 2"), "partial"),
    ("An unknown line\n", "unparsed")], ids=["cut-table", "no-count", "other-count", "unknown"])
def test_a_cut_or_unknown_list_of_mlag_ports_is_missing(triage, reply, state):
    # Derived: a recorded reply that was cut or changed, and a line that is no MLAG table.
    assert reply not in (MLAG_PORTS, MEMBER)
    result, _ = triage(mlag_ports=(0, reply))
    mlag = result["evidence"]["mlag_ports"]["mlag"]
    assert mlag["state"] == state and mlag["missing_fields"]
    assert_not_read(result["evidence"]["mlag_ports"])
    assert result["missing"].count("mlag_ports") == 1
    assert result["ok"] is False and result["verdict"] == "incomplete"


@pytest.mark.parametrize("reply, members", [
    *(((REAL / "exos" / name / "mlag_ports.txt").read_text(), 0) for name in (
        "exosvm_33.6.1.14", "x440g2-12p-10g4_33.7.1.6", "x440g2-12p-10g4_33.7.1.6_2", "x440g2-12p-10g4_33.7.1.6_3")),
    (MEMBER, 1)], ids=["vm", "x440", "x440-2", "x440-3", "vm-member"])
def test_a_recorded_list_of_mlag_ports_leaves_no_gap(triage, reply, members):
    expected, _ = triage()
    result, _ = triage(mlag_ports=(0, reply))
    mlag = result["evidence"]["mlag_ports"]["mlag"]
    assert mlag["state"] == "measured" and len(mlag["members"]) == members
    assert "mlag_ports" not in result["missing"]
    assert_read(result["evidence"]["mlag_ports"], mlag["members"])
    assert [result[name] for name in ("ok", "missing", "findings", "verdict")] == [
        expected[name] for name in ("ok", "missing", "findings", "verdict")]


PEER = (REAL / "exos/switch-health/vm-mlag_peer.out").read_text()


@pytest.mark.parametrize("end", [PEER.index("Checkpoint Status"), PEER.index("Up    ") + 1], ids=["no-status", "in-status"])
def test_a_cut_reply_of_a_switch_with_mlag_is_not_read(triage, end):
    # Derived: the recorded reply of the virtual pair, cut before the checkpoint status and inside its value.
    result, _ = triage(mlag_peer=(0, PEER[:end]))
    assert_not_read(result["evidence"]["mlag_peer"])
    assert result["evidence"]["mlag_peer"]["mlag"]["state"] == "partial"
    assert result["missing"].count("mlag_peer") == 1
    assert result["ok"] is False and result["verdict"] == "incomplete"


def test_a_switch_without_mlag_support_has_no_gap(triage):
    # Recorded: the X435 refuses both MLAG commands.
    refused = {query: (0, (REAL / "exos/x435-8p-4s_33.7.1.6" / (query + ".txt")).read_text())
               for query in ("mlag_peer", "mlag_ports")}
    result, _ = triage(**refused)
    assert {result["evidence"][query]["status"] for query in refused} == {"not_applicable"}
    assert not set(refused) & set(result["missing"])
