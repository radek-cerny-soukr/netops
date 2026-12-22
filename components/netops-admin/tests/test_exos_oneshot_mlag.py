"""Switch Engine one-shot port checks with a measured MLAG configuration and readback."""

from pathlib import Path
import re

import pytest

from fake_exos import FakeExos, HTTP_OFF_MODULE
from netops_core import api, registry
from test_exos_switch_vlan_admin import args, setup
from test_mcp_server import call

exos_g44 = registry.layer(api.Family.EXTREME, "plan.exos_g44")


FIXTURES = Path(__file__).parent / "fixtures" / "exos_oneshot_mlag"
PEERS = "show mlag peer"
BINDINGS = "show mlag ports"


class MlagSwitch(FakeExos):
    def __init__(self):
        super().__init__()
        self.config = (FIXTURES / "show-configuration.txt").read_text(encoding="utf-8")
        self.mlag = {command: (0, (FIXTURES / (command.replace(" ", "-") + ".txt")).read_text(encoding="utf-8"))
                     for command in (PEERS, BINDINGS)}
        self.mlag_reads = []
        self.port_reads = []

    def snapshot(self):
        accounts = super().snapshot().partition("# Module vlan configuration.")[0]
        return accounts + self.config + HTTP_OFF_MODULE

    def check_query_status(self, command):
        if command in self.mlag:
            self.mlag_reads.append(command)
            return self.mlag[command]
        return super().check_query_status(command)

    def answer(self, command):
        if command in ("show lldp neighbors", "show fdb"):
            self.port_reads.append(command)
        return super().answer(command)


def preview(port, table="port-bounce", **options):
    return call("admin_preview", args(table, {"admin-state": "disabled"}, port, **options))


@pytest.mark.parametrize("port", ["3", "4", "5"], ids=["isc", "alternate", "mlag-lag"])
@pytest.mark.parametrize("table", ["port-bounce", "poe-cycle"])
def test_mlag_ports_and_peer_paths_are_refused(monkeypatch, tmp_path, port, table):
    device = MlagSwitch()
    device.powered_devices.add(port)
    setup(monkeypatch, tmp_path, device)

    result = preview(port, table, endpoint_impact=port)

    assert result["result"] == "rejected", result
    assert result["reason_codes"] == ["port_uplink"], result
    assert device.mlag_reads == [PEERS, BINDINGS]
    assert not device.port_reads and not device.applied_blocks


@pytest.mark.parametrize("has_learned_mac", [False, True])
def test_unrelated_access_port_reaches_the_regular_port_checks(monkeypatch, tmp_path, has_learned_mac):
    device = MlagSwitch()
    if not has_learned_mac:
        # Keep the measured FDB layout and move the learned MAC off the access port under test.
        device.fdb_text = re.sub(r"(?m) 11[ \t]*$", "  1", device.fdb_text)
    setup(monkeypatch, tmp_path, device)

    result = preview("11")

    if has_learned_mac:
        assert result["reason_codes"] == ["endpoint_impact_required"], result
    else:
        assert result["result"] == "ready", result
    assert device.mlag_reads == [PEERS, BINDINGS]
    assert device.port_reads == ["show lldp neighbors", "show fdb"]
    assert not device.applied_blocks


def test_uppercase_isc_vlan_blocks_only_its_member_port(monkeypatch, tmp_path):
    device = MlagSwitch()
    device.config = device.config.replace("host02", "ISC")
    status, peers = device.mlag[PEERS]
    device.mlag[PEERS] = (status, peers.replace("host02", "ISC"))
    device.fdb_text = re.sub(r"(?m) 11[ \t]*$", "  1", device.fdb_text)
    setup(monkeypatch, tmp_path, device)

    access = preview("11")
    isc = preview("3", endpoint_impact="3")

    assert access["result"] == "ready", access
    assert isc["result"] == "rejected", isc
    assert isc["reason_codes"] == ["port_uplink"], isc
    assert isc["reasons"] == ["the port belongs to an MLAG binding or carries an MLAG peer path"], isc
    assert device.mlag_reads == [PEERS, BINDINGS, PEERS, BINDINGS]
    assert device.port_reads == ["show lldp neighbors", "show fdb"]
    assert not device.applied_blocks


@pytest.mark.parametrize(("command", "status"), [(PEERS, 0), (BINDINGS, 0), (BINDINGS, 250)])
def test_unreadable_mlag_state_refuses_an_access_port(monkeypatch, tmp_path, command, status):
    device = MlagSwitch()
    complete = device.mlag[command][1]
    device.mlag[command] = (status, complete if status else complete.split("\n", 4)[0])
    setup(monkeypatch, tmp_path, device)

    result = preview("11")

    assert result["result"] == "rejected", result
    assert result["reason_codes"] == ["port_uplink"], result
    assert command in device.mlag_reads
    assert not device.port_reads and not device.applied_blocks


@pytest.mark.parametrize(
    ("command", "cut_at", "parser_name", "parser_reason"),
    [
        (PEERS, "Alternate path information:", "peers_readback", "an MLAG peer row is incomplete"),
        (PEERS, "VLAN ", "peers_readback", "an MLAG peer row is incomplete"),
        (BINDINGS, "104 ", "bindings_readback", "the MLAG table is incomplete"),
    ],
    ids=["peer-without-alternate-section", "peer-without-vlan-row", "ports-without-port-rows"],
)
def test_truncated_mlag_block_is_refused_by_parser(
    monkeypatch, tmp_path, command, cut_at, parser_name, parser_reason
):
    device = MlagSwitch()
    _, complete = device.mlag[command]
    truncated, separator, _ = complete.partition("\n" + cut_at)
    assert separator
    device.mlag[command] = (0, truncated + "\n")
    parser = getattr(exos_g44, parser_name)
    parser_reasons = []

    def record_parser_refusal(text):
        try:
            return parser(text)
        except api.Rejected as exc:
            parser_reasons.extend(exc.reasons)
            raise

    monkeypatch.setattr(exos_g44, parser_name, record_parser_refusal)
    setup(monkeypatch, tmp_path, device)

    result = preview("11")

    assert result["result"] == "rejected", result
    assert result["reason_codes"] == ["port_uplink"], result
    assert parser_reasons == [parser_reason]
    assert device.mlag_reads == ([PEERS] if command == PEERS else [PEERS, BINDINGS])
    assert not device.port_reads and not device.applied_blocks
