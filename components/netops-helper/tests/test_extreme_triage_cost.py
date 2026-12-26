"""The reads that triage_health, triage_port and triage_routing of Extreme take from the rate limit of the target, against the
commands that the switch gets: the whole Helper with recorded replies, only the SSH client or the ACLI session is
replaced."""

import asyncio
import json
from types import SimpleNamespace

import pytest

from netops import worker
from netops_core import ssh
from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_core.plugins.xt.read.triage_port_fabric_engine import READS as FABRIC_PORT_READS
from netops_helper import engine, proxy, server
from netops_helper.query_catalog import READ_QUERIES
import test_exos_triage_routing as exos
import test_fabric_engine_triage_health as fabric_health
import test_fabric_engine_triage_port as fabric_port
import test_fabric_engine_triage_routing as fabric_routing
from test_fabric_engine_public import HOST_KEY, PIN
from test_fabric_engine_triage_health import HW_4220, Sessions
from test_proxy_contracts import _device, _egress, _inventory, _write
from test_switch_health_exos_health import HEALTH as EXOS_HEALTH, captured

EXOS_PORT = ("ports", "ports_description", "vlan_detail", "ports_rx_errors", "ports_tx_errors", "lldp_interface_details",
             "inline_power_port", "interface_transceiver", "lacp_member", "stp_port_detail", "mlag_peer", "mlag_ports")
CATALOGUE = READ_QUERIES["exos"]


def exos_port_wire():
    replies = {CATALOGUE[query].command.format(interface="1", domain="s0"): (0, "\n") for query in EXOS_PORT}
    for node in (exos.REAL / "exos" / "x440g2-12p-10g4_33.7.1.6", exos.X440):
        for query, entry in json.loads((node / "index.json").read_text()).items():
            if isinstance(entry, dict) and "command" in entry:
                replies[entry["command"]] = entry["rc"], (node / f"{query}.txt").read_text()
    # Derived: a build that was not tested, so the Helper also looks up the model for its warning.
    rc, text = replies["show version"]
    assert "33.7.1.6" in text
    replies["show version"] = rc, text.replace("33.7.1.6", "33.7.1.0")
    return exos.Client(replies)


def exos_health_wire(**changed):
    replies = {command: (250 if query == "stacking" else 0, captured("vm-" + query)) for query, command in EXOS_HEALTH.items()}
    for query, change in changed.items():
        rc, text = replies[EXOS_HEALTH[query]]
        assert change[0] in text
        replies[EXOS_HEALTH[query]] = rc, text.replace(*change)
    return exos.Client(replies)


def fabric_health_wire(**changed):
    return Sessions(output={fabric_health.CATALOG.QUERIES[query].command: text
                            for query, text in fabric_health.replies(HW_4220, **changed).items()})


CASES = {
    ("exos", "triage_health"): (tuple(EXOS_HEALTH), {}, exos_health_wire),
    ("fabric_engine", "triage_health"): (("version", *fabric_health.QUERIES), {}, fabric_health_wire),
    ("exos", "triage_port"): (EXOS_PORT, {"interface": "1"}, exos_port_wire),
    ("exos", "triage_routing"): (exos.QUERIES, {"address": "192.0.2.129"}, lambda: exos.Client(exos.replies(exos.A))),
    ("fabric_engine", "triage_port"): (("version", *fabric_port.QUERIES), {"interface": "1/11"}, lambda: Sessions(output={
        fabric_port.command(query, "1/11"): text for query, text in fabric_port.replies(HW_4220, "1/11").items()})),
    ("fabric_engine", "triage_routing"): (fabric_routing.QUERIES, {"address": fabric_routing.OSPF},
                                          lambda: Sessions(output=fabric_routing.replies(fabric_routing.A))),
}


@pytest.fixture
def spend(tmp_path, monkeypatch):
    """Run one diagnostic; returns the commands that the switch got, the reads taken from its rate limit and the answer."""
    private = tmp_path / "helper"
    private.mkdir()
    _write(private / "vault.json", {"version": 2, "credentials": {
        "device-a-account": {"kind": "password", "login": "observer", "value": "fixture-password"}}}, 0o600)
    monkeypatch.setattr(worker, "STATE", tmp_path)
    monkeypatch.setattr(proxy, "INVENTORY", tmp_path / "inventory.json")
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)

    def run(platform, tool, queries=None, **changed):
        enabled, arguments, wire = CASES[platform, tool]
        wire = wire(**changed)
        monkeypatch.setattr(ssh, "run_command", wire)
        monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
        section = {
            "account_role": "read-only", "ssh_platform": platform, "device_types": ["switch"],
            "enabled_queries": list(queries or enabled),
            "read_inventory": {"addresses": [arguments["address"]]} if "address" in arguments else {
                "interfaces": [arguments.get("interface", "1")], **({"services": ["s0"]} if platform == "exos" else {})},
            "egress": {**_egress(), "tcp_ports": [22]}, "rate_limit": {"requests": 60, "window_seconds": 60}}
        device = _device(section, platform)
        device.update(host_key_fingerprint=PIN, host_key=HOST_KEY)
        _write(tmp_path / "inventory.json", _inventory(device))
        bridge = worker.HelperBridge()

        def call(name, values):
            result = asyncio.run(bridge.call(server.mcp, name, {"target": "device-a", **values}))
            return result.get("structuredContent", result)

        answer = call(tool, arguments)
        return wire.commands, call("target_scope", {})["rate_limit"]["used"], answer

    return run


def subsets():
    # `port_name` stands for the one query of the port that triage_port of Fabric Engine needs to check the port.
    for (platform, tool), (enabled, _, _) in CASES.items():
        required = {"triage_health": ("version",), "triage_routing": ("version", "route_table"),
                    "triage_port": ("stp_port_detail",) if platform == "exos" else ("version", "port_state", "port_name")}[tool]
        yield platform, tool, enabled
        yield platform, tool, required
        for query in enabled:
            if query not in required:
                yield platform, tool, (*required, query)
                yield platform, tool, tuple(name for name in enabled if name != query)


@pytest.mark.parametrize("platform, tool, queries", list(subsets()))
def test_the_cost_is_the_number_of_commands_that_the_switch_gets(spend, platform, tool, queries):
    commands, used, _ = spend(platform, tool, queries)
    if (platform, tool) == ("exos", "triage_health"):
        # One command for each enabled query; the fixed reads of the tool cover all ten.
        assert len(commands) == len(queries) and used == 10
    else:
        assert used == len(commands), commands


WITHOUT_PORT = tuple(query for _, query, takes_port in FABRIC_PORT_READS if not takes_port)
WITH_PORT = tuple(query for _, query, takes_port in FABRIC_PORT_READS if takes_port)


@pytest.mark.parametrize("queries", [("version", "port_state"), ("version", *WITHOUT_PORT)])
def test_a_port_check_without_a_query_of_the_port_is_refused_for_free(spend, monkeypatch, queries):
    enabled, arguments, wire = CASES["fabric_engine", "triage_port"]
    wire = wire()
    monkeypatch.setitem(CASES, ("fabric_engine", "triage_port"), (enabled, arguments, lambda: wire))
    commands, used, answer = spend("fabric_engine", "triage_port", queries)
    # The same refusal as for a target without `port_state`.
    assert answer == spend("fabric_engine", "triage_port", ("version", "port_name"))[2]
    error = json.loads(answer["content"][0]["text"])
    assert error["code"] == -32009 and error["data"] == {"category": "policy_scope", "field": "enabled_queries"}
    assert wire.opened == 0 and commands == [] and used == 0


@pytest.mark.parametrize("query", WITH_PORT)
def test_any_one_query_of_the_port_is_enough(spend, query):
    commands, used, answer = spend("fabric_engine", "triage_port", ("version", "port_state", query))
    assert fabric_port.command(query, "1/11") in commands and used == len(commands)
    assert answer["evidence"]["interface"]["records"][0]["name"] == "1/11"


@pytest.mark.parametrize("platform, changed, status, sent", [
    ("exos", {}, "tested", 10),
    # Derived: a build that was not tested. The health check looks up no model for its warning.
    ("exos", {"version": ("33.6.1.14", "33.7.1.0")}, "untested", 10),
    ("fabric_engine", {}, "tested", 15),
    ("fabric_engine", {"version": ("9.3.3.0", "4.1.0.0"), "software": ("9.3.3.0", "4.1.0.0")}, "untested", 15),
])
def test_the_firmware_does_not_change_the_commands_of_the_health_check(spend, platform, changed, status, sent):
    commands, used, answer = spend(platform, "triage_health", **changed)
    assert answer["firmware_support"]["status"] == status
    assert len(commands) == used == sent, commands


def test_the_cost_of_every_query():
    section = SimpleNamespace(enabled_queries=(), rate_limit={"requests": 60})
    found = {}
    for (platform, tool), (enabled, arguments, _) in CASES.items():
        section.enabled_queries, section.catalog_platform = enabled, lambda: platform
        found[platform, tool] = proxy.Proxy._rate_cost(tool, None, section, arguments)
    assert found == {("exos", "triage_health"): 10, ("exos", "triage_port"): 16, ("exos", "triage_routing"): 6,
                     ("fabric_engine", "triage_health"): 15,
                     ("fabric_engine", "triage_port"): 20, ("fabric_engine", "triage_routing"): 10}
    # The other systems keep the reads of the tool.
    for platform in ("arista_eos", "juniper_junos_els", "juniper_junos", "fortinet"):
        section.catalog_platform = lambda: platform
        assert [proxy.Proxy._rate_cost(tool, None, section, {})
                for tool in ("triage_health", "triage_port", "triage_routing")] == [10, 16, 5]
