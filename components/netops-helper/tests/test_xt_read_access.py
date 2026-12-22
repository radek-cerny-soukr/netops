"""Switch Engine (EXOS) reads of the Helper whose parsers are in the Extreme plugin (P/xt, read layer).

Each read runs through a public Helper entry (the engine reads, the proxy `ssh_read` and `topology` tools) with a fake
transport and real output. The expected values are the results of the Helper before the move (computed on the base
commit from the same output), so the move keeps every result. The role reaches the read layer only through the
registry (`plugin_host.xt_layer`), and the old module names no longer import: nothing stays behind as a copy, a shim
or a facade.
"""

from dataclasses import replace
import hashlib
from importlib import import_module
import json
from pathlib import Path
import sys

import pytest

from conftest import _target
from netops_helper import engine, plugin_host
from netops_helper.auth import EgressPolicy
from netops_helper.read_policy import render_read_query
from test_network_overview import device, setup  # noqa: F401
from test_platform_redundancy import CAPTURES, read  # noqa: F401
from test_topology import EXOS, topology

FIXTURES = Path(__file__).parent / "fixtures"
ROUTING = FIXTURES / "real" / "switch_routing_exos_20261117"
NEIGHBORS = FIXTURES / "real" / "exos" / "routing-neighbors"
SERVICES = FIXTURES / "real" / "switch_services_exos_20261117"
PORTS = FIXTURES / "switch-port-inventory"
# The moved modules: (layer name in P/xt, stem of the Helper module before the move). The old names are built from
# the stems, so the repository names no old module.
MOVED = (
    ("read.query_catalog.extreme", "query_catalog.extreme"),
    ("read.edp", "edp"),
    ("read.exos_ports", "exos_ports"),
    ("read.exos_routing_tables", "exos_routing_tables"),
    ("read.read_exos_services", "exos_services"),
    ("read.exos_stack", "exos_stack"),
)
# sha256 of the canonical JSON of each observed result on the base commit, with the number of its records.
EXPECTED = {
    "bgp_peer": ("1aa657d00913292556c72413dd6f1c5d394f5f40bafbea8dbd3c100c8e2c7833", 1),
    "lacp_member": ("6759c446faf2bd44a2a124e88318000ab319db75f5ac7204f2a761b3562a5dae", 1),
    "management": ("a39a9eb2e04711b4ea6951c4705d4a4e59cad11fa9e52ed4bd725a6ad5964155", 0),
    "optics_port": ("273d5b743f962419a39f0deb0d37b5f0ef73ca06d6966f4514f995d349f3b982", 1),
    "ospf_neighbor": ("bfb008b264a00983c07897480111b5d003b1faa2d718fa9a813f2009e7b18e9a", 1),
    "ospfv3_neighbor": ("4132d2bb369fa042d8646efb7d87482c6cb0da1920cfb2acbc9001665e3de852", 1),
    "poe_budget": ("919de912cc7d787fd2aa49d576d58e158a4ce58da18a66a97bb655806171ed39", 1),
    "radius": ("31cd2ff33a44f33b18d1af3eadc5efe71481d983c82f6f8ae3e88627ca078d90", 0),
    "snmp_targets": ("71bfa7a647c696e7f150d7bdb5abd0ebc6ccf9a07baf9fa04923b0241ca281b5", 0),
    "stack_slot_detail": ("d2545d18e5d619e1dc9f3e2502a566b53fc9759c3c3c04ce47fa85d9d1fbf4a5", 1),
    "stacking_detail": ("40b69adf3b97fcbbeb2e21db9ffe234818c5ce0d6fcbdba29d2ecdfbdd3f6e54", 1),
    "stacking_ports": ("28130ecbe331617ae41d0e1113e7fb75d1df7ff0a351fe201b0987266e97daef", 8),
    "stp_port": ("fca2471e4cc466b414a38130d9e13dbd3a0ae5d7b1dee1c5335da805c31e57fe", 12),
    "topology_edp": ("745f337222418c94de15531901e19f170c57e5f8a11582f70b9c9e2b31ef3816", 0),
}


def digest(value):
    text = json.dumps(value, sort_keys=True, default=repr)
    return hashlib.sha256(text.encode()).hexdigest(), len(value.get("records") or ()) if isinstance(value, dict) else 0


def fake(monkeypatch, version, answers):
    """The device: `show version` answers the version capture, every other command its capture."""
    sent = []

    def answer(auth, platform, command):
        sent.append(command)
        return (0, version) if command == "show version" else answers[command]

    monkeypatch.setattr(engine, "read_from_device", answer)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    return sent


def routing(monkeypatch, table, query, family, capture):
    """exos_routing_tables and the EXOS query catalogue through engine.switch_read."""
    inventory = {"virtual_routers": ("VR-Default", "VR-Mgmt"), "addresses": ("192.0.2.4", "192.0.2.1")}
    auth = replace(_target("exos", query), read_inventory=inventory, device_types=("switch",),
                   egress=EgressPolicy(addresses=("127.0.0.1",), tcp_ports=(2222,)))
    command = render_read_query("exos", query, {}, inventory)[1]
    sent = fake(monkeypatch, (ROUTING / "vm" / "version.out").read_text(),
                {command: (0, (NEIGHBORS / capture).read_text())})
    answer = engine.switch_read(auth, table, address_family=family)
    return {"sent": sent, "ok": answer["ok"], "status": answer["status"], "records": answer["records"],
            "unparsed": answer["unparsed"], "complete": answer["coverage"]["complete"]}


def ports(monkeypatch, table, query, device_name, capture, interface):
    """exos_ports (with the Helper's DOM parser and table scanner) through engine.switch_read."""
    auth = replace(_target("exos", query), enabled_queries=(query,),
                   read_inventory={"interfaces": (interface or "1",), "services": ("s0",)})
    command = render_read_query("exos", query, {"interface": interface} if interface else {},
                                auth.read_inventory)[1]
    sent = fake(monkeypatch, (PORTS / device_name / "version.out").read_text(),
                {command: (0, (PORTS / device_name / (capture + ".out")).read_text())})
    answer = engine.switch_read(auth, table, interface=interface)
    return {"sent": sent, "status": answer["status"], "records": answer["records"],
            "unparsed": answer["unparsed"], "complete": answer["coverage"]["complete"]}


def services(monkeypatch, query, capture):
    """Check Helper masking in read.read_exos_services through engine.ssh_read."""
    auth = replace(_target("exos", query), read_inventory={"vlans": ("Default",), "interfaces": ("1",)})
    command = render_read_query("exos", query, {}, auth.read_inventory)[1]
    rc = json.loads((SERVICES / "x435" / "commands.json").read_text())[capture]["rc"]
    sent = fake(monkeypatch, (SERVICES / "x435" / "version.out").read_text(),
                {command: (rc, (SERVICES / "x435" / (capture + ".out")).read_text())})
    answer = engine.ssh_read(auth, "exos", query, {}, 0, 48000)
    return {"sent": sent, "ok": answer["ok"], "output": answer.get("untrusted_device_output"),
            "complete": answer.get("complete"), "status": answer.get("status")}


READS = {
    "ospf_neighbor": lambda monkeypatch: routing(monkeypatch, "ospf_neighbor", "ospf_neighbors", "ipv4",
                                                 "ospf-populated-1.out"),
    "ospfv3_neighbor": lambda monkeypatch: routing(monkeypatch, "ospf_neighbor", "ospfv3_neighbors", "ipv6",
                                                   "ospfv3-populated-2.out"),
    "bgp_peer": lambda monkeypatch: routing(monkeypatch, "bgp_peer", "bgp_summary", "ipv4", "bgp-populated-1.out"),
    "poe_budget": lambda monkeypatch: ports(monkeypatch, "poe_budget", "inline_power", "x440", "budget", None),
    "optics_port": lambda monkeypatch: ports(monkeypatch, "optics_port", "interface_transceiver", "switch-a",
                                             "optics", "13"),
    "stp_port": lambda monkeypatch: ports(monkeypatch, "stp_port", "stp_ports", "exos-d", "stp", None),
    "lacp_member": lambda monkeypatch: ports(monkeypatch, "lacp_member", "lacp_member", "exos-b", "lacp5", "5"),
    "management": lambda monkeypatch: services(monkeypatch, "management", "management"),
    "snmp_targets": lambda monkeypatch: services(monkeypatch, "snmp_targets", "snmpv3_target"),
    "radius": lambda monkeypatch: services(monkeypatch, "radius", "radius"),
}


@pytest.mark.parametrize("name", sorted(READS))
def test_engine_reads_keep_the_base_results(monkeypatch, name):
    found = digest(READS[name](monkeypatch))
    assert EXPECTED.get(name) == found, f"XTDIGEST {name} {found[0]} {found[1]}"


@pytest.mark.parametrize(("query", "command", "capture"), (
    ("stacking_detail", "show stacking detail", "exos-stacking-detail.out"),
    ("stacking_ports", "show stacking stack-ports", "exos-stack-ports.out"),
    ("stack_slot_detail", "show slot detail", "exos-slot-detail.out"),
))
def test_proxy_stack_reads_keep_the_base_results(read, query, command, capture):
    """exos_stack (with the Helper's MAC normalization and scanner) through the proxy ssh_read tool."""
    reply = read("exos", query, command, (CAPTURES / capture).read_text())
    result = reply["structuredContent"]
    found = digest({"error": reply["isError"], "status": result.get("status"), "complete": result.get("complete"),
                    "records": result["chassis"]["records"], "chassis": result["chassis"]})
    assert EXPECTED.get(query) == found, f"XTDIGEST {query} {found[0]} {found[1]}"


def test_proxy_topology_reads_switch_engine_edp(setup):
    """edp (and the EXOS catalogue of the topology plan) through the proxy topology tool on a real EXOS-VM."""
    entry = device("switch-a", 23, enabled=("version", "ports", "lldp_neighbors_detail", "edp_neighbors"))
    entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
    setup.configure(entry)
    files = {"show version": "version.txt", "show ports no-refresh": "ports.txt",
             "show lldp neighbors detailed": "lldp_neighbors_detail.txt", "show edp": "edp_neighbors.txt"}
    setup.handlers["192.0.2.23"] = lambda command, _: (EXOS / files[command]).read_text()
    result = topology(setup, source="live")
    node = result["nodes"][0]
    found = digest({"calls": [name for _, name in setup.calls],
                    "missing": sorted((item["kind"], item["reason"]) for item in node["missing"]),
                    "edges": sorted((edge["reason"], edge.get("protocol")) for edge in result["edges"])})
    assert EXPECTED.get("topology_edp") == found, f"XTDIGEST topology_edp {found[0]} {found[1]}"


@pytest.mark.parametrize(("name", "stem"), MOVED)
def test_the_helper_reaches_the_read_layer_through_the_registry(name, stem):
    module = plugin_host.xt_layer(name)
    assert module.__name__ == "netops_core.plugins.xt." + name
    assert module.__name__ in sys.modules


@pytest.mark.parametrize(("name", "stem"), MOVED)
def test_the_helper_modules_of_the_read_layer_are_gone(name, stem):
    with pytest.raises(ModuleNotFoundError):
        import_module("netops_helper." + stem)
