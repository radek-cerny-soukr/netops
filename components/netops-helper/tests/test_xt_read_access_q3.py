"""Fabric Engine (VOSS) reads of the Helper whose catalogue, parsers and overview are in the Extreme plugin (P/xt).

Each read runs through a public Helper entry (the engine reads and the proxy `network_overview` tool) with a fake ACLI
transport and real output. The expected values are the results of the Helper before the move (computed on the base
commit from the same output), so the move keeps every result. The role reaches the read layer only through the
registry (`plugin_host.xt_layer`), and the old module names no longer import: nothing stays behind as a copy, a shim
or a facade.
"""

import hashlib
from importlib import import_module
import json
import sys

import pytest

from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_helper import engine, plugin_host
from test_fabric_engine_public import HOST_KEY, PIN, PLATFORM, VM, Wire, public  # noqa: F401
from test_network_overview import setup  # noqa: F401
from test_network_overview_eos import enrolled, overview

# The moved modules: (layer name in P/xt, stem of the Helper module before the move). The old names are built from
# the stems, so the repository names no old module.
MOVED = (
    ("read.query_catalog.catalog_fabric_engine", "query_catalog.fabric_engine"),
    ("read.fabric_engine_reads", "fabric_engine_reads"),
    ("read.fabric_engine_tables", "fabric_engine_tables"),
    ("read.overview.overview_fabric_engine", "overview.fabric_engine"),
)
# sha256 of the canonical JSON of each observed result on the base commit, with the number of its records.
EXPECTED = {
    "interface": ("86aed89c03ab33ce36831e24c44f45b0aa719c4cc79ea655c5ce9e3fe4ae9c1d", 26),
    "lldp_neighbor": ("1b1330ae0f72ad538bcd0492385d4a2dcfdaf9b3c36bcf31a7b88905e2565808", 2),
    "mac_entry": ("157a8d6fdfea4bc22d49245ac345206e2f342fde805ee26316427d5d3b317ff9", 10),
    "mac_entry_selected": ("f7732b4f778a5c437dc751d4c2c6d446102823cc3067eb1057d794de11000af0", 2),
    "overview": ("79e66a2997fab0bedb9de21a854bb979592c63aa5c7d7a6db5efb29d402b55be", 0),
    "snapshot": ("e87729831ca094e79c5697bce8e947890558d076ba31280432c7fb37869abea8", 0),
    "snmp_communities": ("d78520efd157ae5d50d1fd172d353d4ccd2e868e4d356711b4452722fe28f523", 0),
    "snmp_hosts": ("3d90653ebdb3edfad291ed62c8c5bb5f94708fa6b2a5e74b6290e0ec7adcdd82", 0),
    "syslog": ("a0db95383e10f78d903e05bb705b624b1ec531eae9e682dd4484673f62050595", 0),
    "version": ("0018dd49ab4baaf9acbd48847b0ba35894f3f10128a5a720684c1527d95412a2", 0),
}


def digest(value):
    text = json.dumps(value, sort_keys=True, default=repr)
    return hashlib.sha256(text.encode()).hexdigest(), len(value.get("records") or ()) if isinstance(value, dict) else 0


def table(public, monkeypatch, name, query, **selectors):
    """fabric_engine_tables (request with the Helper's slot check, parse with its MAC normalization) and the catalogue
    through engine.switch_read."""
    auth = public("switch_read", queries=[query], table=name, **selectors)
    entry = VM[query]
    wire = Wire(output={entry["command"]: entry["text"]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.switch_read(auth, name, **selectors)
    return {"sent": wire.commands, "status": result["status"], "records": result["records"],
            "coverage": result["coverage"], "unparsed": result.get("unparsed")}


def read(public, monkeypatch, query, *, admin=False):
    """fabric_engine_reads (state, projection and analysis) and the catalogue through engine.ssh_read."""
    auth = public("ssh_read", queries=[query], admin=admin, platform=PLATFORM, query=query)
    entry = VM[query]
    wire = Wire(output={entry["command"]: entry["text"]}, admin=admin)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    answer = engine.ssh_read(auth, PLATFORM, query, None, 0, 48000)
    normalized = {key: value for key, value in (answer.get("normalized") or {}).items() if key != "captured_at"}
    return {"sent": wire.commands, "status": answer["status"], "complete": answer.get("complete"),
            "output": answer.get("untrusted_device_output"), "content_sha256": answer.get("content_sha256"),
            "normalized": normalized}


TABLES = {
    "mac_entry": lambda public, monkeypatch: table(public, monkeypatch, "mac_entry", "mac_table"),
    "mac_entry_selected": lambda public, monkeypatch: table(public, monkeypatch, "mac_entry", "mac_table",
                                                            mac="0000.5e00.531B"),
    "interface": lambda public, monkeypatch: table(public, monkeypatch, "interface", "port_state"),
    "lldp_neighbor": lambda public, monkeypatch: table(public, monkeypatch, "lldp_neighbor", "lldp_neighbors"),
}
READS = {
    "version": lambda public, monkeypatch: read(public, monkeypatch, "version"),
    "snmp_communities": lambda public, monkeypatch: read(public, monkeypatch, "snmp_communities"),
    "snmp_hosts": lambda public, monkeypatch: read(public, monkeypatch, "snmp_hosts"),
    "syslog": lambda public, monkeypatch: read(public, monkeypatch, "syslog"),
    "snapshot": lambda public, monkeypatch: read(public, monkeypatch, "snapshot", admin=True),
}


@pytest.mark.parametrize("name", sorted(TABLES))
def test_engine_table_reads_keep_the_base_results(public, monkeypatch, name):
    found = digest(TABLES[name](public, monkeypatch))
    assert EXPECTED.get(name) == found, f"XTDIGEST {name} {found[0]} {found[1]}"


@pytest.mark.parametrize("name", sorted(READS))
def test_engine_ssh_reads_keep_the_base_results(public, monkeypatch, name):
    found = digest(READS[name](public, monkeypatch))
    assert EXPECTED.get(name) == found, f"XTDIGEST {name} {found[0]} {found[1]}"


def test_proxy_overview_keeps_the_base_result(setup, monkeypatch):
    """overview_fabric_engine (and the identity and port state reads it plans) through network_overview."""
    target = enrolled("switch", 10, PLATFORM, ("version", "port_state"))
    target.update(host_key=HOST_KEY, host_key_fingerprint=PIN)
    setup.configure(target, extra_credentials={
        target["credential"]: {"kind": "password", "login": "observer", "value": "fixture-password"},
    })
    entry = VM["port_state"]
    wire = Wire(output={entry["command"]: entry["text"]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    row, = overview(setup)
    keys = ("status", "reachability", "version", "model", "firmware_support", "interfaces", "missing", "findings")
    found = digest({"facts": {key: row.get(key) for key in keys}, "sent": wire.commands,
                    "reads": [(item["id"], item["status"], item.get("reason")) for item in row["reads"]]})
    assert EXPECTED.get("overview") == found, f"XTDIGEST overview {found[0]} {found[1]}"


@pytest.mark.parametrize(("name", "stem"), MOVED)
def test_the_helper_reaches_the_read_layer_through_the_registry(name, stem):
    module = plugin_host.xt_layer(name)
    assert module.__name__ == "netops_core.plugins.xt." + name
    assert module.__name__ in sys.modules


@pytest.mark.parametrize(("name", "stem"), MOVED)
def test_the_helper_modules_of_the_read_layer_are_gone(name, stem):
    with pytest.raises(ModuleNotFoundError):
        import_module("netops_helper." + stem)
