"""The Helper reaches Extreme code (P/xt) only through the plugin registry, and only when an Extreme read needs it.

Every operation runs through a public Helper entry (the MCP tools behind `worker.HelperBridge`, or the proxy and the
engine it forwards to) with a fake transport and real captures, for Switch Engine (EXOS) and Fabric Engine (VOSS):
`config_read`, port errors (`switch_read` of `interface_errors`), `network_overview` and `triage_health`. The expected
values are the results of the Helper on the base commit of this change (computed from the same captures), so the
change keeps every result. After each operation the layer modules it needs are in `sys.modules`, loaded from the
plugin source (`netops_core/plugins/xt`), and they are the module objects that `registry.layer` and
`plugin_host.xt_layer` return; nothing is replaced on the tested path. That check names the modules an operation
used, not the path that loaded them. The path is shown in fresh processes: importing a public Helper module activates
no plugin (`test_importing_a_public_helper_module_activates_no_plugin`), and the first Extreme use loads only its
layer, through the registry (`test_the_first_extreme_use_loads_only_its_layer_through_the_registry`).
"""

import asyncio
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from netops import worker
from netops_core import registry
from netops_core.api import Family
from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_helper import engine, plugin_host, proxy, server
from netops_helper.query_catalog import READ_QUERIES
from test_config_exos_public import SWITCH_ENGINE, SWITCH_ENGINE_CONFIG, Wire, _auth, _read, _wire, env  # noqa: F401
from test_fabric_engine_public import HOST_KEY, PIN, PLATFORM, VM, Wire as FabricWire, public  # noqa: F401
from test_network_overview import setup  # noqa: F401
from test_network_overview_eos import enrolled, overview
from test_network_overview_exos import VM as EXOS_VM, answers, device as exos_device
from test_proxy_contracts import _device, _egress, _inventory, _write
from test_switch_health_exos_health import HEALTH, captured

XT_PACKAGE = "netops_core.plugins.xt."
PLUGIN = Path(registry.__file__).resolve().parent / "plugins" / "xt"
X435 = Path(__file__).parent / "fixtures" / "real" / "exos" / "x435-8p-4s_33.7.1.6"
PORT_ERRORS = ("ports_rx_errors", "ports_tx_errors")
OVERVIEW_FACTS = ("status", "reachability", "version", "model", "firmware_support", "interfaces", "cpu", "memory",
                  "redundancy", "temperatures", "fans", "power", "poe", "missing", "findings")
# sha256 of the canonical JSON of each observed result on the base commit; the Switch Engine results name the profile
# exos since 1.0.25 (xt-id: only the ID and the redaction profile derived from it moved). fabric_engine_triage was the
# refusal of the platform until 1.0.28; its account cannot read the boot flags, so `warnings` names the security mode.
EXPECTED = {
    "exos_config_read": "e63ee423c58381de5eba3c6290b153c8b5b061e4a0b9bbf6b6395e569784ec04",
    "exos_port_errors": "b4658bf69f8186fee6420c4142b9d4a555d5b69cc55e06905b676a298f31f9f1",
    "exos_overview": "45776ce775c2357c19f953a83ea40c7fae2557d14549030cddb30f4a3841ad45",
    "exos_triage": "e6e8c6969274e248c0d0423a30e1125f75a5df86a55c96ec6443c5ee7c5316f4",
    "fabric_engine_config_read": "e87729831ca094e79c5697bce8e947890558d076ba31280432c7fb37869abea8",
    "fabric_engine_port_errors": "7b76193d9fa2d7fe98f0d6c1415b7408b1c65b11fa3b09db28b62ca467669f0e",
    "fabric_engine_overview": "0ff8fe0c6317a2342c3b5db8e435c711746eed5e4b527a977110d904d784d767",
    "fabric_engine_triage": "89a1c7356b6197c10bc164e0fc92045df473bec6e04010cf3c99da6bca17e8a8",
}
# The layer modules each operation needs (relative to P/xt, as the Helper names them for plugin_host.xt_layer).
LAYERS = {
    "exos_config_read": ("disclosure.config_exos_adapter", "disclosure.config_exos", "identity.exos_config"),
    "exos_port_errors": ("read.query_catalog.extreme",),
    "exos_overview": ("read.overview.overview_exos", "read.query_catalog.extreme"),
    "exos_triage": ("read.switch_mlag_exos", "read.query_catalog.extreme"),
    "fabric_engine_config_read": ("disclosure.config_fabric_engine_adapter", "identity.fabric_engine_ssh",
                                  "read.query_catalog.catalog_fabric_engine"),
    "fabric_engine_port_errors": ("read.query_catalog.catalog_fabric_engine",),
    "fabric_engine_overview": ("read.overview.overview_fabric_engine", "identity.fabric_engine_ssh"),
    "fabric_engine_triage": ("read.query_catalog.catalog_fabric_engine", "read.triage_run_fabric_engine",
                             "read.triage_health_fabric_engine"),
}
# The capture times, and the error counter baseline token that carries its capture time.
VOLATILE = frozenset({"captured_at", "expires_at", "snapshot_id", "counter_baseline"})
# Public Helper modules whose import must not activate a plugin.
# (read_policy validates every query catalogue when it is imported, the Fortinet one included, so it and its
# importers are not in this list.)
ENTRIES = ("engine", "configuration", "query_catalog", "sanitize", "triage_health", "auth", "inventory",
           "overview.runner")


def stable(value):
    """The result without the values that change between two runs of the same captures (VOLATILE)."""
    if isinstance(value, dict):
        return {key: stable(item) for key, item in value.items() if key not in VOLATILE}
    if isinstance(value, (list, tuple)):
        return [stable(item) for item in value]
    return value


def digest(value):
    return hashlib.sha256(json.dumps(stable(value), sort_keys=True, default=repr).encode()).hexdigest()


@pytest.fixture
def exos_mcp(tmp_path, monkeypatch):
    """The MCP tools of the Helper (HelperBridge -> server.mcp) for one enrolled Switch Engine with a fake exec
    transport answering the real captures."""
    answers = {command: captured("vm-" + query) for query, command in HEALTH.items()}
    answers["show stacking"] = 250, answers["show stacking"]
    for query in PORT_ERRORS:
        answers[READ_QUERIES["exos"][query].command] = (X435 / (query + ".txt")).read_text()
    calls = []
    private = tmp_path / "helper"
    private.mkdir()
    _write(private / "vault.json", {"version": 2, "credentials": {
        "device-a-account": {"kind": "password", "login": "reader", "value": "fixture-password"},
    }}, 0o600)
    path = tmp_path / "inventory.json"
    monkeypatch.setattr(worker, "STATE", tmp_path)
    monkeypatch.setattr(proxy, "INVENTORY", path)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)

    def transport(auth, platform, command, **kwargs):
        calls.append(command)
        result = answers[command]
        return result if isinstance(result, tuple) else (0, result)

    monkeypatch.setattr(engine, "_exec_read", transport)
    bridge = worker.HelperBridge()

    def ask(tool, enabled, **arguments):
        section = {
            "account_role": "read-only", "ssh_platform": "exos", "device_types": ["switch"],
            "enabled_queries": list(enabled), "read_inventory": {"interfaces": ["1", "11"]},
            "egress": {**_egress(), "tcp_ports": [22]}, "rate_limit": {"requests": 60, "window_seconds": 60},
        }
        _write(path, _inventory(_device(section, "exos")))
        result = asyncio.run(bridge.call(server.mcp, tool, {"target": "device-a", **arguments}))
        return {"calls": list(calls), "error": result.get("isError"),
                "result": result.get("structuredContent", result)}

    return ask


def exos_config_read(env):
    """config_read of a Switch Engine 5320 through the proxy, the engine and the exec transport."""
    config = (SWITCH_ENGINE_CONFIG / "5320-48T-8XE__show-configuration.conf").read_bytes()
    auth = _auth(env)
    wire = _wire(env, Wire(version=(SWITCH_ENGINE / "5320-version.out").read_text(),
                           switch=(SWITCH_ENGINE / "5320-switch.out").read_text(), config=config))
    pages = [_read(auth, limit=200)]
    while pages[-1]["next_offset"] is not None:
        pages.append(_read(auth, snapshot_id=pages[0]["snapshot_id"], offset=pages[-1]["next_offset"], limit=200))
    text = "".join(page["untrusted_device_output"] for page in pages)
    first = {key: value for key, value in pages[0].items()
             if key not in ("untrusted_device_output", "snapshot_id", "captured_at", "expires_at")}
    return {"sent": wire.commands, "pages": len(pages), "first": first,
            "text": hashlib.sha256(text.encode()).hexdigest()}


def fabric_engine_config_read(public, monkeypatch):
    """The configuration snapshot of a Fabric Engine (the configuration read of the platform) through the proxy and
    the engine with a fake ACLI session."""
    auth = public("ssh_read", queries=["snapshot"], admin=True, platform=PLATFORM, query="snapshot")
    entry = VM["snapshot"]
    wire = FabricWire(output={entry["command"]: entry["text"]}, admin=True)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    answer = engine.ssh_read(auth, PLATFORM, "snapshot", None, 0, 48000)
    normalized = {key: value for key, value in (answer.get("normalized") or {}).items() if key != "captured_at"}
    return {"sent": wire.commands, "status": answer["status"], "complete": answer.get("complete"),
            "output": answer.get("untrusted_device_output"), "content_sha256": answer.get("content_sha256"),
            "normalized": normalized}


def fabric_engine_public(public, monkeypatch, tool, queries, **arguments):
    """A Fabric Engine tool through the proxy; a forwarded call runs in the engine with a fake ACLI session."""
    wire = FabricWire(output={VM[query]["command"]: VM[query]["text"] for query in queries if query in VM})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    try:
        auth = public(tool, queries=list(queries), **arguments)
    except Exception as error:  # a refusal of the proxy is the result
        return {"refused": type(error).__name__, "text": str(error)}
    if isinstance(auth, list):
        return {"emitted": [json.loads(item) if isinstance(item, str) else item for item in auth]}
    try:
        if tool == "switch_read":
            answer = engine.switch_read(auth, arguments["table"], interface=arguments["interface"])
        else:
            answer = engine.triage_health(auth)
    except Exception as error:  # a refusal of the engine is the result
        return {"sent": wire.commands, "refused": type(error).__name__, "text": str(error)}
    return {"sent": wire.commands, "answer": answer}


def exos_overview(setup):
    """overview_exos (and the EXOS catalogue of the plan) through network_overview on the real EXOS-VM captures."""
    table = answers(EXOS_VM)
    setup.configure(exos_device("switch-a", 10))
    setup.handlers["192.0.2.10"] = lambda command, _: table[command]
    row, = overview(setup)
    return {"facts": {key: row.get(key) for key in OVERVIEW_FACTS},
            "reads": [(item["id"], item["status"], item.get("reason")) for item in row["reads"]],
            "calls": [sent for _, sent in setup.calls]}


def fabric_engine_overview(setup, monkeypatch):
    target = enrolled("switch", 10, PLATFORM, ("version", "port_state"))
    target.update(host_key=HOST_KEY, host_key_fingerprint=PIN)
    setup.configure(target, extra_credentials={
        target["credential"]: {"kind": "password", "login": "observer", "value": "fixture-password"},
    })
    entry = VM["port_state"]
    wire = FabricWire(output={entry["command"]: entry["text"]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    row, = overview(setup)
    return {"facts": {key: row.get(key) for key in OVERVIEW_FACTS}, "sent": wire.commands,
            "reads": [(item["id"], item["status"], item.get("reason")) for item in row["reads"]]}


OPERATIONS = {
    "exos_config_read": lambda fixtures: exos_config_read(fixtures["env"]),
    "exos_port_errors": lambda fixtures: fixtures["exos_mcp"](
        "switch_read", ("version", "switch", *PORT_ERRORS), table="interface_errors"),
    "exos_overview": lambda fixtures: exos_overview(fixtures["setup"]),
    "exos_triage": lambda fixtures: fixtures["exos_mcp"]("triage_health", HEALTH),
    "fabric_engine_config_read": lambda fixtures: fabric_engine_config_read(fixtures["public"],
                                                                            fixtures["monkeypatch"]),
    "fabric_engine_port_errors": lambda fixtures: fabric_engine_public(
        fixtures["public"], fixtures["monkeypatch"], "switch_read", ("version", "port_errors"),
        table="interface_errors", interface="1/1"),
    "fabric_engine_overview": lambda fixtures: fabric_engine_overview(fixtures["setup"], fixtures["monkeypatch"]),
    "fabric_engine_triage": lambda fixtures: fabric_engine_public(
        fixtures["public"], fixtures["monkeypatch"], "triage_health", ("version",)),
}
FIXTURE_OF = {"exos_config_read": "env", "exos_port_errors": "exos_mcp", "exos_overview": "setup",
              "exos_triage": "exos_mcp", "fabric_engine_config_read": "public", "fabric_engine_port_errors": "public",
              "fabric_engine_overview": "setup", "fabric_engine_triage": "public"}


@pytest.mark.parametrize("name", sorted(OPERATIONS))
def test_public_operation_keeps_the_base_result_and_uses_the_modules_the_registry_serves(request, monkeypatch, name):
    fixtures = {"monkeypatch": monkeypatch, FIXTURE_OF[name]: request.getfixturevalue(FIXTURE_OF[name])}
    value = OPERATIONS[name](fixtures)
    found = digest(value)
    shown = json.dumps(stable(value), sort_keys=True, default=repr)
    assert EXPECTED[name] == found, f"XTDIGEST {name} {found} {shown}"
    for layer in LAYERS[name]:
        module = sys.modules.get(XT_PACKAGE + layer)
        assert module is not None, (layer, sorted(item for item in sys.modules if item.startswith(XT_PACKAGE)))
        assert Path(module.__file__).resolve().is_relative_to(PLUGIN), module.__file__
        assert registry.layer(Family.EXTREME, layer) is module
        assert plugin_host.xt_layer(layer) is module


@pytest.mark.parametrize("entry", ENTRIES)
def test_importing_a_public_helper_module_activates_no_plugin(entry):
    subprocess.run([sys.executable, "-B", "-c", f"""
import sys
import netops_helper.{entry}
loaded = [name for name in sys.modules if name.startswith('netops_core.plugins')]
assert not loaded, loaded
"""], check=True)


def test_the_first_extreme_use_loads_only_its_layer_through_the_registry():
    subprocess.run([sys.executable, "-B", "-c", """
import sys
from pathlib import Path
from netops_core import registry
from netops_core.api import Family
from netops_helper import engine, sanitize
from netops_helper.query_catalog import READ_QUERIES

def plugins():
    return sorted(name for name in sys.modules if name.startswith('netops_core.plugins'))

def other_plugins():
    return [name for name in plugins() if name not in ('netops_core.plugins', 'netops_core.plugins.cs')
            and not name.startswith('netops_core.plugins.cs.')]

assert plugins() == [], plugins()
assert len(READ_QUERIES) and 'fabric_engine' in READ_QUERIES and plugins() == [], plugins()
assert READ_QUERIES['cisco_ios'] and other_plugins() == [], plugins()
sanitize.redact_device_log('x', platform='cisco_ios')
assert other_plugins() == [], plugins()
sanitize.redact_device_log('x', platform='exos')
layer = 'netops_core.plugins.xt.disclosure.sanitize_exos'
assert layer in sys.modules and registry.layer(Family.EXTREME, 'disclosure.sanitize_exos') is sys.modules[layer]
assert Path(sys.modules[layer].__file__).parts[-4:-1] == ('plugins', 'xt', 'disclosure')
fabric = registry.layer(Family.EXTREME, 'read.query_catalog.catalog_fabric_engine')
assert READ_QUERIES['fabric_engine'] is fabric.QUERIES
assert READ_QUERIES['exos'] is registry.layer(Family.EXTREME, 'read.query_catalog.extreme').QUERIES
assert not [name for name in plugins() if name.startswith('netops_core.plugins.ft')], plugins()
"""], check=True)
