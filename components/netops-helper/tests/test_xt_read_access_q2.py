"""Switch Engine (EXOS) overview, MLAG and log reads of the Helper whose parsers are in the Extreme plugin (P/xt).

Each read runs through a public Helper entry (the proxy `network_overview` and `ssh_read` tools) with a fake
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

from netops_helper import plugin_host
from test_network_overview_exos import DOM, VM, X440, answers, command, one, setup  # noqa: F401
from test_switch_health_exos_health import PROFILE, log_read, public  # noqa: F401

# The moved modules: (layer name in P/xt, stem of the Helper module before the move). The old names are built from
# the stems, so the repository names no old module.
MOVED = (
    ("read.overview.overview_exos", "overview.exos"),
    ("read.switch_mlag_exos", "switch_mlag_exos"),
    ("read.log_exos", "log_exos"),
)
# Fact fields of one overview row (no timing).
FACTS = ("status", "reachability", "version", "model", "uptime_seconds", "firmware_support", "cpu", "memory",
         "interfaces", "redundancy", "temperatures", "fans", "power", "poe", "licenses", "fortiguard", "managed",
         "missing", "findings")
# sha256 of the canonical JSON of each observed result on the base commit, with the number of its records.
EXPECTED = {
    "log_history_memory-buffer": ("fa5fa81916b4f6f4163d634530d8e4746f78b30083f37385549811bd64776bca", 0),
    "log_history_nvram": ("4d4193b6d6476dd921a199e673eee006fa468e47c8a20a69b88f3059981f0867", 0),
    "mlag_peer": ("0efe74845ccc91ceddef058391807dabe10eb2f5ec2a5f4be4455141ad51194b", 0),
    "overview_vm": ("43f4602fcd8401e763f44cb45a913a3887919681311df3e79207201e14f67ce6", 0),
    "overview_x440": ("491ecbedc9d1b71b9d4650198a8f28882791d1cfb053d8c4e11c2cac9bc14509", 0),
}


def digest(value):
    text = json.dumps(value, sort_keys=True, default=repr)
    return hashlib.sha256(text.encode()).hexdigest(), len(value.get("records") or ()) if isinstance(value, dict) else 0


def overview(setup, row):
    return {"facts": {key: row.get(key) for key in FACTS},
            "reads": [(item["id"], item["status"], item.get("reason")) for item in row["reads"]],
            "calls": [sent for _, sent in setup.calls]}


def test_proxy_overview_of_a_physical_switch_keeps_the_base_result(setup):
    """overview_exos (with exos_ports, switch_mlag_exos and the Helper's parsers) through network_overview."""
    table = answers(X440)
    table[command("interface_transceiver", interface="13")] = 0, (DOM / "sample_a-port13.txt").read_text()
    table[command("interface_transceiver", interface="14")] = 0, (DOM / "sample_b-port14.txt").read_text()
    table[command("interface_transceiver", interface="1")] = 0, (X440 / "interface_transceiver.txt").read_text()
    row = one(setup, table, interfaces=("1", "13", "14"), optical_ports=("13", "14"), optics=True)
    found = digest(overview(setup, row))
    assert EXPECTED.get("overview_x440") == found, f"XTDIGEST overview_x440 {found[0]} {found[1]}"


def test_proxy_overview_of_a_virtual_switch_keeps_the_base_result(setup):
    row = one(setup, answers(VM))
    found = digest(overview(setup, row))
    assert EXPECTED.get("overview_vm") == found, f"XTDIGEST overview_vm {found[0]} {found[1]}"


@pytest.mark.parametrize(("source", "severity"), (("memory-buffer", "info"), ("nvram", "warning")))
def test_proxy_log_history_keeps_the_base_result(public, source, severity):
    """log_exos (clock, retained bounds and the window of the history) through the proxy ssh_read tool."""
    result = log_read(public, source=source, severity=severity)
    found = digest({key: result.get(key) for key in ("ok", "status", "complete", "log_history",
                                                     "untrusted_device_output")} | {"calls": public[2]})
    name = "log_history_" + source
    assert EXPECTED.get(name) == found, f"XTDIGEST {name} {found[0]} {found[1]}"


def test_proxy_mlag_peer_read_keeps_the_base_result(public):
    """switch_mlag_exos (payload) through the proxy ssh_read tool."""
    result = public[0]("ssh_read", platform=PROFILE, query="mlag_peer")
    found = digest({key: result.get(key) for key in ("ok", "status", "complete", "mlag", "untrusted_device_output")})
    assert EXPECTED.get("mlag_peer") == found, f"XTDIGEST mlag_peer {found[0]} {found[1]}"


@pytest.mark.parametrize(("name", "stem"), MOVED)
def test_the_helper_reaches_the_read_layer_through_the_registry(name, stem):
    module = plugin_host.xt_layer(name)
    assert module.__name__ == "netops_core.plugins.xt." + name
    assert module.__name__ in sys.modules


@pytest.mark.parametrize(("name", "stem"), MOVED)
def test_the_helper_modules_of_the_read_layer_are_gone(name, stem):
    with pytest.raises(ModuleNotFoundError):
        import_module("netops_helper." + stem)
