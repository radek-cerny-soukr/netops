"""Check the MCLAG read through Helper against the plugin parser and the recorded states."""

import pytest

from netops_core.plugins.ft.read import switch_mclag
from netops_helper import engine
from netops_core.plugins.ft.read.query_catalog.fortinet import QUERIES
from netops_helper.query_catalog.model import Slot
import test_switch_mclag as samples


COMMANDS = {
    "switch_mclag_icl": "mclag icl {managed_switch}",
    "switch_trunk_status": "trunk status {managed_switch} {mclag_trunk}",
    "switch_mclag_consistency": "mclag peer-consistency-check {managed_switch} {mclag_trunk}",
}


def test_managed_switch_query_contract():
    assert switch_mclag.MCLAG_QUERIES == COMMANDS.keys()
    for query, suffix in COMMANDS.items():
        slots = {"managed_switch": Slot("managed_switches", "managed_switch_serial")}
        if "{mclag_trunk}" in suffix:
            slots["mclag_trunk"] = Slot("managed_switch_trunks", "managed_switch_trunk")
        assert QUERIES[query].slots == slots
        assert QUERIES[query].command == "diagnose switch-controller switch-info " + suffix


@pytest.mark.parametrize(("query", "body", "state"), [
    ("switch_mclag_icl", samples.ICL, "configured"),
    ("switch_mclag_icl", samples.ICL_EMPTY, "incomplete"),
    ("switch_mclag_icl", samples.ICL_EMPTY + "\n\n", "not_configured"),
    ("switch_mclag_icl", samples.UNSUPPORTED, "not_supported"),
    ("switch_mclag_icl", samples.NOT_FOUND_SWITCH, None),
    ("switch_trunk_status", samples.trunk_output(
        samples.trunk("SRV1", "mclag", "up", [("port1", "up"), ("port2", "suspended")])
    ), "degraded"),
    ("switch_mclag_consistency", samples.consistency(), "ok"),
    ("switch_mclag_consistency", samples.consistency(drop=("Peer ports",)), "incomplete"),
    ("switch_mclag_consistency", samples.consistency(remote_stp="UNKNOWN"), "incomplete"),
], ids=["configured", "cut", "absent", "unsupported", "refused", "member-down", "ok", "missing-peer", "unknown-stp"])
def test_plugin_read_parity(monkeypatch, query, body, state):
    parameters = {"managed_switch": samples.A}
    if query != "switch_mclag_icl":
        parameters["mclag_trunk"] = "SRV1"
    target = samples._mclag_target(query)
    sent = samples._fake(monkeypatch, body)

    actual = engine.ssh_read(target, "fortinet", query, parameters, 0, 16000)
    assert sent == [engine._IDENTITY_COMMAND, "diagnose switch-controller switch-info " + COMMANDS[query].format_map(parameters)]
    if state is None:
        assert not actual["ok"] and actual["error_code"] == "device_cli_error" and "mclag" not in actual
    else:
        assert actual["ok"] and actual["mclag"]["state"] == state
        assert actual["mclag"] == switch_mclag.summarize(query, body, parameters)
