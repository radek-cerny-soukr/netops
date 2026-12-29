"""Slot requests, catalogue lookups and parsed replies through the Helper registry."""

import pytest

from netops_core import api
from netops_core.platforms import MANIFEST
from netops_core.read import query
from netops_helper import plugin_host
from netops_helper.query_catalog import READ_QUERIES
import test_fortiextender_firmware as extender
import test_switch_mclag as mclag


class Slots:
    """An unrelated request with the same class name."""


def test_helper_reexports_the_core_request():
    assert plugin_host.Slots is query.Slots
    assert issubclass(query.Slots, api.Slots)


@pytest.mark.parametrize("os", [spec.os for spec in MANIFEST.values() if spec.helper])
def test_lookup_preserves_catalogue_identity(os):
    for name, entry in READ_QUERIES[MANIFEST[os].helper].items():
        assert plugin_host.plugin_call(name, os, None) is entry, name


# Fortinet accepts a parsed-read input instead of a slot request on six queries.
@pytest.mark.parametrize("os", [spec.os for spec in MANIFEST.values() if spec.helper and spec.vendor != "fortinet"])
def test_only_a_real_slot_request_returns_the_contract(os):
    for name, entry in READ_QUERIES[MANIFEST[os].helper].items():
        assert plugin_host.plugin_call(name, os, api.Slots()) == query.slot_contract(entry), name
        assert plugin_host.plugin_call(name, os, plugin_host.Slots()) == query.slot_contract(entry), name
        with pytest.raises(TypeError, match="invalid Helper query request"):
            plugin_host.plugin_call(name, os, Slots())


@pytest.mark.parametrize(("name", "text", "state"), [
    ("switch_mclag_icl", mclag.ICL, "configured"),
    ("switch_trunk_status", mclag.trunk_output(mclag.trunk("SRV1", "mclag", "up", [("port1", "up")])), "ok"),
    ("switch_mclag_consistency", mclag.consistency(), "ok"),
])
def test_fortios_switch_reply(name, text, state):
    parameters = {"managed_switch": mclag.A}
    if name != "switch_mclag_icl":
        parameters["mclag_trunk"] = "SRV1"
    result = plugin_host.plugin_call(name, "fortios", {"text": text, "parameters": parameters})
    assert result["state"] == state


def test_fortios_extender_replies():
    listing = plugin_host.plugin_call("extender_list", "fortios", {"output": extender.capture("extender-list.out")})
    assert listing["serials"] == [extender.UNIT1, extender.UNIT2]
    modem = plugin_host.plugin_call("extender_modem_status", "fortios", {
        "output": extender.capture("modem-status-unit1-modem1.out"), "serial": extender.UNIT1, "requested": "1",
    })
    assert modem["complete"] and modem["modems"][0]["connection_status"] == "connected"
    firmware = plugin_host.plugin_call("extender_firmware", "fortios", {
        "output": extender.capture("sys-info-unit1.out"), "serial": extender.UNIT1,
    })
    assert firmware["complete"] and firmware["firmware"]["version"] == "8.0.1"
