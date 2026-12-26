"""FortiOS routing triage in the Fortinet plugin, against pinned results of the 1.0.23 Helper implementation.

ft_triage_routing_pins.json holds, per case, the reads handed to `run`, what the host services (parsers of the
reads, `vdom_mode`, `firmware_support`) answered for each text, and the result (or refusal) `run` produced. The
services are replayed from the pins; the module under test is the plugin's `run`/`evaluate`.
"""

import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from added_builds import ADDED_IDENTITIES

from netops_core.plugins.ft.read import triage_routing as module
from netops_core.plugins.ft.read.triage_health import Unparsed, UnsupportedPlatform

PINS = json.loads((Path(__file__).parent / "fixtures" / "ft_triage_routing_pins.json").read_text())
NOW = datetime(2026, 10, 31, 12, 0, 0, tzinfo=timezone.utc)
ERRORS = {"Unparsed": Unparsed, "UnsupportedPlatform": UnsupportedPlatform, "ValueError": ValueError,
          "AddressValueError": ValueError}


def replay(table, *arguments):
    """The recorded answer of a parser by its text; the arguments after the text must be exactly the expected ones
    (policy_routes evaluates the coverage of the target address, so a wrong address would change its answer)."""
    def call(text, *args):
        assert args == arguments, (args, arguments)
        answer = table[text]
        if "raises" in answer:
            raise Unparsed(answer["message"])
        return copy.deepcopy(answer["value"])
    return call


def services_for(pin):
    firmware = list(pin["firmware"])

    def firmware_support(ident, tested, function):
        expected = firmware.pop(0)
        assert (ident, function, [list(item) for item in sorted(tested - ADDED_IDENTITIES)]) == (
            expected["ident"], expected["function"], expected["tested"])
        return copy.deepcopy(expected["value"])

    return module.RoutingServices(
        route_lookup=replay(pin["services"]["route_lookup"]), policy_routes=replay(pin["services"]["policy_routes"], pin["address"]),
        arp_table=replay(pin["services"]["arp_table"]), sdwan_health=replay(pin["services"]["sdwan_health"]),
        vdom_mode=lambda text: pin["vdom_mode"][text], firmware_support=firmware_support)


def run_pinned(pin):
    calls = []

    def read(query, parameters):
        calls.append([query, parameters])
        if query in pin["refused"]:
            return {"ok": False, "reason": pin["refused"][query]}
        text = pin["outputs"][query]
        return {"ok": True, "text": text, "content_sha256": hashlib.sha256(text.encode()).hexdigest()}

    ticks = iter(NOW + timedelta(seconds=n) for n in range(100))
    return calls, lambda: module.run(read, lambda: next(ticks), pin["address"], "fw-1", services_for(pin))


@pytest.mark.parametrize("name", sorted(PINS["run"]))
def test_run_equals_the_pinned_original(name):
    pin = PINS["run"][name]
    calls, call = run_pinned(pin)
    if "raises" in pin:
        with pytest.raises(ERRORS[pin["raises"]]) as raised:
            call()
        assert str(raised.value) == pin["message"]
    else:
        assert json.loads(json.dumps(call())) == pin["result"]
    assert calls == pin["calls"]


def test_the_pins_cover_the_successful_main_branch_and_the_refusals():
    results = [pin["result"] for pin in PINS["run"].values() if "result" in pin]
    assert {r["verdict"] for r in results} == {"no_fault_in_checked_data", "fault_found", "incomplete"}
    assert any(pin.get("raises") == "UnsupportedPlatform" for pin in PINS["run"].values())
    assert any(r["findings"] and r["hypotheses"] for r in results)
    assert any(r["next_steps"] for r in results)


@pytest.mark.parametrize("name", sorted(PINS["evaluate"]))
def test_evaluate_equals_the_pinned_original(name):
    pin = PINS["evaluate"][name]
    got = module.evaluate(pin["address"], copy.deepcopy(pin["parsed"]), pin["sources"], pin["alias"])
    assert json.loads(json.dumps(got)) == pin["expected"]


@pytest.mark.parametrize("item", PINS["helpers"]["member_interface"], ids=lambda i: repr(i["member"]))
def test_member_interface_equals_the_pinned_original(item):
    assert module.member_interface({"member": item["member"]}) == item["expected"]


@pytest.mark.parametrize("item", PINS["helpers"]["fib_interfaces"], ids=lambda i: str(len(str(i["route"]))))
def test_fib_interfaces_equal_the_pinned_original(item):
    assert sorted(module.fib_interfaces(item["route"])) == item["expected"]
