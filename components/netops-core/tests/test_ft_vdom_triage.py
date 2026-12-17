"""FortiOS VDOM table scoping, FortiSwitch configuration projection and the FortiADC SLB triage read chain (plugin).

The expectations are pinned in fixtures/ft_vdom_triage_pins.json: inputs and the outputs that the release 1.0.23 Helper
engine produced for them (`_adc_step_permitted`, `_membership_commands`, `_fortiswitch_configuration_output`,
`_vdom_refused_table`, `_vdom_scoped_table`, and the chain of `triage_slb` run on scripted devices). The tests compare the
plugin functions with those literal values and import no role code. Services of the Helper (table parsing, redaction,
refusal detection, device reads) are replaced by the scripted stand-ins below, as the host would supply them.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from netops_core.plugins.ft.read import fortios_vdom, triage_slb as rules, triage_slb_chain as chain_mod, vdom_tables

PINS = json.loads((Path(__file__).parent / "fixtures" / "ft_vdom_triage_pins.json").read_text(encoding="utf-8"))
REFUSALS = ("Command fail", "Unknown action 0", "command parse error")


def cli_refused(profile, text):
    return any(marker in text for marker in REFUSALS)


def output_status(text):
    """Stand-in of the Helper's output classification for the inputs of the pinned cases."""
    if cli_refused("fortinet", text) and "Unknown action" not in text:
        return "permission_denied"
    if text.strip() == "":
        return "empty"
    if "--More--" in text:
        return "truncated"
    if "Unknown action" in text:
        return "unsupported"
    return "ok"


# --- adc_step_permitted / membership_commands -------------------------------------------------------------------

def test_adc_step_permitted_pinned():
    for case in PINS["adc_step_permitted"]:
        got = chain_mod.adc_step_permitted(case["inventory"], case["allow_icmp"], case["arguments"])
        assert got is case["expected"], case
    assert any(case["expected"] for case in PINS["adc_step_permitted"])
    assert not all(case["expected"] for case in PINS["adc_step_permitted"])


def test_membership_commands_pinned():
    for case in PINS["membership_commands"]:
        got = vdom_tables.membership_commands(case["profile"], case["query"], case["table"], tuple(case["enabled"]))
        assert list(got) == case["expected"], case
    assert ["show system interface"] in [case["expected"] for case in PINS["membership_commands"]]


# --- fortiswitch_configuration_output ---------------------------------------------------------------------------

@pytest.mark.parametrize("case", PINS["fortiswitch_configuration_output"], ids=lambda case: case["name"])
def test_fortiswitch_configuration_output_pinned(case):
    holder = copy.deepcopy(case["scope"])
    expected = case["expected"]
    kwargs = dict(table=case["table"], cli_refused=cli_refused, output_status=output_status)
    if "refused" in expected:
        with pytest.raises(fortios_vdom.VdomRefused) as caught:
            vdom_tables.fortiswitch_configuration_output(case["profile"], case["query"], case["parameters"], case["text"],
                                                         holder, **kwargs)
        assert (caught.value.code, caught.value.scope) == (expected["refused"], expected["scope"])
    else:
        got = vdom_tables.fortiswitch_configuration_output(case["profile"], case["query"], case["parameters"], case["text"],
                                                           holder, **kwargs)
        assert got == expected["output"]
    assert holder == expected["holder"]


def test_vlan_projection_keeps_only_the_session_vdom_vlans_and_drops_secrets():
    case = next(item for item in PINS["fortiswitch_configuration_output"] if item["name"] == "vlan-multi-vdom")
    assert "private-fixture-marker" in case["text"]
    holder = copy.deepcopy(case["scope"])
    text = vdom_tables.fortiswitch_configuration_output("fortinet", case["query"], {}, case["text"], holder,
                                                        cli_refused=cli_refused, output_status=output_status)
    assert '"root-vlan10"' in text and "vd1-vlan" not in text and "set vdom" not in text
    assert "private-fixture-marker" not in text and holder["other_vdom_records"] == 1


# --- vdom_refused_table / vdom_scoped_table ---------------------------------------------------------------------

def replay_parse(calls):
    """A stand-in of the Helper table parser that answers the calls pinned from the original, in order."""
    queue = copy.deepcopy(calls)
    seen = []

    def parse(*args, **kwargs):
        item = queue.pop(0)
        assert (list(args), kwargs) == (item["args"], item["kwargs"])
        seen.append(item)
        return item["result"]
    parse.queue = queue
    return parse


@pytest.mark.parametrize("case", PINS["vdom_refused_table"], ids=lambda case: case["code"])
def test_vdom_refused_table_pinned(case):
    parse = replay_parse(case["parse_calls"])
    got = vdom_tables.vdom_refused_table("fortinet", case["table"], case["query"],
                                         fortios_vdom.VdomRefused(case["code"], case["scope"]), parse=parse)
    assert got == case["expected"] and not parse.queue
    assert got["error_code"] == case["code"] and got["warnings"][-1] == case["code"]


def scoped_table(case, redact=lambda text: text.replace("private-fixture-marker", "REDACTED"), refused=cli_refused):
    parse = replay_parse(case["parse_calls"])
    planned = []
    got = vdom_tables.vdom_scoped_table(
        tuple(case["enabled"]), copy.deepcopy(case["result"]), copy.deepcopy(case["holder"]), "fortinet", case["table"],
        case["query"], case["command"], case["cleaned"], parse=parse, cli_refused=refused, redact=redact,
        check_planned_source=lambda *args: planned.append(["check", *args]),
        record_planned_scope=lambda *args: planned.append(["record", *args]),
        source_record=lambda query, output, status: {"query": query, "content_sha256": hashlib.sha256(
            output.encode("utf-8")).hexdigest(), "status": status})
    return got, planned, parse


@pytest.mark.parametrize("case", PINS["vdom_scoped_table"], ids=lambda case: case["name"])
def test_vdom_scoped_table_pinned(case):
    got, planned, parse = scoped_table(case)
    assert got == case["expected"]
    assert planned == case["planned"] and not parse.queue


@pytest.mark.parametrize("case", [case for case in PINS["vdom_scoped_table"] if case["holder"].get("extras")],
                         ids=lambda case: case["name"])
def test_membership_text_is_redacted_before_it_is_classified(case):
    """The classification of the membership read gets the redacted text, not the device's."""
    redacted, classified = [], []

    def redact(text):
        redacted.append(text)
        return text + "\n# redacted\n"

    def refused(profile, text):
        classified.append(text)
        return cli_refused(profile, text)

    got, planned, parse = scoped_table(case, redact=redact, refused=refused)
    extras = case["holder"]["extras"]
    if redacted:
        assert redacted == [extras[0]]
        assert classified == [extras[0] + "\n# redacted\n"]
        # the redaction touches no name or value around it: the result is the pinned one
        assert got == case["expected"] and planned == case["planned"]
    else:
        assert classified == []    # a result that needs no membership read never redacts one


def test_vdom_scoped_table_main_branches_are_pinned():
    names = {case["name"]: case["expected"] for case in PINS["vdom_scoped_table"]}
    assert (names["membership-assigned"]["status"], len(names["membership-assigned"]["records"]),
            names["membership-assigned"]["other_vdom_records"]) == ("ok", 7, 4)
    assert names["membership-all-other"]["status"] == "empty"
    assert names["membership-missing-not-enabled"]["warnings"][-1] == "interface_vlan_ids_join_not_enabled"
    assert names["diagnose-refused"]["reason"] == "diagnose_not_permitted"


# --- read_chain ------------------------------------------------------------------------------------------------

class Device:
    """The scripted replies of one pinned scenario and the two read steps the Helper would supply."""

    def __init__(self, case):
        self.case = case
        self.calls = []
        self.sources = {}
        self.executed = set()
        self.missing = []

    def miss(self, step, reason, detail=None):
        self.missing.append({"step": step, "reason": reason, **({"detail": detail} if detail else {})})

    def config_step(self, step, section, parser, defaults=True):
        self.calls.append(["config_read", section, "full", defaults])
        if section in self.case["failing_configs"]:
            self.miss(step, "local_refusal", self.case["failing_configs"][section].split(";")[0][:120])
            return None
        text = self.case["configs"][section]
        self.sources[step] = {"call": "config_read", "section": section,
                              "content_sha256": hashlib.sha256(text.encode()).hexdigest(), "captured_at": "T"}
        try:
            value = parser(text)
        except rules.TriageParseError:
            self.miss(step, "unparsed")
            return None
        self.executed.add(step)
        return value

    def query_step(self, step, query, parameters, parser):
        self.calls.append(["ssh_read", query, parameters])
        text = self.case["queries"][query]
        self.sources[step] = {"call": "ssh_read", "query": query,
                              "content_sha256": hashlib.sha256(text.encode()).hexdigest(), "captured_at": "T"}
        if not text.strip():
            self.miss(step, "empty")
            return None
        try:
            value = parser(text)
        except rules.TriageParseError:
            self.miss(step, "unparsed")
            return None
        self.executed.add(step)
        return value


@pytest.mark.parametrize("case", PINS["read_chain"], ids=lambda case: case["name"])
def test_read_chain_pinned(case):
    device = Device(case)
    chain, required = chain_mod.read_chain(case["virtual_server"], case["vdom"], case["inventory"], device.config_step,
                                           device.query_step, device.miss, device.sources)
    findings, hypotheses, next_steps = rules.evaluate(chain, device.sources, case["alias"])
    next_steps = [step for step in next_steps
                  if chain_mod.adc_step_permitted(case["inventory"], case["allow_icmp"], step["arguments"])]
    expected = case["expected"]
    assert chain == expected["chain"]
    assert device.missing == expected["missing"]
    assert sorted(device.executed) == expected["checked"]
    assert [call for call in device.calls] == case["calls"]
    assert (findings, hypotheses, next_steps) == (expected["findings"], expected["hypotheses"], expected["next_steps"])
    assert list(required) == expected["required"]    # the steps the original required for the verdict
    assert rules.verdict(findings, device.missing, device.executed, required) == expected["verdict"]


def test_read_chain_pins_cover_the_main_and_the_refusal_branches():
    verdicts = {case["name"]: case["expected"]["verdict"] for case in PINS["read_chain"]}
    assert verdicts["default"] == "no_fault_in_checked_data" and verdicts["member-down"] == "fault_found"
    assert verdicts["vs-config-fails"] == "incomplete" and verdicts["content-routing-empty"] == "incomplete"
    assert {"schedule", "content-routing-one-pool", "tls-dos-waf"} <= set(verdicts)
