"""The Helper engine's VDOM table rules and the FortiADC triage chain answer as the 1.0.23 engine did.

`fixtures/k_parity/vdom_triage.json` holds the inputs and the results recorded from the 1.0.23 engine (`_adc_step_permitted`,
`_membership_commands`, `_fortiswitch_configuration_output`, `_vdom_refused_table`, `_vdom_scoped_table`, and `triage_slb` on
scripted devices) before the engine handed these rules to the plugin. The cases run through the real engine functions;
the device reads and the table parser are the scripted stand-ins of the recording.
"""
import copy
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_helper import engine
from netops_core.plugins.ft.read import fortios_vdom
from support.k_parity import load

REFERENCE = load("vdom_triage")

# SHA-256 of the reference recorded from the 1.0.23 engine (`486e505bd`); the replay below is meaningless if it moves.
PIN_SHA256 = "3f6762bac4fd6195075b45b92a2117f582ddbc10155525eaa969fab052ebb13c"
REFUSALS = ("Command fail", "Unknown action 0", "command parse error")


def test_the_replayed_reference_is_the_recorded_one():
    path = Path(__file__).parent / "fixtures" / "k_parity" / "vdom_triage.json"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == PIN_SHA256


def _cli_refused(profile, text, command=None):
    return any(marker in text for marker in REFUSALS)


def _output_status(text):
    if _cli_refused("fortinet", text) and "Unknown action" not in text:
        return "permission_denied"
    if text.strip() == "":
        return "empty"
    if "--More--" in text:
        return "truncated"
    if "Unknown action" in text:
        return "unsupported"
    return "ok"


@pytest.fixture
def stand_ins(monkeypatch):
    monkeypatch.setattr(engine, "_cli_refused", _cli_refused)
    monkeypatch.setattr(engine.normalization, "output_status", _output_status)


def _auth(enabled=(), inventory=None, icmp=False):
    return SimpleNamespace(enabled_queries=tuple(enabled), read_inventory=inventory or {}, egress=SimpleNamespace(allow_icmp=icmp))


@pytest.mark.parametrize("index", range(len(REFERENCE["adc_step_permitted"])))
def test_adc_step_permitted_matches_the_reference(index):
    case = REFERENCE["adc_step_permitted"][index]
    auth = _auth(inventory=case["inventory"], icmp=case["allow_icmp"])
    assert engine._adc_step_permitted(auth, case["arguments"]) is case["expected"]


@pytest.mark.parametrize("index", range(len(REFERENCE["membership_commands"])))
def test_membership_commands_match_the_reference(index):
    case = REFERENCE["membership_commands"][index]
    got = engine._membership_commands(_auth(case["enabled"]), case["profile"], case["query"], case["table"])
    assert list(got) == case["expected"]


@pytest.mark.parametrize("case", REFERENCE["fortiswitch_configuration_output"], ids=lambda case: case["name"])
def test_fortiswitch_configuration_output_matches_the_reference(case, stand_ins):
    holder, expected = copy.deepcopy(case["scope"]), case["expected"]
    if "refused" in expected:
        with pytest.raises(fortios_vdom.VdomRefused) as caught:
            engine._fortiswitch_configuration_output(case["profile"], case["query"], case["parameters"], case["text"],
                                                     holder, table=case["table"])
        assert (caught.value.code, caught.value.scope) == (expected["refused"], expected["scope"])
    else:
        assert engine._fortiswitch_configuration_output(case["profile"], case["query"], case["parameters"], case["text"],
                                                        holder, table=case["table"]) == expected["output"]
    assert holder == expected["holder"]


def _replay_parse(calls):
    queue = copy.deepcopy(calls)

    def parse(*args, **kwargs):
        item = queue.pop(0)
        assert (list(args), kwargs) == (item["args"], item["kwargs"])
        return item["result"]
    parse.queue = queue
    return parse


@pytest.fixture
def tables(monkeypatch):
    from netops_helper import tables as role_tables

    def install(calls):
        parse = _replay_parse(calls)
        monkeypatch.setattr(role_tables, "parse", parse)
        return parse
    return install


@pytest.mark.parametrize("case", REFERENCE["vdom_refused_table"], ids=lambda case: case["code"])
def test_vdom_refused_table_matches_the_reference(case, tables):
    parse = tables(case["parse_calls"])
    got = engine._vdom_refused_table("fortinet", case["table"], case["query"],
                                     fortios_vdom.VdomRefused(case["code"], case["scope"]))
    assert got == case["expected"] and not parse.queue


@pytest.mark.parametrize("case", REFERENCE["vdom_scoped_table"], ids=lambda case: case["name"])
def test_vdom_scoped_table_matches_the_reference(case, tables, stand_ins, monkeypatch):
    parse = tables(case["parse_calls"])
    planned = []
    monkeypatch.setattr(engine, "_redact_output", lambda text, auth: text.replace("private-fixture-marker", "REDACTED"))
    monkeypatch.setattr(engine, "_check_planned_source", lambda *args: planned.append(["check", *args]))
    monkeypatch.setattr(engine, "_record_planned_scope", lambda *args: planned.append(["record", *args]))
    monkeypatch.setattr(engine.normalization, "source_record", lambda query, output, status: {
        "query": query, "content_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest(), "status": status})
    got = engine._vdom_scoped_table(_auth(case["enabled"]), copy.deepcopy(case["result"]), copy.deepcopy(case["holder"]),
                                    "fortinet", case["table"], case["query"], case["command"], case["cleaned"])
    assert got == case["expected"] and planned == case["planned"] and not parse.queue


ADC_STATUS = "Version: FortiADC-KVM v7.6.7,build0676,260522 (GA.M)"


@pytest.mark.parametrize("case", REFERENCE["read_chain"], ids=lambda case: case["name"])
def test_triage_slb_chain_matches_the_reference(case, monkeypatch):
    """`engine.triage_slb` on the scripted device of the recording: the chain, what was read and in which order."""
    from netops_helper import configuration, derived_visibility

    calls = []

    def config_read(auth, platform, section, redaction=None, include_defaults=True, **kwargs):
        calls.append(["config_read", section, redaction, include_defaults])
        if section in case["failing_configs"]:
            raise ValueError(case["failing_configs"][section])
        text = case["configs"][section]
        return {"ok": True, "content_sha256": hashlib.sha256(text.encode()).hexdigest(), "untrusted_device_output": text}

    def ssh_read(auth, platform, query, parameters, offset, max_bytes, *args):
        calls.append(["ssh_read", query, parameters])
        text = case["queries"][query]
        return {"ok": True, "content_sha256": hashlib.sha256(text.encode()).hexdigest(), "untrusted_device_output": text}

    monkeypatch.setattr(engine, "config_read", config_read)
    monkeypatch.setattr(engine, "ssh_read", ssh_read)
    monkeypatch.setattr(engine, "read_from_device", lambda *args: (0, ADC_STATUS))
    monkeypatch.setattr(engine, "_cli_refused", lambda *args, **kwargs: False)
    monkeypatch.setattr(engine, "_triage_now", lambda: "T")
    monkeypatch.setattr(configuration, "require", lambda *args: None)
    monkeypatch.setattr(derived_visibility, "record", lambda *args, **kwargs: None)
    auth = SimpleNamespace(ssh_platform="fortiadc", read_inventory=case["inventory"], alias=case["alias"],
                           egress=SimpleNamespace(allow_icmp=case["allow_icmp"]))
    result = engine.triage_slb.__wrapped__(auth, case["virtual_server"], case["vdom"])
    expected = case["expected"]
    assert result["chain"] == expected["chain"]
    assert result["missing"] == expected["missing"] and result["checked"] == expected["checked"]
    assert (result["findings"], result["hypotheses"], result["next_steps"]) == (
        expected["findings"], expected["hypotheses"], expected["next_steps"])
    assert result["verdict"] == expected["verdict"]
    assert calls == case["calls"]


def test_vdom_and_slb_refusals_keep_the_plugin_classes():
    from netops_helper import plugin_host
    from netops_core.plugins.ft.read import triage_slb

    assert plugin_host.capability("fortios_vdom.VdomRefused", "fortinet") is fortios_vdom.VdomRefused
    assert plugin_host.capability("triage_slb.TriageParseError", "fortiadc") is triage_slb.TriageParseError
