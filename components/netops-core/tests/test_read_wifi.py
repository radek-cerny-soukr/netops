"""FortiOS wireless-controller parsers moved from the Helper: pinned against the 1.0.23 behaviour.

The expectations in fixtures/wifi_parse/pins.json come from the original module (including its
errors and rejected lines); this test imports no role. Events use a replay of the original
`event_record` answers, because that service stays in the Helper.
"""
import json
from pathlib import Path

import pytest

from netops_core import api
from netops_core.plugins.ft.read import wifi as ft
from netops_core.read import wifi as k

FX = Path(__file__).parent / "fixtures" / "wifi_parse"
PINS = json.loads((FX / "pins.json").read_text(encoding="utf-8"))
NAMES = ["wtp_status", "vap_status", "scan", "status", "statistics", "rf_analysis_one",
         "rf_analysis_controller", "log_display_wireless"]
TEXTS = {n: (FX / (n + ".txt")).read_text(encoding="utf-8") for n in NAMES}


def corpus():
    result = {}
    for n, t in TEXTS.items():
        lines = t.split("\n")
        result[n] = t
        result[n + ":crlf"] = t.replace("\n", "\r\n")
        result[n + ":head"] = "\n".join(lines[: max(1, len(lines) // 2)])
        result[n + ":garbage"] = "\n".join(lines[:3] + ["@@ not a record @@", "key : value : more"] + lines[3:])
        result[n + ":dup"] = "\n".join(lines + lines[1:4])
    result["empty"] = ""
    result["blank"] = "\n\n  \n"
    result["mixed"] = TEXTS["status"] + "\n" + TEXTS["statistics"]
    return result


CORPUS = corpus()


def outcome(call, *args):
    try:
        return {"ok": json.loads(json.dumps(call(*args)))}
    except Exception as error:
        return {"error": type(error).__name__, "text": str(error)}


def replay(fields, index):
    pinned = PINS["event_record_calls"][json.dumps([fields, index], sort_keys=True)]
    if "error" in pinned:
        raise {"UndatedEvent": api.UndatedEvent, "ValueError": ValueError, "KeyError": KeyError}[pinned["error"]](pinned["text"])
    return pinned["ok"]


def test_corpus_covers_the_pins():
    assert set(PINS["parse_scan"]) == set(CORPUS)
    assert PINS["parse_vap_status"]["vap_status"]["ok"]["records"]


@pytest.mark.parametrize("name,call", [
    ("parse_scan", ft.parse_scan),
    ("parse_vap_status", ft.parse_vap_status),
    ("parse_controller_status", ft.parse_controller_status),
    ("parse_controller_statistics", ft.parse_controller_statistics),
    ("parse_rf_analysis", ft.parse_rf_analysis),
])
def test_parsers_match_pins(name, call):
    for key, text in CORPUS.items():
        assert outcome(call, text) == PINS[name][key], (name, key)


def test_parse_events_matches_pins_with_replayed_event_record():
    for key, text in CORPUS.items():
        assert outcome(ft.parse_events, text, replay) == PINS["parse_events"][key], key
    assert PINS["parse_events"]["log_display_wireless"]["ok"]["records"]


def test_undated_event_is_counted_not_guessed():
    line = "1: date=2026-01-02 time=03:04:05 type=event subtype=wireless"

    def undated(fields, index):
        raise api.UndatedEvent("event time has no UTC offset or epoch")

    result = ft.parse_events(line, undated)
    assert result["undated"] == 1 and result["records"] == [] and result["unparsed"] == []


def test_filter_events_by_mac_matches_pins():
    for key, pinned in PINS["filter_events_by_mac"].items():
        name, mac = key.split("|")
        assert outcome(ft.filter_events_by_mac, CORPUS[name], mac) == pinned, key


def test_summarize_dispatches_through_the_given_parsers():
    parsers = {"wifi_vap_status": ft.parse_vap_status, "wifi_neighbors": ft.parse_scan,
               "wifi_controller_status": ft.parse_controller_status,
               "wifi_controller_statistics": ft.parse_controller_statistics,
               "wifi_rf_analysis": ft.parse_rf_analysis}
    for key, pinned in PINS["summarize"].items():
        query, name = key.split("|")
        if query not in parsers:
            # the pin "unknown|empty" was recorded for the query "nope" (its error text names it)
            assert query == "unknown" and pinned["error"] == "KeyError"
            query = "nope"
        assert outcome(k.summarize, query, CORPUS[name], parsers) == pinned, key


@pytest.mark.parametrize("name,call", [
    ("_lines", k._lines), ("_split", k._split), ("_int", k._int), ("_local_time", k._local_time),
    ("_none_if", k._none_if), ("_yes_no", k._yes_no), ("_peaks", ft._peaks), ("_new_radio", ft._new_radio),
    ("classify_logdesc", k.classify_logdesc),
])
def test_small_helpers_match_pins(name, call):
    assert PINS[name]
    for case in PINS[name]:
        pinned = {key: value for key, value in case.items() if key != "in"}
        assert outcome(call, *case["in"]) == pinned, (name, case["in"])


def test_radio_value_matches_pins():
    for case in PINS["_radio_value"]:
        radio = ft._new_radio(1, "AP")
        result = outcome(ft._radio_value, radio, *case["in"])
        assert (result, json.loads(json.dumps(radio))) == (case["result"], case["radio"]), case["in"]


def test_event_helpers_match_pins():
    for case in PINS["_event_time"]:
        assert outcome(ft._event_time, case["in"]) == {x: y for x, y in case.items() if x != "in"}, case["in"]
    for name, call in (("_field_int", ft._field_int), ("_mac", ft._mac)):
        for case in PINS[name]:
            assert outcome(call, *case["in"]) == {x: y for x, y in case.items() if x != "in"}, (name, case["in"])
    for case in PINS["_event_fields"]:
        assert outcome(ft._event_fields, *case["in"]) == {x: y for x, y in case.items() if x != "in"}, case["in"]


def test_undated_event_is_the_contract_type():
    assert ft.UndatedEvent is api.UndatedEvent
    with pytest.raises(api.UndatedEvent):
        ft._event_time({"date": "2026-01-02", "time": "03:04:05"})


def test_fortios_wtp_count_matches_pins():
    for case in PINS["fortios_wtp_count"]:
        assert outcome(ft.fortios_wtp_count, *case["in"]) == {x: y for x, y in case.items() if x != "in"}, case["in"]


def test_fortios_station_signal_matches_pins():
    mac = "00:00:5e:00:53:f1"
    for case in PINS["fortios_station_signal"]:
        unparsed = []
        assert outcome(lambda: list(ft.fortios_station_signal(case["lines"], mac, 3, unparsed))) == case["result"], case["name"]
        assert unparsed == case["unparsed"], case["name"]
    assert any("ok" in c["result"] and c["result"]["ok"][0] for c in PINS["fortios_station_signal"])


ROLES = {"netops_helper", "netops_auditor", "netops_admin", "netops"}


def _tree(module):
    import ast
    return ast.parse(Path(module.__file__).read_text(encoding="utf-8"))


def _toplevel_names(module):
    import ast
    names = set()
    for node in _tree(module).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    return names


def test_k_and_ft_import_no_role():
    import ast
    for module in (k, ft):
        imported = {node.module if isinstance(node, ast.ImportFrom) else alias.name
                    for node in ast.walk(_tree(module)) if isinstance(node, (ast.Import, ast.ImportFrom))
                    for alias in (node.names if isinstance(node, ast.Import) else [node])}
        assert not {name for name in imported if name and name.split(".")[0] in ROLES}


def test_k_does_not_import_the_plugin_and_ft_shares_the_k_definitions():
    import ast
    imported = {node.module for node in ast.walk(_tree(k)) if isinstance(node, ast.ImportFrom)}
    assert not {name for name in imported if name and "plugins" in name.split(".")}
    # no second definition: what P/ft takes from K is the same object and is not defined again in P/ft
    shared = ("_MAC", "_MAC_RE", "_int", "_lines", "_local_time", "_result", "_split", "_yes_no")
    for name in shared:
        assert getattr(ft, name) is getattr(k, name), name
        assert name not in _toplevel_names(ft), name
    assert ft.UndatedEvent is api.UndatedEvent
    assert not _toplevel_names(k) & _toplevel_names(ft)


def test_k_holds_no_fortios_grammar():
    text = Path(k.__file__).read_text(encoding="utf-8")
    for fact in ("WTP:", "vap in user", "oper-chutil-val", "CMWF", "logs found", "logs returned", "date=",
                 "eventtime"):
        assert fact not in text, fact
    assert not {"parse_scan", "parse_events", "filter_events_by_mac", "_radio_value", "_event_time",
                "_WTP_HEADER", "_AP_KEYS"} & _toplevel_names(k)


def test_field_int_uses_the_shared_int_conversion():
    assert ft._field_int({"a": "12"}, "a") == 12 and ft._field_int({"a": "x"}, "a") is None
    assert ft._field_int({}, "a") is None
    with pytest.raises(ValueError):
        k._int("x")
    import inspect
    assert "fullmatch" not in inspect.getsource(ft._field_int)
