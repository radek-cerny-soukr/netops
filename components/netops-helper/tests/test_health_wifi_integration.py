"""Replay the released 1.0.23 Core fixtures through the Helper entry points."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from release_pins import without_added_builds

from netops_core import api
from netops_core.read import triage_health as common
from netops_helper import plugin_host, triage_health as health, wifi_parse as wifi


RULES = plugin_host.family_layer("fortinet", "read.health_parsers")
PARSERS = plugin_host.family_layer("fortinet", "read.wifi_parsers")
CORE = Path(__file__).parents[2] / "netops-core/tests"
HEALTH = json.loads((CORE / "ft_health_pins.json").read_text(encoding="utf-8"))
FIXTURES = CORE / "fixtures/wifi_parse"
WIFI = json.loads((FIXTURES / "pins.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name,args,expected", HEALTH["pairs"])
def test_health_projection(name, args, expected):
    # A rule that the role no longer calls is the plugin's; it refuses with the errors of the Core.
    owner, errors = (health, health) if hasattr(health, name) else (RULES, api)
    project = getattr(owner, name)
    if "error" in expected:
        with pytest.raises(getattr(errors, expected["error"])) as error:
            project(*args)
        assert str(error.value) == expected["message"]
        return
    result = project(*args)
    if name == "_keep_unparsed":
        assert result is None
        result = args[0]
    if name == "_expiry" and result is not None:
        result = result.isoformat()
    assert json.loads(json.dumps(result)) == expected["value"]


@pytest.mark.parametrize("case", HEALTH["runs"])
def test_health_run(case):
    answers, expected = HEALTH["runs"][case]
    calls = []

    def read(query):
        calls.append(query)
        return answers[query]

    start = datetime(2026, 10, 31, 12, tzinfo=timezone.utc)
    ticks = iter(start + timedelta(seconds=i) for i in range(10))
    if "error" in expected:
        with pytest.raises(health.UnsupportedPlatform) as error:
            health.run(read, ticks.__next__)
        assert str(error.value) == expected["error"]
    else:
        assert without_added_builds(health.run(read, ticks.__next__)) == expected["result"]
    assert calls == expected["calls"]


def corpus():
    """The same input variants as in Core's test_read_wifi."""
    texts = {"empty": "", "blank": "\n\n  \n"}
    for path in FIXTURES.glob("*.txt"):
        name = path.stem
        text = texts[name] = path.read_text(encoding="utf-8")
        lines = text.split("\n")
        texts[name + ":crlf"] = text.replace("\n", "\r\n")
        texts[name + ":head"] = "\n".join(lines[:max(1, len(lines) // 2)])
        texts[name + ":garbage"] = "\n".join(lines[:3] + ["@@ not a record @@", "key : value : more"] + lines[3:])
        texts[name + ":dup"] = "\n".join(lines + lines[1:4])
    texts["mixed"] = texts["status"] + "\n" + texts["statistics"]
    return texts


def outcome(call, *args):
    try:
        return {"ok": json.loads(json.dumps(call(*args)))}
    except (ValueError, KeyError) as error:
        return {"error": type(error).__name__, "text": str(error)}


@pytest.mark.parametrize("parser", ["parse_scan", "parse_vap_status", "parse_controller_status",
                                    "parse_controller_statistics", "parse_rf_analysis", "parse_events"])
def test_wifi_parser(parser):
    texts = corpus()
    assert texts.keys() == WIFI[parser].keys()
    for key, text in texts.items():
        assert outcome(wifi.parse_events if parser == "parse_events" else getattr(PARSERS, parser), text) == WIFI[parser][key], key


def test_wifi_dispatch_and_filter():
    texts = corpus()
    for key, expected in WIFI["summarize"].items():
        query, name = key.split("|")
        assert outcome(wifi.summarize, "nope" if query == "unknown" else query, texts[name]) == expected, key
    for key, expected in WIFI["filter_events_by_mac"].items():
        name, mac = key.split("|")
        assert outcome(PARSERS.filter_events_by_mac, texts[name], mac) == expected, key


@pytest.mark.parametrize("name", ["_peaks", "_new_radio", "_event_time", "_field_int", "_event_fields",
                                  "_mac", "fortios_wtp_count"])
def test_wifi_helpers(name):
    for case in WIFI[name]:
        args = [case["in"]] if name == "_event_time" else case["in"]
        assert outcome(getattr(PARSERS, name), *args) == {k: v for k, v in case.items() if k != "in"}


def test_wifi_radio_and_station():
    for case in WIFI["_radio_value"]:
        radio = PARSERS._new_radio(1, "AP")
        assert outcome(PARSERS._radio_value, radio, *case["in"]) == case["result"]
        assert radio == case["radio"]
    for case in WIFI["fortios_station_signal"]:
        unparsed = []
        signal = PARSERS.fortios_station_signal(case["lines"], "00:00:5e:00:53:f1", 3, unparsed)
        assert outcome(list, signal) == case["result"]
        assert unparsed == case["unparsed"]


def test_health_binding():
    assert health.VERDICTS is common.VERDICTS
    assert health._keep_unparsed is common._keep_unparsed
    assert health._nonblank_lines is common._nonblank_lines
    assert plugin_host.capability("triage_health.key", "fortios") is common.key
    assert health.REASONS is plugin_host.capability("triage_health.REASONS", "fortios")


def test_wifi_binding():
    assert wifi.UndatedEvent is api.UndatedEvent
    assert wifi._WTP_HEADER is plugin_host.capability("wifi.WTP_HEADER", "fortios")
    text = "1: date=2026-01-02 time=03:04:05 type=event subtype=wireless"
    result = wifi.summarize("wifi_events", text)
    assert result["undated"] == 1 and not result["records"] and not result["unparsed"]


def test_plugin_dispatch(monkeypatch):
    calls = []
    invoke = plugin_host.plugin_call

    def trace(name, *args, **kwargs):
        calls.append(name)
        return invoke(name, *args, **kwargs)

    monkeypatch.setattr(plugin_host, "plugin_call", trace)
    with pytest.raises(health.UnsupportedPlatform):
        health.run(lambda query: {"ok": False}, lambda: None)
    wifi.parse_events("")
    assert "triage_health" in calls and "wifi.parse_events" in calls


def test_invalid_vap_station_count_is_unparsed():
    # Derived from the recorded VAP status with one incomplete station count.
    raw = (FIXTURES / "vap_status.txt").read_text(encoding="utf-8")
    assert raw.count("2/0") == 1
    text = raw.replace("2/0", "2/", 1)
    result = wifi.summarize("wifi_vap_status", text)
    assert result["unparsed"] == [11]
    assert result["records"][0]["clients_online"] is None
    assert result["records"][0]["clients_offline"] is None


def test_mac_filter_preserves_a_malformed_event_for_reporting():
    text = "1: date=2026-01-02 time=03:04:05 type=event subtype=wireless broken"
    filtered, counts = PARSERS.filter_events_by_mac(text, "00:00:5e:00:53:f1")
    assert counts["matched"] == 0 and counts["scanned_lines"] == 1
    assert filtered == text + "\n"
    assert wifi.summarize("wifi_events", filtered)["unparsed"] == [1]


@pytest.mark.parametrize("value", [None, "", "-79", "+1", "1.5", "3 ", "9"*18, "1"*19])
def test_number(value):
    assert PARSERS._field_int({"signal": value}, "signal") == (int(value) if value in ("-79", "9"*18) else None)


@pytest.mark.parametrize("modules", [
    "triage_health, triage_routing, triage_wifi, wifi_parse", "wifi_parse, triage_health",
    "locate, locate_wifi", "sanitize", "plugin_host",
])
def test_lazy_import(modules):
    import subprocess
    import sys
    subprocess.run([sys.executable, "-B", "-c", f"""
import sys
from netops_helper import {modules}
assert not any(k.startswith('netops_core.plugins') for k in sys.modules)
from netops_helper import plugin_host, triage_health
assert plugin_host.registry()
assert triage_health.STEPS
"""], check=True)


# The FortiGate VPN triage left the Helper for the Fortinet plugin (reached through plugin_host); triage_port takes its
# place as the remaining Helper triage module.
@pytest.mark.parametrize("first", ["triage_health", "wifi_parse", "engine", "query_catalog", "proxy", "triage_flow",
                                   "triage_wifi", "triage_routing", "triage_port", "plugin_host"])
def test_import_order_and_first_use(first):
    import subprocess
    import sys
    subprocess.run([sys.executable, "-B", "-c", f"""
import netops_helper.{first}
if {first!r} == "query_catalog":
    # The host now binds the catalogue that the legacy adapter used to import.
    from netops_helper import plugin_host
    assert plugin_host.registry()
from netops_helper import plugin_host, triage_health, wifi_parse
assert plugin_host.host().triage_health.firmware_fields.__wrapped__ is triage_health.firmware_fields
assert triage_health.CRASH_LOG_QUERY == "crash_log"
assert wifi_parse.parse_events("")["records"] == []
"""], check=True)


def test_failed_operation(monkeypatch):
    def refused(*args, **kwargs):
        raise api.UnsupportedPlatform("unavailable")
    monkeypatch.setattr(plugin_host, "plugin_call", refused)
    with pytest.raises(health.UnsupportedPlatform, match="^unavailable$"):
        health.run(None, None)
    with pytest.raises(health.UnsupportedPlatform, match="^unavailable$"):
        wifi.summarize("wifi_events", "")


def test_common_helpers_are_independent(monkeypatch):
    health._health_rule.cache_clear()
    monkeypatch.setattr(plugin_host, "capability", lambda name, *a, **k: pytest.fail(name))
    assert health._key("First entry") == "first_entry"
    assert health._lines("a  \r\n") == ["a", ""]
    assert health.missing_read("read", {"reason": "timeout"})["reason"] == "timeout"
    assert health._utc(datetime(2026, 1, 1, tzinfo=timezone.utc)) == "2026-01-01T00:00:00Z"
    assert RULES.PARSERS["performance"] is RULES.performance
