"""Pins from Helper triage_health, derived from test_triage_health and test_sensors_crashlog."""

from datetime import date, datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import api
from netops_core.plugins.ft.read import health_checks as ft, triage_health
from netops_core.read import triage_health as common


PINS = json.loads(Path(__file__).with_name("ft_health_pins.json").read_text())


@pytest.mark.parametrize("name,args,expected", PINS["pairs"])
def test_health_projection(name, args, expected):
    module = common if name in {"_nonblank_lines", "_keep_unparsed", "_key", "_once"} else ft
    project = getattr(module, name)
    if "error" in expected:
        with pytest.raises(getattr(api, expected["error"])) as error:
            project(*args)
        assert str(error.value) == expected["message"]
        return
    actual = project(*args)
    if name == "_keep_unparsed":
        assert actual is None
        actual = args[0]
    if name == "_expiry" and actual is not None:
        assert isinstance(actual, date)
        actual = actual.isoformat()
    value = expected["value"]
    # JSON encodes the (ports, omitted count) tuple as an array.
    if name == "ports_of_vdom" and value is not None:
        value = tuple(value)
    assert actual == value


def execute(case, *, conserve=None, findings_for=lambda parsed, sources, captured: []):
    """One pinned run of ft.run over the recorded answers; returns (outcome, calls, identity texts)."""
    answers, expected = PINS["runs"][case]
    services = PINS["services"].get(case, {})
    calls = []
    statuses = []

    def read(query):
        calls.append(query)
        return answers[query]

    def identity(text):
        statuses.append(text)
        if "error" in expected:
            raise api.UnsupportedPlatform(expected["error"])
        return services["identity"]

    def parser(query):
        def parse(text, **options):
            assert text == answers[query]["text"]
            if query == "physical_interfaces":
                assert options["identity"].os == "fortios"
            return services[query]
        return parse

    host = SimpleNamespace(
        identity=identity,
        vdom_scope=lambda text: services["vdom_scope"],
        firmware_support=lambda ident, tested, function: services["firmware_support"],
        performance=parser("performance"), ha_status=parser("ha_status"),
        physical_interfaces=parser("physical_interfaces"), autoupdate_versions=parser("autoupdate_versions"),
    )
    start = datetime(2026, 10, 31, 12, tzinfo=timezone.utc)
    ticks = iter(start + timedelta(seconds=i) for i in range(10))

    def run():
        return ft.run(read, ticks.__next__, host, conserve=conserve or parser("conserve_state"),
                      session_stats=parser("session_stats"), findings_for=findings_for)

    return run, calls, statuses, expected, answers


@pytest.mark.parametrize("case", PINS["runs"])
def test_health_run(case):
    run, calls, statuses, expected, answers = execute(case)
    if "error" in expected:
        with pytest.raises(api.UnsupportedPlatform) as error:
            run()
        assert str(error.value) == expected["error"]
    else:
        assert run() == expected["result"]
    assert statuses == [answers["system_status"]["text"]]
    assert calls == expected["calls"]


def unparsed(text, **options):
    raise api.Unparsed()


def test_each_verdict_of_a_run_is_the_core_constant(monkeypatch):
    """The verdicts come from netops_core.read.triage_health, not from literals: renaming a constant renames the verdict
    (and the check does not depend on `assert`, which `python -O` removes)."""
    finding = [{"id": "F-TEST", "sources": [{"query": "performance"}]}]
    monkeypatch.setattr(triage_health, "NO_FAULT", "no-fault-marker")
    monkeypatch.setattr(triage_health, "FAULT_FOUND", "fault-marker")
    monkeypatch.setattr(triage_health, "INCOMPLETE", "incomplete-marker")
    assert execute("healthy")[0]()["verdict"] == "no-fault-marker"
    assert execute("healthy", findings_for=lambda parsed, sources, captured: finding)[0]()["verdict"] == "fault-marker"
    assert execute("healthy", conserve=unparsed)[0]()["verdict"] == "incomplete-marker"


def test_the_verdicts_of_a_run_are_the_listed_ones():
    finding = [{"id": "F-TEST", "sources": [{"query": "performance"}]}]
    seen = {execute("healthy")[0]()["verdict"],
            execute("healthy", findings_for=lambda parsed, sources, captured: finding)[0]()["verdict"],
            execute("healthy", conserve=unparsed)[0]()["verdict"]}
    assert seen == common.VERDICTS == {"fault_found", "no_fault_in_checked_data", "incomplete"}
