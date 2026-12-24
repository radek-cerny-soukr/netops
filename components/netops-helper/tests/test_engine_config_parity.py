"""The Helper engine's FortiOS and FortiADC configuration reads and comparisons answer as the 1.0.23 engine did.

`fixtures/k_parity/config_read.json` holds, per scenario, the outcome of every call (the result, or the refusal with its
class and text) and the commands that reached the device, recorded from the engine before `config_read` handed the Fortinet
capture, the snapshot paging and the transport errors to the Core and the plugin (the functions `_config_read`,
`_full_config_read`, `_filtered_view` and `config_diff` are byte-identical in the 1.0.23 freeze commit and in the base of
this change). The scenarios run through the real engine, the real stream redactor, the real snapshot store and the
substituted OpenSSH client of conftest.py; `NETOPS_PARITY_RECORD=<file>` writes a recording instead of comparing.
"""
import copy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re

import pytest

from conftest import FORTIADC_STATUS
import netops_helper.engine as engine
from netops_helper import configuration
from support.k_parity import plain
from test_error_branches_helper_config_read import (  # noqa: F401 (the autouse fixture empties the stores)
    CONFIG, OVERSIZED, SMALL, STATUS, TIGHT, _device, _fortiadc, _fortios, _no_snapshots)

FIXTURE = Path(__file__).parent / "fixtures" / "k_parity" / "config_read.json"
# SHA-256 of the recording made with the 1.0.23 engine; the replay is meaningless if the file moves.
PIN_SHA256 = "357d43d6bdc725ed00bebe9499794d9d0db06679461515714aa583cca4da5ac8"
SECOND = CONFIG.replace("192.0.2.1", "192.0.2.9")
ADC_CONFIG = "config system global\n    set hostname ADC-LAB\nend\n"
WIRE_STATUS = {"get system status": [0, STATUS]}


def _sent(wire):
    return wire["transcript"].read_text().splitlines() if wire["transcript"].exists() else []


def _scenarios():
    show = {"get system status": [0, STATUS], "show": [0, CONFIG], "show system interface": [0, CONFIG],
            "show full-configuration": [0, CONFIG]}
    adc = {"get system status": [0, FORTIADC_STATUS], "show full-configuration": [0, ADC_CONFIG]}
    full = dict(redaction="full")
    return [
        ("fortios_all_full", "fortios", show, None, [("read", "fortios", "all", True, full)]),
        ("fortios_all_defaults", "fortios", show, None, [("read", "fortios", "all", True, dict(full, include_defaults=True))]),
        ("fortios_section", "fortios", show, None, [("read", "fortios", "system interface", False, full)]),
        ("fortios_fortinet_name", "fortios", show, None, [("read", "fortinet", "all", True, full)]),
        ("fortios_pages", "fortios", show, None, [
            ("read", "fortios", "all", True, dict(full, limit=60)),
            ("read", "fortios", "all", True, dict(full, limit=60, snapshot_id="$1", offset="$next", content_sha256="$content")),
            ("read", "fortios", "all", True, dict(full, snapshot_id="$1"))]),
        ("fortios_filtered", "fortios", show, None, [
            ("read", "fortios", "all", True, dict(full, contains="port1", context=1)),
            ("read", "fortios", "all", True, dict(full, snapshot_id="$1", contains="port1", context=1, limit=30)),
            ("read", "fortios", "all", True, dict(full, snapshot_id="$1", contains="port1", context=1, limit=30, offset="$next",
                                                  content_sha256="$content", filter_sha256="$filter"))]),
        ("fortios_filter_changed", "fortios", show, None, [
            ("read", "fortios", "all", True, full),
            ("read", "fortios", "all", True, dict(full, snapshot_id="$1", contains="port1",
                                                  content_sha256="0" * 64, filter_sha256="0" * 64)),
            ("read", "fortios", "all", True, dict(full, snapshot_id="$1", content_sha256="0" * 64))]),
        ("fortios_untested_firmware", "fortios", {"get system status": [0, STATUS.replace("v7.6.8,build3744", "v7.4.1,build2463")],
                                                  "show": [0, CONFIG]}, None, [("read", "fortios", "all", True, full)]),
        ("fortios_minimal_removed", "fortios", show, None, [
            ("read", "fortios", "all", True, {}), ("read", "fortinet", "all", True, dict(redaction="minimal")),
            ("read", "fortios", "all", True, dict(redaction="loud")),
            ("read", "fortios", "all", True, dict(full, include_defaults=1))]),
        ("fortios_fresh_with_offset", "fortios", show, None, [("read", "fortios", "all", True, dict(full, offset=10))]),
        ("fortios_unknown_snapshot", "fortios", show, None, [("read", "fortios", "all", True, dict(full, snapshot_id="nope"))]),
        ("fortios_identity_lost", "fortios", {"get system status": [255, ""]}, None, [("read", "fortios", "all", True, full)]),
        ("fortios_identity_refused", "fortios", {"get system status": [1, ""]}, None, [("read", "fortios", "all", True, full)]),
        ("fortios_identity_adc", "fortios", {"get system status": [0, STATUS.replace("FortiGate-VM64-KVM", "FortiADC-KVM")]},
         None, [("read", "fortios", "all", True, full)]),
        ("fortios_identity_ambiguous", "fortios", {"get system status": [0, STATUS + STATUS]}, None,
         [("read", "fortios", "all", True, full)]),
        ("fortios_capture_limit", "fortios", {"get system status": [0, STATUS], "show": [0, OVERSIZED]}, SMALL,
         [("read", "fortios", "all", True, full)]),
        ("fortios_capture_control_character", "fortios",
         {"get system status": [0, STATUS], "show": [0, "config system global\n set alias a\x01b\nend\n"]}, None,
         [("read", "fortios", "all", True, full)]),
        ("fortios_capture_unparseable", "fortios",
         {"get system status": [0, STATUS], "show": [0, "unexpected device banner\n" + CONFIG]}, None,
         [("read", "fortios", "all", True, full)]),
        ("fortios_capture_incomplete", "fortios",
         {"get system status": [0, STATUS], "show": [0, "config system global\n set alias x\n"]}, None,
         [("read", "fortios", "all", True, full)]),
        ("fortios_capture_lost", "fortios", {"get system status": [0, STATUS], "show": [255, ""]}, None,
         [("read", "fortios", "all", True, full)]),
        ("fortios_capture_refused", "fortios", {"get system status": [0, STATUS], "show": [1, ""]}, None,
         [("read", "fortios", "all", True, full)]),
        ("fortios_capture_budget", "fortios", {"get system status": [0, STATUS], "show": [0, CONFIG]}, TIGHT,
         [("read", "fortios", "all", True, full)]),
        ("fortios_session_secret_added", "fortios", show, None, [
            ("read", "fortios", "all", True, full), ("secret", "port1"),
            ("read", "fortios", "all", True, dict(full, snapshot_id="$1")),
            ("read", "fortios", "all", True, dict(full, snapshot_id="$1", contains="port1"))]),
        ("fortios_compare", "fortios", show, None, [
            ("read", "fortios", "all", True, full), ("wire", SECOND),
            ("read", "fortios", "all", True, full), ("diff", "fortios", "$1", "$2", {}),
            ("diff", "fortinet", "$2", "$1", dict(limit=40)), ("diff", "fortios", "$1", "$1", {})]),
        ("fortios_compare_secret_added", "fortios", show, None, [
            ("read", "fortios", "all", True, full), ("wire", SECOND), ("read", "fortios", "all", True, full),
            ("secret", "port1"), ("diff", "fortios", "$1", "$2", {})]),
        ("fortios_compare_unknown", "fortios", show, None, [("diff", "fortios", "nope", "none", {})]),
        ("fortiadc_all", "fortiadc", dict(adc, show=[0, ADC_CONFIG]), None, [
            ("read", "fortiadc", "all", True, full), ("read", "fortiadc", "all", True, dict(full, include_defaults=True))]),
        ("fortiadc_minimal_refused", "fortiadc", dict(adc, show=[0, ADC_CONFIG]), None, [("read", "fortiadc", "all", True, {})]),
        ("fortiadc_identity_lost", "fortiadc", {"get system status": [255, ""]}, None, [("read", "fortiadc", "all", True, full)]),
        ("fortiadc_pager_prompt", "fortiadc",
         dict(adc, show=[255, "config system global\n    set hostname ADC-LAB\nend\n--Mo"]), None,
         [("read", "fortiadc", "all", True, full)]),
        ("fortiadc_compare", "fortiadc", dict(adc, show=[0, ADC_CONFIG]), None, [
            ("read", "fortiadc", "all", True, full), ("wire", ADC_CONFIG.replace("ADC-LAB", "ADC-2")),
            ("read", "fortiadc", "all", True, full), ("diff", "fortiadc", "$1", "$2", {})]),
    ]


SCENARIOS = _scenarios()


def _with_added_builds(recorded):
    """The recording with the one declared difference: 7.6.8 build0711 is a tested build of the FortiADC read."""
    recorded = copy.deepcopy(recorded)
    for step in recorded["steps"]:
        value = step.get("value") if isinstance(step, dict) else None
        support = value.get("firmware_support") if isinstance(value, dict) else None
        if support and support["platform"] == "FortiADC":
            assert support["tested_versions"] == ["FortiADC-KVM 7.6.7 build0676"]
            support["tested_versions"].append("FortiADC-KVM 7.6.8 build0711")
    return recorded


def _scrub(value, ids):
    """The recording without what differs between two runs: snapshot ids, capture times and the history record."""
    text = json.dumps(plain(value), sort_keys=True)
    for index, identity in enumerate(ids, 1):
        text = text.replace(identity, "<S%d>" % index)
    # The filter fingerprint is an HMAC under the key of the process.
    return json.loads(re.sub(r'("filter_sha256": )"[0-9a-f]{64}"', r'\1"<F>"', text))


def _outcome(call):
    try:
        return {"value": call()}
    except Exception as exc:  # the class and the text of a refusal are part of the behaviour
        return {"error": [type(exc).__name__, str(exc)] + ([exc.code] if hasattr(exc, "code") else [])}


def _run(scenario, wire, tmp_path, monkeypatch):
    name, kind, answers, limits, steps = scenario
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "history"))
    _device(wire, answers)
    auth = _fortios(limits) if kind == "fortios" and limits else _fortios() if kind == "fortios" else _fortiadc()
    auth = replace(auth, read_inventory={"config_access": ("read", "compare")})
    ids, last, results = [], {}, []
    for step in steps:
        if step[0] == "secret":
            auth = replace(auth, output_secrets=(step[1],))
            results.append(["secret", step[1]])
            continue
        if step[0] == "wire":
            _device(wire, {**answers, "show": [0, step[1]], "show full-configuration": [0, step[1]]})
            results.append(["wire"])
            continue
        if step[0] == "read":
            _, platform, section, include_all, options = step
            options = {key: (ids[0] if value == "$1" else last.get("next_offset") if value == "$next" else
                             last.get("content_sha256") if value == "$content" else
                             last.get("filter_sha256") if value == "$filter" else value)
                       for key, value in options.items()}
            outcome = _outcome(lambda: engine.config_read(auth, platform, section, include_all, **options))
        else:
            _, platform, base, other, options = step
            pick = {"$1": ids[0] if ids else "", "$2": ids[1] if len(ids) > 1 else ""}
            outcome = _outcome(lambda: engine.config_diff(auth, platform, pick.get(base, base), pick.get(other, other), **options))
        value = outcome.get("value")
        if isinstance(value, dict):
            last = value
            identity = value.get("snapshot_id")
            if identity and identity not in ids:
                ids.append(identity)
        results.append(outcome)
    results = [_scrub(item, ids) for item in results]
    return {"steps": results, "sent": _sent(wire), "kept": len(configuration._SNAPSHOTS)}


RECORD = os.environ.get("NETOPS_PARITY_RECORD")
RECORDED = {} if RECORD else json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_the_replayed_reference_is_the_recorded_one():
    if RECORD:
        pytest.skip("recording")
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == PIN_SHA256
    assert sorted(RECORDED) == sorted(item[0] for item in SCENARIOS)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[item[0] for item in SCENARIOS])
def test_config_reads_match_the_reference(scenario, wire, tmp_path, monkeypatch):
    got = _run(scenario, wire, tmp_path, monkeypatch)
    if RECORD:
        path = Path(RECORD)
        data = json.loads(path.read_text()) if path.exists() else {}
        data[scenario[0]] = got
        path.write_text(json.dumps(data, indent=1, sort_keys=True))
        return
    assert got == _with_added_builds(RECORDED[scenario[0]])


@pytest.mark.parametrize("device_text, refusal", [
    ("config system global\n set alias x\n", "configuration stream-incomplete at line 2 in config system global; output withheld"),
    ("config LOCATION-CANARY\n", "configuration stream-incomplete at line 1; output withheld"),
    ("unexpected device banner\n" + CONFIG, "configuration redaction-unverifiable at line 1; output withheld"),
])
def test_refusal_reports_verified_location(wire, device_text, refusal):
    _device(wire, {"get system status": [0, STATUS], "show": [0, device_text]})
    with pytest.raises(ValueError) as caught:
        engine.config_read(_fortios(), "fortios", "all", True, redaction="full")
    assert type(caught.value) is ValueError and str(caught.value) == refusal
    assert configuration._SNAPSHOTS == {}


def test_fortios_full_incompatible_captures(wire):
    _device(wire, {**WIRE_STATUS, "show": [0, CONFIG], "show full-configuration": [0, CONFIG]})
    auth = replace(_fortios(), read_inventory={"config_access": ("read", "compare")})
    first, second = [engine.config_read(auth, "fortios", "all", True, include_defaults=defaults)["snapshot_id"]
                     for defaults in (False, True)]
    with pytest.raises(engine.SnapshotIncomparable) as caught:
        engine.config_diff(auth, "fortios", first, second)
    assert caught.value.code == "config_snapshot_incomparable"


def test_fortios_staged_history_and_cached_snapshot(wire, tmp_path, monkeypatch):
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "history"))
    _device(wire, {**WIRE_STATUS, "show": [0, CONFIG]})
    auth = replace(_fortios(), read_inventory={"config_access": ("read", "compare")})
    first, second, third = [engine.config_read(auth, "fortios", "all", True)["snapshot_id"] for _ in range(3)]
    configuration.discard_snapshot(first)
    seen = []
    history = configuration._history

    def observe(operation, **request):
        if operation == "comparison_snapshot":
            seen.append((request["identity"], request["staged"]))
        return history(operation, **request)

    monkeypatch.setattr(configuration, "_history", observe)
    assert engine.config_diff(auth, "fortios", first, second)["identical"]
    assert seen[0] == (first, 0)
    assert seen[1][0] == second and seen[1][1] > 0
    assert list(configuration._SNAPSHOTS)[-2:] == [third, second]


def test_marked_diff_skips_fortinet_visibility_check(wire, monkeypatch):
    # Exercise the overlap explicitly. Current marker platforms are all non-Fortinet.
    monkeypatch.setattr(engine, "_MARKER_DIFF_PLATFORMS", engine._MARKER_DIFF_PLATFORMS | {"fortios"})
    auth = replace(_fortios(), read_inventory={"config_access": ("read", "compare")})
    dispatch = engine._fortinet_configuration
    calls = []

    def observe(name, **request):
        calls.append(name)
        return dispatch(name, **request)

    monkeypatch.setattr(engine, "_fortinet_configuration", observe)
    with pytest.raises(ValueError, match="not found or expired"):
        engine.config_diff(auth, "fortios", "cfg_" + "0" * 32, "cfg_" + "1" * 32)
    assert "visibility_mismatch" not in calls
