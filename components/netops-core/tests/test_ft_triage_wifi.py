"""Pinned FortiOS triage results and host replies from the original Helper.

Derived from the sanitized FortiGate-80F 8.0.2 measurements used by
test_triage_wifi.outputs and test_wifi_diagnostic.live_answer. The partial
and refusal cases replace individual reads or arguments; the cases from rest_history on drive the REST history,
the three station samples and the REST neighbor observations (event_read, sample_live, neighbor_read).
Every binding call of the original is pinned with its arguments (`replies`: key, canonical arguments, answer).
"""

from collections import deque
from copy import deepcopy
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from added_builds import without_added_builds

from netops_core.api import UnsupportedPlatform
from netops_core.plugins.ft.read import _vpn_health, triage_health, triage_wifi


PINS = json.loads((Path(__file__).parent / "fixtures" / "ft_triage_wifi.json").read_text(encoding="utf-8"))


def canon(value):
    """The pinned form of call arguments: JSON types (datetimes as text), a long text as its SHA-256."""
    def prep(item):
        if isinstance(item, str) and len(item) > 200:
            return "sha256:" + hashlib.sha256(item.encode()).hexdigest()
        if isinstance(item, dict):
            return {str(key): prep(inner) for key, inner in item.items()}
        if isinstance(item, (list, tuple)):
            return [prep(inner) for inner in item]
        return item
    return prep(json.loads(json.dumps(value, sort_keys=True, default=str)))


def replay_case(case):
    reads = deque(case["reads"])
    replies = deque(case["replies"])

    def read(query, params):
        expected_query, expected_params, answer = reads.popleft()
        assert (query, params) == (expected_query, expected_params)
        return answer

    def binding(key):
        def replay(*args, **kwargs):
            recorded, arguments, value = replies.popleft()
            assert recorded == key
            assert canon([list(args), kwargs]) == arguments, (key, args, kwargs)
            return deepcopy(value)
        return replay

    health = SimpleNamespace(utc=triage_health._utc, missing_read=triage_health.missing_read,
                             firmware_support=_vpn_health.firmware_support, firmware_fields=_vpn_health.firmware_fields)
    services = triage_wifi.Services(
        health=health, **PINS["constants"],
        **{key: binding(key) for key in (
            "checked_thresholds", "valid_mac", "valid_ip", "source", "summarize", "arp_rows",
            "rest_failure_fields", "event_order", "relevant", "context_status", "observation_signal",
            "group_bssid", "compact_event", "significant_history",
        )},
    )
    start = datetime.fromisoformat(PINS["start"])
    ticks = iter(start + timedelta(seconds=i) for i in range(100))
    live = None if case["rest"] is None else lambda: case["rest"]
    calls = []
    extra = {}
    if case.get("event_reply") is not None:
        extra["event_read"] = lambda mac: (calls.append(["event_read", [mac]]), deepcopy(case["event_reply"]))[1]
    if case.get("samples") is not None:
        samples = deque(case["samples"])
        counter = iter(range(10_000))
        extra["sample_live"] = lambda: (calls.append(["sample_live", []]), deepcopy(samples.popleft()))[1]
        extra["monotonic"] = lambda: case["monotonic"]["base"] + case["monotonic"]["step"] * next(counter)
        extra["pause"] = lambda seconds: calls.append(["pause", seconds])
    if case.get("neighbor_reply") is not None:
        extra["neighbor_read"] = lambda: (calls.append(["neighbor_read", []]), deepcopy(case["neighbor_reply"]))[1]

    try:
        return triage_wifi.run(read, lambda: next(ticks), services=services, live=live, **case["args"], **extra)
    finally:
        assert not reads
        assert not replies
        assert calls == case.get("calls", [])
        assert not extra.get("sample_live") or not samples


@pytest.mark.parametrize("name", PINS["cases"])
def test_triage(name):
    case = PINS["cases"][name]
    expected = case["expected"]

    if isinstance(expected, list):
        error = {"UnsupportedPlatform": UnsupportedPlatform, "ValueError": ValueError}[expected[0]]
        with pytest.raises(error) as caught:
            replay_case(case)
        assert type(caught.value) is error
        assert str(caught.value) == expected[1]
    else:
        assert without_added_builds(replay_case(case)) == expected


def test_last_failure_omits_device_text():
    case = deepcopy(PINS["cases"]["live"])
    for key, _, reply in case["replies"]:
        if key == "summarize":
            for record in reply["records"]:
                if "last_failure" in record:
                    record["last_failure"] = "WIFI_INPUT_CANARY"

    result = replay_case(case)
    failure = next(h for h in result["hypotheses"] if h["id"] == "H-WIFI-AP-LAST-FAILURE")
    assert "WIFI_INPUT_CANARY" not in json.dumps(result)
    assert failure["text"] == "the access point reports a previous failure"


def test_radio_retries_above_100_percent_are_reported_as_sent():
    case = deepcopy(PINS["cases"]["live"])
    for access in [record["ap_detail"] for record in case["rest"]["records"]]:
        for radio in access["radio"]:
            radio["tx_retries_percent"] = 125  # derived: the recorded answer has no value above 100

    result = replay_case(case)
    finding = next(f for f in result["findings"] if f["id"] == "F-WIFI-RADIO-RETRIES")
    assert "tx-retries 125% as reported by the device, not a share of all frames" in finding["fact"]
    assert result["rf_verdict"] == "rf_concern_found"
