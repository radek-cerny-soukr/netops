"""#23 F1 and F2: one seconds check (0-59) before conversion and the RFC 3339 round trip of the history store.

RED before: client_inventory.as_of and history_changes (since, until) accepted the seconds 60 and 61 and moved them
into the next minute; utc_text(parse_utc(..)) wrote a negative fraction before the epoch and a year 0001 as "1".
"""

import time

import pytest

from history_support import error, exos, history, structured  # noqa: F401
from netops_helper.history import store

SECONDS = ("59", "60", "61")


def minute(moment):
    """The text of the minute of `moment` up to the colon before the seconds."""
    return time.strftime("%Y-%m-%dT%H:%M:", time.gmtime(moment))


def refused(result, field):
    text = error(result)
    assert "-32603" not in text and field in text, text
    return text


def captured(history):
    history.configure(exos("exos-a", 10))
    structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"]}))
    history.clock.advance(600)


@pytest.mark.parametrize("second", SECONDS)
def test_history_changes_since_accepts_59_and_refuses_60_and_61(history, second):
    captured(history)
    value = minute(history.clock.now - 3600) + second + "Z"
    result = history.call("history_changes", {"targets": ["exos-a"], "kinds": ["mac"], "since": value})
    if second == "59":
        structured(result)
    else:
        # The same argument refusal as an impossible date.
        impossible = history.call("history_changes", {"targets": ["exos-a"], "kinds": ["mac"],
                                                      "since": "2025-02-30T12:00:00Z"})
        assert refused(result, "since") == refused(impossible, "since")


@pytest.mark.parametrize("second", SECONDS)
def test_history_changes_until_accepts_59_and_refuses_60_and_61(history, second):
    captured(history)
    value = minute(history.clock.now - 60) + second + "Z"
    result = history.call("history_changes", {"targets": ["exos-a"], "kinds": ["mac"], "since": "1h",
                                              "until": value})
    if second == "59":
        structured(result)
    else:
        refused(result, "until")


@pytest.mark.parametrize("second", SECONDS)
def test_client_inventory_as_of_accepts_59_and_refuses_60_and_61(history, second):
    captured(history)
    value = minute(history.clock.now - 60) + second + "Z"
    result = history.call("client_inventory", {"as_of": value})
    if second == "59":
        assert structured(result)["as_of"] == value[:-1] + ".000000Z"
    else:
        refused(result, "as_of")


@pytest.mark.parametrize("second", ("60", "61"))
def test_store_parse_utc_refuses_60_and_61_instead_of_the_next_minute(second):
    with pytest.raises(ValueError):
        store.parse_utc("2026-12-18T10:25:" + second + "Z")
    assert store.utc_text(store.parse_utc("2026-12-18T10:25:59Z")) == "2026-12-18T10:25:59.000000Z"


@pytest.mark.parametrize(("moment", "text"), [
    (-0.5, "1969-12-31T23:59:59.500000Z"),
    (-0.000001, "1969-12-31T23:59:59.999999Z"),
    (-1.25, "1969-12-31T23:59:58.750000Z"),
    (-1.0, "1969-12-31T23:59:59.000000Z"),
    (0.0, "1970-01-01T00:00:00.000000Z"),
    (0.000001, "1970-01-01T00:00:00.000001Z"),
    (0.5, "1970-01-01T00:00:00.500000Z"),
    (1.25, "1970-01-01T00:00:01.250000Z"),
])
def test_fractions_around_the_epoch_round_trip(moment, text):
    assert store.utc_text(moment) == text
    assert store.parse_utc(text) == pytest.approx(moment, abs=1e-9)
    assert store.utc_text(store.parse_utc(text)) == text


@pytest.mark.parametrize("text", [
    "1969-12-31T23:59:59.500000Z",
    "0001-01-01T00:00:00.000000Z",
    "0001-01-01T00:00:00.500000Z",
    "9999-12-31T23:59:59.000000Z",
    "9999-12-31T23:59:59.500000Z",
])
def test_four_digit_years_and_the_epoch_round_trip(text):
    assert store.utc_text(store.parse_utc(text)) == text
