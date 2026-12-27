"""#23 F1 and F2: the Core seconds check and the RFC 3339 converters shared by Helper and Auditor."""

import pytest

from netops_core import tools
from netops_core.history_kinds import window
from netops_core.tools import PlanArgumentError

NOW = 1_797_000_000.0  # 2026-12-11


@pytest.mark.parametrize("second", ("60", "61"))
def test_valid_utc_and_valid_since_refuse_60_and_61(second):
    assert tools.valid_utc("2026-12-18T10:25:59Z") and tools.valid_since("2026-12-18T10:25:59.5Z")
    assert not tools.valid_utc("2026-12-18T10:25:%sZ" % second)
    assert not tools.valid_since("2026-12-18T10:25:%s.5Z" % second)


@pytest.mark.parametrize("second", ("59", "60", "61"))
def test_window_checks_the_seconds_before_conversion(second):
    from netops_core import utc
    until = "2026-12-10T10:25:%sZ" % second
    arguments = {"since": "1h", "until": until}
    if second == "59":
        since_at, as_of = window(arguments, NOW, parse_utc=utc.parse_utc, utc_text=utc.utc_text)
        assert utc.utc_text(as_of) == "2026-12-10T10:25:59.000000Z" and as_of - since_at == 3600
        return
    with pytest.raises(PlanArgumentError) as refused:
        window(arguments, NOW, parse_utc=utc.parse_utc, utc_text=utc.utc_text)
    assert refused.value.field == "until"


@pytest.mark.parametrize(("moment", "text"), [
    (-0.5, "1969-12-31T23:59:59.500000Z"), (-0.000001, "1969-12-31T23:59:59.999999Z"),
    (-1.25, "1969-12-31T23:59:58.750000Z"), (0.0, "1970-01-01T00:00:00.000000Z"),
    (0.000001, "1970-01-01T00:00:00.000001Z"), (0.5, "1970-01-01T00:00:00.500000Z"),
])
def test_fractions_around_the_epoch(moment, text):
    from netops_core import utc
    assert utc.utc_text(moment) == text
    assert utc.utc_text(utc.parse_utc(text)) == text


@pytest.mark.parametrize("text", ["0001-01-01T00:00:00.000000Z", "9999-12-31T23:59:59.500000Z",
                                  "1969-12-31T23:59:59.500000Z"])
def test_four_digit_years_round_trip(text):
    from netops_core import utc
    assert utc.utc_text(utc.parse_utc(text)) == text


@pytest.mark.parametrize("value", ["2026-12-18T10:25:60Z", "2026-12-18T10:25:61.5Z", "2025-02-30T12:00:00Z",
                                   "2026-12-18 10:25:00Z", None])
def test_parse_utc_refuses_what_is_not_a_real_instant(value):
    from netops_core import utc
    with pytest.raises(ValueError):
        utc.parse_utc(value)


@pytest.mark.parametrize("text", [
    "0001-01-01T00:00:00.000001Z", "0999-12-31T23:59:59.999999Z", "2000-02-29T12:34:56.123456Z",
    "9999-12-31T23:59:59.999998Z", "9999-12-31T23:59:59.999999Z",
])
def test_utc_exact_microsecond_round_trip(text):
    from netops_core import utc
    moment = utc.parse_utc(text)
    assert isinstance(moment, float)
    assert utc.utc_text(moment) == text


@pytest.mark.parametrize("hour", ["24:00:00", "24:00:00.000000"])
def test_utc_rejects_hour_24_instead_of_rolling_to_tomorrow(hour):
    from netops_core import utc
    with pytest.raises(ValueError):
        utc.parse_utc_us(f"2026-12-10T{hour}Z")


@pytest.mark.parametrize("moment", [-62135596860, 253402300800, float("inf"), float("-inf"), float("nan"),
                                    pytest.param(10**400, id="huge")])
def test_utc_format_rejects_out_of_range_seconds(moment):
    from netops_core import utc
    with pytest.raises(ValueError):
        utc.utc_text(moment)


def test_utc_rounding_carries_into_the_next_second():
    from netops_core import utc
    assert utc.utc_text(-0.0000001) == "1970-01-01T00:00:00.000000Z"
    assert utc.utc_text(0.9999999) == "1970-01-01T00:00:01.000000Z"


@pytest.mark.parametrize("second", ["60", "61", "5", "xx", "²²", "５９", "٥٩"])
def test_utc_invalid_seconds_are_rejected_before_conversion(second):
    from netops_core import utc
    value = f"2026-12-10T10:25:{second}Z"
    assert utc.valid_seconds(value) is False
    with pytest.raises(ValueError):
        utc.parse_utc(value)


@pytest.mark.parametrize("since,until,field", [
    ("1m", "0001-01-01T00:00:00Z", "since"),
    ("1m", "0000-12-31T23:59:59Z", "until"),
    ("1m", "10000-01-01T00:00:00Z", "until"),
    ("0999-01-01T00:00:00Z", "0999-04-01T00:00:00.000001Z", "since"),
    ("0999-01-01T00:00:00.000001Z", "0999-01-01T00:00:00Z", "since"),
])
def test_utc_window_reports_the_invalid_bound(since, until, field):
    from netops_core import utc
    with pytest.raises(PlanArgumentError) as refused:
        window({"since": since, "until": until}, NOW, parse_utc=utc.parse_utc, utc_text=utc.utc_text)
    assert refused.value.field == field


def test_utc_window_compares_exact_microseconds_even_when_floats_coincide():
    from netops_core import utc
    first = "0999-01-01T00:00:00.000000Z"
    second = "0999-01-01T00:00:00.000001Z"
    arguments = {"since": first, "until": second}
    now = utc.parse_utc(first)
    with pytest.raises(PlanArgumentError) as refused:
        window(arguments, now, parse_utc=utc.parse_utc, utc_text=utc.utc_text)
    assert refused.value.field == "until"
    bounds = window(arguments, now, latest=utc.parse_utc(second), parse_utc=utc.parse_utc, utc_text=utc.utc_text)
    assert tuple(map(utc.utc_text, bounds)) == (first, second)


def test_utc_relative_window_can_start_at_the_first_microsecond():
    from netops_core import utc
    bounds = window({"since": "1m", "until": "0001-01-01T00:01:00Z"}, NOW,
                    parse_utc=utc.parse_utc, utc_text=utc.utc_text)
    assert tuple(map(utc.utc_text, bounds)) == ("0001-01-01T00:00:00.000000Z", "0001-01-01T00:01:00.000000Z")


@pytest.mark.parametrize("now", [-62135596801, 253402300800, float("inf")])
def test_utc_window_reports_invalid_clock_as_until(now):
    from netops_core import utc
    with pytest.raises(PlanArgumentError) as refused:
        window({"since": "1m"}, now, parse_utc=utc.parse_utc, utc_text=utc.utc_text)
    assert refused.value.field == "until"
