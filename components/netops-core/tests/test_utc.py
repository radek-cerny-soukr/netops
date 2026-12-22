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
