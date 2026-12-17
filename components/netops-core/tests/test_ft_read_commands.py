"""Pinned expectations of the reviewed FortiOS/FortiADC command shapes.

The JSON fixture holds the sorted command sets and constants of the original Helper policy
(static copy of the values, not recomputed here).
"""

import json
from pathlib import Path

import pytest

from netops_core.plugins.ft.read import commands

PINNED = json.loads((Path(__file__).parent / "fixtures/ft_read_commands.json").read_text(encoding="utf-8"))

SEQUENCE = (
    "execute log filter category event",
    "execute log filter field subtype wireless",
    "execute log filter view-lines {lines}",
    "execute log display",
)


def good(lines):
    return tuple(c.replace("{lines}", lines) for c in SEQUENCE)


def test_command_sets_match_the_pinned_original():
    assert sorted(commands.FORTINET_COMMANDS) == PINNED["fortinet_commands"]
    assert sorted(commands.FORTIADC_COMMANDS) == PINNED["fortiadc_commands"]
    assert isinstance(commands.FORTINET_COMMANDS, frozenset) and isinstance(commands.FORTIADC_COMMANDS, frozenset)
    assert list(commands.FORTIADC_INTERFACE_SUMMARY) == PINNED["fortiadc_interface_summary"]
    assert isinstance(commands.FORTIADC_INTERFACE_SUMMARY, tuple)
    assert [list(s) for s in commands.FORTINET_SEQUENCES] == PINNED["fortinet_sequences"]
    assert commands.FORTINET_TOP_PREFIX == PINNED["fortinet_top_prefix"]
    assert commands.FORTINET_TOP_SNAPSHOT == PINNED["fortinet_top_snapshot"]


REFUSAL = "FortiOS command sequence is outside the reviewed shapes"


@pytest.mark.parametrize("lines", ["1", "5", "9", "10", "99", "100", "150", "199", "200"])
def test_the_reviewed_sequence_is_accepted_and_returned_unchanged(lines):
    sequence = good(lines)
    assert commands.require_fortinet_sequence(sequence) is sequence


@pytest.mark.parametrize("lines", ["0", "00", "05", "201", "300", "1000", "-1", "x", "", "5 ", "{lines}", "5; execute reboot"])
def test_a_line_count_outside_one_to_two_hundred_is_refused(lines):
    with pytest.raises(ValueError) as refused:
        commands.require_fortinet_sequence(good(lines))
    assert str(refused.value) == REFUSAL    # the whole text: nothing of the refused command is appended


@pytest.mark.parametrize("value", [
    None, (), [], list(good("5")), "\n".join(good("5")), good("5")[:3], good("5")[1:], good("5")[::-1],
    good("5") + ("execute reboot",), good("5")[:3] + ("execute log delete",),
    good("5")[:3] + ("execute log display ",), good("5")[:3] + ("execute log display\nexecute reboot",),
    ("execute log filter category traffic",) + good("5")[1:], good("5")[:3] + (5,),
    (good("5")[0], "execute log filter field subtype system") + good("5")[2:],
])
def test_anything_else_is_refused(value):
    with pytest.raises(ValueError) as refused:
        commands.require_fortinet_sequence(value)
    assert str(refused.value) == REFUSAL    # the whole text: nothing of the refused command is appended
