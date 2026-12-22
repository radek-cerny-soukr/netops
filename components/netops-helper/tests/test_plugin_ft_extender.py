"""FortiExtender inventory from the FortiOS capture documented in PROVENANCE.md."""

from pathlib import Path

from netops_core.plugins.ft.read.fortiextender import fortiextender_list


def test_unclosed_wan_value_preserves_closed_serials():
    capture = Path(__file__).parent / "fixtures/real/fortios/fortiextender_101f_8.0.1_fortios_8.0.3/extender-list.out"
    text = capture.read_text()
    value = 'set modem1-extension "wan-ext-01"'
    assert value in text
    result = fortiextender_list(text.replace(value, value[:-1]))
    assert result == {"status": "incomplete", "complete": False, "serials": ["FXE11FTQ00000001", "FXE11FTQ00000002"]}


def _opening_quotes(text):
    """Offsets of the opening quotes of the capture: the first, third, ... quote of each line."""
    offsets, start = [], 0
    for line in text.splitlines(keepends=True):
        quotes = [start + index for index, character in enumerate(line) if character == '"']
        offsets.extend(quotes[::2])
        start += len(line)
    return offsets


def test_output_cut_right_after_an_opening_quote_keeps_only_the_closed_serials():
    """The captured output itself ends right after an opening quote (a cut read, not an edited line): FortiOS would
    read the rest as the quoted value, so nothing after the cut is known. Only entries closed (`next`) before it count."""
    capture = Path(__file__).parent / "fixtures/real/fortios/fortiextender_101f_8.0.1_fortios_8.0.3/extender-list.out"
    text = capture.read_text()
    serials = ["FXE11FTQ00000001", "FXE11FTQ00000002"]
    closed = [text.index("    next\n", text.index(serial)) for serial in serials]
    offsets = _opening_quotes(text)
    assert len(offsets) == 5
    for offset in offsets:
        cut = text[:offset + 1]
        assert cut.endswith('"')
        expected = [serial for serial, end in zip(serials, closed) if end < offset]
        assert fortiextender_list(cut) == {"status": "incomplete", "complete": False, "serials": expected}, cut
    # Both cases occur: a cut inside the first entry and one after it was closed.
    assert {len([end for end in closed if end < offset]) for offset in offsets} == {0, 1}
