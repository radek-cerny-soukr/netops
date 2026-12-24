"""The Ruckus Unleashed grammar of the strict disclosure layer (``show config`` allowlist of 1.0.17).

The port check compares the strict view of the 1.0.19 standard text of real and derived captures with the text
the released 1.0.17 returned for the same captures (``fixtures/disclosure-strict/ruckus_unleashed``)."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from netops_core.disclosure_strict import Layer, markers, project, strict_layer
from netops_core.plugins.ru.disclosure import grammar_ruckus as grammar_module
from netops_core.plugins.ru.disclosure.tables import table_ruckus as ruckus_tables

PLATFORM = "ruckus_unleashed"
FIXTURES = Path(__file__).with_name("fixtures") / "disclosure-strict" / "ruckus_unleashed"
NAMES = sorted(path.stem for path in (FIXTURES / "captures").glob("*.out"))
SECTIONS_1_0_17 = (
    "Device IP Address", "Country Code", "Identity", "NTP", "Log", "Bonjour Service", "Telnet Server", "FTP Server",
    "IPv4 Management Interface", "Management ACL", "L2/MAC ACL", "AAA", "DHCP servers for DHCP relay agent",
    "Static Route", "SNMP Agent", "SNMP Trap", "SNMPV3 Agent",
)
WITHHELD = markers.RUCKUS_WITHHELD
CANARY = "CANARY-9f3k2-value"
UNREADABLE = grammar_module.REASON_UNREADABLE


def _read(directory: str, name: str) -> str:
    return (FIXTURES / directory / (name + ".out")).read_bytes().decode("utf-8")


def _gates(directory: str) -> dict[str, dict[str, str]]:
    """The verdict of the configuration read and of ``ssh_read config_settings`` per capture (``read-gates.out``)."""
    gates = {}
    for line in _read(directory, "read-gates").splitlines():
        name, *verdicts = line.split(" ")
        gates[name] = dict(verdict.split("=", 1) for verdict in verdicts)
    return gates


GATES_1_0_17 = _gates("v1.0.17")
# Captures whose configuration read the released 1.0.17 refused (missing public sections or the CLI refusal).
REFUSED_1_0_17 = sorted(name for name, gates in GATES_1_0_17.items() if gates["config_read"] != "ok")


def _strict(text: str, kind: str = "config"):
    return project(PLATFORM, kind, text)


def _lines(text: str) -> list[str]:
    return text.splitlines()


def _hidden(line: str) -> bool:
    return markers.is_hidden_line(PLATFORM, line) or line in markers.marker_lines(PLATFORM)


def _check_subset(source: str, result) -> None:
    """The kinds of the provenance (plan: strict is a subset of standard): the source ranges are disjoint and in
    order, a ``same`` line equals its source, a ``marker`` line is a registered marker or placeholder line, a
    ``withheld`` line takes its name from the real heading of the block."""
    sources = [] if not source else source.split("\n")[:-1] if source.endswith("\n") else source.split("\n")
    out = _lines(result.text)
    assert len(out) == len(result.provenance)
    expected = 0
    for line, item in zip(out, result.provenance):
        start, end = item.source
        assert start == expected and end > start
        expected = end
        if item.kind == "same":
            assert end == start + 1 and line == sources[start]
        elif item.kind == "marker":
            assert _hidden(line)
        elif item.kind == "withheld":
            heading = sources[start].rstrip()
            assert heading and not heading[0].isspace()
            assert line == WITHHELD + " " + (heading[:-1] if heading.endswith(":") else "setting")
            assert not any(_is_heading(sources[number]) for number in range(start + 1, end))
        else:
            pytest.fail("unexpected provenance kind " + item.kind)
    assert expected == len(sources) and not result.dropped


def _is_heading(line: str) -> bool:
    return bool(line) and not line[0].isspace()


# ---- port check against the released 1.0.17 ----------------------------------------------------------------------

def test_the_read_gates_of_1_0_17_cover_every_capture():
    assert sorted(GATES_1_0_17) == NAMES
    assert REFUSED_1_0_17 == ["empty", "noise", "pager", "refused", "unrecognized"]
    assert GATES_1_0_17["unrecognized"] == {"config_read": "device_cli_error", "config_settings": "empty"}


@pytest.mark.parametrize("name", REFUSED_1_0_17)
def test_port_check_a_reply_that_is_not_a_configuration_is_refused(name):
    # 1.0.17 refused the configuration read of such a reply; its `ssh_read config_settings` showed the device
    # echo, withheld lines and blank lines, and of the noise one stray indented line.  The strict view refuses
    # the stream for both kinds.
    standard, golden = _read("standard-1.0.19", name), _read("v1.0.17", name)
    shown = [line for line in _lines(golden)
             if line.strip() and line != "show config" and not line.startswith(WITHHELD)]
    assert shown == (["  ----"] if name == "noise" else [])
    for kind in ("config", "config_settings"):
        result = _strict(standard, kind)
        assert result.refused == UNREADABLE and result.coverage == "allowlist"
        assert len(_lines(result.text)) == len(_lines(standard))
        assert all(_hidden(line) for line in _lines(result.text))
        assert {item.kind for item in result.provenance} <= {"marker"}
        _check_subset(standard, result)


@pytest.mark.parametrize("name", sorted(set(NAMES) - set(REFUSED_1_0_17)))
def test_port_check_against_the_released_1_0_17(name):
    standard, golden = _read("standard-1.0.19", name), _read("v1.0.17", name)
    result = _strict(standard)
    assert GATES_1_0_17[name] == {"config_read": "ok", "config_settings": "allowlist"}
    assert result.refused is None and result.coverage == "allowlist"
    strict_lines, golden_lines = _lines(result.text), _lines(golden)
    assert len(strict_lines) == len(golden_lines), name
    source = standard.split("\n")
    unmasked = []
    for strict_line, golden_line, item in zip(strict_lines, golden_lines, result.provenance):
        if strict_line == golden_line:
            continue
        # A line that 1.0.17 showed masked (or that the standard masks) may be hidden whole.
        masked = markers.contains_placeholder(golden_line) or any(
            markers.contains_placeholder(source[number]) for number in range(*item.source))
        if _hidden(strict_line) and masked:
            continue
        # The response redaction of 1.0.17 let an empty secret label (`Passwd=`) take the label of the next line
        # as its value; the 1.0.19 standard text does not, and the line is shown as the standard has it.
        assert strict_line == source[item.source[0]] and markers.contains_placeholder(golden_line), (
            name, golden_line, strict_line)
        unmasked.append((golden_line, strict_line))
    assert unmasked == ([("  [REDACTED] host01", "  Name= host01")] if name == "labels" else []), name
    # A hidden section stays hidden: every withheld line of 1.0.17 is a withheld line here.
    assert [line for line in golden_lines if line.startswith(WITHHELD)] == [
        line for line in strict_lines if line.startswith(WITHHELD)]
    _check_subset(standard, result)


@pytest.mark.parametrize("name", ["indented-first", "indented-after-echo"])
def test_an_indented_line_before_the_first_heading_was_shown_by_1_0_17_and_stays(name):
    # The released allowlist kept the lines before the first heading and its section parser read such a line as
    # a global setting, so the configuration read passed it on.
    orphan = "  Orphan= first-line-before-any-heading" if name == "indented-first" else "  Orphan= line-after-the-echo"
    standard, golden = _read("standard-1.0.19", name), _read("v1.0.17", name)
    assert GATES_1_0_17[name]["config_read"] == "ok" and orphan in _lines(golden)
    result = _strict(standard)
    number = _lines(standard).index(orphan)
    assert _lines(result.text)[number] == orphan
    assert result.provenance[number].kind == "same" and result.provenance[number].source == (number, number + 1)


@pytest.mark.parametrize("name", sorted(set(NAMES) - set(REFUSED_1_0_17)))
def test_every_line_of_a_visible_section_of_1_0_17_is_visible_unless_it_was_masked(name):
    standard, golden = _read("standard-1.0.19", name), _read("v1.0.17", name)
    shown = set(_lines(_strict(standard).text))
    for line in _lines(golden):
        if line and not markers.contains_placeholder(line) and not line.startswith(WITHHELD):
            assert line in shown, (name, line)


def test_the_real_captures_show_17_sections_and_protocol_mode_only():
    for name in ("real-helper", "real-auditor"):
        text = _strict(_read("standard-1.0.19", name)).text
        headings = [line for line in _lines(text) if _is_heading(line) and not line.startswith(WITHHELD)]
        assert {line[:-1] for line in headings if line.endswith(":")} <= set(SECTIONS_1_0_17)
        assert "Protocol Mode= IPv4-Only" in headings and headings[0] == "show config"
        assert any(line == WITHHELD + " WLAN Service" for line in _lines(text))
        shown = "\n".join(line for line in _lines(text) if not line.startswith(WITHHELD))
        assert "Administrator Name/Password" not in shown and "WLAN Group" not in shown


@pytest.mark.parametrize("name", NAMES)
def test_the_projection_is_idempotent(name):
    once = _strict(_read("standard-1.0.19", name))
    twice = _strict(once.text)
    assert twice.text == once.text and twice.refused == once.refused


@pytest.mark.parametrize("name", NAMES)
def test_a_stored_1_0_17_record_passes_except_for_masked_lines(name):
    golden = _read("v1.0.17", name)
    result = _strict(golden)
    assert result.refused == (UNREADABLE if name in REFUSED_1_0_17 else None)
    for before, after in zip(_lines(golden), _lines(result.text)):
        if result.refused:
            assert _hidden(after) and (after == before or not _hidden(before)), (before, after)
            continue
        assert after == before or (markers.contains_placeholder(before) and _hidden(after)), (before, after)
    assert len(_lines(result.text)) == len(_lines(golden))


def test_canary_values_and_public_states_in_the_labels_capture():
    standard, golden = _read("standard-1.0.19", "labels"), _read("v1.0.17", "labels")
    assert CANARY not in standard and CANARY not in golden
    result = _strict(standard)
    lines = _lines(result.text)
    assert "  Dynamic PSK = Enabled" in lines and "  Guest Friendly Key = Disabled  " in lines
    assert "  Management Passwd=" in lines
    assert "  Key Index = 1" not in lines  # 1.0.17 redacted the value after the word key
    assert "  Key Index = <REDACTED>" in _lines(golden)


@pytest.mark.parametrize("name", NAMES)
def test_crlf_endings_are_kept_and_change_nothing_else(name):
    standard = _read("standard-1.0.19", name)
    lf = _strict(standard)
    crlf = _strict(standard.replace("\n", "\r\n"))
    assert crlf.text == lf.text.replace("\n", "\r\n")


# ---- the grammar on small texts ----------------------------------------------------------------------------------

def test_the_tables_are_the_generated_ones_and_list_17_sections():
    grammar = grammar_module.GRAMMAR
    assert grammar.tables is ruckus_tables.TABLES
    assert tuple(sorted(SECTIONS_1_0_17)) == tuple(ruckus_tables.TABLES["sections"])
    assert len(ruckus_tables.TABLES["sections"]) == 17 and ruckus_tables.TABLES["protocol_setting"] == "Protocol Mode"
    assert grammar.platforms == (PLATFORM,) and {"config", "config_settings"} <= set(grammar.kinds)
    assert re.fullmatch(r"strict-allowlist-1:[0-9a-f]{12}", strict_layer())


@pytest.mark.parametrize("section", SECTIONS_1_0_17)
def test_each_of_the_17_sections_is_visible(section):
    text = f"{section}:\n  Item= value\n\n"
    result = _strict(text)
    assert result.text == text and not result.hidden


@pytest.mark.parametrize("heading", ["WLAN Service", "WLAN Group", "Venue", "Administrator Name/Password", "AP",
                                     "Session Statistics", "Smart Redundancy", "Internet Check", "Future Feature"])
def test_every_other_section_is_withheld_with_its_name(heading):
    result = _strict(f"NTP:\n  Status= Enabled\n{heading}:\n  Item= value\n  Other= value\n\nIdentity:\n  Name= x\n")
    assert _lines(result.text) == ["NTP:", "  Status= Enabled", WITHHELD + " " + heading, "Identity:", "  Name= x"]
    assert [(item.kind, item.source) for item in result.hidden] == [("withheld", (2, 6))]


def test_a_top_level_line_that_is_not_a_heading_is_a_setting_and_ends_the_block_before_it():
    text = "NTP:\n  Status= Enabled\nCompany = apple, Enable = 1\n  Detail= x\nLog:\n  Status= Enabled\n"
    assert _lines(_strict(text).text) == ["NTP:", "  Status= Enabled", WITHHELD + " setting", "Log:", "  Status= Enabled"]


@pytest.mark.parametrize("line", ["Protocol Mode= IPv4-Only", "Protocol Mode = IPv6-Only", "  Protocol Mode= x"])
def test_protocol_mode_is_a_visible_setting(line):
    text = f"show config\n{line}\nNTP:\n  Status= Enabled\n"
    assert _strict(text).text == text


@pytest.mark.parametrize("line", ["Protocol Mode:", "Protocol Modes= x", "Mode= IPv4", "Protocol Mode"])
def test_other_top_level_lines_are_not_the_protocol_mode(line):
    result = _strict(f"{line}\n  Detail= x\nNTP:\n  Status= Enabled\n")
    assert _lines(result.text) == [WITHHELD + " " + (line[:-1] if line.endswith(":") else "setting"), "NTP:",
                                   "  Status= Enabled"]


def test_the_state_of_a_block_follows_only_top_level_lines():
    # Indented lines that look like headings neither open nor close a block (the withheld name is the real heading).
    text = ("Future Feature:\n  NTP:\n  Identity:\n\tAAA:\n Log:\nNTP:\n  Status= Enabled\n  WLAN Group:\n"
            "\tVenue:\n    Setting= x\n\nAAA:\n")
    assert _lines(_strict(text).text) == [WITHHELD + " Future Feature", "NTP:", "  Status= Enabled", "  WLAN Group:",
                                          "\tVenue:", "    Setting= x", "", "AAA:"]


def test_a_withheld_line_takes_its_name_only_from_a_top_level_heading():
    for text in ("  NTP:\n  Log:\n", "\tWLAN Service:\n", "   Name: x\n"):
        text += "Identity:\n  Name= x\n"
        result = _strict(text)  # lines before the first heading are kept as 1.0.17 kept them
        assert result.text == text and not result.hidden


@pytest.mark.parametrize("heading,name", [("NTP: ", "NTP"), ("NTP:  \t", "NTP")])
def test_a_heading_with_trailing_white_space_is_still_the_section(heading, name):
    text = f"{heading}\n  Status= Enabled\n"
    assert _strict(text).text == text


@pytest.mark.parametrize("heading,name", [("NTP :", "NTP "), ("NTP: x", "setting"), ("Identity::", "Identity:"),
                                          ("NTP :  ", "NTP ")])
def test_a_heading_that_is_not_exactly_a_public_name_is_withheld(heading, name):
    result = _strict(f"{heading}\n  Status= Enabled\nLog:\n")
    assert result.text == f"{WITHHELD} {name}\nLog:\n"


def test_the_device_echo_of_the_command_is_kept_only_as_the_first_line():
    assert _strict("show config\nNTP:\n  Status= Enabled\n").text == "show config\nNTP:\n  Status= Enabled\n"
    result = _strict("NTP:\n  Status= Enabled\nshow config\n  x\n")
    assert _lines(result.text) == ["NTP:", "  Status= Enabled", WITHHELD + " setting"]
    assert _lines(_strict("  show config\nNTP:\n").text) == ["  show config", "NTP:"]


@pytest.mark.parametrize("line", [
    "  Wireless Network Key= %s", "  Backup Secret Word = %s", "  Auth Token: %s", "\tpassword=%s", "  RO Community= %s",
    "  Admin Password = %s", "  Authentication Pass Phrase= %s", "  Privacy Phrase= %s", "  PSK=%s",
    "  Guest Friendly Key = Enabled %s", "  Dynamic PSK = Enabled %s", "  Shared Secret : %s ",
])
def test_a_secret_label_with_a_value_in_the_text_is_hidden_whole(line):
    text = "Identity:\n" + line % CANARY + "\n  Name= x\n"
    result = _strict(text)
    assert CANARY not in result.text
    assert _lines(result.text) == ["Identity:", markers.OPAQUE_LINE, "  Name= x"]
    assert [(item.kind, item.source, item.reason) for item in result.hidden] == [("marker", (1, 2), "secret-label")]


@pytest.mark.parametrize("line", [
    "  Dynamic PSK = Enabled", "  dynamic  psk=Disabled", "  Guest Friendly Key = Disabled  ",
    "  Shared Secret=", "  Passphrase =", "  Name= x key y", "  Key Type= ",
])
def test_public_states_and_empty_values_stay(line):
    text = "Identity:\n" + line + "\n"
    assert _strict(text).text == text


def test_the_label_rule_of_1_0_17_also_hides_the_key_index():
    # 1.0.17 redacted every label that holds the word key; the strict view keeps that behaviour.
    assert _strict("Identity:\n  Key Index= 1\n").text == "Identity:\n" + markers.OPAQUE_LINE + "\n"


def test_a_line_that_holds_a_placeholder_of_the_standard_is_hidden_whole():
    text = "Identity:\n  Passphrase = <REDACTED>\n  Token=[REDACTED]\n  Description= <REDACTED> x\n  Name= x\n"
    result = _strict(text)
    assert _lines(result.text) == ["Identity:", markers.OPAQUE_LINE, markers.OPAQUE_LINE, markers.OPAQUE_LINE,
                                   "  Name= x"]
    assert {item.reason for item in result.hidden} == {"placeholder"}


@pytest.mark.parametrize("text", [
    "NTP:\x1b[0m\n  Status= Enabled\n", "N\x1b[1mTP:\n  Status= Enabled\n", "NTP:\n  Status=\x07 Enabled\n",
    "NTP:\n  Pass\x1b[0mword= %s\n" % CANARY, "NTP:\n  Status= Ena\rbled\n", "NTP:\n  Item= \x9b0m x\n",
])
def test_a_line_with_terminal_controls_is_hidden_whole(text):
    result = _strict(text)
    assert CANARY not in result.text and "\x1b" not in result.text and "\x07" not in result.text
    assert "\x9b" not in result.text
    for line in _lines(result.text):
        assert line in ("NTP:", "  Status= Enabled") or _hidden(line)


def test_a_withheld_heading_with_controls_or_a_secret_is_not_repeated():
    for heading in (f"Future\x1b[0m Feature:", f"Secret= {CANARY}:", f"Admin Password: {CANARY}"):
        result = _strict(f"NTP:\n  Status= Enabled\n{heading}\n  Detail= x\n  More= y\nLog:\n")
        assert CANARY not in result.text and "Feature" not in result.text
        assert _lines(result.text) == ["NTP:", "  Status= Enabled", *[markers.OPAQUE_LINE] * 3, "Log:"]
        assert {item.kind for item in result.hidden} == {"marker"}


def test_marker_lines_of_an_earlier_projection_do_not_open_a_block():
    text = ("Identity:\n  Name= x\n" + markers.OPAQUE_LINE + "\n  Other= y\n" + WITHHELD + " WLAN Service\n"
            + WITHHELD + " setting\nNTP:\n  Status= Enabled\n")
    assert _strict(text).text == text


def test_a_placeholder_only_top_level_line_is_a_setting_that_hides_its_block():
    result = _strict("NTP:\n  Status= Enabled\n<REDACTED>\n  Detail= x\n  More= y\nLog:\n")
    assert _lines(result.text) == ["NTP:", "  Status= Enabled", WITHHELD + " setting", "Log:"]
    assert "Detail" not in result.text


def test_config_settings_has_the_same_allowlist_and_other_kinds_are_hidden():
    text = "show config\nNTP:\n  Status= Enabled\nWLAN Service:\n  Name= x\n"
    assert _lines(_strict(text, "config_settings").text) == ["show config", "NTP:", "  Status= Enabled",
                                                              WITHHELD + " WLAN Service"]
    other = _strict(text, "snapshot")
    assert other.coverage == "none" and set(_lines(other.text)) == {markers.OPAQUE_LINE}


def test_empty_and_unterminated_texts():
    assert _strict("NTP:").text == "NTP:"
    assert _strict("NTP:\nWLAN Service:").text == "NTP:\n" + WITHHELD + " WLAN Service"
    assert _strict("\n\nNTP:\n").text == "\n\nNTP:\n"
    assert _strict("NTP:\n  Status= Enabled\nWLAN Service:\n  Name= x").text == (
        "NTP:\n  Status= Enabled\n" + WITHHELD + " WLAN Service")


@pytest.mark.parametrize("text", [
    "", "\n\n", "show config\n", "show config\nThe command or parameter is invalid.\nruckus# \n",
    "show config\n--More--\n", "  noise\n\tmore\n", "WLAN Service:\n  Name= x\n", "Protocol Mode= IPv4-Only\n",
    "  NTP:\n  Identity:\n", "NTP :\n  Status= Enabled\n", "show config\n" + WITHHELD + " setting\n",
    markers.OPAQUE_LINE + "\n", "N\x1b[0mTP\n",
])
@pytest.mark.parametrize("kind", ["config", "config_settings"])
def test_a_text_without_a_public_section_heading_is_refused(text, kind):
    result = _strict(text, kind)
    assert result.refused == UNREADABLE and result.coverage == "allowlist"
    assert all(_hidden(line) for line in _lines(result.text)) and len(_lines(result.text)) == len(_lines(text))
    assert "noise" not in result.text and "Name" not in result.text and "Protocol" not in result.text


def test_a_grammar_of_the_default_layer_matches_a_layer_built_from_it():
    text = _read("standard-1.0.19", "real-helper")
    alone = project(PLATFORM, "config", text, layer=Layer((grammar_module.GRAMMAR,)))
    assert alone.text == _strict(text).text


# ---- fixtures ----------------------------------------------------------------------------------------------------

def test_the_fixtures_match_the_checksums_of_their_provenance():
    provenance = (FIXTURES / "PROVENANCE.md").read_text(encoding="utf-8")
    listed = dict(re.findall(r"^\| `([^`]+\.out)` \| `([0-9a-f]{64})` \|$", provenance, re.M))
    files = sorted(path.relative_to(FIXTURES).as_posix() for path in FIXTURES.rglob("*.out"))
    assert files and sorted(listed) == files and "v1.0.17/read-gates.out" in files
    for path in files:
        assert hashlib.sha256((FIXTURES / path).read_bytes()).hexdigest() == listed[path], path
    assert "v1.0.17" in provenance and "5791f7d11a9b3e00770ecf516f05bc4c1c4adbcf" in provenance
