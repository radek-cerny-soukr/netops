"""Strict grammar of Cisco IOS and IOS XE (netops_core.plugins.cs.disclosure.disclosure_strict.grammars.cisco_ios).

The port check compares the strict view of the 1.0.19 standard redaction of real captures with the frozen
output of the released 1.0.17 allowlist over the same captures (fixtures/disclosure-strict/cisco_ios and
cisco_xe, see PROVENANCE.md there).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from netops_core.disclosure_strict import Layer, markers, project, strict_layer
from netops_core.disclosure_strict import projection as projection_module
from netops_core.plugins.cs.disclosure.disclosure_strict.grammars import cisco_ios
from netops_core.plugins.cs.disclosure import kmask

FIXTURES = Path(__file__).with_name("fixtures") / "disclosure-strict"
IOS = kmask.IOS_MARKER
CAPTURES = sorted(
    (directory.name, path.name.removesuffix(".standard.txt"))
    for directory in (FIXTURES / "cisco_ios", FIXTURES / "cisco_xe")
    for path in directory.glob("*.standard.txt")
)
BASE_LAYER = "strict-allowlist-1:04f5b008d20a"  # the layer id without any grammar


def _read(platform, name, suffix):
    return (FIXTURES / platform / f"{name}.{suffix}.txt").read_bytes().decode("ascii")


def _lines(text):
    return [body for body, _ in projection_module.split_lines(text)]


def _strict(text, platform="cisco_ios"):
    return project(platform, "config", text)


def _hidden(line):
    return line in (IOS, " " + IOS)


def _check_subset(platform, standard, result):
    """The provenance check of the subset test: every output line is its source line or a marker line, the source
    ranges are one line each, disjoint and in order, and nothing is dropped."""
    source, out = _lines(standard), _lines(result.text)
    assert len(out) == len(result.provenance) == len(source)
    assert result.dropped == () and result.unparsed_lines == 0
    for number, (line, item) in enumerate(zip(out, result.provenance)):
        assert item.source == (number, number + 1)
        if item.kind == "same":
            assert line == source[number]
        else:
            assert item.kind == "marker"
            assert line in markers.marker_lines(platform) or (
                line == source[number] and markers.is_hidden_line(platform, line))


# -- port check over real captures -----------------------------------------------------------------------------


def test_the_port_check_covers_ios_and_ios_xe_captures():
    platforms = {platform for platform, _ in CAPTURES}
    assert platforms == {"cisco_ios", "cisco_xe"} and len(CAPTURES) >= 6


@pytest.mark.parametrize(("platform", "name"), CAPTURES)
def test_strict_shows_what_1_0_17_showed_and_hides_what_it_hid(platform, name):
    standard = _read(platform, name, "standard")
    released = _lines(_read(platform, name, "v1017-projection"))
    result = _strict(standard, platform)
    assert result.refused is None and result.coverage == "allowlist"
    strict, source = _lines(result.text), _lines(standard)
    assert len(strict) == len(released) == len(source)
    placeholder_lines = 0
    for number, (shown, before, line) in enumerate(zip(strict, released, source)):
        if markers.contains_placeholder(line):
            # The standard masked a value here: the whole line is hidden (the plan's only exception).
            placeholder_lines += 1
            assert _hidden(shown) and _hidden(before), number
        else:
            # Same visible lines, same hidden lines and the 1.0.17 projection marker form.
            assert shown == before, (number, line)
    assert placeholder_lines >= 1
    assert sum(not _hidden(line) for line in strict) >= 20


@pytest.mark.parametrize(("platform", "name"), CAPTURES)
def test_the_full_read_of_1_0_17_shows_the_same_lines(platform, name):
    """1.0.17 config_read (no projection) marked every hidden line without indentation; the visible lines agree."""
    strict = _lines(_strict(_read(platform, name, "standard"), platform).text)
    released = _lines(_read(platform, name, "v1017-read"))
    assert [line if not _hidden(line) else IOS for line in strict] == released


@pytest.mark.parametrize(("platform", "name"), CAPTURES)
def test_strict_is_a_subset_of_the_standard_text(platform, name):
    standard = _read(platform, name, "standard")
    _check_subset(platform, standard, _strict(standard, platform))


@pytest.mark.parametrize(("platform", "name"), CAPTURES)
def test_the_projection_is_idempotent_and_passes_stored_1_0_17_records(platform, name):
    once = _strict(_read(platform, name, "standard"), platform)
    assert _strict(once.text, platform).text == once.text
    for suffix in ("v1017-projection", "v1017-read"):
        stored = _read(platform, name, suffix)
        again = _strict(stored, platform)
        assert again.text == stored and again.refused is None
        _check_subset(platform, stored, again)


def test_banners_and_crypto_stanzas_of_real_captures_stay_hidden():
    for platform, name, header in (("cisco_ios", "ios-iosv-access-baseline", "banner exec ^C"),
                                   ("cisco_xe", "xe-access-control-baseline", "crypto pki certificate chain ")):
        standard = _read(platform, name, "standard")
        result = _strict(standard, platform)
        source = _lines(standard)
        start = next(number for number, line in enumerate(source) if line.startswith(header))
        stop = source.index("!", start)
        assert stop - start >= 4
        assert all(_hidden(line) for line in _lines(result.text)[start:stop])
        expected = "banner" if header.startswith("banner") else "opaque-block"
        assert {item.reason for item in result.provenance[start:stop]} == {expected}


# -- grammar rules --------------------------------------------------------------------------------------------


FRAME = "Building configuration...\n\nCurrent configuration : 100 bytes\n!\nversion 17.9\n!\nhostname edge-1\n!\n"


def _config(body: str) -> str:
    return FRAME + body + "end\n"


def test_kept_lines_follow_the_released_allowlist():
    text = _config(
        "interface GigabitEthernet0/1\n"
        " description uplink to core\n"
        " ip address 192.0.2.1 255.255.255.0\n"
        " ip address 192.0.2.2 0.0.0.255\n"
        " ipv6 address 2001:DB8::1/64\n"
        " switchport mode trunk\n"
        " switchport trunk allowed vlan 10,20-30\n"
        " switchport trunk allowed vlan 30-20\n"
        " switchport access vlan 4095\n"
        "  description nested\n"
        " ip ospf cost 10\n"
        " no shutdown\n"
        "!\n"
        "vlan 20\n"
        " name users\n"
        " state active\n"
        "!\n"
        "ip route 0.0.0.0 0.0.0.0 192.0.2.254\n"
        " description inside an unknown stanza\n"
        "interface Vlan20\n"
        "!\n"
        " description after a global bang\n"
        "interface Serial0/0.1 point-to-point\n"
        " description qualified\n"
        "!\n"
    )
    out = _lines(_strict(text).text)
    shown = [line for line in out if not _hidden(line)]
    assert shown == [
        "Building configuration...", "", "Current configuration : 100 bytes", "!", "version 17.9", "!",
        "hostname edge-1", "!", "interface GigabitEthernet0/1", " description uplink to core",
        " ip address 192.0.2.1 255.255.255.0", " ipv6 address 2001:DB8::1/64", " switchport mode trunk",
        " switchport trunk allowed vlan 10,20-30", " no shutdown", "!", "vlan 20", " name users", "!", "!", "!",
        "end",
    ]
    assert out[out.index(" no shutdown") - 1] == " " + IOS  # an indented hidden line keeps one space
    assert out[out.index("vlan 20") + 4] == IOS  # the unknown global statement


def test_a_banner_is_hidden_up_to_its_delimiter():
    text = _config(
        "banner motd ^C\n"
        "hostname inside-banner\n"
        "interface Gi0/9\n"
        " description inside banner\n"
        "!\n"
        "end of text ^C\n"
        "banner login #one line#\n"
        "hostname after\n"
    )
    out = _lines(_strict(text).text)
    start = out.index(IOS)
    assert out[start:start + 7] == [IOS] * 7
    assert out[start + 7:] == ["hostname after", "end"]


def test_an_escaped_raw_banner_delimiter_closes_only_at_the_delimiter():
    # The standard text writes the raw ETX delimiter and non-ASCII text as backslash escapes.
    text = _config(
        "banner motd \\x03\n"
        "P\\u0159\\xedstup jen pro spr\\xe1vce\n"
        "C:\\\\path\\\\x\n"
        "hostname inside-banner\n"
        "end\\x03\n"
        "!\n"
    )
    out = _lines(_strict(text).text)
    assert out[-7:] == [IOS] * 5 + ["!", "end"]


def test_a_caret_banner_with_escaped_text_stays_open():
    text = _config("banner exec ^C\nP\\xf8\\xedstup \\\\ ^\n hostname x\n^C\nhostname after\n")
    out = _lines(_strict(text).text)
    assert out[-6:] == [IOS, IOS, IOS, IOS, "hostname after", "end"]


def test_a_crypto_stanza_is_hidden_to_its_own_bang():
    text = _config(
        "crypto pki certificate chain TP-self-signed-1\n"
        " certificate self-signed 01\n"
        "  3082 0330\n"
        "  \tquit\n"
        "end\n"
        "hostname not-global\n"
        "\n"
        "!\n"
        "key chain KC\n"
        " key 1\n"
        "  key-string <REDACTED>\n"
        "!\n"
        "hostname edge-2\n"
    )
    out = _lines(_strict(text).text)
    assert out[8:] == [IOS, " " + IOS, " " + IOS, " " + IOS, IOS, IOS, "", "!", IOS, " " + IOS, " " + IOS, "!",
                       "hostname edge-2", "end"]


def test_a_macro_and_a_quoted_value_are_hidden_to_their_end():
    text = _config(
        "macro name ACCESS\n"
        "hostname inside-macro\n"
        "@\n"
        "hostname after-macro\n"
        "alias exec text \"opens\n"
        "hostname inside-quote\n"
        " description \\\" still \\\\\" closed\n"
        "!\n"
        " ip address 192.0.2.1 255.255.255.0 \\\n"
        "interface Gi0/2\n"
        "!\n"
    )
    out = _lines(_strict(text).text)
    assert out[8:] == [IOS, IOS, IOS, "hostname after-macro", IOS, IOS, IOS, "!", " " + IOS, " " + IOS, "!",
                       "end"]


def test_a_line_with_a_placeholder_or_reserved_marker_is_hidden_whole():
    text = _config(
        "interface Tunnel<REDACTED>\n"
        " description shown only in a verified interface\n"
        "!\n"
        "interface Gi0/3\n"
        " description key <REDACTED>\n"
        " description ENC 0123\n"
        " description hash $9$abc\n"
        " description -----BEGIN CERTIFICATE-----\n"
        " description plain\n"
        "!\n"
    )
    result = _strict(text)
    out = _lines(result.text)
    assert out[8:] == [IOS, " " + IOS, "!", "interface Gi0/3", " " + IOS, " " + IOS, " " + IOS, " " + IOS,
                       " description plain", "!", "end"]
    reasons = [item.reason for item in result.provenance[8:]]
    assert reasons[0] == reasons[4] == "placeholder" and reasons[5:8] == ["reserved-marker"] * 3


@pytest.mark.parametrize(("text", "reason"), [
    (_config("interface Gi0/1\n banner motd ^C\n"), "indented-block-header"),
    (_config(" macro name X\n"), "indented-block-header"),
    (_config("menu main title ^C\n"), "menu"),
    (_config("interface Gi0/1\n menu x\n"), "menu"),
    (_config("banner motd \n"), "banner-delimiter"),
    (_config("banner motd ^C\nnever closed\n"), "stream-incomplete"),
    (FRAME + "hostname x\n", "stream-incomplete"),
    ("", "stream-incomplete"),
    (_config("") + "hostname after-end\n", "data-after-end"),
    (_config("") + "edge-1#\n\n", None),
    (_config(" --More-- \n"), "pager-prompt"),
    ("% Invalid input detected\n", "device-refused"),
    ('Line has invalid autocommand "show running-config"\n', "device-refused"),
    (_config("hostname a\rhostname b\n"), "line-ending"),
])
def test_unsupported_streams_are_refused(text, reason):
    result = _strict(text)
    assert result.refused == reason
    if reason is not None:
        assert result.coverage == "allowlist"
        assert all(_hidden(line) for line in _lines(result.text))


def test_menu_text_inside_a_banner_is_only_hidden():
    result = _strict(_config("banner motd ^C\nmenu inside\n^C\n"))
    assert result.refused is None and _lines(result.text)[-4:] == [IOS, IOS, IOS, "end"]


def test_a_stored_1_0_17_record_with_flat_markers_passes_unchanged():
    stored = ("Building configuration...\n\n!\nversion 15.9\n" + IOS + "\n!\nhostname edge-1\n!\n"
              "interface Gi0/1\n description uplink\n" + IOS + "\n ip address 192.0.2.1 255.255.255.0\n!\n"
              + IOS + "\n" + IOS + "\n!\nend\n")
    result = _strict(stored)
    assert result.text == stored
    assert {item.reason for item in result.hidden} == {"v1-marker"}


def test_ios_xe_shares_the_grammar_and_other_kinds_have_none():
    text = _config("interface Gi1\n description x\n!\n")
    assert _strict(text, "cisco_xe").text == _strict(text).text
    other = project("cisco_ios", "interfaces", text)
    assert other.coverage == "none" and all(_hidden(line) for line in _lines(other.text))


def test_the_layer_id_names_the_grammar_tables():
    assert strict_layer() != BASE_LAYER
    assert Layer().strict_layer == BASE_LAYER

    class Changed(cisco_ios.CiscoIosGrammar):
        tables = {**cisco_ios.TABLES, "reserved": cisco_ios.TABLES["reserved"][:-1]}

    assert Layer((cisco_ios.GRAMMAR,)).strict_layer != Layer((Changed(),)).strict_layer
    patterns = cisco_ios.TABLES["patterns"]
    assert patterns["interface"]["pattern"].startswith("interface ") and "fixed_sublines" in cisco_ios.TABLES


def test_the_generated_table_holds_the_fixed_interface_lines():
    assert set(cisco_ios.TABLES["fixed_sublines"]) == {
        " shutdown", " no shutdown", " switchport", " switchport mode access", " switchport mode trunk"}
    assert all(cisco_ios.interface_line(line) for line in cisco_ios.TABLES["fixed_sublines"])
