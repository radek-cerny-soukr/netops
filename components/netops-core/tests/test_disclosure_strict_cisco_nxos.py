"""The strict grammar of Cisco NX-OS (netops_core.plugins.cs.disclosure.disclosure_strict.grammars.cisco_nxos).

The port check runs the projection over the standard text of real captures and compares it line by line with
the released 1.0.17 allowlist over the same captures (frozen outputs, see fixtures/disclosure-strict/cisco_nxos/
PROVENANCE.md): a line 1.0.17 hid stays hidden, a line it showed stays visible unless the standard masked a value
in it.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from netops_core.disclosure_strict import Layer, markers, project, strict_layer
from netops_core.disclosure_strict import projection as projection_module
from netops_core.plugins.cs.disclosure.disclosure_strict.grammars import cisco_nxos
from netops_core.disclosure_strict.projection import split_lines
from netops_core.plugins.cs.disclosure import kmask

FIXTURES = Path(__file__).with_name("fixtures") / "disclosure-strict" / "cisco_nxos"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
CAPTURES = sorted(MANIFEST)
PORTED = [name for name in CAPTURES if "sha256" in MANIFEST[name]["v1.0.17"]]
PLATFORM = "cisco_nxos"
MARKER = kmask.NXOS_MARKER
MARKER_LINES = (MARKER, " " + MARKER)
HEADER = "!Command: show running-config\n"


def _text(view: str, name: str) -> str:
    return (FIXTURES / view / name).read_bytes().decode("utf-8")  # bytes: CRLF stays as captured


def _project(text: str):
    return project(PLATFORM, "config", text)


def _bodies(text: str) -> list[str]:
    return [body for body, _ in split_lines(text)]


def assert_subset(source: str, result) -> None:
    """Every output line stands for its own source line: the same line, or a marker line of the platform (a
    marker or placeholder line of the source passes unchanged); nothing is dropped, added or reordered."""
    sources, outputs = split_lines(source), split_lines(result.text)
    assert len(outputs) == len(result.provenance) == len(sources) and not result.dropped
    for number, ((line, ending), item) in enumerate(zip(outputs, result.provenance)):
        assert item.source == (number, number + 1)
        body, source_ending = sources[number]
        assert ending == source_ending
        if item.kind == "same":
            assert line == body
        else:
            assert item.kind == "marker"
            assert line in markers.marker_lines(PLATFORM) or (markers.is_hidden_line(PLATFORM, body) and line == body)


@pytest.mark.parametrize("view", ["captures", "standard", "v1.0.17", "v1.0.17-record"])
def test_the_frozen_fixtures_match_the_manifest(view):
    for name in CAPTURES:
        entry = MANIFEST[name]["capture" if view == "captures" else view]
        path = FIXTURES / view / name
        if isinstance(entry, dict) and "refused" in entry:
            assert not path.exists()
            continue
        expected = entry if isinstance(entry, str) else entry["sha256"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected, name


@pytest.mark.parametrize("name", CAPTURES)
def test_port_check_against_1_0_17(name):
    capture = split_lines(_text("captures", name))
    standard = split_lines(_text("standard", name))
    result = _project(_text("standard", name))
    strict = split_lines(result.text)
    assert len(capture) == len(standard) == len(strict) == len(result.provenance)
    released = MANIFEST[name]["v1.0.17"]
    if "refused" in released:
        assert result.refused is not None
        assert all(line in MARKER_LINES for line, _ in strict)
        return
    assert result.refused is None and result.coverage == "allowlist"
    golden = split_lines(_text("v1.0.17", name))
    assert len(golden) == len(capture)
    shown = hidden = masked = 0
    for number, item in enumerate(result.provenance):
        (raw, _), (std, std_end), (out, out_end), (old, old_end) = (
            capture[number], standard[number], strict[number], golden[number])
        assert out_end == std_end == old_end
        assert old == raw or old in MARKER_LINES, (name, number)
        visible = item.kind == "same"
        if visible:
            assert out == std
        if old in MARKER_LINES:
            # Hidden by 1.0.17: hidden in strict, with the same marker line unless the standard line already is
            # a placeholder line (it passes unchanged).
            assert not visible, (name, number, raw)
            assert out == old or (markers.is_placeholder_line(std) and out == std), (name, number)
            hidden += 1
        elif markers.contains_placeholder(std):
            assert not visible and out in MARKER_LINES, (name, number)
            masked += 1
        else:
            assert visible and out == old == raw == std, (name, number, raw)
            shown += 1
    assert shown and hidden
    # The only line 1.0.17 showed and strict hides is one the standard masked a value in (a URL password).
    assert masked == (name == "synthetic-edges.txt")


def test_the_port_check_covers_kept_and_hidden_statements():
    result = _project(_text("standard", "synthetic-edges.txt"))
    kept = {_bodies(_text("standard", "synthetic-edges.txt"))[item.source[0]] for item in result.provenance
            if item.kind == "same"}
    assert {"hostname edge-nx1", "  neighbor 192.0.2.3 remote-as 65002", "    remote-as 65003",
            "  ipv6 route 2001:db8:10::/48 2001:db8::1", "  switchport trunk allowed vlan 10,20,30-40",
            "  description sha256 checksum"} <= kept
    for line in ("  description uplink auth server", "  hostname inside-banner", "  hostname hidden-in-pem",
                 "  hostname after-quote\"", "  description ENC secret-ish", "  description pass 7 0822455D0A16",
                 "    remote-as 65004", "  name invalid"):
        assert all(line not in text for text in _bodies(result.text)), line


@pytest.mark.parametrize("name", CAPTURES)
@pytest.mark.parametrize("view", ["captures", "standard"])
def test_projection_is_a_subset_and_idempotent(name, view):
    text = _text(view, name)
    result = _project(text)
    assert_subset(text, result)
    again = _project(result.text)
    assert again.text == result.text
    assert_subset(result.text, again)


@pytest.mark.parametrize("name", PORTED)
@pytest.mark.parametrize("view", ["v1.0.17-record", "v1.0.17"])
def test_a_stored_1_0_17_record_projects_to_itself(name, view):
    text = _text(view, name)
    result = _project(text)
    assert result.text == text and result.refused is None


def test_description_naming_a_secret_word_is_hidden():
    text = (HEADER + "interface Ethernet1/1\n  description uplink auth server\n  description uplink\n"
            "  description key=value\n  description md5 checksum\n  description sha256 checksum\n")
    assert _bodies(_project(text).text) == [
        HEADER.strip(), "interface Ethernet1/1", " " + MARKER, "  description uplink", " " + MARKER,
        " " + MARKER, "  description sha256 checksum"]


def test_a_hidden_statement_hides_its_block():
    text = (HEADER + "router bgp 65000\n  neighbor 192.0.2.2\n    remote-as 65001\n    password 3 <REDACTED>\n"
            "  template peer SPINES\n    remote-as 65000\n  neighbor 192.0.2.3\n    remote-as 65003\n")
    assert _bodies(_project(text).text) == [
        HEADER.strip(), "router bgp 65000", "  neighbor 192.0.2.2", "    remote-as 65001", " " + MARKER,
        " " + MARKER, " " + MARKER, "  neighbor 192.0.2.3", "    remote-as 65003"]


def test_a_statement_with_a_placeholder_is_hidden_and_opens_an_opaque_block():
    text = HEADER + "router bgp 65000\n  <REDACTED>\n    remote-as 65001\ninterface Vlan1\n  description <REDACTED>\n"
    result = _project(text)
    assert _bodies(result.text) == [HEADER.strip(), "router bgp 65000", "  <REDACTED>", " " + MARKER,
                                    "interface Vlan1", " " + MARKER]
    assert result.provenance[5].reason == "placeholder"


def test_a_marker_line_of_a_stored_record_opens_no_context():
    text = HEADER + "interface Ethernet1/1\n" + MARKER + "\n  description uplink\n"
    assert _project(text).text == text


def test_multi_line_records_use_the_marker_of_their_first_line():
    text = (HEADER + "banner motd #\n  indented banner text\n#\nhostname a\ncrypto ca certificate LAB\n"
            "  -----BEGIN CERTIFICATE-----\nMIIB\n  -----END CERTIFICATE-----\nhostname b\n")
    assert _bodies(_project(text).text) == [
        HEADER.strip(), MARKER, MARKER, MARKER, "hostname a", MARKER, " " + MARKER, " " + MARKER, " " + MARKER,
        "hostname b"]


def test_crlf_line_endings_are_kept():
    result = _project("!Command: show running-config\r\nhostname a\r\nntp server 192.0.2.1\r\n")
    assert result.text == "!Command: show running-config\r\nhostname a\r\n" + MARKER + "\r\n"


@pytest.mark.parametrize("text, reason", [
    ("", "stream-incomplete"),
    ("\n\n", "stream-incomplete"),
    ("hostname a\n", "missing-header"),
    ("!Time: Sat Nov 14 18:01:27 2026\n" + HEADER, "missing-header"),
    ("!Command: show startup-config\nhostname a\n", "missing-header"),
    ("!Command: show running-config interface Ethernet1/1\nhostname a\n", "missing-header"),
    (MARKER + "\n" + HEADER, "missing-header"),
    (HEADER + "interface Ethernet1/1\n\tdescription tab\n", "tab-indentation"),
    (HEADER + "interface Ethernet1/1\n  banner motd #x#\n", "indented-banner"),
    (HEADER + "banner motd\n", "unknown-banner-form"),
    (HEADER + "banner motd #\ntext\n", "stream-incomplete"),
    (HEADER + "crypto ca certificate LAB\n  -----BEGIN CERTIFICATE----- extra\n", "unverifiable-pem-boundary"),
    (HEADER + "  -----BEGIN CERTIFICATE-----\nAAAA\n  -----END PRIVATE KEY-----\n", "unverifiable-pem-boundary"),
    (HEADER + "  -----BEGIN CERTIFICATE-----\nAAAA\n", "stream-incomplete"),
    (HEADER + "  description open \"quote\n", "stream-incomplete"),
    (HEADER + "% Invalid command at '^' marker.\n", "device-refused"),
    (HEADER + "hostname a\n --More-- \n", "pager-prompt"),
    (HEADER + "hostname a\x07\n", "control-character"),
    (HEADER + "hostname a\rhostname b\n", "control-character"),
    (HEADER + "".join(" " * (2 * level) + "level\n" for level in range(65)), "nesting-too-deep"),
])
def test_an_unverifiable_stream_is_refused(text, reason):
    result = _project(text)
    assert result.refused == reason
    assert all(line in MARKER_LINES for line in _bodies(result.text))
    assert len(result.provenance) == len(split_lines(text))


def test_other_kinds_are_not_covered():
    result = project(PLATFORM, "interfaces", HEADER + "hostname a\n")
    assert result.coverage == "none" and "hostname a" not in result.text


def test_the_grammar_is_registered_in_the_default_layer():
    layer = projection_module.default_layer()
    assert layer.grammars[PLATFORM] is cisco_nxos.GRAMMAR
    assert _project(HEADER).strict_layer == strict_layer() == layer.strict_layer
    assert strict_layer() != Layer(()).strict_layer


def test_the_layer_id_names_the_statement_grammar():
    class Changed(cisco_nxos.NxosGrammar):
        tables = {**cisco_nxos.TABLES, "patterns": {**cisco_nxos.PATTERNS, "hostname": (r"hostname .*", 0)}}

    assert Layer((Changed(),)).strict_layer != Layer((cisco_nxos.GRAMMAR,)).strict_layer


def test_the_grammar_uses_the_shared_tables():
    from netops_core.disclosure_strict.tables.indented import TABLES

    for key in ("fixed_sublines", "secret_text", "secret_tokens", "token_split", "crypt_hash", "type7"):
        assert cisco_nxos.TABLES[key] == TABLES[key]
