"""Verify EOS visibility against the allowlist shipped in 1.0.17."""

import hashlib
import json
from pathlib import Path

import pytest

from netops_core.disclosure_strict import Layer, markers, project
from netops_core.plugins.cs.disclosure.disclosure_strict.grammars import cisco_nxos
from netops_core.disclosure_strict.projection import default_layer, split_lines
from netops_core.disclosure_strict.tables.indented import TABLES as INDENTED
from netops_core.plugins.ar.disclosure import eos_statements
from netops_core.plugins.ar.disclosure.disclosure_strict.grammars import arista_eos

FIXTURES = Path(__file__).with_name("fixtures") / "disclosure-strict" / "arista_eos"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
CAPTURES = sorted(MANIFEST)
PORTABLE = [name for name in CAPTURES if "sha256" in MANIFEST[name]["v1.0.17"]]
PLATFORM = "arista_eos"
MARKER = markers.EOS_MARKER
MARKER_LINES = (MARKER, " " + MARKER)


def _text(view, name):
    return (FIXTURES / view / name).read_bytes().decode("utf-8")


def _project(text):
    return project(PLATFORM, "config", text)


def _assert_subset(source, result):
    inputs, outputs = split_lines(source), split_lines(result.text)
    assert len(inputs) == len(outputs) == len(result.provenance)
    assert not result.dropped
    for number, (before, after, item) in enumerate(zip(inputs, outputs, result.provenance)):
        assert item.source == (number, number + 1)
        assert before[1] == after[1]
        if item.kind == "same":
            assert before == after
        else:
            assert item.kind == "marker"
            assert after[0] in MARKER_LINES or (before == after and markers.is_hidden_line(PLATFORM, before[0]))


@pytest.mark.parametrize("view", ["captures", "standard", "v1.0.17", "v1.0.17-record"])
def test_frozen_fixtures_match_manifest(view):
    for name in CAPTURES:
        entry = MANIFEST[name]
        path = FIXTURES / view / name
        if view == "captures":
            digest = entry["capture"]
        elif "refused" in entry[view]:
            assert not path.exists(), (name, view)
            continue
        else:
            digest = entry[view]["sha256"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, (name, view)


@pytest.mark.parametrize("name", CAPTURES)
def test_port_check_against_released_allowlist(name):
    entry = MANIFEST[name]
    if "refused" in entry["standard"]:
        # Standard never produced a text for this truncated capture.
        assert entry["standard"]["refused"] == entry["v1.0.17"]["refused"] == "stream-incomplete"
        capture = _text("captures", name)
        result = _project(capture)
        assert result.refused == "stream-incomplete"
        _assert_subset(capture, result)
        assert all(item.kind == "marker" for item in result.provenance)
        return

    standard = _text("standard", name)
    result = _project(standard)
    assert result.refused is None and result.coverage == "allowlist"
    _assert_subset(standard, result)
    capture = split_lines(_text("captures", name))
    golden = split_lines(_text("v1.0.17", name))
    assert len(golden) == len(capture) == len(result.provenance)
    shown = hidden = masked = 0
    compared = zip(capture, split_lines(standard), golden, split_lines(result.text), result.provenance)
    for number, ((raw, _), (std, _), (old, old_end), (out, out_end), item) in enumerate(compared, 1):
        assert old_end == out_end, (name, number)
        assert old == raw or old in MARKER_LINES, (name, number)
        if old in MARKER_LINES:
            assert item.kind == "marker", (name, number)
            assert out == old or (markers.is_placeholder_line(std) and out == std), (name, number)
            hidden += 1
        elif markers.contains_placeholder(std):
            assert item.kind == "marker" and out in MARKER_LINES, (name, number)
            masked += 1
        else:
            assert item.kind == "same" and out == old == raw == std, (name, number)
            shown += 1
    assert shown and (hidden or name == "synthetic-no-newline.txt")
    assert masked == (name == "synthetic-edges.txt")


@pytest.mark.parametrize("name", PORTABLE)
@pytest.mark.parametrize("view", ["standard", "v1.0.17", "v1.0.17-record"])
def test_idempotence_and_stored_version_one(name, view):
    text = _text(view, name)
    first = _project(text)
    assert first.refused is None
    _assert_subset(text, first)
    if view != "standard":
        assert first.text == text
    again = _project(first.text)
    assert again.refused is None and again.text == first.text
    _assert_subset(first.text, again)


def test_eos_statements_and_multiline_boundaries_are_exercised():
    result = _project(_text("standard", "synthetic-edges.txt"))
    visible = {line for (line, _), item in zip(split_lines(result.text), result.provenance) if item.kind == "same"}
    assert {
        "aaa authorization exec default local", "vrf instance MGMT", "   ip ospf area 0.0.0.1",
        "   10 permit tcp host 192.0.2.10 any eq https log", "   10 permit icmpv6 host 2001:db8::1 2001:db8:10::/48",
        "ipv6 prefix-list CONNECTED6 seq 10 permit 2001:db8::/32", "   match ip address prefix-list CONNECTED",
        "      ipv6 access-group EDGE6 in", "   redistribute connected route-map EXPORT",
        "      neighbor 192.0.2.11 route-map EXPORT out", "   description after-opaque-blocks", "end",
    } <= visible
    assert {
        "   description uplink auth server", "   description https://observer:example@router.invalid/",
        "      description hidden-descendant", "   30 remark example free text",
        "   20 deny ipv6 host 2001::db8::1 any", "      remote-as 65003",
        "hostname inside-banner", "hostname inside-action", "hostname inside-comment",
        "hostname inside-pem", "hostname inside-escape", 'hostname inside-quote"',
    }.isdisjoint(visible)


@pytest.mark.parametrize(("text", "reason"), [
    ("", "stream-incomplete"),
    ("hostname eos\n   end\n", "stream-incomplete"),
    ("end\nhostname more\n", "data-after-end"),
    ("end\n! comment after end\n", "data-after-end"),
    ("banner motd\n EOF\nend\n", "stream-incomplete"),
    ("action bash\nend\n", "stream-incomplete"),
    ("comment\nend\n", "stream-incomplete"),
    ("banner unknown\nEOF\nend\n", "unknown-banner-form"),
    ("   banner motd\nEOF\nend\n", "indented-banner"),
    ('description "open\nend\n', "stream-incomplete"),
    ("-----BEGIN CERTIFICATE-----\n-----END OTHER-----\nend\n", "unverifiable-pem-boundary"),
    ("interface Ethernet1\n\tdescription tabbed\nend\n", "tab-indentation"),
    ("% Invalid input\nend\n", "device-refused"),
    ("--More--\nend\n", "pager-prompt"),
])
def test_unverifiable_stream_hides_all_lines(text, reason):
    result = _project(text)
    assert result.refused == reason
    _assert_subset(text, result)
    assert all(item.kind == "marker" for item in result.provenance)
    assert _project(result.text).text == result.text


def test_registered_eos_grammar_includes_shared_tables_and_eos_statements():
    assert default_layer().grammars[PLATFORM] is arista_eos.GRAMMAR
    local = eos_statements.TABLES["eos_local_statements"]
    assert arista_eos.TABLES["eos_local_statements"] is local
    assert INDENTED["eos_local_statements"] is local
    for key in ("fixed_sublines", "secret_text", "secret_tokens", "token_split", "crypt_hash", "type7"):
        assert arista_eos.TABLES[key] == INDENTED[key]
    assert Layer((cisco_nxos.GRAMMAR,)).strict_layer == "strict-allowlist-1:e88fccaac284"
    assert project(PLATFORM, "interfaces", "end\n").coverage == "none"


@pytest.mark.parametrize("statement", eos_statements.TABLES["eos_local_statements"])
def test_local_statement_requires_an_exact_match(statement):
    lines = [statement, statement + "  ", statement + " extra", statement.upper(), statement[:-1], "end"]
    result = _project("\n".join(lines))
    assert result.refused is None
    assert result.text.splitlines() == [*lines[:2], MARKER, MARKER, MARKER, "end"]
    assert _project(result.text).text == result.text
