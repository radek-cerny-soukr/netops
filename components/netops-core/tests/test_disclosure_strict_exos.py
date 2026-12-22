"""Sentence boundaries and stream refusals of the EXOS strict configuration grammar."""

import pytest

from netops_core.disclosure_strict import default_layer, layer_id, markers, project
from netops_core.plugins.xt.disclosure.tables.table_exos import TABLES

MARKER = markers.EXOS_MARKER


@pytest.mark.parametrize("line", [
    'create vlan "Users:1" tag 4095  ',
    "configure vlan Users tag 1",
    "configure vlan Users delete ports 1:1-1:4,2:1 tagged",
    "configure vlan Users add ports all",
    "configure vlan Users ipaddress 192.0.2.1 255.255.255.0",
    "configure vlan Users ipaddress 192.0.2.1/32",
    "enable ipforwarding",
    'disable ipforwarding vlan "Users"',
    "enable ports 1-4",
    "disable ports 9999",
    "configure ports 1 max-frame-size 1500 duplex half auto off speed 400000",
    "configure ports all max-frame-size 9216",
    "disable telnet\t",
    "enable ssh2",
])
def test_whole_verified_sentence_is_preserved(line):
    text = line + "\r\n\t \r\n"
    strict = project("exos", "config", text)
    assert strict.text == text and strict.refused is None
    assert [item.kind for item in strict.provenance] == ["same", "same"]


@pytest.mark.parametrize("line", [
    " enable ssh2",
    "enable  ssh2",
    "enable ssh2 extra",
    "create vlan Users tag 4096",
    "create vlan Users tag 01",
    'create vlan "Users and guests"',
    "create vlan Usérs",
    "create vlan NETOPS_REDACTED",
    "create vlan ENC tag 1",
    "create vlan Alias-----BEGIN",
    "configure vlan Users add ports 0",
    "configure vlan Users add ports all,1",
    "configure vlan Users add ports 1 extra",
    "configure vlan Users ipaddress 192.0.2.1 192.0.2.0",
    "configure vlan Users ipaddress 192.0.2.1/33",
    "configure ports 1 speed 1000 speed 100",
    "configure ports 1 max-frame-size 9217",
    "configure ports 1 speed 123",
    "configure ports 1 auto",
])
def test_unverified_line_is_replaced_without_inventing_a_line_ending(line):
    strict = project("exos", "config", "enable ssh2\n" + line)
    assert strict.text == f"enable ssh2\n{MARKER}" and strict.refused is None
    assert strict.provenance[1].source == (1, 2) and strict.provenance[1].kind == "marker"


def test_verified_shapes_inside_opaque_blocks_and_quotes_are_hidden():
    text = (
        '# An unbalanced comment " is independent of the next statement.\n'
        'create vlan Visible\n'
        'configure banner after-login "open\\\"\n'
        'create vlan InBanner\n'
        '\n'
        'close"\n'
        'create upm profile "Example"\n'
        'enable telnet\n'
        '\t \n'
        '.\n'
        'create upm <REDACTED> "Example"\n'
        'enable telnet\n'
        '.\n'
        '-----BEGIN CERTIFICATE-----\n'
        'create vlan InPem\n'
        '-----END CERTIFICATE-----\n'
        'disable telnet\n'
    )
    strict = project("exos", "config", text)
    assert strict.refused is None
    assert strict.text.splitlines() == [
        MARKER, "create vlan Visible", MARKER, MARKER, MARKER, MARKER,
        MARKER, MARKER, "\t ", MARKER, MARKER, MARKER, MARKER,
        MARKER, MARKER, MARKER, "disable telnet",
    ]
    assert project("exos", "config", strict.text).text == strict.text


@pytest.mark.parametrize(("text", "reason"), [
    ("", "no-verified-sentence"),
    ("# comment\n\t\ncreate vlan <REDACTED>\n", "no-verified-sentence"),
    (f"{MARKER}\n<REDACTED>\n", "no-verified-sentence"),
    ("create upm profile test\nenable ssh2\n.\n", "no-verified-sentence"),
    ('enable ssh2\nconfigure banner "unfinished\n', "stream-incomplete"),
    ("enable ssh2\n-----BEGIN CERTIFICATE-----\n", "stream-incomplete"),
    ("enable ssh2\ncreate upm profile test\n", "stream-incomplete"),
    ("enable ssh2\n  Permission denied\n", "cli-refused"),
    ("\nThis user does not have permissions for this command.\n", "cli-refused"),
    ("enable ssh2\n-- More --\n", "pager-prompt"),
    ("enable ssh2\nconfigure ports 1\x00\n", "invalid-control"),
])
def test_refused_stream_hides_every_line(text, reason):
    strict = project("exos", "config", text)
    assert strict.refused == reason
    assert all(markers.is_hidden_line("exos", line) for line in strict.text.splitlines())
    assert project("exos", "config", strict.text).text == strict.text


def test_default_layer_registers_the_exos_configuration_grammar():
    layer = default_layer()
    grammar = layer.grammars["exos"]
    assert grammar.tables is TABLES
    assert layer.strict_layer != layer_id({})
    result = project("exos", "unregistered", "enable ssh2\n")
    assert result.coverage == "none" and result.text == MARKER + "\n"
