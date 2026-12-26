"""The strict Fabric Engine grammar: the 1.0.17 record projection over the standard (1.0.19) JSON Lines.

The port check runs the default strict layer over the standard projections of real captures and compares it
with the projections the released 1.0.17 produced from the same captures (fixtures/disclosure-strict/
fabric_engine, PROVENANCE.md)."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import pytest

from netops_core.disclosure_strict import Layer, markers, project, record, strict_layer
from netops_core.disclosure_strict import projection as projection_module
from netops_core.plugins.xt.disclosure import config_fabric_engine_adapter, grammar_fabric_engine as fabric_engine
from netops_core.plugins.xt.disclosure.tables.table_fabric_engine import TABLES as GENERATED

FIXTURES = Path(__file__).with_name("fixtures") / "disclosure-strict" / "fabric_engine"
REDACTED = markers.FABRIC_REDACTED
PORT_CASES = (
    ("snapshot-01-running", "snapshot"),
    ("snapshot-01-running", "snapshot_vlan"),
    ("snapshot-01-startup", "snapshot"),
    ("running-vist-smlt-excerpt", "snapshot"),
    ("running-structure-derived", "snapshot"),
    ("running-fabric-auto-sense", "snapshot"),
    ("running-verbose-4220-fe9330", "snapshot"),
    ("running-verbose-5320-fe9330", "snapshot"),
    ("secrets-derived", "snapshot"),
)


def _fixture(capture, query, label):
    return (FIXTURES / ("%s.%s.%s.jsonl" % (capture, query, label))).read_text(encoding="utf-8")


def _coverage(capture, query, label):
    return json.loads((FIXTURES / ("%s.%s.%s.coverage.json" % (capture, query, label))).read_text(encoding="utf-8"))


def _records(text):
    return [json.loads(line) for line in text.splitlines()]


def _jsonl(*records):
    return "".join(json.dumps(item, sort_keys=True) + "\n" for item in records)


def _command(line, command, arguments=(), path=(), kind="command"):
    return {"arguments": list(arguments), "command": command, "kind": kind, "line": line,
            "path": [{"key": key, "kind": context} for context, key in path]}


def _strict(text, kind="snapshot"):
    return project("fabric_engine", kind, text)


def _address_form(entry):
    """1.0.17 printed a valid interface address in the ipaddress form; the strict view copies the standard form."""
    arguments = entry["arguments"]
    if entry["command"] in ("ip address", "ipv6 address") and arguments != [REDACTED]:
        if len(arguments) == 1:
            arguments = [str(ipaddress.ip_interface(arguments[0]))]
        else:
            arguments = [str(ipaddress.IPv4Address(argument)) for argument in arguments]
    return {**entry, "arguments": arguments}


def _assert_subset(standard, result):
    """Plan section 4 item 1 for the record grammar: provenance ranges are disjoint, monotonic and cover the
    source; each output line is a record projected from its source record (equal fields of equal type, a string
    replaced by [redacted], only the argument list collapsed) with a public command; drops are counted."""
    sources = standard.splitlines()
    outputs = result.text.splitlines()
    assert len(outputs) == len(result.provenance)
    spans = sorted([item.source for item in result.provenance] + [item.source for item in result.dropped])
    assert spans == [(number, number + 1) for number in range(len(sources))]
    previous = -1
    for line, item in zip(outputs, result.provenance):
        assert item.kind == "record" and item.source[0] > previous
        previous = item.source[0]
        origin, projected = json.loads(sources[item.source[0]]), json.loads(line)
        assert set(projected) == set(origin) == {"arguments", "command", "kind", "line", "path"}
        for key in ("command", "kind", "line"):
            assert type(projected[key]) is type(origin[key]) and projected[key] == origin[key]
        verb = projected["command"]
        family = verb.partition(" ")[2] if verb.partition(" ")[0] in ("no", "default") else verb
        assert family in GENERATED["public_verbs"] or (
            family in GENERATED["management_verbs"] and origin["path"][-1]["kind"] == "management")
        assert len(projected["path"]) == len(origin["path"])
        for before, after in zip(origin["path"], projected["path"]):
            assert after["kind"] == before["kind"] and after["key"] in (before["key"], REDACTED)
        if len(projected["arguments"]) != len(origin["arguments"]):
            assert projected["arguments"] == [REDACTED] and origin["arguments"]
        else:
            assert all(after in (before, REDACTED) for before, after in zip(origin["arguments"],
                                                                             projected["arguments"]))
        assert not markers.contains_placeholder(line)
    assert result.unparsed_lines == len(result.dropped) == len(sources) - len(outputs)


# -- port check against the released 1.0.17 ---------------------------------------------------------------------


@pytest.mark.parametrize(("capture", "query"), PORT_CASES)
def test_port_check_against_the_released_projection(capture, query):
    standard = _fixture(capture, query, "standard-1.0.19")
    released = _records(_fixture(capture, query, "v1.0.17"))
    result = _strict(standard, query)
    assert result.refused is None and result.coverage == "allowlist"
    strict = {entry["line"]: entry for entry in _records(result.text)}
    source = {entry["line"]: entry for entry in _records(standard)}
    visible = {entry["line"]: entry for entry in released}
    # Every record 1.0.17 published is published again, unless the standard masked a value on its line.
    for line, entry in visible.items():
        if line in strict:
            assert _address_form(strict[line]) == entry
        else:
            assert markers.contains_placeholder(json.dumps(source[line])), entry
    # What 1.0.17 left out stays out.
    assert set(strict) <= set(visible)
    # The drops other than comments are the lines 1.0.17 counted as unparsed.
    dropped = [item for item in result.dropped if item.reason != fabric_engine.DROP_COMMENT]
    assert len(dropped) == _coverage(capture, query, "v1.0.17")["unparsed_lines"] + len(set(visible) - set(strict))
    _assert_subset(standard, result)


def test_port_check_covers_the_released_projection_on_the_live_capture():
    released = _fixture("snapshot-01-running", "snapshot", "v1.0.17")
    result = _strict(_fixture("snapshot-01-running", "snapshot", "standard-1.0.19"))
    assert result.text == released and len(_records(released)) == 104
    # 9.3.1.0: typed records outside the public families and the comment lines drop and are counted.
    reasons = [item.reason for item in result.dropped]
    assert len([reason for reason in reasons if reason != fabric_engine.DROP_COMMENT]) == 5
    assert reasons.count(fabric_engine.DROP_COMMENT) == result.unparsed_lines - 5 > 0
    assert any(REDACTED in line for line in result.text.splitlines())


def test_unparsed_records_of_the_standard_drop_and_count():
    standard = _fixture("running-vist-smlt-excerpt", "snapshot", "standard-1.0.19")
    result = _strict(standard)
    assert result.text == "" and result.unparsed_lines == 14
    assert {item.reason for item in result.dropped} == {fabric_engine.DROP_UNPARSED}


@pytest.mark.parametrize(("capture", "query"), PORT_CASES)
def test_projection_is_idempotent_and_a_stored_1_0_17_record_passes(capture, query):
    once = _strict(_fixture(capture, query, "standard-1.0.19"), query).text
    twice = _strict(once, query)
    assert twice.text == once and not twice.dropped
    released = _fixture(capture, query, "v1.0.17")
    stored = _strict(released, query)
    assert stored.text == released and stored.refused is None and not stored.dropped


# -- the record rules ---------------------------------------------------------------------------------------------


def test_public_commands_keep_typed_arguments_and_redact_the_rest():
    standard = _jsonl(
        _command(1, "vlan create", ["10", "name", '"users"', "type", "port-mstprstp", "0"]),
        _command(2, "vlan members", ["add", "10", "1/1-1/4"]),
        _command(3, "vlan members", ["add", "10", "1/1", "portmember"]),
        _command(4, "mtu", ["9000"]),
        _command(5, "speed", ["auto"]),
        _command(6, "duplex", ["full"]),
        _command(7, "shutdown"),
        _command(8, "snmp-server", ["name", '"lab"']),
        _command(9, "description", ['"uplink"'], [("gigabitethernet", "1/1")]),
    )
    projected = _records(_strict(standard).text)
    assert [entry["arguments"] for entry in projected] == [
        ["10", "name", REDACTED, "type", "port-mstprstp", "0"], ["add", "10", "1/1-1/4"], [REDACTED], ["9000"],
        [REDACTED], ["full"], [], [REDACTED], [REDACTED]]


def test_interface_addresses_are_copied_as_the_standard_holds_them():
    standard = _jsonl(
        _command(1, "ip address", ["192.0.2.9/255.255.255.0"], [("vlan", "10")]),
        _command(2, "ip address", ["192.0.2.1", "255.255.255.0"], [("vlan", "10")]),
        _command(3, "ipv6 address", ["2001:db8::1/64"], [("vlan", "10")]),
        _command(4, "ip address", ["192.0.2.1", "255.255.255.0", "1"], [("vlan", "10")]),
        _command(5, "ip address", ["host-a/24"], [("vlan", "10")]),
        _command(6, "ip address", ["<REDACTED>"], [("vlan", "10")]),
    )
    result = _strict(standard)
    assert [entry["arguments"] for entry in _records(result.text)] == [
        ["192.0.2.9/255.255.255.0"], ["192.0.2.1", "255.255.255.0"], ["2001:db8::1/64"], [REDACTED], [REDACTED],
        [REDACTED]]
    # 1.0.17 printed the first address as 192.0.2.9/24: the same address, not more.
    assert str(ipaddress.ip_interface("192.0.2.9/255.255.255.0")) == "192.0.2.9/24"
    _assert_subset(standard, result)


def test_private_context_names_are_redacted_and_unknown_contexts_drop():
    standard = _jsonl(
        _command(1, "router vrf", ["blue"], [("vrf", "blue")], kind="context"),
        _command(2, "ipvpn", [], [("vrf", "blue")]),
        _command(3, "route-map", ['"map"', "10"], [("route-map", '"map" 10')], kind="context"),
        _command(4, "shutdown", [], [("gigabitethernet", "1/1/1")]),
        _command(5, "shutdown", [], [("gigabitethernet", "x/1")]),
        _command(6, "shutdown", [], [("unknown-context", "a")]),
        _command(7, "router isis", [], [("router", "isis")], kind="context"),
        _command(8, "router isis", [], [("router", "rip")], kind="context"),
    )
    result = _strict(standard)
    projected = _records(result.text)
    assert [(entry["line"], entry["path"][0]["key"]) for entry in projected] == [
        (1, REDACTED), (2, REDACTED), (3, REDACTED), (4, "1/1/1"), (7, "isis")]
    assert [item.reason for item in result.dropped] == [fabric_engine.DROP_CONTEXT] * 3
    assert "blue" not in result.text and "map" not in result.text.replace("route-map", "")
    _assert_subset(standard, result)


def test_management_switches_are_public_only_under_a_management_context():
    standard = _jsonl(
        _command(1, "mgmt vlan", ["20"], [("management", "20")], kind="context"),
        _command(2, "enable", [], [("management", "20")]),
        _command(3, "no mac-offset", [], [("management", "i-sid 20")]),
        _command(4, "enable", [], [("gigabitethernet", "1/1")]),
        _command(5, "mac-offset", ["1"], []),
    )
    result = _strict(standard)
    assert [entry["line"] for entry in _records(result.text)] == [1, 2, 3]
    assert [item.reason for item in result.dropped] == [fabric_engine.DROP_NOT_PUBLIC] * 2
    assert {"enable", "mac-offset"} <= set(fabric_engine.TABLES["verbs"])


def test_comments_unparsed_lines_and_other_commands_drop_and_count():
    standard = _jsonl(
        {"kind": "comment", "line": 1, "path": [], "text": "# VLAN CONFIGURATION"},
        {"kind": "unparsed", "line": 2, "path": [], "text": "radius server host 192.0.2.7 key <REDACTED>"},
        _command(3, "sys-name", ['"core"'], [("router", "isis")]),
        _command(4, "password", ["hash", "sha2"]),
        _command(5, "no shutdown"),
    )
    result = _strict(standard)
    assert _records(result.text) == [_command(5, "no shutdown")]
    assert [item.reason for item in result.dropped] == [
        fabric_engine.DROP_COMMENT, fabric_engine.DROP_UNPARSED, fabric_engine.DROP_NOT_PUBLIC,
        fabric_engine.DROP_NOT_PUBLIC]
    assert result.unparsed_lines == 4 and "radius" not in result.text and "core" not in result.text


def test_a_masked_value_never_reaches_a_record():
    standard = _jsonl(
        _command(1, "snmp-server", ["community", "<REDACTED>", "index", "first"]),
        _command(2, "ipv6 address", ["2001:db8::1%<REDACTED>/64"], [("vlan", "10")]),
        _command(3, "username", ["admin", "level", "rwa", "password", "<REDACTED>"]),
    )
    result = _strict(standard)
    assert result.refused is None
    assert [entry["arguments"] for entry in _records(result.text)] == [[REDACTED]] * 3
    assert not markers.contains_placeholder(result.text)


def test_the_isis_source_address_is_shown_like_the_other_source_address():
    text = (FIXTURES.parents[1] / "fabric-engine-9.3.1.0/running-isis-source-address.txt").read_text(encoding="utf-8")
    text = text.replace("router isis enable\n", "ip source-address 203.0.113.2\nrouter isis enable\n", 1)
    standard, _ = config_fabric_engine_adapter.project(text, "snapshot", transport_complete=True)
    assert standard.count("203.0.113.2") == 2
    result = _strict(standard)
    rows = {entry["command"]: entry for entry in _records(result.text) if entry["command"].endswith("source-address")}
    assert set(rows) == {"ip-source-address", "ip source-address"}
    assert rows["ip-source-address"]["arguments"] == rows["ip source-address"]["arguments"] == [REDACTED]
    assert rows["ip-source-address"]["path"] == [{"key": "isis", "kind": "router"}]
    assert "203.0.113.2" not in result.text
    _assert_subset(standard, result)


# -- field types and shapes ------------------------------------------------------------------------------------


@pytest.mark.parametrize("entry", [
    {**_command(1, "shutdown"), "line": True},           # 1 is not true
    {**_command(1, "shutdown"), "line": 1.0},
    {**_command(1, "shutdown"), "line": "1"},
    {**_command(1, "shutdown"), "arguments": [1]},
    {**_command(1, "shutdown"), "arguments": "x"},
    {**_command(1, "shutdown"), "path": [{"kind": "vlan", "key": 10}]},
    {**_command(1, "shutdown"), "path": [{"kind": "vlan", "key": "10", "extra": "x"}]},
    {**_command(1, "shutdown"), "path": {"kind": "vlan", "key": "10"}},
    {**_command(1, "shutdown"), "command": None},
    {**_command(1, "shutdown"), "kind": "unknown"},
    {**_command(1, "shutdown"), "text": "shutdown"},
    {key: value for key, value in _command(1, "shutdown").items() if key != "arguments"},
])
def test_a_record_of_another_shape_drops(entry):
    result = _strict(_jsonl(entry))
    assert result.text == "" and [item.reason for item in result.dropped] == [fabric_engine.DROP_SHAPE]


def test_types_of_the_published_fields_equal_the_source():
    standard = _jsonl(_command(7, "mtu", ["1500"], [("vlan", "10")]))
    published = json.loads(_strict(standard).text)
    assert type(published["line"]) is int and published == json.loads(standard)
    # The frame refuses a record whose field changed type (1 into true), even with an equal value.
    for changed in ({**published, "line": True}, {**published, "arguments": [1500]}):
        layer = Layer((_Fixed(record(0, 1, json.dumps(changed, sort_keys=True))),))
        assert project("fabric_engine", "snapshot", standard, layer=layer).refused == "grammar-contract"


class _Fixed(fabric_engine.FabricEngine):
    name = "fabric-engine-fixed"

    def __init__(self, decision):
        self.decision = decision

    def decide(self, lines, kind, meta):
        return [self.decision]


def test_only_the_argument_list_collapses():
    # A two-level path could collapse into ["[redacted]"] within the frame contract; the grammar never does.
    standard = _jsonl(_command(1, "ipvpn", [], [("vrf", "blue"), ("router", "isis")]),
                      _command(2, "description", ['"a"', '"b"'], [("gigabitethernet", "1/1")]))
    first, second = _records(_strict(standard).text)
    assert first["path"] == [{"key": REDACTED, "kind": "vrf"}, {"key": "isis", "kind": "router"}]
    assert second["arguments"] == [REDACTED] and second["path"] == [{"key": "1/1", "kind": "gigabitethernet"}]


@pytest.mark.parametrize("text", [
    "config terminal\nvlan create 10 type port-mstprstp 0\nend\n",
    _jsonl(_command(1, "shutdown")) + "\n",
    _jsonl(_command(1, "shutdown")) + "[]\n",
    json.dumps(_command(1, "shutdown"))[:-1] + ', "line": 2}\n',   # a duplicate key
])
def test_a_stream_that_is_not_records_is_refused(text):
    result = _strict(text)
    assert result.refused == fabric_engine.REFUSED_NOT_RECORDS
    assert all(line == markers.OPAQUE_LINE for line in result.text.splitlines())


def test_line_endings_and_a_missing_final_newline_are_kept():
    standard = _jsonl(_command(1, "shutdown"), _command(2, "mtu", ["1500"]))
    assert _strict(standard.rstrip("\n")).text == standard.rstrip("\n")
    crlf = standard.replace("\n", "\r\n")
    assert _strict(crlf).text == crlf


# -- the layer ---------------------------------------------------------------------------------------------------


def test_the_grammar_is_registered_for_the_snapshot_reads_only():
    standard = _jsonl(_command(1, "shutdown"))
    assert _strict(standard, "snapshot_vlan").text == standard
    for platform, kind in (("fabric_engine", "config"), ("fabric_engine", "arp"), ("exos", "snapshot")):
        result = project(platform, kind, standard)
        assert result.coverage == "none" and "shutdown" not in result.text
    assert fabric_engine.GRAMMAR in projection_module.default_grammars()


# strict_layer() of the released 1.0.24 to 1.0.27 was strict-allowlist-1:743076527869. NetOps 1.0.28 added the public
# command "ip-source-address" to the Fabric Engine table; the other tables are unchanged.
CURRENT_LAYER = "strict-allowlist-1:ddd506aa88f0"


def test_the_layer_id_is_the_recorded_one_and_independent_of_the_grammar_order():
    grammars = projection_module.default_grammars()
    assert strict_layer() == CURRENT_LAYER
    reordered = Layer(tuple(reversed(grammars)))
    assert reordered.strict_layer == CURRENT_LAYER
    # No (platform, kind) is covered twice, so the order does not change which grammar a projection uses either.
    covered = [(platform, kind) for grammar in grammars for platform in grammar.platforms for kind in grammar.kinds]
    assert len(covered) == len(set(covered))


def test_the_layer_id_names_the_fabric_engine_tables():
    assert strict_layer() == Layer(projection_module.default_grammars()).strict_layer
    assert strict_layer() != Layer().strict_layer
    tables = {**fabric_engine.TABLES, "verbs": fabric_engine.TABLES["verbs"][1:]}
    changed = type("Changed", (fabric_engine.FabricEngine,), {"tables": tables})()
    assert Layer((changed,)).strict_layer != Layer((fabric_engine.GRAMMAR,)).strict_layer
    assert all(fabric_engine.TABLES[key] == value for key, value in GENERATED.items())
    assert set(fabric_engine.TABLES["verbs"]) == set(GENERATED["public_verbs"]) | set(GENERATED["management_verbs"])
