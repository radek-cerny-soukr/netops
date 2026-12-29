"""The strict disclosure layer frame (netops_core.disclosure_strict): markers, placeholders, provenance and the
strict_layer id.  The platform grammars are separate; these tests use small grammars of their own."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from netops_core import secret_classes
from netops_core.disclosure_strict import (
    Layer, Refusal, drop, hide, keep, layer_id, markers, project, record, strict_layer, values, withhold,
)
from netops_core.disclosure_strict import projection as projection_module
from netops_core.platforms import PLATFORMS
from netops_core.plugins.cs.disclosure import kmask

FROZEN = json.loads((Path(__file__).with_name("fixtures") / "disclosure-strict" / "markers-1.0.17.json")
                    .read_text(encoding="utf-8"))
IOS = kmask.IOS_MARKER
OPAQUE = markers.OPAQUE_LINE
LAYER_ID = re.compile(r"strict-allowlist-1:[0-9a-f]{12}")


class ToyIndented:
    """A small indented grammar: hostname and interface descriptions are public, the stream must end with end."""

    name = "toy-indented"
    platforms = ("cisco_ios",)
    kinds = frozenset({"config"})

    def __init__(self, public=("hostname",)):
        self.tables = {"global": tuple(public), "interface": ("description",)}

    def decide(self, lines, kind, meta):
        if "end" not in lines:
            return Refusal("frame-missing")
        decisions, block = [], None
        for number, line in enumerate(lines):
            words = line.split()
            if not line.startswith((" ", "\t")):
                block = words[0] if words else None
                public = line in ("!", "end") or bool(words) and words[0] in (*self.tables["global"], "interface")
            else:
                public = block == "interface" and words[0] in self.tables["interface"]
            decisions.append(keep(number) if public else hide(number))
        return decisions


class ToyFields:
    """FortiOS-like values: a field outside the table keeps its name, its value becomes the unclassified marker."""

    name = "toy-fields"
    platforms = ("fortios",)
    kinds = frozenset({"config"})
    tables = {"fields": ("hostname", "admin-port")}

    def decide(self, lines, kind, meta):
        decisions = []
        for number, line in enumerate(lines):
            match = re.fullmatch(r"(\s*set )(\S+) (.+)", line)
            if match and match.group(2) not in self.tables["fields"]:
                decisions.append(values(number, match.group(1) + match.group(2) + " " + markers.FORTI_UNCLASSIFIED))
            else:
                decisions.append(keep(number))
        return decisions


class ToySections:
    """Ruckus-like sections: a listed top-level block stays, any other collapses into one withheld line."""

    name = "toy-sections"
    platforms = ("ruckus_unleashed",)
    kinds = frozenset({"config"})
    tables = {"sections": ("NTP",)}

    def decide(self, lines, kind, meta):
        heads = [number for number, line in enumerate(lines) if line and not line[0].isspace()] + [len(lines)]
        decisions = [keep(number) for number in range(heads[0])]
        for start, end in zip(heads, heads[1:]):
            header = lines[start].rstrip()
            name = header[:-1] if header.endswith(":") else "setting"
            if name in self.tables["sections"]:
                decisions += [keep(number) for number in range(start, end)]
            else:
                decisions.append(withhold(start, end, name))
        return decisions


class ToyRecords:
    """Fabric Engine-like records over the JSON Lines of the standard: a public command keeps its numeric
    arguments and redacts the others and VRF names; unparsed records, comments and other commands drop."""

    name = "toy-records"
    platforms = ("fabric_engine",)
    kinds = frozenset({"snapshot"})
    tables = {"verbs": ("vlan create", "vlan name", "shutdown")}

    def decide(self, lines, kind, meta):
        decisions = []
        for number, line in enumerate(lines):
            entry = json.loads(line) if line.startswith("{") else {}
            command = entry.get("command") or ""
            if command.removeprefix("no ") in self.tables["verbs"]:
                arguments = [item if item.isdigit() else markers.FABRIC_REDACTED for item in entry["arguments"]]
                path = [{"kind": part["kind"], "key": markers.FABRIC_REDACTED if part["kind"] == "vrf" else part["key"]}
                        for part in entry["path"]]
                text = json.dumps({**entry, "arguments": arguments, "path": path}, sort_keys=True)
                decisions.append(record(number, number + 1, text))
            else:
                decisions.append(drop(number))
        return decisions


class Scripted:
    """Returns the decisions it was given (contract tests)."""

    name = "scripted"
    kinds = frozenset({"config"})

    def __init__(self, decisions, platforms=("cisco_ios",), tables=None):
        self.decisions = decisions
        self.platforms = platforms
        self.tables = tables or {}

    def decide(self, lines, kind, meta):
        return self.decisions


LAYER = Layer((ToyIndented(), ToyFields(), ToySections(), ToyRecords()))

IOS_TEXT = (
    "hostname edge-1\n"
    "snmp-server community public-text RO\n"
    "interface Gi0/1\n"
    " description uplink\n"
    " ip address 192.0.2.1 255.255.255.0\n"
    "\tshutdown\n"
    "!\n"
    "end\n"
)
# A stored version 1 (1.0.17) record of the same device: every hidden line is already a marker line.
IOS_V1 = (
    "hostname edge-1\n"
    + IOS + "\n"
    "interface Gi0/1\n"
    " description uplink\n"
    " " + IOS + "\n"
    " " + IOS + "\n"
    "!\n"
    "end\n"
)
V1_LINES = {
    "cisco_ios": [IOS, " " + IOS],
    "cisco_xe": [IOS, " " + IOS],
    "cisco_nxos": [kmask.NXOS_MARKER, " " + kmask.NXOS_MARKER],
    "arista_eos": [markers.EOS_MARKER, " " + markers.EOS_MARKER],
    "exos": [markers.EXOS_MARKER],
    "juniper_junos": [markers.JUNOS_MARKER, "+ " + markers.JUNOS_MARKER, "- " + markers.JUNOS_MARKER],
    "fortios": ["    edit <UNVERIFIED:unclassified-field>", "        set protocol-type <UNVERIFIED:unclassified-field>",
                "        set ssl-ciphers <UNVERIFIED:unsupported-format>"],
    "fortiadc": ["edit <UNVERIFIED:unclassified-field>", "set wccp <UNVERIFIED:unclassified-field>"],
    "ruckus_unleashed": ["[section withheld] WLAN Group", "[section withheld] setting"],
    "linux": [OPAQUE, markers.LOG_BODY],
}

def _fabric(*records):
    return "".join(json.dumps(item, sort_keys=True) + "\n" for item in records)


# Fabric Engine standard (1.0.19 JSON Lines): typed commands with their arguments, unparsed lines and comments.
FABRIC_TEXT = _fabric(
    {"arguments": ["10", "type", "port-mstprstp", "0"], "command": "vlan create", "kind": "command", "line": 1,
     "path": []},
    {"kind": "unparsed", "line": 2, "path": [], "text": "unknown line"},
    {"arguments": ["10", '"users"'], "command": "vlan name", "kind": "command", "line": 3, "path": []},
    {"kind": "comment", "line": 4, "path": [], "text": "# isis"},
    {"arguments": [], "command": "no shutdown", "kind": "command", "line": 5, "path": [{"kind": "vrf", "key": "blue"}]},
    {"arguments": ["<REDACTED>"], "command": "isis", "kind": "command", "line": 6, "path": []},
)
# A stored version 1 (1.0.17) Fabric Engine projection.
FABRIC_V1 = _fabric(
    {"arguments": ["10", "[redacted]"], "command": "vlan name", "kind": "command", "line": 3, "path": []},
    {"arguments": [], "command": "no shutdown", "kind": "command", "line": 5,
     "path": [{"kind": "vrf", "key": "[redacted]"}]},
)
FABRIC_SOURCE = {"arguments": ["10", '"users"'], "command": "vlan name", "kind": "command", "line": 3,
                 "path": [{"kind": "vrf", "key": "blue"}]}
PLACEHOLDER_LINES = ("<REDACTED>", "  [REDACTED]", "<REDACTED:credential#3>", "ENC <redacted-secret>",
                     "<PRIVATE-KEY-REDACTED>", "NETOPS_REDACTED", "********", '"<REDACTED>"')


def _lines(text):
    return [body for body, _ in projection_module.split_lines(text)]


# -- the marker registry --------------------------------------------------------------------------------------


def test_marker_registry_holds_the_exact_1_0_17_strings():
    frozen = {family: tuple(marker for marker, _ in items) for family, items in FROZEN["markers"].items()}
    assert markers.MARKERS_1_0_17 == frozen
    assert markers.RUCKUS_UNNAMED_SECTION == FROZEN["ruckus_unnamed_section"][0]
    assert markers.withheld_line("NTP") == "[section withheld] NTP"


def test_indented_and_diff_marker_lines_follow_1_0_17():
    for family, (_, prefixes) in FROZEN["indented_marker_prefix"].items():
        platform = next(name for name, value in markers.FAMILIES.items() if value == family)
        marker = markers.line_marker(platform)
        for prefix in prefixes:
            assert markers.marker_line(platform, prefix + "x") == " " + marker
        assert markers.marker_line(platform, "x") == marker
    assert markers.marker_line("cisco_nxos", "\tx") == kmask.NXOS_MARKER
    assert markers.marker_line("exos", " x") == markers.EXOS_MARKER
    assert {"+ " + markers.JUNOS_MARKER, "- " + markers.JUNOS_MARKER} <= set(markers.marker_lines("juniper_junos"))
    assert FROZEN["junos_diff_marker"][0].replace("<sign> ", "") == markers.JUNOS_MARKER


def test_every_platform_has_a_line_marker_and_the_class_markers():
    for platform in PLATFORMS:
        registered = markers.markers(platform)
        assert markers.line_marker(platform) in registered
        assert set(markers.CLASS_MARKERS) <= set(registered)
    assert markers.line_marker("linux") == markers.line_marker("ruckus_zoneflex") == OPAQUE
    assert markers.line_marker("fortios") == OPAQUE and markers.line_marker("cisco_xe") == IOS


def test_placeholders_include_the_standard_value_starts():
    assert set(secret_classes.PLACEHOLDER_STARTS) <= set(markers.PLACEHOLDERS)
    for line in PLACEHOLDER_LINES:
        assert markers.is_placeholder_line(line) and markers.contains_placeholder(line)
    assert markers.contains_placeholder("snmp-server community <REDACTED> RO")
    assert markers.contains_placeholder("username admin secret <vault-secret:admin>")
    assert not markers.is_placeholder_line("snmp-server community <REDACTED> RO")
    assert not markers.contains_placeholder("hostname edge-1")


# -- pass-through of version 1 markers and placeholders ---------------------------------------------------------


@pytest.mark.parametrize("platform", sorted(V1_LINES))
def test_v1_marker_lines_pass_unchanged(platform):
    text = "".join(line + "\n" for line in V1_LINES[platform])
    for layer in (LAYER, Layer()):
        result = project(platform, "config", text, layer=layer)
        assert result.text == text
        assert all(item.kind == "marker" and item.reason == "v1-marker" for item in result.provenance)


@pytest.mark.parametrize("platform", ["cisco_ios", "fortios", "linux", "juniper_junos"])
def test_placeholder_lines_pass_unchanged(platform):
    text = "\n".join(PLACEHOLDER_LINES) + "\n"
    result = project(platform, "config", text, layer=LAYER)
    assert result.text == text
    assert {item.reason for item in result.provenance} == {"placeholder"}


def test_a_stored_v1_record_projects_to_itself():
    result = project("cisco_ios", "config", IOS_V1, layer=LAYER)
    assert result.text == IOS_V1 and result.refused is None
    assert [item.kind for item in result.provenance] == ["same", "marker", "same", "same", "marker", "marker",
                                                          "same", "same"]


def test_a_kept_line_with_a_placeholder_is_hidden_whole():
    text = "hostname <REDACTED:credential#1>\nhostname <vault-secret:name>\nend\n"
    result = project("cisco_ios", "config", text, layer=LAYER)
    assert _lines(result.text) == [IOS, IOS, "end"]
    assert [item.reason for item in result.hidden] == ["placeholder", "placeholder"]


# -- the projection ---------------------------------------------------------------------------------------------


def test_lines_are_kept_or_hidden_with_provenance():
    result = project("cisco_ios", "config", IOS_TEXT, layer=LAYER)
    assert _lines(result.text) == ["hostname edge-1", IOS, "interface Gi0/1", " description uplink", " " + IOS,
                                   " " + IOS, "!", "end"]
    assert result.coverage == "allowlist" and result.refused is None and result.strict_layer == LAYER.strict_layer
    assert [item.source for item in result.hidden] == [(1, 2), (4, 5), (5, 6)]
    assert {item.reason for item in result.hidden} == {"not-allowlisted"}
    assert [item.source for item in result.provenance] == [(number, number + 1) for number in range(8)]


@pytest.mark.parametrize("text", [
    IOS_TEXT,
    IOS_TEXT.replace("\n", "\r\n"),
    IOS_TEXT.rstrip("\n"),
    IOS_TEXT.replace("end\n", ""),
    "",
    "\n\n",
    "hostname <REDACTED>\nend",
])
@pytest.mark.parametrize("platform", ["cisco_ios", "cisco_xe", "linux"])
def test_line_count_and_endings_are_kept(text, platform):
    result = project(platform, "config", text, layer=LAYER)
    source = projection_module.split_lines(text)
    out = projection_module.split_lines(result.text)
    assert len(out) == len(source) == len(result.provenance)
    assert [ending for _, ending in out] == [ending for _, ending in source]


def test_a_refused_stream_hides_every_line_and_names_the_reason():
    result = project("cisco_ios", "config", IOS_TEXT.replace("end\n", ""), layer=LAYER)
    assert result.refused == "frame-missing" and result.coverage == "allowlist"
    assert set(_lines(result.text)) == {IOS, " " + IOS}
    assert {item.reason for item in result.provenance} == {"refused"}


def test_a_platform_or_kind_without_a_grammar_is_hidden_line_by_line():
    for platform, kind in (("linux", "config"), ("ruckus_zoneflex", "config"), ("cisco_ios", "log")):
        result = project(platform, kind, IOS_TEXT, layer=LAYER)
        assert result.coverage == "none" and result.refused is None
        assert all(line in markers.marker_lines(platform) for line in _lines(result.text))
        assert {item.reason for item in result.provenance} == {"no-allowlist"}


def test_the_default_layer_hides_a_platform_without_a_grammar():
    result = project("linux", "config", IOS_TEXT)
    assert result.coverage == "none" and IOS_TEXT.splitlines()[0] not in result.text
    assert LAYER_ID.fullmatch(strict_layer())


def test_values_replace_only_values():
    text = "config system global\n    set hostname fw-1\n    set alias lab-name\n    set admin-port 8443\nend\n"
    result = project("fortios", "config", text, layer=LAYER)
    assert _lines(result.text) == ["config system global", "    set hostname fw-1",
                                   "    set alias " + markers.FORTI_UNCLASSIFIED, "    set admin-port 8443", "end"]
    assert [(item.kind, item.source) for item in result.hidden] == [("values", (2, 3))]


def test_withheld_sections_collapse_into_one_line():
    text = "NTP:\n  Status= Enabled\nWLAN Group:\n  Name= default\n  Member= x\nProtocol Mode= IPv4\n"
    result = project("ruckus_unleashed", "config", text, layer=LAYER)
    assert _lines(result.text) == ["NTP:", "  Status= Enabled", "[section withheld] WLAN Group",
                                   "[section withheld] setting"]
    assert [(item.kind, item.source) for item in result.hidden] == [("withheld", (2, 5)), ("withheld", (5, 6))]


def test_records_and_dropped_lines_are_counted():
    result = project("fabric_engine", "snapshot", FABRIC_TEXT, layer=LAYER)
    assert result.refused is None and result.text == _fabric(
        {"arguments": ["10", "[redacted]", "[redacted]", "0"], "command": "vlan create", "kind": "command", "line": 1,
         "path": []},
        {"arguments": ["10", "[redacted]"], "command": "vlan name", "kind": "command", "line": 3, "path": []},
        {"arguments": [], "command": "no shutdown", "kind": "command", "line": 5,
         "path": [{"kind": "vrf", "key": "[redacted]"}]},
    )
    assert result.unparsed_lines == 3 and [item.source for item in result.dropped] == [(1, 2), (3, 4), (5, 6)]
    assert [(item.kind, item.source) for item in result.provenance] == [("record", (0, 1)), ("record", (2, 3)),
                                                                         ("record", (4, 5))]


def test_a_record_keeps_the_line_ending_of_its_source():
    text = FABRIC_V1.rstrip("\n")
    assert project("fabric_engine", "snapshot", text, layer=LAYER).text == text
    crlf = FABRIC_V1.replace("\n", "\r\n")
    assert project("fabric_engine", "snapshot", crlf, layer=LAYER).text == crlf


def test_a_stored_v1_fabric_projection_projects_to_itself():
    result = project("fabric_engine", "snapshot", FABRIC_V1, layer=LAYER)
    assert result.text == FABRIC_V1 and result.refused is None and not result.dropped


@pytest.mark.parametrize(("platform", "kind", "text"), [
    ("cisco_ios", "config", IOS_TEXT),
    ("cisco_ios", "config", IOS_TEXT.replace("end\n", "")),
    ("cisco_ios", "config", "hostname <REDACTED>\nusername x secret <REDACTED:credential#2>\nend\n"),
    ("cisco_ios", "config", IOS_V1),
    ("fortios", "config", "config system global\n    set alias x\n    set hostname <REDACTED>\nend\n"),
    ("ruckus_unleashed", "config", "NTP:\n  a= b\nWLAN:\n  c= d\n"),
    ("linux", "config", "PermitRootLogin no\n<REDACTED>\n"),
    ("fabric_engine", "snapshot", FABRIC_TEXT),
    ("fabric_engine", "snapshot", FABRIC_TEXT.rstrip("\n")),
    ("fabric_engine", "snapshot", FABRIC_V1),
    ("fabric_engine", "snapshot", "vlan name 10 users\n"),
])
def test_projection_is_idempotent(platform, kind, text):
    once = project(platform, kind, text, layer=LAYER)
    assert project(platform, kind, once.text, layer=LAYER).text == once.text


def test_the_projection_never_adds_content():
    for platform, kind, text in (("cisco_ios", "config", IOS_TEXT), ("fortios", "config", "set alias a b c\n"),
                                 ("linux", "config", IOS_TEXT)):
        result = project(platform, kind, text, layer=LAYER)
        source = _lines(text)
        allowed = set(markers.marker_lines(platform))
        for line, item in zip(_lines(result.text), result.provenance):
            start, end = item.source
            if item.kind == "same":
                assert line == source[start] and end == start + 1
            elif item.kind == "marker":
                assert line in allowed or line == source[start]
            elif item.kind == "values":
                fragments = re.split("|".join(map(re.escape, markers.value_markers(platform))), line)
                assert all(fragment in source[start] for fragment in fragments)


# -- the grammar contract -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("decisions", [
    [keep(0)],                                     # the last line is not decided
    [keep(0), keep(2), keep(1)],                   # out of order
    [keep(0), keep(0), keep(1)],                   # overlap
    [Refusal("x")],                                # not a decision
    [hide(0, 2), hide(2, 4)],                      # past the end
    [keep(0), values(1, "end extra"), keep(2)],    # a values line that adds text
    [keep(0), values(1, IOS + " end"), keep(2)],   # a marker in front of a non-prefix
    [withhold(0, 3, "interface Gi0/1")],           # a withheld name that is not the header
    [hide(0, 3, marker="hostname x")],             # a marker line outside the registry
    [keep(0), record(1, 2, "<REDACTED> leaked"), keep(2)],
])
def test_a_broken_decision_list_refuses_the_stream(decisions):
    layer = Layer((Scripted(decisions),))
    result = project("cisco_ios", "config", "hostname a\nend\nx\n", layer=layer)
    assert result.refused == "grammar-contract"
    assert set(_lines(result.text)) == {IOS}


def _fabric_result(text):
    layer = Layer((Scripted([record(0, 1, text)], ("fabric_engine",), {"verbs": ("vlan name", "shutdown")}),))
    return project("fabric_engine", "config", json.dumps(FABRIC_SOURCE) + "\n", layer=layer)


@pytest.mark.parametrize("text", [
    "vlan name 10 users",                                              # free text
    json.dumps({**FABRIC_SOURCE, "extra": "x"}),                       # an added field
    json.dumps({**FABRIC_SOURCE, "arguments": ["11", '"users"']}),     # a changed argument
    json.dumps({**FABRIC_SOURCE, "arguments": ["10", '"users"', "x"]}),  # an added argument
    json.dumps({**FABRIC_SOURCE, "command": "shutdown"}),              # another public command
    json.dumps({**FABRIC_SOURCE, "command": "[redacted]"}),            # a redacted command
    json.dumps({**FABRIC_SOURCE, "line": "[redacted]"}),               # a number is not a string to redact
    json.dumps({key: value for key, value in FABRIC_SOURCE.items() if key != "command"}),
    json.dumps(FABRIC_SOURCE)[:-1] + ', "command": "vlan name"}',      # a duplicate key
    json.dumps([FABRIC_SOURCE]),
])
def test_a_record_that_is_not_a_projection_of_its_source_refuses_the_stream(text):
    result = _fabric_result(text)
    assert result.refused == "grammar-contract" and json.dumps(FABRIC_SOURCE) not in result.text


@pytest.mark.parametrize("text", [
    json.dumps(FABRIC_SOURCE),
    json.dumps({**FABRIC_SOURCE, "arguments": ["10", "[redacted]"], "path": [{"kind": "vrf", "key": "[redacted]"}]}),
    json.dumps({**FABRIC_SOURCE, "arguments": ["[redacted]"]}),        # a list collapsed into one redacted argument
    json.dumps({"command": "vlan name", "line": 3}),                   # fields left out
])
def test_a_record_shows_source_fields_or_redactions(text):
    result = _fabric_result(text)
    assert result.refused is None and result.text == text + "\n"


def test_a_record_needs_a_public_command_of_the_table():
    source = json.dumps({"arguments": [], "command": "no shutdown", "line": 1}) + "\n"
    for tables, refused in (({"verbs": ("shutdown",)}, None), ({"verbs": ("no",)}, "grammar-contract"),
                            ({"verbs": "no shutdown"}, "grammar-contract"), ({}, "grammar-contract")):
        layer = Layer((Scripted([record(0, 1, source[:-1])], ("fabric_engine",), tables),))
        assert project("fabric_engine", "config", source, layer=layer).refused == refused


def test_a_record_stands_for_one_source_record():
    source = json.dumps(FABRIC_SOURCE) + "\n"
    layer = Layer((Scripted([record(0, 2, json.dumps(FABRIC_SOURCE))], ("fabric_engine",), {"verbs": ("vlan name",)}),))
    assert project("fabric_engine", "config", source * 2, layer=layer).refused == "grammar-contract"


def test_a_withheld_range_starts_at_a_section_header():
    text = "WLAN Group:\n  Name= default\n  Member= x\n"
    layer = Layer((Scripted([keep(0), withhold(1, 3, "setting")], ("ruckus_unleashed",)),))
    assert project("ruckus_unleashed", "config", text, layer=layer).refused == "grammar-contract"
    layer = Layer((Scripted([withhold(0, 3, "WLAN Group")], ("ruckus_unleashed",)),))
    assert project("ruckus_unleashed", "config", text, layer=layer).text == "[section withheld] WLAN Group\n"


class Failing:
    name = "failing"
    platforms = ("cisco_ios",)
    kinds = frozenset({"config"})
    tables = {}

    def __init__(self, lazily):
        self.lazily = lazily

    def decide(self, lines, kind, meta):
        if not self.lazily:
            raise KeyError("grammar bug")
        return (keep(number) if number == 0 else {}["grammar bug"] for number in range(len(lines)))


@pytest.mark.parametrize("lazily", [False, True])
def test_an_exception_of_the_grammar_refuses_the_stream(lazily):
    result = project("cisco_ios", "config", IOS_TEXT, layer=Layer((Failing(lazily),)))
    assert result.refused == "grammar-error" and result.coverage == "allowlist"
    assert set(_lines(result.text)) == {IOS, " " + IOS}
    assert {item.reason for item in result.provenance} == {"refused"}


def test_a_decision_of_a_wrong_type_refuses_the_stream():
    layer = Layer((Scripted([projection_module.Decision("keep", 0, "1", "x"), keep(1), keep(2)]),))
    assert project("cisco_ios", "config", "hostname a\nend\nx\n", layer=layer).refused == "grammar-contract"


def test_values_may_keep_a_placeholder_of_the_source():
    text = "set psksecret ENC <REDACTED>\n"
    layer = Layer((Scripted([values(0, "set psksecret ENC <REDACTED>")]),))
    result = project("cisco_ios", "config", text, layer=layer)
    assert result.text == text and result.refused is None


# -- the strict_layer id ----------------------------------------------------------------------------------------


def test_the_layer_id_names_the_tables():
    base = LAYER.strict_layer
    assert LAYER_ID.fullmatch(base)
    assert Layer((ToyIndented(), ToyFields(), ToySections(), ToyRecords())).strict_layer == base
    assert Layer((ToyIndented(("hostname", "version")), ToyFields(), ToySections(), ToyRecords())).strict_layer != base
    assert Layer((ToyIndented(),)).strict_layer != base


def test_the_layer_id_names_the_platforms_and_kinds():
    base = Layer((ToyIndented(),)).strict_layer
    wider = ToyIndented()
    wider.platforms = ("cisco_ios", "cisco_xe")
    assert Layer((wider,)).strict_layer != base
    other_kinds = ToyIndented()
    other_kinds.kinds = frozenset({"config", "backup"})
    assert Layer((other_kinds,)).strict_layer != base
    reordered = ToyIndented()
    reordered.platforms = ("cisco_xe", "cisco_ios")
    assert Layer((reordered,)).strict_layer == Layer((wider,)).strict_layer
    assert layer_id({"a": {"x": 1, "y": frozenset({"b", "a"})}}) == layer_id({"a": {"y": ["a", "b"], "x": 1}})
    assert layer_id({"a": ("x",)}) != layer_id({"a": ("y",)})


def test_the_layer_id_covers_the_marker_registry(monkeypatch):
    base = layer_id({})
    monkeypatch.setitem(markers.REGISTRY.family_markers, "exos", ("<UNVERIFIED:other>",))
    assert layer_id({}) != base


def test_tables_must_be_json_data():
    with pytest.raises(TypeError):
        layer_id({"a": object()})
    with pytest.raises(TypeError):
        layer_id({1: "a"})


def test_one_grammar_per_platform():
    with pytest.raises(ValueError):
        Layer((ToyIndented(), Scripted([])))
