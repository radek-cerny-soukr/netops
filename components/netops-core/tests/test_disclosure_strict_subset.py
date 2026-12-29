"""assert_subset and its companions (netops_core.disclosure_strict.subset): every kind of strict line passes when
it is what the plan allows and is refused otherwise; idempotence; stored version 1 records.  The projections
come from the small grammars of the frame tests."""
from __future__ import annotations

import json

import pytest

import test_disclosure_strict as frame
from netops_core.disclosure_strict import (
    Layer, Provenance, SubsetError, assert_idempotent, assert_projection, assert_stored_v1, assert_subset, drop, hide,
    keep, markers, project, record, subset_violations, values, withhold,
)
from netops_core.disclosure_strict.projection import Projection
from netops_core.plugins.cs.disclosure import kmask

LAYER = frame.LAYER
IOS = kmask.IOS_MARKER


def _p(kind, start=0, end=None, reason="r"):
    return Provenance(kind, (start, start + 1 if end is None else end), reason)


def _bad(std, strict, provenance, platform="cisco_ios", **kwargs):
    return subset_violations(std, strict, provenance, platform=platform, **kwargs)


# -- projections of the frame grammars pass -------------------------------------------------------------------


@pytest.mark.parametrize(("platform", "kind", "text"), [
    ("cisco_ios", "config", frame.IOS_TEXT),
    ("cisco_ios", "config", frame.IOS_TEXT.replace("end\n", "")),
    ("cisco_ios", "config", "hostname <REDACTED>\nusername x secret <REDACTED:credential#2>\r\nend\r\n"),
    ("fortios", "config", "config system global\n    set alias x\n    set hostname <REDACTED>\nend\n"),
    ("ruckus_unleashed", "config", "NTP:\n  a= b\nWLAN:\n  c= d\n"),
    ("linux", "config", "PermitRootLogin no\n<REDACTED>\n"),
    ("fabric_engine", "snapshot", frame.FABRIC_TEXT),
    ("fabric_engine", "snapshot", frame.FABRIC_TEXT.rstrip("\n")),
    ("cisco_ios", "config", ""),
])
def test_projections_of_the_frame_grammars_are_subsets_and_idempotent(platform, kind, text):
    result = assert_projection(platform, kind, text, layer=LAYER)
    assert result.text == project(platform, kind, text, layer=LAYER).text


@pytest.mark.parametrize(("platform", "kind", "text"), [
    ("cisco_ios", "config", frame.IOS_V1),
    ("fabric_engine", "snapshot", frame.FABRIC_V1),
    ("ruckus_unleashed", "config", "NTP:\n  a= b\n[section withheld] WLAN\n"),
    ("fortios", "config", "config x\n    edit <UNVERIFIED:unclassified-field>\n        set a <UNVERIFIED:unclassified-field>\nend\n"),
])
def test_stored_v1_records_project_to_themselves(platform, kind, text):
    assert_projection(platform, kind, text, layer=LAYER, stored_v1=True)
    assert_stored_v1(platform, kind, text, layer=LAYER)


def test_a_stored_record_that_is_changed_by_the_projection_is_refused():
    with pytest.raises(SubsetError, match="stored version 1"):
        assert_stored_v1("cisco_ios", "config", frame.IOS_TEXT, layer=LAYER)


def test_idempotence_fails_for_a_grammar_that_projects_its_own_output_again():
    class Shrinking:
        name = "shrinking"
        platforms = ("cisco_ios",)
        kinds = frozenset({"config"})
        tables = {}

        def decide(self, lines, kind, meta):
            return [values(0, lines[0][:-1] + IOS)] + [keep(n) for n in range(1, len(lines))] if lines and len(lines[0]) > 1 \
                else [keep(n) for n in range(len(lines))]

    with pytest.raises(SubsetError, match="idempotent"):
        assert_idempotent("cisco_ios", "config", "hostname-abcdef\n", layer=Layer((Shrinking(),)))


# -- same -----------------------------------------------------------------------------------------------------


def test_same_passes_for_an_equal_line_and_refuses_a_changed_one():
    assert not _bad("a\nb\n", "a\nb\n", [_p("same", 0), _p("same", 1)])
    assert _bad("a\nb\n", "a\nc\n", [_p("same", 0), _p("same", 1)])


def test_same_refuses_a_changed_line_ending():
    assert _bad("a\r\n", "a\n", [_p("same")])
    assert _bad("a\n", "a", [_p("same")])


# -- marker ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("platform", "line"), [
    ("cisco_ios", IOS), ("cisco_ios", " " + IOS), ("cisco_nxos", kmask.NXOS_MARKER),
    ("juniper_junos", "+ " + markers.JUNOS_MARKER), ("fortios", markers.OPAQUE_LINE),
    ("linux", markers.LOG_BODY), ("cisco_ios", "<REDACTED>"), ("cisco_ios", "  ********"),
])
def test_marker_passes_for_a_registry_marker_of_the_platform(platform, line):
    assert not _bad("secret text\n", line + "\n", [_p("marker")], platform)


@pytest.mark.parametrize(("platform", "line"), [
    ("cisco_ios", kmask.NXOS_MARKER),          # a marker of another platform
    ("cisco_ios", "<UNVERIFIED:invented>"),
    ("cisco_ios", "secret text"),                # the source itself is not a marker
    ("cisco_ios", IOS + " secret"),
    ("cisco_ios", ""),
])
def test_marker_refuses_a_line_that_is_not_in_the_registry(platform, line):
    assert _bad("secret text\n", line + "\n", [_p("marker")], platform)


def test_marker_with_a_command_needs_the_command_in_the_source():
    source = "        set a secret\n"
    line = "        set a " + markers.FORTI_UNSUPPORTED + "\n"
    assert not _bad(source, line, [_p("marker")], "fortios")
    assert _bad("secret text\n", line, [_p("marker")], "fortios")
    assert _bad("        set b secret\n", line, [_p("marker")], "fortios")
    assert _bad(source, "    set a " + markers.FORTI_UNSUPPORTED + "\n", [_p("marker")], "fortios")


def test_marker_passes_a_source_line_that_is_already_a_marker():
    assert not _bad(" " + IOS + "\n", " " + IOS + "\n", [_p("marker")])


# -- values ---------------------------------------------------------------------------------------------------

_FORTI = "    set name abc def\n"


@pytest.mark.parametrize("text", [
    "    set name " + markers.FORTI_UNCLASSIFIED + "\n",
    "    set " + markers.FORTI_UNCLASSIFIED + " abc def\n",
    "    set name abc " + markers.FORTI_UNCLASSIFIED + "\n",
    "    set name " + markers.FORTI_UNCLASSIFIED + " def\n",
])
def test_values_pass_when_fragments_follow_the_source(text):
    assert not _bad(_FORTI, text, [_p("values")], "fortios")


@pytest.mark.parametrize("text", [
    "    set name abc def\n",                                          # nothing replaced
    "    set name xyz " + markers.FORTI_UNCLASSIFIED + "\n",          # a fragment not in the source
    "set name " + markers.FORTI_UNCLASSIFIED + "\n",                   # the first fragment is not a prefix
    "    set name " + markers.FORTI_UNCLASSIFIED + " ghi\n",           # the last fragment is not a suffix
    "    set name def " + markers.FORTI_UNCLASSIFIED + " abc\n",       # fragments out of order
    "    set name " + markers.FORTI_UNCLASSIFIED + "\n    set x y\n",   # two lines
    "    set name <UNVERIFIED:invented>\n",
])
def test_values_refuse_what_is_not_a_masked_form_of_the_source(text):
    assert _bad(_FORTI, text, [_p("values")], "fortios")


# -- withheld -------------------------------------------------------------------------------------------------


def test_withheld_passes_for_the_name_of_the_source_header():
    source = "WLAN Group:\n  a= b\n  c= d\nsetting x\n"
    assert not _bad(source, "[section withheld] WLAN Group\n[section withheld] setting\n",
                    [_p("withheld", 0, 3), _p("withheld", 3, 4)], "ruckus_unleashed")


@pytest.mark.parametrize("text", [
    "[section withheld] Other\n",
    "[section withheld] WLAN Group:\n",
    "[section withheld]\n",
    "WLAN Group:\n",
    "[section withheld] WLAN Group",                                    # the line ending of the source is lost
])
def test_withheld_refuses_another_name_or_form(text):
    assert _bad("WLAN Group:\n  a= b\n", text, [_p("withheld", 0, 2)], "ruckus_unleashed")


def test_withheld_must_end_before_the_next_header():
    source = "WLAN:\n  a= b\n\n  c= d\nNTP:\n  e= f\n"
    assert not _bad(source, "[section withheld] WLAN\nNTP:\n  e= f\n",
                    [_p("withheld", 0, 4), _p("same", 4), _p("same", 5)], "ruckus_unleashed")
    assert _bad(source, "[section withheld] WLAN\n", [_p("withheld", 0, 6)], "ruckus_unleashed")
    assert _bad("WLAN:\nNTP:\n", "[section withheld] WLAN\n", [_p("withheld", 0, 2)], "ruckus_unleashed")


def test_withheld_must_start_at_a_header():
    assert _bad("  a= b\n", "[section withheld] setting\n", [_p("withheld", 0, 1)], "ruckus_unleashed")


# -- record ---------------------------------------------------------------------------------------------------

_SOURCE = json.dumps(frame.FABRIC_SOURCE, sort_keys=True)
_VERBS = ("vlan name", "shutdown")


@pytest.mark.parametrize("text", [
    _SOURCE,
    json.dumps({**frame.FABRIC_SOURCE, "arguments": ["10", "[redacted]"], "path": [{"kind": "vrf", "key": "[redacted]"}]}),
    json.dumps({**frame.FABRIC_SOURCE, "arguments": ["[redacted]"]}),
    json.dumps({"command": "vlan name", "line": 3}),
])
def test_record_passes_for_source_fields_and_redactions(text):
    assert not _bad(_SOURCE + "\n", text + "\n", [_p("record")], "fabric_engine", verbs=_VERBS)


@pytest.mark.parametrize("text", [
    "vlan name 10 users",
    json.dumps({**frame.FABRIC_SOURCE, "extra": "x"}),
    json.dumps({**frame.FABRIC_SOURCE, "arguments": ["11", '"users"']}),
    json.dumps({**frame.FABRIC_SOURCE, "command": "[redacted]"}),
    json.dumps({**frame.FABRIC_SOURCE, "command": "vlan create"}),
    json.dumps({**frame.FABRIC_SOURCE, "arguments": ["<REDACTED>", "x"]}),
    json.dumps([frame.FABRIC_SOURCE]),
])
def test_record_refuses_what_is_not_a_projection_of_the_source_record(text):
    assert _bad(_SOURCE + "\n", text + "\n", [_p("record")], "fabric_engine", verbs=_VERBS)


def test_record_needs_a_public_command():
    line = _SOURCE + "\n"
    assert not _bad(line, line, [_p("record")], "fabric_engine", verbs=("vlan name",))
    assert _bad(line, line, [_p("record")], "fabric_engine", verbs=("shutdown",))
    assert _bad(line, line, [_p("record")], "fabric_engine")
    no = json.dumps({"command": "no shutdown", "arguments": []}) + "\n"
    assert not _bad(no, no, [_p("record")], "fabric_engine", verbs=("shutdown",))


def test_record_takes_the_verbs_of_the_layer_grammar():
    assert_projection("fabric_engine", "snapshot", frame.FABRIC_TEXT, layer=LAYER)
    result = project("fabric_engine", "snapshot", frame.FABRIC_TEXT, layer=LAYER)
    with pytest.raises(SubsetError):
        assert_subset(frame.FABRIC_TEXT, result.text, result, platform="fabric_engine")


# -- dropped --------------------------------------------------------------------------------------------------


def test_dropped_count_must_match_unparsed_lines():
    result = project("fabric_engine", "snapshot", frame.FABRIC_TEXT, layer=LAYER)
    assert result.unparsed_lines == 3
    kwargs = {"platform": "fabric_engine", "verbs": ("vlan create", "vlan name", "shutdown")}
    assert not subset_violations(frame.FABRIC_TEXT, result.text, result, unparsed_lines=3, **kwargs)
    assert subset_violations(frame.FABRIC_TEXT, result.text, result, unparsed_lines=2, **kwargs)
    assert subset_violations(frame.FABRIC_TEXT, result.text, result, unparsed_lines=4, **kwargs)


def test_a_dropped_line_that_is_not_accounted_for_is_refused():
    text = "a\nb\n"
    assert not _bad(text, "a\n", [_p("same", 0)], dropped=[Provenance("dropped", (1, 2), "x")])
    assert _bad(text, "a\n", [_p("same", 0)])                                       # line 1 lost
    assert _bad(text, "a\n", [_p("same", 0)], dropped=[Provenance("same", (1, 2), "x")])


# -- ranges ---------------------------------------------------------------------------------------------------


def test_ranges_must_be_disjoint_monotonic_and_complete():
    text = "a\nb\nc\n"
    same = [_p("same", n) for n in range(3)]
    assert not _bad(text, text, same)
    assert _bad(text, "a\nb\nb\n", [_p("same", 0), _p("same", 1), _p("same", 1)])     # overlap
    assert _bad(text, "a\nc\nb\n", [same[0], same[2], same[1]])                       # not monotonic
    assert _bad(text, "a\nc\n", [same[0], same[2]])                                   # a gap
    assert _bad(text, "a\nb\n", same[:2])                                             # the tail is missing
    assert _bad(text, "a\nb\nc\nd\n", [*same, _p("same", 3)])                         # beyond the source
    assert _bad(text, text, [Provenance("same", (1, 1), "x"), same[1], same[2]])      # an empty range
    assert _bad(text, "a\nb\n", same)                                                 # more provenance than lines


def test_an_unknown_kind_is_refused():
    assert _bad("a\n", "a\n", [_p("kept")])


def test_a_range_of_several_lines_is_only_for_withheld():
    assert _bad("a\nb\n", "a\n", [_p("same", 0, 2)])
    assert _bad("a\nb\n", IOS + "\n", [_p("marker", 0, 2)])


def test_assert_subset_raises_with_the_violations_and_takes_a_projection():
    result = project("cisco_ios", "config", frame.IOS_TEXT, layer=LAYER)
    assert_subset(frame.IOS_TEXT, result.text, result, platform="cisco_ios")
    with pytest.raises(SubsetError, match="differs from the source"):
        assert_subset(frame.IOS_TEXT, result.text.replace("edge-1", "edge-2"), result, platform="cisco_ios")
    assert issubclass(SubsetError, AssertionError)


def test_a_forged_projection_is_refused():
    forged = Projection("snmp-server community public-text RO\n", (_p("marker"),), (), "x", "allowlist")
    with pytest.raises(SubsetError):
        assert_subset("snmp-server community public-text RO\n", forged.text, forged, platform="cisco_ios")
