"""Section completeness (Core module `completeness`): expected values are pinned literals taken from the
1.0.23 Auditor collector (missing_sections, completeness_finding, _auxiliary_visibility, _has)."""
import pytest

from netops_core import completeness
from netops_core.api import CollectError

EXOS = "# Module vlan configuration.\nconfigure vlan\n# Module ports configuration.\n"
PREFIX, SUFFIX = "# Module ", " configuration."


def missing(statements, required):
    return completeness.missing_by_header(statements, required, "exos", PREFIX, SUFFIX)


def test_missing_sections_keep_the_order_of_the_request_and_name_each_once():
    assert missing(EXOS.splitlines(), ("ports", "vlan", "stp", "vlan", "stp")) == ("stp",)
    assert missing(EXOS.splitlines(), ("stp", "acl", "stp")) == ("stp", "acl")


def test_a_complete_dump_misses_nothing_and_blanks_are_ignored():
    assert missing(["# Module   vlan   configuration.  "], ("vlan",)) == ()
    assert missing([], ()) == ()


def test_a_section_must_end_with_the_suffix_to_count():
    assert missing(["# Module vlan"], ("vlan",)) == ("vlan",)


def test_a_section_written_as_the_dump_opens_it_is_refused_with_the_collector_text():
    with pytest.raises(CollectError) as caught:
        missing(EXOS.splitlines(), ("# Module vlan configuration.",))
    assert str(caught.value) == (
        "required section includes the platform exos header (# Module <section> configuration.);"
        " the check needs the section alone")


def test_a_blank_required_section_is_refused():
    with pytest.raises(CollectError) as caught:
        missing([], (" ",))
    assert str(caught.value) == "required section must be a non-empty string, got str"


def test_the_finding_names_the_missing_sections_and_the_unterminated_line():
    assert completeness.completeness_finding("sw1", ("a", "b"), "x y") == {
        "object_key": "snapshot/sw1", "section": "snapshot", "line": 0,
        "evidence": {"missing_count": 2, "missing_sections": "a, b", "unterminated_line": "x y"}}
    assert completeness.completeness_finding("sw1", [], "l") == {
        "object_key": "snapshot/sw1", "section": "snapshot", "line": 0,
        "evidence": {"missing_count": 0, "missing_sections": "", "unterminated_line": "l"}}


def test_a_complete_snapshot_has_no_finding_and_a_blank_device_is_refused():
    assert completeness.completeness_finding("sw1", (), None) is None
    with pytest.raises(CollectError) as caught:
        completeness.completeness_finding(" ", ("a",))
    assert str(caught.value) == "device must be a non-empty string, got str"


@pytest.mark.parametrize("reason, state", [
    ("", "visible"), (None, "visible"), ("permission-denied", "hidden"), ("command-unavailable", "not-supported"),
    ("output-limit", "incomplete"), ("truncated", "incomplete")])
def test_auxiliary_visibility_by_reason(reason, state):
    visibility = completeness.auxiliary_visibility(reason)
    assert (visibility.state, visibility.reason) == (state, reason or "auxiliary-output")


class Item:
    def __init__(self, mode):
        self.mode = mode


class Tree:
    def __init__(self, *modes):
        self.modes = modes

    def matching(self, *words):
        return [Item(mode) for mode in self.modes]


@pytest.mark.parametrize("modes, expected", [((), False), (("set",), True), (("unset",), False), (("unset", "set"), True)])
def test_has_is_true_for_a_set_line(modes, expected):
    assert completeness.has(Tree(*modes), "a") is expected


def test_normalized_and_section_name():
    assert completeness.normalized(" a\tb\n c ") == "a b c"
    assert completeness.section_name("config  y ", "config ", "") == "y"
    assert completeness.section_name("# Module a configuration.", PREFIX, SUFFIX) == "a"
    assert completeness.section_name("x", "config ", "") == ""
