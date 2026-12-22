"""Regressions for module provenance in native ExtremeXOS differences."""

from difflib import unified_diff
from pathlib import Path

import pytest

from netops_core.plugins.xt.identity.exos_config import difference_lines


FIXTURES = Path(__file__).parent / "fixtures" / "exos-ssh-key-order"
CAPTURE = (FIXTURES / "saved-diff.txt").read_text()
HEADER = CAPTURE.split("@@", 1)[0]
SSH = "# Module exsshd configuration."
UPM = "# Module upm configuration."
KEY = next(line[1:] for line in CAPTURE.splitlines() if line.startswith("-create"))
BINDING = next(line[1:] for line in CAPTURE.splitlines() if line.startswith("-configure"))


def _diff(before, after):
    lines = list(unified_diff(before, after, lineterm="", n=max(len(before), len(after))))
    return HEADER + "\n".join(lines[2:]) + "\n"


def test_reordered_key_records_in_the_real_derived_diff_are_ignored():
    assert difference_lines(CAPTURE, "startup.cfg") == ()


@pytest.mark.parametrize("line", [KEY.replace("0001=", "1111="), KEY + " ", BINDING + " "])
def test_key_records_must_match_byte_for_byte(line):
    original = BINDING if line.startswith("configure ") else KEY
    assert difference_lines(_diff([SSH, original], [SSH, line]), "startup.cfg") == ("-" + original, "+" + line)


def test_same_key_text_moved_between_upm_profiles_with_embedded_module_comments():
    before = [UPM, "create upm profile first", SSH, KEY, ".", "create upm profile second", SSH, "."]
    after = [UPM, "create upm profile first", SSH, ".", "create upm profile second", SSH, KEY, "."]
    assert difference_lines(_diff(before, after), "startup.cfg") == ("-" + KEY, "+" + KEY)


def test_move_with_one_occurrence_in_another_module_is_retained():
    diff = HEADER + "@@ -1,5 +1,5 @@\n " + SSH + "\n-" + KEY + "\n #\n " + UPM + "\n #\n+" + KEY + "\n"
    assert difference_lines(diff, "startup.cfg") == ("-" + KEY, "+" + KEY)


def test_reordering_in_exsshd_does_not_cancel_identical_upm_changes():
    upm_move = f" {UPM}\n create upm profile first\n-{KEY}\n .\n create upm profile second\n+{KEY}\n .\n"
    diff = CAPTURE.replace("@@ -1,12 +1,12 @@", "@@ -1,18 +1,18 @@") + upm_move
    assert difference_lines(diff, "startup.cfg") == ("-" + KEY, "+" + KEY)


@pytest.mark.parametrize("start", ["@@ -160,12 +160,12 @@", "@@ -1,12 +160,12 @@"])
def test_a_gap_in_either_configuration_cannot_establish_provenance(start):
    diff = CAPTURE.replace("@@ -1,12 +1,12 @@", start)
    assert difference_lines(diff, "startup.cfg") == ("-" + KEY, "-" + BINDING, "+" + KEY, "+" + BINDING)


def test_zero_context_preserves_all_signed_lines():
    diff = (FIXTURES / "saved-diff-context-zero.txt").read_text()
    assert difference_lines(diff, "startup.cfg") == ("-" + KEY, "-" + BINDING, "+" + KEY, "+" + BINDING)


# --- the counted comparison shared by Admin, Helper and Auditor (exos-opravy-r4 point 5) -------------------------------

def test_the_counted_comparison_command_adds_the_filter():
    from netops_core.plugins.xt.identity.exos_config import counted_comparison_command

    assert counted_comparison_command("primary.cfg") == "show configuration difference primary context 256 | count"
    assert counted_comparison_command("site-a") == "show configuration difference site-a context 256 | count"


@pytest.mark.parametrize("answer,body", [
    ("Total lines: 0\n", ""),
    ("Total lines: 0", ""),
    ("--- a\n+x\nTotal lines: 2\n", "--- a\n+x\n"),
    ("--- a\r\n+x\r\nTotal lines: 2\r\n", "--- a\r\n+x\r\n"),
])
def test_a_counted_answer_gives_its_comparison(answer, body):
    from netops_core.plugins.xt.identity.exos_config import counted_body

    assert counted_body(answer) == body


@pytest.mark.parametrize("answer", [
    "",                                  # X440-G2 exec without the filter above about 8 KB
    "\n",
    "--- a\n+x\n",                       # the comparison without its count (no filter)
    "--- a\nTotal lines: 2\n",           # a cut answer
    "--- a\n+x\nTotal lines: 1\n",
    "Total lines: 01\n",
    "Total lines: -1\n",
    "%% Invalid input detected at '^' marker.\n",
])
def test_an_answer_without_its_matching_count_is_never_no_difference(answer):
    from netops_core.plugins.xt.identity.exos_config import IncompleteComparison, counted_body

    with pytest.raises(IncompleteComparison):
        counted_body(answer)
    assert issubclass(IncompleteComparison, ValueError)
