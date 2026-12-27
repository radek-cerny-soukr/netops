"""Junos comparisons read from the device (``rollback:<n>``, ``candidate``) in the strict disclosure mode.

The real compare of rollback 4 and the DERIVED compare with changed secrets of test_config_junos_junos_config go
through the real bridge, proxy, server and engine with the SSH exec backend replaced. The strict answer is the
standard answer with the device diff projected by the Junos comparison grammar (a hidden line keeps its sign) and
its line counts counted over the projected lines; an answer without a projected text has no counts.
"""
import pytest

from netops_core import disclosure_strict
from netops_core.disclosure_strict import markers
from netops_helper import config_visibility, engine
from test_config_junos_junos_config import (CANDIDATE, COMPARE_4, COMPARE_EMPTY, COMPARE_SECRET, SENTINEL,
                                            CandidateShell, _assert_clean, _call, _ok, env)  # noqa: F401
from test_config_strict import STANDARD, STRICT, _in

PLATFORM = "juniper_junos_els"
OUTPUT = "untrusted_device_output"
COUNTS = ("added_lines", "removed_lines", "hidden_added_lines", "hidden_removed_lines", "unparsed_lines")
# Fields the strict answer computes from the projected text.
PROJECTED = {OUTPUT, "identical", "content_changed", *COUNTS}
# DERIVED from COMPARE_SECRET: only the password of root changes, a line both modes hide.
COMPARE_HIDDEN = COMPARE_SECRET[COMPARE_SECRET.index("[edit system root-authentication]"):
                                COMPARE_SECRET.index("[edit system login]")]
# Unknown line shape (a statement without its ';'): the standard answer has counts and no text.
COMPARE_UNPARSED = "[edit system]\n+  host-name host03\n"


def _compare(env, mode, base="rollback:4", other="running", **options):
    return _ok(_in(mode, _call, env, "config_diff", {"target": "sw-b", "platform": PLATFORM, "base_snapshot": base,
                                                     "other_snapshot": other, **options}))


def _assert_projected(standard, strict):
    projection = disclosure_strict.project(PLATFORM, "diff", standard[OUTPUT])
    assert projection.refused is None and strict[OUTPUT] == projection.text
    disclosure_strict.assert_subset(standard[OUTPUT], strict[OUTPUT], projection, platform=PLATFORM)
    # Every hidden line keeps the sign of its source line.
    for before, after in zip(standard[OUTPUT].splitlines(), strict[OUTPUT].splitlines(), strict=True):
        assert after[:1] == before[:1] or before[:1] not in ("+", "-")
    assert "strict_layer" not in standard and strict["strict_layer"] == disclosure_strict.strict_layer()
    assert strict["strict_coverage"] == "allowlist" and "strict_refused" not in strict
    assert {key: value for key, value in strict.items() if key not in PROJECTED | {"strict_layer", "strict_coverage"}} \
        == {key: value for key, value in standard.items() if key not in PROJECTED}
    # The counts are those of the signed lines of the strict text: a hidden line is a marker line.
    lines = strict[OUTPUT].splitlines()
    counts = {f"{hidden}{name}_lines": sum(line[:1] == sign and (not hidden or markers.JUNOS_MARKER in line)
                                           for line in lines)
              for hidden in ("", "hidden_") for name, sign in (("added", "+"), ("removed", "-"))}
    assert {key: strict[key] for key in COUNTS} == {**counts, "unparsed_lines": 0}
    changed = bool(counts["added_lines"] or counts["removed_lines"])
    assert strict["identical"] is not changed and strict["content_changed"] is changed
    _assert_clean(strict)
    return projection


@pytest.mark.parametrize("compare", ["rollback-4", "secret", "hidden", "empty"])
def test_strict_rollback_comparison_is_projected_with_the_comparison_grammar(env, compare):
    env["wire"].compare = {"rollback-4": COMPARE_4, "secret": COMPARE_SECRET, "hidden": COMPARE_HIDDEN,
                           "empty": COMPARE_EMPTY}[compare]
    standard = _compare(env, STANDARD)
    strict = _compare(env, STRICT)
    projection = _assert_projected(standard, strict)
    if compare == "rollback-4":
        # The host name is a public statement: the strict answer is the standard one.
        assert strict[OUTPUT] == standard[OUTPUT] == "[edit system]\n-  host-name host01;\n+  host-name host02;\n"
    elif compare == "secret":
        hidden = [line for line in strict[OUTPUT].splitlines() if markers.JUNOS_MARKER in line]
        assert projection.hidden and hidden
        assert {line[:2] for line in hidden} >= {"+ ", "- "}
        assert "-  host-name host01;\n+  host-name host02;\n" in strict[OUTPUT]
        assert SENTINEL not in strict[OUTPUT] and "user03" not in strict[OUTPUT]
        assert "user03" in standard[OUTPUT]
        # The standard counts classify the device lines (two masked passwords added); the strict counts are the
        # marker lines of the projection (the block of the new user and the syslog host as well).
        assert (standard["hidden_added_lines"], standard["hidden_removed_lines"]) == (2, 1)
        assert strict["hidden_added_lines"] > standard["hidden_added_lines"]
    elif compare == "hidden":
        # A change confined to a hidden line: its signs, nothing of the line.
        marker = markers.JUNOS_MARKER
        assert strict[OUTPUT] == f"[edit system root-authentication]\n- {marker}\n+ {marker}\n"
        assert strict["identical"] is False and strict["hidden_added_lines"] == strict["hidden_removed_lines"] == 1
        assert standard[OUTPUT] != strict[OUTPUT] and SENTINEL not in strict[OUTPUT]
    else:
        assert strict[OUTPUT] == "" and strict["identical"] is True


@pytest.mark.parametrize("base, other", [("candidate", "running"), ("running", "candidate")])
def test_strict_candidate_comparison_is_projected(env, base, other):
    env["monkeypatch"].setattr(engine.core_session, "Session", lambda *args, **kwargs: CandidateShell(CANDIDATE))
    standard = _compare(env, STANDARD, base, other)
    strict = _compare(env, STRICT, base, other)
    _assert_projected(standard, strict)


def test_strict_rollback_comparison_over_the_byte_limit_is_withheld(env):
    env["wire"].compare = COMPARE_SECRET
    standard = _compare(env, STANDARD, limit=48000)
    size = len(disclosure_strict.project(PLATFORM, "diff", standard[OUTPUT]).text.encode())
    assert size > len(standard[OUTPUT].encode())
    # A limit the standard text fits and the strict text does not: the strict answer has no text.
    limit = len(standard[OUTPUT].encode())
    assert _compare(env, STANDARD, limit=limit)[OUTPUT] == standard[OUTPUT]
    strict = _compare(env, STRICT, limit=limit)
    assert OUTPUT not in strict and "identical" not in strict and "added_lines" not in strict
    assert strict["comparison_complete"] is False and strict["missing"] == ["difference_too_large"]
    assert strict["strict_layer"] == disclosure_strict.strict_layer()


def test_strict_comparison_without_a_projected_text_has_no_counts(env):
    env["wire"].probe, env["wire"].compare = "Count: 0 lines\n", COMPARE_UNPARSED
    standard = _compare(env, STANDARD)
    assert OUTPUT not in standard and standard["missing"] == ["difference_unparsed"]
    assert standard["added_lines"] == standard["unparsed_lines"] == 1
    strict = _compare(env, STRICT)
    assert not set(COUNTS) & set(strict) and OUTPUT not in strict and "identical" not in strict
    assert {key: value for key, value in strict.items() if key not in ("strict_layer", "strict_coverage")} \
        == {key: value for key, value in standard.items() if key not in COUNTS}
    # The standard answer is unchanged by the strict one.
    assert _compare(env, STANDARD) == standard


def test_strict_comparison_refused_by_the_grammar_has_no_counts(env):
    env["wire"].compare = COMPARE_SECRET
    standard = _compare(env, STANDARD)
    # The grammar refuses a line it cannot verify (here a denial line, which the device answer never passes on).
    refused = {**standard, OUTPUT: standard[OUTPUT] + "/* ACCESS-DENIED */\n"}
    strict = config_visibility._strict_comparison(refused, PLATFORM, [], 48000)
    assert strict["strict_refused"] == "unverified-format" and not set(COUNTS) & set(strict)
    assert "identical" not in strict and "content_changed" not in strict
    assert strict["comparison_complete"] is False and strict["missing"] == ["difference_unverified"]
    assert set(strict[OUTPUT].splitlines()) == {markers.JUNOS_MARKER}
