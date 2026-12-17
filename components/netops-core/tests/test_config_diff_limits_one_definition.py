"""The limits of the line diff have one definition (config_compare); config_stream re-exports it."""

from netops_core import config_compare, config_stream


def test_the_limits_of_the_diff_are_the_same_objects_in_both_modules():
    for name in ("LINE_DIFF_MAX_EDITS", "LINE_DIFF_MAX_WORK", "DIFF_LIMIT_EXCEEDED"):
        assert getattr(config_stream, name) is getattr(config_compare, name), name


def test_the_limits_keep_their_released_values():
    assert config_compare.LINE_DIFF_MAX_EDITS == 3000
    assert config_compare.LINE_DIFF_MAX_WORK == 20_000_000
    assert config_compare.DIFF_LIMIT_EXCEEDED == (
        "configuration diff exceeds its comparison limit (at most 3000 changed lines); output withheld")


def test_the_limit_of_the_diff_is_defined_once_in_the_source():
    import inspect
    assert "LINE_DIFF_MAX_EDITS = " not in inspect.getsource(config_stream)
