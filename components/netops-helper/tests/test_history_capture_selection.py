"""history_capture names its kinds before the inventory is walked (issue 23 R5).

An unknown kind refuses the whole call with the argument error of the other input checks (-32602, field kinds),
whatever the inventory holds. Valid kinds over an empty inventory or a filter without a match keep the empty,
complete page.
"""

from history_support import error, exos, history, structured  # noqa: F401

EMPTY_SELECTION = {"matched": 0, "returned": 0, "remaining": 0, "next_after": None, "unverified": 0}


def refused(result):
    text = error(result)
    assert "-32602" in text and "-32603" not in text and "kinds" in text, text
    return text


def test_unknown_kind_is_refused_with_an_empty_inventory(history):
    """RED before the fix: complete with matched 0."""
    history.configure()
    refused(history.call("history_capture", {"kinds": ["unlisted"]}))
    assert history.calls == []


def test_unknown_kind_is_refused_when_the_filter_selects_nothing(history):
    """RED before the fix: no target reaches the planner, so the name was never checked."""
    history.configure(exos("exos-a", 10))
    refused(history.call("history_capture", {"groups": ["router"], "kinds": ["unlisted"]}))
    refused(history.call("history_capture", {"targets": ["nobody"], "kinds": ["mac", "unlisted"]}))
    assert history.calls == []


def test_unknown_kind_is_refused_with_an_enrolled_target(history):
    history.configure(exos("exos-a", 10))
    refused(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["unlisted"]}))
    refused(history.call("history_capture", {"kinds": ["default", "unlisted"]}))
    assert history.calls == []


def test_valid_kinds_over_an_empty_inventory_keep_the_empty_complete_page(history):
    history.configure()
    for arguments in ({}, {"kinds": ["mac"]}, {"kinds": ["default", "lag"]}):
        result = structured(history.call("history_capture", arguments))
        assert result["status"] == "complete", result
        assert result["selection"] == EMPTY_SELECTION
        assert result["devices"] == [] and result["pending"] == []
    assert history.calls == []


def test_valid_kinds_with_a_filter_without_a_match_keep_the_empty_complete_page(history):
    history.configure(exos("exos-a", 10))
    result = structured(history.call("history_capture", {"groups": ["router"], "kinds": ["mac"]}))
    assert result["status"] == "complete", result
    assert result["selection"] == EMPTY_SELECTION
    assert result["devices"] == [] and result["pending"] == []
    assert history.calls == []
