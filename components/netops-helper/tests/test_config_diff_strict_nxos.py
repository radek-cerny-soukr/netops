"""NX-OS startup/running comparison in the strict disclosure mode, over the real NXOS-CONFIG lab captures.

The comparison captures store the configuration body without its ``!Command:`` frame (``ComparisonRedactor``
verifies the frame and the line count when it reads the device). The strict view gives the grammar the frame again
and leaves its line out, so a strict comparison shows the allowlisted lines instead of a diff of marker lines.
"""
import pytest

from netops_core import disclosure_strict
from netops_core.disclosure_strict import markers
from netops_core.plugins.cs.read import hcfg
from netops_helper import configuration
from strict_diff_support import HEADER, assert_diff_subset, side
from test_config_nxos_nxos_config import DIFF, _call, _page, env, lab  # noqa: F401
from test_config_strict import STANDARD, STRICT, _in

PLATFORM = "cisco_nxos"
OUTPUT = "untrusted_device_output"


def _whole(env, mode, result):
    """The whole text of a comparison, paged from its snapshot IDs."""
    text, page = result[OUTPUT], result
    while page["next_offset"] is not None:
        page = _page(_in(mode, _call, env, "config_diff", {
            **DIFF, "base_snapshot": result["base_snapshot"], "other_snapshot": result["other_snapshot"],
            "offset": page["next_offset"]}))
        text += page[OUTPUT]
    return text


def _stored(identity):
    snapshot = configuration._SNAPSHOTS[identity]
    return snapshot, snapshot.text.page(0, snapshot.text.total)[0]


@pytest.mark.parametrize("node", ["nexus9300v", "nexus-peer-a"])
def test_strict_startup_running_comparison_projects_the_framed_body(env, lab, node):
    lab(node, same_running_generation=node == "nexus9300v")
    standard = _page(_in(STANDARD, _call, env, "config_diff", DIFF))
    strict = _page(_in(STRICT, _call, env, "config_diff", DIFF))
    assert "strict_layer" not in standard
    assert strict["strict_layer"] == disclosure_strict.strict_layer() and strict["strict_coverage"] == "allowlist"
    assert "strict_refused" not in strict and strict["hidden_lines_compared"] is False
    assert strict["unsaved_changes"] == standard["unsaved_changes"]
    assert strict["comparison_status"] == standard["comparison_status"] == "verified"
    sides = []
    for name in ("base_snapshot", "other_snapshot"):
        snapshot, text = _stored(strict[name])
        assert dict(snapshot.metadata)["comparison_view"] in ("startup", "running")
        assert not text.startswith("!Command:")
        # Without its frame the body is refused by the grammar: every line would be a marker.
        unframed = disclosure_strict.project(PLATFORM, "config", text, {"firmware": list(snapshot.firmware)})
        assert unframed.refused == "missing-header"
        current = side(PLATFORM, text, {"firmware": list(snapshot.firmware), "origin": snapshot.origin}, framed=True)
        visible = [line for line in current.view.splitlines()
                   if line.strip() and not markers.is_hidden_line(PLATFORM, line.strip())]
        assert len(visible) > 10
        assert current.view.count("\n") == text.count("\n")
        # The strict view of the snapshot is the one config_read pages.
        assert configuration._STRICT_VIEWS[strict[name]].text.page(0, len(current.view))[0] == current.view
        sides.append(current)
    strict_text = _whole(env, STRICT, strict)
    standard_text = _whole(env, STANDARD, standard)
    assert_diff_subset(PLATFORM, *sides, strict_text)
    if node == "nexus9300v":
        assert strict["identical"] is standard["identical"] is False
        assert "+  channel-group 140 mode active\n" in strict_text and strict_text.startswith(HEADER)
        assert "+  channel-group 140 mode active\n" in standard_text
    else:
        assert strict["identical"] is standard["identical"] is True and strict_text == standard_text == ""
    # config_read pages the strict view of a comparison snapshot with the same frame.
    page = _page(_in(STRICT, _call, env, "config_read", {
        "target": "router-b", "platform": PLATFORM, "section": "all", "include_all": True, "redaction": "full",
        "snapshot_id": strict["other_snapshot"]}))
    assert "strict_refused" not in page and page["content_sha256"] == configuration.content_digest(
        configuration._STRICT_VIEWS[strict["other_snapshot"]].text)
    assert hcfg.config_visibility__NXOS_FRAME.strip() not in page[OUTPUT]
