"""Compare the Fortinet plugin with the strict projections of release 1.0.23, pinned on captured standard text."""

import json
from pathlib import Path

import pytest

from netops_core.disclosure import strict_markers as markers
from netops_core.disclosure.strict_projection import Layer
from netops_core.disclosure.strict_subset import assert_projection
from netops_core.plugins.ft.disclosure import forti, log_fortios

from ft_parity import canon, digest
from ft_parity_expected import DISCLOSURE

TESTS = Path(__file__).parent
FIXTURES = TESTS / "fixtures/disclosure-strict/forti"
MANIFEST = json.loads((FIXTURES / "manifest-standard.json").read_text(encoding="utf-8"))
CAPTURES = [row for row in MANIFEST["outputs"] if "file" in row]
PLUGIN = Layer((*forti.GRAMMARS, log_fortios.GRAMMAR), markers=forti.REGISTRY)


def check_projection(platform, kind, standard, expected, meta=None):
    result = assert_projection(platform, kind, standard, layer=PLUGIN, meta=meta)
    assert digest(result) == expected
    return result


def test_every_capture_is_pinned():
    assert sorted(row["name"] for row in CAPTURES) == sorted(DISCLOSURE["complete"])


@pytest.mark.parametrize("entry", CAPTURES, ids=lambda row: row["name"])
def test_complete_capture(entry):
    standard = (FIXTURES / entry["file"]).read_text(encoding="utf-8")
    result = check_projection(entry["platform"], entry["kind"], standard, DISCLOSURE["complete"][entry["name"]],
                              {"firmware": entry["firmware"]})
    assert result.refused is None


@pytest.mark.parametrize(("platform", "firmware"), [
    ("fortios", ["FortiGate-60F", "7.6.8", "3744"]),
    ("fortiadc", ["FortiADC-KVM", "7.6.7", "0676"]),
])
def test_interrupted_config(platform, firmware):
    # Derived from the system global section, interrupted before end.
    standard = "config system global\n    set hostname example\n"
    result = check_projection(platform, "config", standard, DISCLOSURE["interrupted"][platform], {"firmware": firmware})
    assert result.refused == forti.REFUSED_INCOMPLETE == DISCLOSURE["refused_incomplete"]
    assert result.text.splitlines() == [markers.OPAQUE_LINE] * 2


def test_fortios_log():
    capture = TESTS.parents[1] / "netops-helper/tests/fixtures/fortios_80f_802_wifi_log_display_wireless.txt"
    result = check_projection("fortios", "log", capture.read_text(encoding="utf-8"), DISCLOSURE["log"]["full"])
    assert markers.LOG_BODY in result.text
    assert result.refused is None
    # Cut the header of a numbered event before the required log ID.
    partial = next(line for line in capture.read_text(encoding="utf-8").splitlines() if "logid=" in line)
    result = check_projection("fortios", "log", partial.partition("logid=")[0], DISCLOSURE["log"]["partial"])
    assert result.text == markers.OPAQUE_LINE


def test_forti_marker_family():
    registry, expected = forti.REGISTRY, DISCLOSURE["markers"]
    assert canon(registry.family_markers["forti"]) == expected["family"]
    assert canon(registry.v1_lines["forti"]) == expected["v1_lines"]
    for platform in ("fortios", "fortiadc"):
        assert canon(registry.markers(platform)) == expected["platforms"][platform]["markers"]
        assert canon(registry.value_markers(platform)) == expected["platforms"][platform]["value_markers"]
