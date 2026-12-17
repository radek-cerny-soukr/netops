"""Exercise the plugin policies through the plugin's own Fortinet grammar."""

import json
from pathlib import Path

import pytest

from netops_core.disclosure import strict_markers as markers
from netops_core.disclosure.strict_projection import Layer
from netops_core.disclosure.strict_subset import assert_projection
from netops_core.plugins.ft.disclosure import forti
from netops_core.plugins.ft.disclosure.tables.forti import TABLES

from ft_parity import digest
from ft_parity_expected import DISCLOSURE

FIXTURES = Path(__file__).with_name("fixtures") / "disclosure-strict" / "forti"
MANIFEST = json.loads((FIXTURES / "manifest-standard.json").read_text(encoding="utf-8"))
LAYER = Layer(forti.GRAMMARS, markers=forti.REGISTRY)


def test_plugin_preserves_all_fortinet_policies():
    # The policy tables of release 1.0.23, pinned by digest.
    assert forti.POLICY_TABLES is TABLES
    assert digest(TABLES) == DISCLOSURE["tables"]


@pytest.mark.parametrize("entry", [row for row in MANIFEST["outputs"] if "file" in row],
                         ids=lambda row: row["name"])
def test_complete_standard_capture_is_a_strict_subset(entry):
    standard = (FIXTURES / entry["file"]).read_text(encoding="utf-8")
    result = assert_projection(entry["platform"], entry["kind"], standard, layer=LAYER,
                               meta={"firmware": entry["firmware"]})
    assert result.refused is None


@pytest.mark.parametrize(("platform", "firmware"), [
    ("fortios", ["FortiGate-60F", "7.6.8", "3744"]),
    ("fortiadc", ["FortiADC-KVM", "7.6.7", "0676"]),
])
def test_interrupted_section_hides_every_line(platform, firmware):
    # Derived from the system global section, interrupted before its closing end.
    standard = "config system global\n    set hostname example\n"
    result = assert_projection(platform, "config", standard, layer=LAYER, meta={"firmware": firmware})
    assert result.refused == forti.REFUSED_INCOMPLETE
    assert result.text.splitlines() == [markers.OPAQUE_LINE] * 2
