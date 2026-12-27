"""Auditor declarations for Arista EOS."""

from pathlib import Path

from netops_core import formats, rules
from netops_core.disclosure_channels import FACTS

from . import family_eos

FAMILY = family_eos
SSH_STEPS = FAMILY.SSH_STEPS
PARSER = formats
EVIDENCE_CLASSES: dict[str, dict[str, str]] = {
    "arista-eos": dict.fromkeys(("count", "expected_vlan", "level", "reason", "vlan"), FACTS),
}


def catalog_checks() -> tuple[rules.Catalog, tuple[rules.Check, ...]]:
    from . import checks_arista_eos

    directory = Path(__file__).parent / "catalog"
    return rules.Catalog(directory / "arista-eos.json"), checks_arista_eos.checks()
