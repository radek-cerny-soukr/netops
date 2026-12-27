"""Auditor declarations for Juniper Junos."""

from pathlib import Path

from netops_core import rules
from netops_core.disclosure_channels import FACTS

from . import family_junos, l1_junos

FAMILY = family_junos
SSH_STEPS = FAMILY.SSH_STEPS
PARSER = l1_junos
EVIDENCE_CLASSES: dict[str, dict[str, str]] = {
    "juniper-junos": dict.fromkeys(("count", "state"), FACTS),
}


def catalog_checks() -> tuple[rules.Catalog, tuple[rules.Check, ...]]:
    from . import checks_juniper_junos

    directory = Path(__file__).parent / "catalog"
    return rules.Catalog(directory / "juniper-junos.json"), checks_juniper_junos.checks()
