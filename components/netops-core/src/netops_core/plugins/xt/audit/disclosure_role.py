"""Extreme in the strict disclosure of the Auditor (netops_auditor.disclosure): the classes of the evidence fields."""
from __future__ import annotations

from netops_core.disclosure_channels import CONFIG, FACTS

EVIDENCE_CLASSES: dict[str, dict[str, str]] = {
    "exos": {
        **dict.fromkeys(("code", "count", "dictionary", "field", "reason", "state"), FACTS),
        "command": CONFIG,
    },
    "fabric-engine": {"code": FACTS},
}
