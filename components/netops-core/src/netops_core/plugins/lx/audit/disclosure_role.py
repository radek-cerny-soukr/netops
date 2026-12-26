"""Linux in the strict disclosure of the Auditor (netops_auditor.disclosure): the classes of the evidence fields."""
from __future__ import annotations

from netops_core.disclosure_channels import FACTS, OPAQUE

from . import l1_linux

EVIDENCE_CLASSES: dict[str, dict[str, str]] = {
    "linux": dict.fromkeys(("algorithms", "chains", "count", "mode", "owner", "process", "seconds", "service",
                            "state", "tries", "uid", "value"), FACTS),
}


def evidence_class(platform, rule_id, field, declared):
    """The content of a raw file is free text; `declared` reads the class tables."""
    if field == l1_linux.RAW_FILE_EVIDENCE:
        return OPAQUE
    return declared(platform, rule_id, field)
