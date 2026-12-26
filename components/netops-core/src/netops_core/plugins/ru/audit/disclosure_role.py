"""Ruckus in the strict disclosure of the Auditor (netops_auditor.disclosure): the classes of the evidence fields and
the view of a configuration value.
"""
from __future__ import annotations

from netops_core.disclosure_channels import CONFIG

from .disclosure_ruckus import _ruckus_value

EVIDENCE_CLASSES: dict[str, dict[str, str]] = {
    "ruckus": {"code": CONFIG},
}


def config_value(platform, finding, field, value, core_platforms):
    return _ruckus_value(finding, value, core_platforms)
