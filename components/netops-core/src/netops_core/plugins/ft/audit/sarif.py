"""SARIF device properties of the FortiADC audit report.

A FortiADC audit report has no configuration snapshot digest, so its SARIF device record omits
``snapshot_sha256``; every other platform keeps the key. The projection is a pure function of the
report (or of an already written device record). The SARIF document itself, its single-run checks,
the rule table and the :class:`SarifError` stay in the Auditor, which applies this projection when it
builds a document and when it merges documents.
"""
from __future__ import annotations

DEVICE_KEYS = (
    "tenant", "device", "platform", "snapshot_sha256", "rules_version", "rule_coverage", "evaluation",
    "evaluation_complete", "rule_status", "coverage",
)
PLATFORM_FORTIADC = "fortiadc"


def device_properties(report):
    """Device record of one report: the known keys present, without the digest for FortiADC."""
    return {key: report[key] for key in DEVICE_KEYS if key in report
            and (key != "snapshot_sha256" or report["platform"] != PLATFORM_FORTIADC)}


def merged_device(device):
    """Device record of a merged run: a FortiADC record is projected again, any other is kept as is."""
    return device_properties(device) if device.get("platform") == PLATFORM_FORTIADC else device
