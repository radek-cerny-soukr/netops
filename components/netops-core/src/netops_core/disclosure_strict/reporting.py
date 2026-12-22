"""Strict coverage diagnostics for doctor and the operator mode report."""

import shlex

from netops_core import security_modes
from netops_core.firmware_warnings import catalog_platform

from .projection import COVERAGE_ALLOWLIST, COVERAGE_NONE, default_layer


def disclosure_report(config, name, platform, firmware=None, *, header=None):
    """Report the resolved mode and the strict allowlist available from the known device identity."""
    effective = security_modes.resolve(config, name, header)
    grammar = default_layer().grammars.get(catalog_platform(platform))
    report = {
        "disclosure": effective["disclosure"],
        "disclosure_source": effective["disclosure_source"],
        "strict_coverage": COVERAGE_NONE if grammar is None else COVERAGE_ALLOWLIST,
    }
    if coverage := getattr(grammar, "firmware_coverage", None):
        report.update(coverage(firmware))
    elif grammar is not None and "config" not in grammar.kinds:
        report["strict_coverage_by_read"] = {
            "config_read": COVERAGE_NONE,
            **{"ssh_read " + kind: COVERAGE_ALLOWLIST for kind in sorted(grammar.kinds)},
        }
    if report["disclosure"] == "strict" and report["strict_coverage"] == COVERAGE_NONE:
        report["strict_coverage_remediation"] = (
            f'netops mode set --device {shlex.quote(name)} --disclosure standard '
            '--reason "No strict allowlist for this device"'
        )
    return report
