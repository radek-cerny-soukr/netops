"""strict ⊆ standard over every output fixture: ``scripts/redaction_floor_diff.py --check strict-subset``.

Every output fixture of Helper, Auditor and Core (configuration captures of every platform, ssh_read outputs, the
frozen texts of the strict port checks) and the stored configuration records of 1.0.17 (redaction version 1),
1.0.18 and 1.0.19 are read the way the standard read delivers them, projected to strict and checked with
``subset_violations`` (the provenance of every output line), for idempotence and, for a stored 1.0.17 text, for
``S(x) == x`` up to the exceptions of the plan (a line holding a placeholder of the standard is hidden whole; the
FortiOS activation-code).  The ssh_read queries have no visibility class yet: their outputs project as opaque
(every line a marker).  Each platform is checked by its own case, so the cases can run in parallel.  The share of
hidden lines per platform is a report (the command line prints it), not a criterion.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

from netops_core.disclosure_strict import default_layer

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "redaction_floor_diff.py"
_SPEC = importlib.util.spec_from_file_location("redaction_floor_diff_strict", SCRIPT)
floor_diff = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(floor_diff)

PLATFORMS = ("cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "exos", "juniper_junos", "juniper_junos_els",
             "fortios", "fortiswitch", "fortiadc", "ruckus_unleashed", "ruckus_zoneflex", "fabric_engine", "linux",
             "other")
# Findings of the check in the frame, the grammars or the tables: fixture label -> reference of the finding.  A
# platform with a finding is a strict xfail until the finding is fixed.
KNOWN: dict[str, str] = {}
# What the check must reach per platform: the stored texts by release, beside the captures of every grammar.
RECORDS = {
    "record-v1": {"fortios", "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "ruckus_unleashed", "fabric_engine"},
    "record-1.0.18": {"fortios", "fortiadc"},
    "record-1.0.19": {"fortios", "fortiadc", "cisco_nxos", "arista_eos", "ruckus_unleashed", "fabric_engine"},
}


def _case(platform):
    known = sorted(label for label in KNOWN if floor_diff.strict_platform_of(label.split("#")[0]) == platform)
    if known:
        return pytest.param(platform, marks=pytest.mark.xfail(strict=True, reason="; ".join(KNOWN[k] for k in known)))
    return platform


@pytest.mark.parametrize("platform", [_case(platform) for platform in PLATFORMS])
def test_the_strict_view_of_every_fixture_of_the_platform_is_a_subset_of_its_standard_text(platform):
    jobs = floor_diff.strict_jobs(platforms=[platform])
    jobs = [job for job in jobs if floor_diff.strict_platform_of(job[0]) == platform]
    assert jobs, "no fixture of " + platform
    results = floor_diff.strict_run(jobs)
    # every fixture is accounted for: projected, withheld by the standard read or empty, never skipped silently
    assert {item["label"].split("#")[0] for item in results} == {relative for relative, _ in jobs}
    errors = [(item["label"], item["error"]) for item in results if "error" in item]
    assert not errors, errors
    violations = [(item["label"], item["kind"], item["violations"]) for item in results if item.get("violations")]
    assert not violations, violations
    changed = [(item["label"], item["v1_changed_lines"]) for item in results if item.get("v1_changed_lines")]
    assert not changed, changed
    # opaque reads: every line a marker
    reads = [item for item in results if item.get("kind") == "opaque" and item.get("standard_refused") is None]
    assert all(item["hidden"] == item["lines"] for item in reads)
    # the grammar of the platform is checked over configuration captures, the stored texts of every release
    projected = {item["kind"] for item in results if item.get("source") == "capture"
                 and item.get("standard_refused") is None and "error" not in item}
    grammar = default_layer().grammars.get(platform)
    if grammar is not None and platform != "juniper_junos":  # the ELS captures stand for both Junos profiles
        assert projected & set(grammar.kinds), projected
    for source, platforms in RECORDS.items():
        if platform in platforms:
            assert any(item.get("source") == source and item.get("standard_refused") is None for item in results), source


def test_the_command_line_check_writes_a_report_without_device_text(tmp_path):
    report = tmp_path / "strict.json"
    done = subprocess.run([sys.executable, "-B", str(SCRIPT), "--check", "strict-subset", "--component", "core",
                           "--platform", "fabric_engine", "--jobs", "1", "--report", str(report)],
                          capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["schema"] == floor_diff.STRICT_SCHEMA
    summary = document["summary"]
    assert summary["cases"] > 0 and not summary["violations"] and not summary["errors"]
    assert summary["visibility"]["fabric_engine"]["config"]["lines"] > 0
    assert "visibility fabric_engine" in done.stdout
    # The report holds paths, counts and reasons, never a line of the fixtures.
    assert "config terminal" not in report.read_text(encoding="utf-8")


@pytest.mark.parametrize(("relative", "platform"), [
    ("x/cisco_xe/xe-config/iol-xe-router-running.out", "cisco_xe"),
    ("x/cisco_ios/router-config/iosv-running.out", "cisco_ios"),
    ("x/juniper_junos_els/junos_config_vjunosswitch_26.2R1.7/config_display_set_admin.out", "juniper_junos_els"),
    ("x/ruckus-zoneflex/status.out", "ruckus_zoneflex"),
    ("x/fortiswitch/fg60f-7.6.9/show.txt", "fortiswitch"),
    ("x/fabric_engine/vm.json", "fabric_engine"),
])
def test_fixture_paths_name_the_strict_platform(relative, platform):
    assert floor_diff.strict_platform_of(relative) == platform


def test_every_fixture_belongs_to_a_checked_platform():
    assert {floor_diff.strict_platform_of(relative) for relative, _ in floor_diff.strict_jobs()} <= set(PLATFORMS)
