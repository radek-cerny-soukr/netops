"""Offline, targeted Core, Auditor, Admin and transfer checks against 1.0.23.

Run from a checkout with the matching engine image:
    ENGINE_IMAGE=... python3 -B release/tests/support/parity_kua.py
The Helper's recorded queries have their own runner in test_query_replay.py.
"""
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "release"))
import engine_regression as engine  # noqa: E402
sys.path.pop(0)

RESULT_PREFIX = "KUA_RESULT "
FIXTURES = ROOT / "release/tests/fixtures/parita-1.0.23"
EXPECTED_INPUTS = Counter({
    ("admin", "bez_vazby_mimo_helper"): 395,
    ("admin", "vazba_neuplna"): 68,
    ("auditor", "bez_vazby_mimo_helper"): 4,
    ("core", "bez_vazby_mimo_helper"): 51,
    ("helper", "bez_vazby_helper"): 1079,
    ("helper", "dokumentacni_vstup"): 148,
    ("helper", "dotaz_mimo_katalog"): 24,
    ("helper", "parametry_nesouhlasi"): 9,
    ("helper", "query_replay"): 295,
    ("helper", "vazba_nespolehliva"): 21,
    ("helper", "vazba_neuplna"): 111,
})
SUITES = {
    "core": [
        "test_tested", "test_platforms", "test_identity_support", "test_plugin_registry", "test_alias_dispatch",
        "test_ft_identity", "test_ft_identity_scope", "test_ft_plan_scope", "test_ft_plan_state",
        "test_ft_audit", "test_ft_fortios_redact", "test_ft_collect_ssh", "test_ft_collect_rest", "test_ft_collect_adc",
    ],
    "auditor": [
        "test_platform_coverage", "test_platform_registry", "test_legacy_map_integration", "test_plugin_host_auditor", "test_core_rules_parity",
        "test_collect::test_preflight_summarizes_an_unknown_console_value",
        "test_collect::test_unrecognized_diagnostic_field_omits_the_value", "test_ssh_device_words",
    ],
    "admin": [
        "test_firmware_support", "test_plugin_host_admin", "test_execution_parity", "test_plan_digest_target",
        "test_fortios_plan_parity", "test_af2_fortios_redaction", "test_af2_redact3",
        "test_admin_gate::test_1019_plan_and_journal_are_readable_but_its_preview_needs_renewal",
        "test_fortios_oneshot::test_hash_changes_with_plan_bound_fields",
        "test_fortios_write_scope::test_create_and_undo_stay_in_the_approved_domain",
        "test_fortios_write_scope::test_timed_inverse_returns_only_the_approved_domain",
    ],
    "transfer": [
        "test_export_import_e2e.EnvelopeTests.test_import_1_0_23",
        "test_export_import_e2e.EnvelopeTests.test_import_1_0_23_inventory_aliases",
    ],
}


def checked(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"SHA-256 mismatch: {path.relative_to(ROOT)}")
    return data


def inventory():
    index = json.loads(checked(FIXTURES / "zaznamy/vstupy.json",
                              "942917d3c87492ced10517ae203ac6eb31ce28f6edf7f6e616aa9a6139bf24c5"))
    records = json.loads(checked(FIXTURES / "zaznamy/zaznamy.json",
                                "ec88523b74a82915647af98cc791893a74450e65577a860a470eaf86372d0f63"))
    table = checked(FIXTURES / "out-soupis.tsv", index["meta"]["fixtures_sha256"]["out-soupis.tsv"])
    files = list(csv.DictReader(table.decode().splitlines(), delimiter="\t"))
    inputs = {item["path"]: item for item in index["vstupy"]}
    replay = {record["input"]["path"]: record["input"]["sha256"] for record in records["zaznamy"]}
    if len(files) != 2205 or len(inputs) != len(files) or len(replay) != 295:
        raise SystemExit("Incomplete 1.0.23 inventory")
    counts = Counter()
    for row in files:
        path, digest = row["path"], row["sha256"]
        item = inputs.pop(path)
        checked(ROOT / path, digest)
        if item["sha256"] != digest or item["replayable"] != (path in replay):
            raise SystemExit(f"Inconsistent input: {path}")
        if item["replayable"]:
            if replay.pop(path) != digest or item["component"] != "helper":
                raise SystemExit(f"Unaccounted replay: {path}")
            reason = "query_replay"
        else:
            reason = item["reason_code"]
        counts[item["component"], reason] += 1
    if replay:
        raise SystemExit("Unlisted recordings")
    if counts != EXPECTED_INPUTS:
        raise SystemExit(f"1.0.23 input classification mismatch: missing {EXPECTED_INPUTS - counts}, "
                         f"extra {counts - EXPECTED_INPUTS}")
    for (role, reason), total in sorted(counts.items()):
        print(role, reason, total, flush=True)


def pytest_selectors(role):
    for test in SUITES[role]:
        module, sep, name = test.partition("::")
        yield f"tests/{module}.py{sep}{name}"


def check_plan(role, plan):
    """Each selector must contribute IDs, and no unrelated or repeated IDs may enter the plan."""
    if (not isinstance(plan, list) or not plan or not all(isinstance(item, str) and item for item in plan)
            or len(set(plan)) != len(plan)):
        raise SystemExit(f"{role}: invalid parity plan")
    if role == "transfer":
        if Counter(plan) != Counter(SUITES[role]):
            raise SystemExit("transfer: loaded methods differ from the requested IDs")
        return
    selectors = set(pytest_selectors(role))
    covered = set()
    for nodeid in plan:
        module, sep, name = nodeid.partition("::")
        if not sep or not name:
            raise SystemExit(f"{role}: expected a pytest node ID")
        matches = selectors.intersection((module, nodeid.partition("[")[0]))
        if not matches:
            raise SystemExit(f"{role}: unexpected test {nodeid}")
        covered.update(matches)
    if covered != selectors:
        raise SystemExit(f"{role}: no tests for {sorted(selectors - covered)}")


def run_pytest(role, basetemp="/pytmp/pytest"):
    import pytest

    results = engine.Collection()
    rc = pytest.main(["-q", "-p", "no:cacheprovider", "--tb=short", *engine.pytest_root(), f"--basetemp={basetemp}",
                      *pytest_selectors(role)], plugins=[results])
    check_plan(role, results.tests)
    if (not engine.complete_result(rc, results) or results.counts["passed"] != len(results.tests)
            or not engine.plan_complete(results.tests, results, role)):
        raise SystemExit(f"{role}: incomplete pytest run")
    return results.tests


class TransferResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.started = Counter()
        self.passed = Counter()
        self.finished = Counter()

    def startTest(self, test):
        self.started[test.id()] += 1
        super().startTest(test)

    def addSuccess(self, test):
        self.passed[test.id()] += 1
        super().addSuccess(test)

    def stopTest(self, test):
        self.finished[test.id()] += 1
        super().stopTest(test)


def unittest_ids(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from unittest_ids(test)
        else:
            yield test.id()


def run_transfer():
    suite = unittest.TestLoader().loadTestsFromNames(SUITES["transfer"])
    plan = list(unittest_ids(suite))
    check_plan("transfer", plan)
    result = unittest.TextTestRunner(verbosity=2, resultclass=TransferResult).run(suite)
    phases = (("started", result.started), ("passed", result.passed), ("finished", result.finished))
    if (not result.wasSuccessful() or result.skipped or result.expectedFailures
            or not engine.ids_complete(plan, phases, "transfer")):
        raise SystemExit("transfer: incomplete unittest run")
    return plan


def completion(role, plan):
    return RESULT_PREFIX + json.dumps({"role": role, "selectors": SUITES[role], "plan": plan, "status": "passed"})


def run_inside(role):
    plan = run_transfer() if role == "transfer" else run_pytest(role)
    print(completion(role, plan), flush=True)


def run(role):
    if role not in SUITES:
        raise SystemExit(f"Unknown parity role: {role}")
    transfer = role == "transfer"
    cwd = "/repo/tests" if transfer else f"/repo/components/netops-{role}"
    paths = ["/repo/src"] + [f"/repo/components/netops-{name}/src" for name in ("core", "helper", "auditor", "admin")]
    if transfer:
        paths.extend([cwd, "/repo/components/netops-admin/tests"])
    else:
        paths.append(cwd + "/tests")
    options = ["--user", "51000:51000"]
    if transfer:
        # Same bootstrap permissions as acceptance/upgrade-check.sh.
        options = ["--user", "0:0"]
        for capability in ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "SETPCAP"):
            options.extend(["--cap-add", capability])
    prefix = os.environ.get("NONCE", f"parity-{os.getpid()}")
    command = [
        "bash", "release/run_engine_container.sh", "--name", f"{prefix}-{role}", *options,
        "-e", "TMPDIR=/pytmp", "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "PYTHONPATH=" + ":".join(paths), "-v", f"{ROOT}:/repo:ro", "-w", cwd,
        "--entrypoint", "/testenv/bin/python", os.environ["ENGINE_IMAGE"], "-B",
        "/repo/release/tests/support/parity_kua.py", "--inside", role,
    ]
    print(f"--- {role} ---", flush=True)
    result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    reports = []
    for line in result.stdout.splitlines():
        if line.startswith(RESULT_PREFIX):
            reports.append(line)
        else:
            print(line)
    if result.returncode or len(reports) != 1:
        raise SystemExit(f"{role}: incomplete parity run")
    try:
        report = json.loads(reports[0].removeprefix(RESULT_PREFIX))
    except json.JSONDecodeError as error:
        raise SystemExit(f"{role}: invalid parity result") from error
    plan = report.get("plan") if isinstance(report, dict) else None
    check_plan(role, plan)
    # Require the canonical record, including the requested role, every selector and the final status.
    if reports[0] != completion(role, plan):
        raise SystemExit(f"{role}: mismatched parity result")
    print(f"{role}: completed {len(plan)} tests", flush=True)


if __name__ == "__main__" and sys.argv[1:2] == ["--inside"]:
    run_inside(sys.argv[2])
elif __name__ == "__main__":
    inventory()
    for suite in sys.argv[1:] or SUITES:
        run(suite)
