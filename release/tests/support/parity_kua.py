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
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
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


def run(role):
    transfer = role == "transfer"
    cwd = "/repo/tests" if transfer else f"/repo/components/netops-{role}"
    paths = ["/repo/src"] + [f"/repo/components/netops-{name}/src" for name in ("core", "helper", "auditor", "admin")]
    paths.append("/repo/components/netops-admin/tests" if transfer else cwd + "/tests")
    options = ["--user", "51000:51000"]
    if transfer:
        # Same bootstrap permissions as acceptance/upgrade-check.sh.
        options = ["--user", "0:0"]
        for capability in ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "SETPCAP"):
            options.extend(["--cap-add", capability])
        args = ["unittest", "-v", *SUITES[role]]
    else:
        args = ["pytest", "-q", "-p", "no:cacheprovider", "--basetemp=/pytmp/pytest", "--tb=short"]
        for test in SUITES[role]:
            module, sep, name = test.partition("::")
            args.append(f"tests/{module}.py{sep}{name}")
    prefix = os.environ.get("NONCE", f"parity-{os.getpid()}")
    command = [
        "bash", "release/run_engine_container.sh", "--name", f"{prefix}-{role}", *options,
        "-e", "TMPDIR=/pytmp", "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "PYTHONPATH=" + ":".join(paths), "-v", f"{ROOT}:/repo:ro", "-w", cwd,
        "--entrypoint", "/testenv/bin/python", os.environ["ENGINE_IMAGE"], "-B", "-m", *args,
    ]
    print(f"--- {role} ---", flush=True)
    result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end="", flush=True)
    if result.returncode or re.search(r"\b(?:skipped=|\d+ (?:skipped|xfailed|xpassed|deselected)\b)", result.stdout):
        raise SystemExit(f"{role}: incomplete parity run")


if __name__ == "__main__":
    inventory()
    for suite in sys.argv[1:] or SUITES:
        run(suite)
