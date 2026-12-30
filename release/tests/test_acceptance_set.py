"""Report gate: structure of the signed acceptance set, blind installation fields (DK9) and image probes (DK10)."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from acceptance_fixture import (ACTIONS_ENGINE_ROWS, COMMIT, DELETE, FIXTURE, INDEX, LOCAL_ENGINE_ROWS,  # noqa: E402
                                PLATFORMS, AcceptanceDir, admin_shards, blind_install, engine, probe, COUNT_CASES, install_cases,
                                NEXT_VERSION, SCOPED_VERSION, scope_cases, scoped_sample, transfer, transfer_tree,
                                actions_cases, install_field_cases, install_rc_cases, runtime_tree)

GATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "report_gate.py")
CURRENT = tomllib.loads((Path(__file__).resolve().parents[2] / "pyproject.toml").read_text())["project"]["version"]
SERIES, PATCH = CURRENT.rsplit(".", 1)
PREVIOUS = f"{SERIES}.{int(PATCH) - 1}"
FUTURE = f"{SERIES}.{int(PATCH) + 1}"
DEBIAN = "acceptance-blind-install-debian-amd64.json"
MANIFEST = "netops-1.0.13-acceptance-manifest.json"
RELEASE_MANIFEST = "netops-1.0.13-manifest.json"
SUMS = "netops-1.0.13-SHA256SUMS"


def run_gate(directory, *options):
    proc = subprocess.run([sys.executable, "-B", GATE, *options, directory], capture_output=True, text=True)
    return proc.returncode, proc.stdout


def failures(out):
    return sorted(line for line in out.splitlines() if line.startswith("FAIL "))


def set_candidate_version(acceptance, version, *, update_installs=True):
    # Keep the client report bytes and their hashes. Change the candidate version and rehash the covered files.
    if update_installs:
        for os_id, os_name in (("debian", "Debian GNU/Linux"), ("fedora", "Fedora Linux")):
            acceptance.set_report("blind-install-%s-amd64" % os_id, blind_install(
                os_name, "amd64", version=version, healthz__body__version=version))
    path = Path(acceptance.path)
    release = (path / RELEASE_MANIFEST).read_text(encoding="utf-8")
    acceptance.write(RELEASE_MANIFEST, release.replace("1.0.13", version))
    acceptance.resum()
    for asset in sorted(path.glob("netops-1.0.13-*")):
        asset.rename(asset.with_name(asset.name.replace("1.0.13", version)))
    sums = path / SUMS.replace("1.0.13", version)
    sums.write_text(sums.read_text(encoding="utf-8").replace("netops-1.0.13-", "netops-%s-" % version), encoding="utf-8")


class RealReleaseReports(unittest.TestCase):
    def test_public_1013_reports_alone_pass_without_the_acceptance_structure(self):
        # A directory of reports without an acceptance manifest, as in the candidate workflow: privacy checks only.
        with tempfile.TemporaryDirectory() as directory:
            for name in os.listdir(FIXTURE):
                if name.startswith("acceptance-"):
                    shutil.copyfile(os.path.join(FIXTURE, name), os.path.join(directory, name))
            rc, out = run_gate(directory)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_public_1013_set_lacks_only_the_new_blind_installation_fields_and_probes(self):
        # No privacy finding in any public 1.0.13 asset; only the structure that 1.0.14 adds is missing.
        release = AcceptanceDir()
        self.addCleanup(release.close)
        rc, out = run_gate(release.path)
        self.assertEqual(rc, 1, out)
        self.assertEqual(failures(out), [
            "FAIL acceptance-blind-install-debian-amd64.json: blind installation report without schema netops-acceptance-blind-install/2",
            "FAIL acceptance-blind-install-fedora-amd64.json: blind installation report without schema netops-acceptance-blind-install/2",
            "FAIL netops-1.0.13-acceptance-manifest.json: image probe report missing for platform amd64",
            "FAIL netops-1.0.13-acceptance-manifest.json: image probe report missing for platform arm64",
        ])

    def test_acceptance_option_requires_an_acceptance_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            shutil.copyfile(os.path.join(FIXTURE, DEBIAN), os.path.join(directory, DEBIAN))
            self.assertEqual(run_gate(directory)[0], 0)
            rc, out = run_gate(directory, "--acceptance", "--release-type", "major")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL acceptance: no acceptance manifest", out)


class AcceptanceSetCase(unittest.TestCase):
    def setUp(self):
        self.set = AcceptanceDir().complete()
        self.addCleanup(self.set.close)

    def gate(self):
        return run_gate(self.set.path)

    def assertFails(self, expected):
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn(expected, out)
        self.assertIn("report_gate=FAIL", out)
        return out

    def gate_with_test_approval(self, version):
        """Run the real acceptance CLI with a private copy of the client approvals."""
        release = Path(GATE).resolve().parent
        table = json.loads((release / "client-check-sets.json").read_text(encoding="utf-8"))
        versions = table["sets"]["netops-client-acceptance/1"]["versions"]
        if version not in versions:
            versions.append(version)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        check_sets = Path(directory.name) / "client-check-sets.json"
        check_sets.write_text(json.dumps(table), encoding="utf-8")
        script = """
import sys
from unittest import mock
sys.path.insert(0, sys.argv[1])
import report_gate
with mock.patch.object(report_gate, "CLIENT_CHECK_SETS_FILE", sys.argv[2]):
    sys.argv = [report_gate.__file__] + sys.argv[3:]
    sys.exit(report_gate.main())
"""
        proc = subprocess.run([sys.executable, "-B", "-c", script, str(release), str(check_sets), "--acceptance", "--release-type", "major",
                               self.set.path], capture_output=True, text=True, timeout=300)
        return proc.returncode, proc.stdout + proc.stderr

    def prepare_transfer(self, report, *, keep_upgrade=False, missing_pin=None):
        self.set.use_local_engine_rows()
        for row in ("codex-cli-e2e", "claude-code-e2e"):
            client = self.set.load("acceptance-%s.json" % row)
            client["date"] = "2026-12-14"
            self.set.set_report(row, client)
        if not keep_upgrade:
            self.set.drop_report("blind-upgrade-amd64")
        if report is not None:
            self.set.set_report("transfer-amd64", {"candidate_commit": COMMIT, "candidate_image": INDEX, **report})
        manifest = self.set.load(MANIFEST)
        receipt = transfer(COMMIT, INDEX)
        for key in ("run_id", "targets_sha256", "protocol_sha256"):
            if key != missing_pin:
                manifest["transfer_" + key] = receipt[key]
        self.set.write(MANIFEST, manifest)
        set_candidate_version(self.set, "1.0.23")


class ScopedSet(unittest.TestCase):
    def test_candidate_image_and_workflow_branches_match_package(self):
        root = Path(__file__).resolve().parents[2]
        settings = (root / "release/acceptance/release.env").read_text().splitlines()
        self.assertEqual([line for line in settings if line.startswith("TO_IMAGE=")],
                         [f"TO_IMAGE=netops-candidate:{CURRENT}"])
        for name in ("candidate.yml", "codeql.yml"):
            with self.subTest(workflow=name):
                lines = (root / ".github/workflows" / name).read_text().splitlines()
                branches = [line.strip() for line in lines if line.strip().startswith("- release/")]
                self.assertEqual(branches, [f"- release/{CURRENT}-candidate"])

    def collected_scopes(self):
        for case, fields, reports, expected in scope_cases(COMMIT, INDEX, PLATFORMS):
            version = NEXT_VERSION if case == NEXT_VERSION else SCOPED_VERSION
            yield case, version, fields, reports, expected

        # Use the verified predecessor manifest and transfer order for the actual candidate.
        with mock.patch.object(sys, "path", [os.path.dirname(GATE), *sys.path]):
            import report_gate
        pair = report_gate.transfer_pair()
        self.assertEqual(pair.target, CURRENT)
        self.assertEqual(pair.source[0], PREVIOUS)
        fields, reports = scoped_sample(COMMIT, INDEX, PLATFORMS, [], CURRENT, source=pair.source)
        yield CURRENT, CURRENT, fields, reports, 0

    def test_collected_scopes(self):
        for case, version, fields, reports, expected in self.collected_scopes():
            with self.subTest(case=case):
                assets = AcceptanceDir().complete().use_local_engine_rows()
                self.addCleanup(assets.close)
                for row in ("blind-upgrade-amd64", "probe-amd64", "probe-arm64", "blind-install-fedora-amd64"):
                    assets.drop_report(row)
                for row, report in reports.items():
                    assets.set_report(row, report)
                assets.write(MANIFEST, dict(assets.load(MANIFEST), **fields))
                set_candidate_version(assets, version, update_installs=False)
                with tempfile.TemporaryDirectory() as root:
                    release = transfer_tree(root, version)
                    proc = subprocess.run([sys.executable, "-B", release / "report_gate.py", "--acceptance", "--release-type", "major", assets.path],
                                          capture_output=True, text=True, timeout=300)
                self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr)
                self.assertIn("report_gate=" + ("FAIL" if expected else "PASS"), proc.stdout)
                if case == "extra row":
                    self.assertNotIn("extra", proc.stdout)

    def test_minor_set_omits_local_engine_and_client_rows(self):
        major_only = [*LOCAL_ENGINE_ROWS, "codex-cli-e2e", "claude-code-e2e"]
        root = self.enterContext(tempfile.TemporaryDirectory())
        release = transfer_tree(root, SCOPED_VERSION)

        def gate(release_type, missing=()):
            manifest, reports = scoped_sample(COMMIT, INDEX, PLATFORMS, [])
            assets = AcceptanceDir().complete().use_local_engine_rows()
            self.addCleanup(assets.close)
            for row in ("blind-upgrade-amd64", "probe-amd64", "probe-arm64", "blind-install-fedora-amd64",
                        *major_only, *missing):
                assets.drop_report(row)
            for row, report in reports.items():
                if row not in major_only:
                    assets.set_report(row, report)
            assets.write(MANIFEST, dict(assets.load(MANIFEST), **manifest))
            set_candidate_version(assets, SCOPED_VERSION, update_installs=False)
            proc = subprocess.run([sys.executable, "-B", release / "report_gate.py", "--acceptance",
                                   "--release-type", release_type, assets.path], capture_output=True, text=True, timeout=300)
            return proc.returncode, proc.stdout + proc.stderr

        rc, out = gate("minor")
        self.assertEqual(rc, 0, out)
        rc, out = gate("major")
        self.assertEqual(rc, 1, out)
        for row in major_only:
            self.assertIn("required scope report missing: " + row, out)
        for value in ("minor", "major"):
            rc, out = gate(value, missing=("actions-arm64-syslog",))
            self.assertEqual(rc, 1, out)
            self.assertIn("required scope report missing: actions-arm64-syslog", out)


class RuntimeReports(unittest.TestCase):
    """Exercise the signing gate with a minor set at the runtime context boundary."""

    def setUp(self):
        with mock.patch.object(sys, "path", [os.path.dirname(GATE), *sys.path]):
            import report_gate
        self.gate = report_gate
        root = self.enterContext(tempfile.TemporaryDirectory())
        release, self.source = runtime_tree(root)
        # This historical boundary has its own transfer order, independent of the current release.
        previous, target = json.loads((release / "tests/fixtures/transfer-order.json").read_text())
        self.assertEqual(previous["version"], self.source[0])
        self.target = target["version"]
        self.enterContext(mock.patch.object(report_gate, "HERE", str(release)))
        self.assets = self.minor_set()
        self.accepted = report_gate.load_acceptance_set(self.assets.path)
        self.reports = self.accepted.reports
        self.assertEqual(len(self.reports), 15)
        self.assertEqual(self.findings(), [])

    def minor_set(self, changes=None):
        fields, reports = scoped_sample(COMMIT, INDEX, PLATFORMS, [], self.target, source=self.source)
        reports.update(changes or {})
        assets = AcceptanceDir()
        self.addCleanup(assets.close)
        clients = ("codex-cli-e2e", "claude-code-e2e")
        for row in (*ACTIONS_ENGINE_ROWS, *clients, "blind-upgrade-amd64", "blind-install-fedora-amd64"):
            assets.drop_report(row)
        for row, report in reports.items():
            if row not in clients:
                assets.set_report(row, report)
        assets.write(MANIFEST, dict(assets.load(MANIFEST), **fields))
        assets.write(RELEASE_MANIFEST, dict(assets.load(RELEASE_MANIFEST), release_type="minor"))
        set_candidate_version(assets, self.target, update_installs=False)
        return assets

    def findings(self):
        return self.gate.acceptance_findings(self.accepted, True, release_type="minor")

    def test_gate_checks_report_contents_even_with_matching_hashes(self):
        self.assertEqual(self.gate.gate(self.assets.path, True, release_type="minor"), [])
        row, other = "actions-amd64-device", "actions-arm64-device"
        install = "blind-install-debian-amd64"
        _, _, bad_rc = next(install_rc_cases(self.reports[install]))
        for problem, changes in (
                ("architecture", {row: self.reports[other], other: self.reports[row]}),
                ("schema", {row: dict(self.reports[row], schema=self.reports["actions-amd64-redteam"]["schema"])}),
                ("summary", {row: dict(self.reports[row], summary={"FAIL": 6})}),
                ("rc 0", {install: bad_rc})):
            with self.subTest(problem=problem):
                assets = self.minor_set(changes)
                lines = self.gate.gate(assets.path, True, release_type="minor")
                for name in changes:
                    self.assertTrue(any(f"acceptance-{name}.json: " in line and problem in line for line in lines), lines)

    def test_suite_schema_summary_and_context(self):
        for suite, label, changes in actions_cases(self.reports):
            with self.subTest(suite=suite, case=label):
                accepted = self.gate.load_acceptance_set(self.minor_set(changes).path)
                self.assertTrue(self.gate.acceptance_findings(accepted, True, release_type="minor"))

    def test_attempt_per_architecture(self):
        build = self.accepted.release["build"]
        build["workflow_run_attempt"] = "9"
        for row, report in self.reports.items():
            if row.startswith("actions-"):
                report["workflow_run_attempt"] = "10" if row.startswith("actions-arm64-") else "9"
        self.assertEqual(self.findings(), [])
        for key in ("amd64", "build"):
            with self.subTest(oversized=key):
                target = build if key == "build" else self.reports["actions-amd64-device"]
                with mock.patch.dict(target, workflow_run_attempt="1" * 4301):
                    self.assertTrue(any("invalid or precedes" in kind for _, kind in self.findings()))
        for value in ("8", "0", "09", "9 ", 9, True, 9.0, None):
            with self.subTest(attempt=value):
                for row, report in self.reports.items():
                    if row.startswith("actions-amd64-"):
                        report["workflow_run_attempt"] = value
                self.assertTrue(self.findings())

    def test_invalid_build_identity(self):
        build = self.accepted.release["build"]
        for key in ("workflow_run_id", "workflow_run_attempt"):
            with self.subTest(missing=key), mock.patch.dict(build):
                del build[key]
                self.assertTrue(self.findings())
            for value in ("0", "", 1, None):
                changes = {row: dict(report, **{key: value}) for row, report in self.reports.items()
                           if row.startswith("actions-")}
                with self.subTest(field=key, value=value), mock.patch.dict(build, {key: value}), mock.patch.dict(self.reports, changes):
                    self.assertTrue(self.findings())

    def test_summary_counts_actual_statuses(self):
        report = self.reports["actions-arm64-syslog"]
        report["checks"].append(dict(check="additional", status="PASS"))
        report["summary"] = {"PASS": 3}
        self.assertEqual(self.findings(), [])
        report["checks"][0]["status"] = "FAIL"
        report["checks"][1]["status"] = "NOT RUN"
        self.assertTrue(self.findings())
        report["summary"] = {"FAIL": 1, "NOT RUN": 1, "PASS": 1}
        self.assertEqual(self.findings(), [])

    def test_installation_pass_requires_integer_zero(self):
        row = "blind-install-debian-amd64"
        self.assertEqual(self.reports[row]["step5"]["release_rc"], 1)
        for name, value, report in install_rc_cases(self.reports[row]):
            with self.subTest(check=name, rc=value), mock.patch.dict(self.reports, {row: report}):
                self.assertTrue(self.findings())

    def test_installation_fields(self):
        row = "blind-install-debian-amd64"
        for path, value, report in install_field_cases(self.reports[row]):
            with self.subTest(path=path, value=value), mock.patch.dict(self.reports, {row: report}):
                self.assertTrue(self.findings())


class TransferSet(AcceptanceSetCase):
    """Historical transfer contract before scope was introduced."""

    def setUp(self):
        super().setUp()
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.gate_path = transfer_tree(root, "1.0.23") / "report_gate.py"

    def archived_gate(self, *options):
        proc = subprocess.run([sys.executable, "-B", self.gate_path, *options, self.set.path],
                              capture_output=True, text=True)
        return proc.returncode, proc.stdout

    def candidate(self, report, *, keep_upgrade=False, missing_pin=None):
        self.prepare_transfer(report, keep_upgrade=keep_upgrade, missing_pin=missing_pin)
        return self.archived_gate("--acceptance", "--release-type", "major")

    def test_closed_transfer_replaces_upgrade(self):
        rc, out = self.candidate(transfer(COMMIT, INDEX))
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_manifest_rejects_rehearsal_even_without_acceptance_flag(self):
        self.prepare_transfer(dict(transfer(COMMIT, INDEX), rehearsal=True))
        for options in ((), ("--acceptance", "--release-type", "major")):
            with self.subTest(options=options):
                rc, out = self.archived_gate(*options)
                self.assertEqual(rc, 1, out)
                self.assertEqual(failures(out), [
                    "FAIL acceptance-transfer-amd64.json: invalid transfer origin, schema, version or result"])

    def test_transfer_is_required_and_old_upgrade_is_forbidden(self):
        for report, old in ((None, False), (None, True), (transfer(COMMIT, INDEX), True)):
            with self.subTest(missing=report is None, upgrade=old):
                self.setUp()
                rc, out = self.candidate(report, keep_upgrade=old)
                self.assertEqual(rc, 1, out)
                self.assertIn("transfer-amd64", out)

    def test_every_step_and_protocol_is_required_in_order(self):
        for key in ("checks", "protocols"):
            for change in ("missing", "duplicate", "order", "status", "rc", "boolean", "log", "digest", "null"):
                with self.subTest(key=key, change=change):
                    self.setUp()
                    report = transfer(COMMIT, INDEX)
                    items = report[key]
                    if change == "missing":
                        items.pop()
                    elif change == "duplicate":
                        items[1] = items[0]
                    elif change == "order":
                        items[0], items[1] = items[1], items[0]
                    elif change == "null":
                        items[0] = None
                    else:
                        items[0].update({"status": dict(status="FAIL"), "rc": dict(rc=1), "boolean": dict(rc=False),
                                         "log": dict(log=items[0]["log"] + " changed"), "digest": dict(log_sha256="0" * 64)}[change])
                    rc, out = self.candidate(report)
                    self.assertEqual(rc, 1, out)
                    self.assertIn("FAIL acceptance-transfer-amd64.json:", out)

    def test_digest_must_cover_the_current_log_bytes(self):
        from acceptance_fixture import sha256
        report = transfer(COMMIT, INDEX)
        item = report["protocols"][-1]
        item["log"] += " changed"
        item["log_sha256"] = sha256(item["log"].encode())
        rc, out = self.candidate(report)
        self.assertEqual(rc, 1, out)
        self.assertIn("transfer protocol digest mismatch", out)

    def test_transfer_bound_to_candidate_source_and_collection(self):
        for key in ("run_id", "targets_sha256", "protocol_sha256"):
            with self.subTest(missing_pin=key):
                self.setUp()
                rc, out = self.candidate(transfer(COMMIT, INDEX), missing_pin=key)
                self.assertEqual(rc, 1, out)
                self.assertIn("transfer-amd64", out)
        for changes in (dict(from_commit=COMMIT), dict(from_image=INDEX), dict(from_version="1.0.21"),
                        dict(schema="other"), dict(rehearsal=0), dict(version="1.0.22"), dict(overall="FAIL"),
                        dict(candidate_commit="e" * 40), dict(candidate_image="sha256:" + "d" * 64),
                        dict(run_id="c" * 32), dict(targets_sha256="5" * 64), dict(protocol_sha256="6" * 64)):
            with self.subTest(fields=list(changes)):
                self.setUp()
                rc, out = self.candidate(dict(transfer(COMMIT, INDEX), **changes))
                self.assertEqual(rc, 1, out)
                self.assertIn("transfer-amd64", out)


class CompleteSet(AcceptanceSetCase):
    def test_release_type_required(self):
        for args in ((), ("--release-type", "patch")):
            with self.subTest(args=args):
                rc, _ = run_gate(self.set.path, "--acceptance", *args)
                self.assertEqual(rc, 2)

    def test_release_type_checks_reports(self):
        for value in ("minor", "major"):
            rc, out = run_gate(self.set.path, "--acceptance", "--release-type", value)
            self.assertEqual(rc, 0, out)
        self.set.drop_report("actions-arm64-syslog")
        for value in ("minor", "major"):
            rc, out = run_gate(self.set.path, "--acceptance", "--release-type", value)
            self.assertEqual(rc, 1, out)
            self.assertIn("actions-arm64-syslog", out)

    def test_install_release_verdicts(self):
        for label, report, expected in install_cases("1.0.13", PLATFORMS["amd64"]):
            with self.subTest(case=label):
                self.set.set_report("blind-install-debian-amd64", report)
                rc, out = run_gate(self.set.path, "--acceptance", "--release-type", "major")
                self.assertEqual(rc, expected, out)
                if label.startswith("{'overall'"):
                    self.assertIn("overall FAIL", out)
                    self.assertEqual(self.gate()[0], 0)

    def test_four_selftest_comparisons_only_for_current_installations(self):
        with mock.patch.object(sys, "path", [os.path.dirname(GATE), *sys.path]):
            import report_gate
        for version in ("1.0.21", "1.0.22", "1.0.23", "1.0.24", "1.1.0"):
            for passed in (0, 1, 4):
                with self.subTest(version=version, passed=passed):
                    report = blind_install("Debian GNU/Linux", "amd64", version=version,
                                           healthz__body__version=version, selftest__passed=passed)
                    problems = report_gate.blind_install_findings("amd64", report, version, PLATFORMS, INDEX)
                    self.assertEqual(not problems, passed == 4 or (version == "1.0.21" and passed == 1), problems)

    def test_action_syslog_requires_delivery(self):
        row = "actions-amd64-syslog"
        report = self.set.load("acceptance-" + row + ".json")
        report["checks"] = [c for c in report["checks"] if c["check"] != "syslog-delivery"]
        report["summary"] = {"PASS": 1}
        self.set.set_report(row, report)
        self.assertIn("syslog-delivery", run_gate(self.set.path, "--acceptance", "--release-type", "major")[1])

    def test_complete_set_passes(self):
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)
        self.assertEqual(failures(out), [])

    def test_every_platform_needs_its_probe_among_the_signed_reports(self):
        self.set.drop_report("probe-arm64")
        self.assertFails("FAIL netops-1.0.13-acceptance-manifest.json: image probe report missing for platform arm64")

    def test_probe_outside_the_manifest_or_the_checksum_list_fails(self):
        self.set.drop_report("probe-amd64")
        self.set.set_report("probe-amd64", probe("amd64"), sign=False)
        out = self.assertFails("FAIL acceptance-probe-amd64.json: report is not in the acceptance manifest")
        self.assertIn("image probe report missing for platform amd64", out)
        self.set.sign("probe-amd64", manifest_only=True)
        self.assertFails("FAIL acceptance-probe-amd64.json: not covered by the signed checksum list")

    def test_report_changed_after_the_manifest_fails(self):
        report = self.set.load("acceptance-claude-code-e2e.json")
        report["client"] = "Claude Code 9.9.9"
        self.set.write("acceptance-claude-code-e2e.json", report)
        self.assertFails("FAIL acceptance-claude-code-e2e.json: report differs from its acceptance manifest entry")

    def test_report_for_another_candidate_fails(self):
        self.set.set_report("probe-amd64", probe("amd64", candidate_commit="b" * 40))
        self.assertFails("FAIL acceptance-probe-amd64.json: report is not for the candidate commit")
        self.set.set_report("probe-amd64", probe("amd64", candidate_image="sha256:" + "2" * 64))
        self.assertFails("FAIL acceptance-probe-amd64.json: report is not for the candidate image index")

    def test_release_manifest_of_another_candidate_fails(self):
        release = self.set.load("netops-1.0.13-manifest.json")
        release["image"]["index_digest"] = "sha256:" + "2" * 64
        self.set.write("netops-1.0.13-manifest.json", release)
        self.set.resum()
        self.assertFails("FAIL netops-1.0.13-manifest.json: release manifest names another version, commit or image index")

    def test_declared_report_missing_fails(self):
        position = [entry["row"] for entry in self.set.load(MANIFEST)["reports"]].index("code-review")
        self.set.remove("acceptance-code-review.json")
        self.assertFails("FAIL %s: reports[%d]: declared report is missing" % (MANIFEST, position))

    def test_privacy_checks_still_apply_to_new_reports(self):
        self.set.set_report("probe-amd64", probe("amd64", checks=[{"check": "x", "status": "PASS", "detail": "probe in a Lima guest"}]))
        self.assertFails("FAIL acceptance-probe-amd64.json: laboratory wording")


class BlindInstallationFields(AcceptanceSetCase):
    REQUIRED = ("version", "rehearsal", "overall", "host__os", "host__os_version", "host__architecture", "host__docker_mode",
                "host__docker_version", "step3__branch", "step3__rc", "step3__new_session__tty__rc", "step3__new_session__no_tty__rc",
                "step3__new_session__tty__docker_group", "step5__branch", "step5__signature", "step5__rc", "step6__branch", "step6__rc",
                "compose__state", "compose__health", "healthz__http_code", "healthz__body__status", "healthz__body__version",
                "digest_check__method", "digest_check__expected", "digest_check__running", "digest_check__result",
                "selftest__tools_expected", "protocol_sha256", "step5__release_rc", "signature_scope",
                "step3__new_session__tty__server_version", "step3__new_session__no_tty__server_version")

    def test_every_required_field_is_enforced(self):
        for path in self.REQUIRED:
            with self.subTest(field=path):
                self.set.set_report("blind-install-debian-amd64", blind_install("Debian GNU/Linux", "amd64", **{path: DELETE}))
                self.assertFails("FAIL %s: blind installation field missing or malformed: %s" % (DEBIAN, path.replace("__", ".")))

    def test_values_outside_the_documented_branches_fail(self):
        for path, value in (("host__architecture", "arm64"), ("host__docker_mode", "podman"), ("step3__branch", "sudo"),
                            ("step5__branch", "mirror"), ("step5__signature", "none"), ("step6__branch", "remote"), ("step5__rc", "0"),
                            ("healthz__http_code", 999), ("healthz__body__status", "healthy"), ("digest_check__method", "image-id"),
                            ("digest_check__expected", "3af9"), ("version", "1.0.12"), ("rehearsal", True)):
            with self.subTest(field=path, value=value):
                self.set.set_report("blind-install-debian-amd64", blind_install("Debian GNU/Linux", "amd64", **{path: value}))
                self.assertFails("blind installation field missing or malformed: " + path.replace("__", "."))

    def test_optional_selftest_may_be_absent(self):
        self.set.set_report("blind-install-debian-amd64", blind_install("Debian GNU/Linux", "amd64", selftest=DELETE))
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)

    def test_rootless_installation_passes_with_the_rootless_branch(self):
        report = blind_install("Debian GNU/Linux", "amd64", host__docker_mode="rootless", step3__branch="rootless")
        for session in ("tty", "no_tty"):
            del report["step3"]["new_session"][session]["docker_group"]
        self.set.set_report("blind-install-debian-amd64", report)
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)

    def test_the_documented_fallback_compares_the_index_digest(self):
        self.set.set_report("blind-install-debian-amd64", blind_install(
            "Debian GNU/Linux", "amd64", digest_check={"method": "repo-digests", "expected": INDEX, "running": INDEX, "result": "MATCH"}))
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)
        self.set.set_report("blind-install-debian-amd64", blind_install(
            "Debian GNU/Linux", "amd64", digest_check={"method": "repo-digests", "expected": PLATFORMS["amd64"],
                                                       "running": PLATFORMS["amd64"], "result": "MATCH"}))
        self.assertFails("blind installation: digest_check.expected is not the signed digest")

    def test_contradictions_fail(self):
        cases = (
            ({"host__docker_mode": "rootless"}, "Docker mode contradicts the branch of step 3"),
            ({"healthz__http_code": 503}, "/healthz status contradicts its HTTP code"),
            ({"digest_check__running": "sha256:" + "4" * 64}, "digest_check.result contradicts the digests"),
            ({"digest_check__expected": PLATFORMS["arm64"], "digest_check__running": PLATFORMS["arm64"]},
             "digest_check.expected is not the signed digest"),
            ({"step5__rc": 1}, "overall PASS contradicts the recorded steps"),
            ({"step6__rc": 2}, "overall PASS contradicts the recorded steps"),
            ({"step3__new_session__no_tty__rc": 1}, "overall PASS contradicts the recorded steps"),
            ({"step3__new_session__tty__docker_group": False}, "overall PASS contradicts the recorded steps"),
            ({"healthz__http_code": 200, "healthz__body__status": "degraded"}, "overall PASS contradicts the recorded steps"),
            ({"healthz__body__version": "1.0.12"}, "overall PASS contradicts the recorded steps"),
            ({"compose__health": "unhealthy"}, "overall PASS contradicts the recorded steps"),
            ({"selftest__tools_listed": 40}, "selftest.status contradicts its counts"),
        )
        for changes, expected in cases:
            with self.subTest(changes=changes):
                self.set.set_report("blind-install-debian-amd64", blind_install("Debian GNU/Linux", "amd64", **changes))
                self.assertFails("FAIL %s: blind installation: %s" % (DEBIAN, expected))

    def test_failed_installation_is_reported_as_it_happened(self):
        report = blind_install("Debian GNU/Linux", "amd64", overall="FAIL", step6__rc=1, healthz__http_code=503,
                               healthz__body__status="failed")
        self.set.set_report("blind-install-debian-amd64", report)
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)

    def test_a_set_without_blind_installation_fails(self):
        self.set.drop_report("blind-install-debian-amd64")
        self.set.drop_report("blind-install-fedora-amd64")
        self.assertFails("FAIL netops-1.0.13-acceptance-manifest.json: no blind installation report")


class ImageProbeFields(AcceptanceSetCase):
    def test_required_fields(self):
        for path in ("architecture", "platform_digest", "python__version", "python__site_packages", "openssl__version", "overall"):
            with self.subTest(field=path):
                self.set.set_report("probe-amd64", probe("amd64", **{path: DELETE}))
                self.assertFails("FAIL acceptance-probe-amd64.json: image probe field missing or malformed: " + path.replace("__", "."))
        self.set.set_report("probe-amd64", probe("amd64", schema="netops-acceptance-probe/0"))
        self.assertFails("image probe report without schema netops-acceptance-probe/1")

    def test_probe_must_name_the_signed_platform_digest(self):
        self.set.set_report("probe-amd64", probe("amd64", platform_digest=PLATFORMS["arm64"]))
        self.assertFails("FAIL acceptance-probe-amd64.json: image probe is not for the signed platform digest")
        self.set.set_report("probe-amd64", probe("amd64", architecture="arm64"))
        self.assertFails("image probe field missing or malformed: architecture")

    def test_site_packages_must_belong_to_the_probed_python(self):
        self.set.set_report("probe-amd64", probe("amd64", python__site_packages="/usr/local/lib/python3.14/site-packages"))
        self.assertFails("image probe: site-packages is not the path of the probed Python version")

    def test_differences_need_an_explanation_and_failures_fail(self):
        report = probe("arm64")
        del report["checks"][-1]["detail"]
        self.set.set_report("probe-arm64", report)
        self.assertFails("image probe: a check that did not pass has no explanation")
        report = probe("arm64")
        report["checks"][0]["status"] = "FAIL"
        self.set.set_report("probe-arm64", report)
        self.assertFails("FAIL acceptance-probe-arm64.json: image probe: overall PASS contradicts the checks")


class ClientReports(AcceptanceSetCase):
    def client(self, row, **changes):
        report = self.set.load("acceptance-%s.json" % row)
        report.update(changes)
        self.set.set_report(row, report)

    def test_client_reports_must_be_complete(self):
        cases = (
            ({"client_stub": True}, "client_stub must be JSON false"),
            ({"fault_injected": "token"}, "fault_injected must be none"),
            ({"client_id": "codex"}, "client_id does not match the report row"),
            ({"client": "Claude Code"}, "client is not a name and a version"),
            ({"stopped_at": "tool-call"}, "overall contradicts the checks"),
            ({"date": "24.11.2026"}, "date must be YYYY-MM-DD"),
            ({"schema": "netops-acceptance-client/2"}, "unknown client report schema"),
            ({"candidate_image_ref": "ghcr.io/other/netops@" + INDEX}, "platform names another image"),
        )
        for changes, expected in cases:
            with self.subTest(changes=changes):
                self.setUp()
                self.client("claude-code-e2e", **changes)
                self.assertFails("FAIL acceptance-claude-code-e2e.json: client report: " + expected)

    def test_number_of_checks_must_match_the_check_set(self):
        report = self.set.load("acceptance-codex-cli-e2e.json")
        report["checks"] = report["checks"][:-1]
        self.set.set_report("codex-cli-e2e", report)
        self.assertFails("FAIL acceptance-codex-cli-e2e.json: client report: number of checks differs from check_set.count")

    def test_publication_refuses_either_client_not_run(self):
        for row in ("codex-cli-e2e", "claude-code-e2e"):
            for overall in ("NOT RUN", "FAIL", "PASS"):
                with self.subTest(row=row, overall=overall):
                    self.setUp()
                    client = self.set.load("acceptance-%s.json" % row)
                    client["checks"][0]["status"] = "NOT RUN"
                    self.client(row, checks=client["checks"], overall=overall)
                    rc, out = run_gate(self.set.path, "--acceptance", "--release-type", "major")
                    self.assertEqual(rc, 1, out)
                    self.assertIn("FAIL acceptance-%s.json" % row, out)

    def test_both_clients_are_required(self):
        self.set.drop_report("claude-code-e2e")
        self.assertFails("FAIL netops-1.0.13-acceptance-manifest.json: required client report missing: claude-code-e2e")


class RequiredSetMaterial(AcceptanceSetCase):
    """Finding 1: a signed set is checked only together with its release manifest and checksum list."""

    def test_checksum_list_and_release_manifest_are_required(self):
        for options in ((), ("--acceptance", "--release-type", "major")):
            with self.subTest(options=options):
                self.setUp()
                self.set.remove(SUMS)
                rc, out = run_gate(self.set.path, *options)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL %s: checksum list is missing" % SUMS, out)
                self.set.remove(RELEASE_MANIFEST)
                rc, out = run_gate(self.set.path, *options)
                self.assertIn("FAIL %s: release manifest is missing" % RELEASE_MANIFEST, out)

    def test_acceptance_option_with_only_reports_fails(self):
        rc, out = run_gate(self.set.path)
        self.assertEqual(rc, 0, out)
        for name in (MANIFEST, RELEASE_MANIFEST, SUMS):
            self.set.remove(name)
        self.assertEqual(run_gate(self.set.path)[0], 0)
        rc, out = run_gate(self.set.path, "--acceptance", "--release-type", "major")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL acceptance: no acceptance manifest", out)


class VerifiedPlatformMap(AcceptanceSetCase):
    """Finding 2: the probes required and the digests compared come from a complete map of both candidate platforms."""

    def release(self, change):
        release = self.set.load(RELEASE_MANIFEST)
        change(release["image"]["platforms"])
        self.set.write(RELEASE_MANIFEST, release)
        self.set.resum()

    def test_incomplete_platform_map_does_not_lower_the_required_probes(self):
        self.release(lambda platforms: platforms.pop("arm64"))
        self.set.drop_report("probe-arm64")
        out = self.assertFails("FAIL %s: release manifest has no valid digest for platform arm64" % RELEASE_MANIFEST)
        self.assertIn("FAIL %s: image probe report missing for platform arm64" % MANIFEST, out)

    def test_platform_without_digest_does_not_skip_the_digest_checks(self):
        self.release(lambda platforms: platforms["amd64"].pop("digest"))
        self.set.set_report("probe-amd64", probe("amd64", platform_digest="sha256:" + "5" * 64))
        out = self.assertFails("FAIL %s: release manifest has no valid digest for platform amd64" % RELEASE_MANIFEST)
        self.assertIn("FAIL acceptance-probe-amd64.json: image probe: no signed digest of platform amd64 to compare", out)
        self.assertIn("FAIL %s: blind installation: no signed digest of platform amd64 to compare" % DEBIAN, out)

    def test_unknown_or_shared_platform_digest_fails(self):
        self.release(lambda platforms: platforms.update({"riscv64": dict(platforms["amd64"])}))
        self.assertFails("release manifest names a platform that is not a candidate platform")
        self.setUp()
        self.release(lambda platforms: platforms["arm64"].update({"digest": PLATFORMS["amd64"]}))
        self.assertFails("release manifest gives two platforms the same digest")

    def test_probe_with_every_measurement_not_run_cannot_pass(self):
        report = probe("amd64")
        for check in report["checks"]:
            check["status"] = "NOT RUN"
        self.set.set_report("probe-amd64", report)
        out = self.assertFails("FAIL acceptance-probe-amd64.json: image probe: a required measurement did not run")
        self.assertIn("image probe: overall PASS contradicts the checks", out)

    def test_only_documented_architecture_exceptions_may_be_not_run(self):
        report = probe("amd64")
        report["checks"][-1] = {"check": "openssl-padlock-engine", "status": "NOT RUN", "detail": "not measured"}
        self.set.set_report("probe-amd64", report)
        self.assertFails("FAIL acceptance-probe-amd64.json: image probe: a required measurement did not run")
        report = probe("arm64")
        report["checks"][0]["status"] = "NOT RUN"
        self.set.set_report("probe-amd64", probe("amd64"))
        self.set.set_report("probe-arm64", report)
        self.assertFails("FAIL acceptance-probe-arm64.json: image probe: a required measurement did not run")

    def test_probes_of_both_platforms_run_the_same_measurements(self):
        report = probe("arm64")
        report["checks"].append({"check": "extra-measurement", "status": "PASS", "detail": "only on arm64"})
        self.set.set_report("probe-arm64", report)
        self.assertFails("FAIL %s: the image probes of the platforms ran different measurements" % MANIFEST)

    def test_both_probes_must_record_each_required_measurement(self):
        for missing in ("openssl-library", "site-packages-scan", "openssl-padlock-engine"):
            with self.subTest(missing=missing):
                for arch in ("amd64", "arm64"):
                    report = probe(arch)
                    report["checks"] = [check for check in report["checks"] if check["check"] != missing]
                    self.set.set_report("probe-" + arch, report)
                out = self.assertFails("FAIL acceptance-probe-amd64.json: image probe: required measurements missing: " + missing)
                self.assertIn("FAIL acceptance-probe-arm64.json: image probe: required measurements missing: " + missing, out)

    def test_probe_overall_fail_without_a_reason_fails(self):
        self.set.set_report("probe-amd64", probe("amd64", overall="FAIL"))
        self.assertFails("image probe: overall FAIL contradicts the checks")

    def test_malformed_measurement_name_is_reported(self):
        report = probe("amd64")
        report["checks"][0]["check"] = []
        self.set.set_report("probe-amd64", report)
        self.assertFails("FAIL acceptance-probe-amd64.json: check without a name")


class BlindInstallationContract(AcceptanceSetCase):
    """Finding 3: a missing field is not an explicit null, overall agrees with the steps, the checks, the protocol and
    the kind of signature of step 5 are those of the kit and the signing tool."""

    def blind(self, **changes):
        self.set.set_report("blind-install-debian-amd64", blind_install("Debian GNU/Linux", "amd64", **changes))

    def test_selftest_not_run_requires_zero_tool_counts(self):
        counts = dict(status="NOT RUN", passed=0, failed=0, tools_listed=0, tools_expected=0)
        self.blind(selftest=counts)
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)
        for key in ("tools_listed", "tools_expected"):
            with self.subTest(key=key):
                self.blind(selftest=dict(counts, **{key: 1}))
                self.assertFails("FAIL %s: blind installation: selftest.status contradicts its counts" % DEBIAN)

    def test_missing_server_version_of_a_failed_installation_fails(self):
        failed = {"overall": "FAIL", "step3__rc": 1, "step3__new_session__no_tty__rc": 1,
                  "step3__new_session__no_tty__server_version": None}
        self.blind(**failed)
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)
        failed["step3__new_session__no_tty__server_version"] = DELETE
        self.blind(**failed)
        self.assertFails("FAIL %s: blind installation field missing or malformed: step3.new_session.no_tty.server_version" % DEBIAN)

    def test_overall_pass_requires_running_compose_and_no_failed_selftest(self):
        for changes, expected in (
                ({"compose__state": "exited"}, "overall PASS contradicts the recorded steps"),
                ({"selftest__status": "FAIL", "selftest__failed": 1}, "overall PASS contradicts the recorded steps"),
                ({"selftest__status": "FAIL"}, "selftest.status contradicts its counts"),
                ({"selftest__status": "NOT RUN"}, "selftest.status contradicts its counts"),
                ({"step3__new_session__tty__server_version": None}, "step 3 in a new session exited with 0 but printed no Docker version"),
                ({"overall": "FAIL"}, "overall FAIL contradicts the recorded steps, which all succeeded")):
            with self.subTest(changes=changes):
                self.blind(**changes)
                self.assertFails("FAIL %s: blind installation: %s" % (DEBIAN, expected))

    def test_checks_and_protocol_are_those_of_a_blind_installation(self):
        report = blind_install("Debian GNU/Linux", "amd64")
        report["checks"] = report["checks"][:1]
        self.set.set_report("blind-install-debian-amd64", report)
        self.assertFails("FAIL %s: blind installation checks are not the eight checks of a blind installation" % DEBIAN)
        report["checks"] = blind_install("Debian GNU/Linux", "amd64")["checks"]
        report["checks"][0]["check"] = "anything"
        self.set.set_report("blind-install-debian-amd64", report)
        self.assertFails("blind installation checks are not the eight checks of a blind installation")
        self.blind(protocol_sha256="1d0b")
        self.assertFails("blind installation field missing or malformed: protocol_sha256")

    def test_signature_of_step5_is_bound_to_its_branch(self):
        for changes, expected in (
                ({"step5__branch": "download"}, "blind installation: the signature of step 5 contradicts its branch"),
                ({"step5__release_rc": 0}, "blind installation: the release signature cannot verify a testing kit"),
                ({"step5__signature": "release"}, "blind installation: step5.release_rc belongs only to a TEST signature"),
                ({"step5__release_rc": DELETE}, "blind installation field missing or malformed: step5.release_rc"),
                ({"signature_scope": DELETE}, "blind installation field missing or malformed: signature_scope")):
            with self.subTest(changes=changes):
                self.blind(**changes)
                self.assertFails("FAIL %s: %s" % (DEBIAN, expected))
        self.blind(step5__branch="download", step5__signature="release", step5__release_rc=DELETE)
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)


class ApprovedClientCheckSet(AcceptanceSetCase):
    """Finding 6: a client report is bound to an approved check set, not only to its own count; dates as the addendum."""

    def client(self, row, change):
        report = self.set.load("acceptance-%s.json" % row)
        change(report)
        self.set.set_report(row, report)

    def test_1014_accepts_undated_reports_with_its_approved_check_set(self):
        set_candidate_version(self.set, "1.0.14")
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)
        self.assertEqual(failures(out), [])

    def test_candidate_check_sets_match_client_reports(self):
        table = json.loads(Path(GATE).with_name("client-check-sets.json").read_text())["sets"]
        for steps, name in (([], "netops-client-short/1"), (["clients-full"], "netops-client-acceptance/1")):
            with self.subTest(name=name):
                _, reports = scoped_sample(COMMIT, INDEX, PLATFORMS, steps, NEXT_VERSION)
                approved = table[name]
                for row in ("codex-cli-e2e", "claude-code-e2e"):
                    checks = [item["check"] for item in reports[row]["checks"]]
                    self.assertEqual(approved["checks"], checks)
                    self.assertEqual(reports[row]["check_set"], dict(
                        name=name, count=len(checks), sha256=approved["sha256"]))
                self.assertIn(NEXT_VERSION, approved["versions"])
                self.assertIn(PREVIOUS, approved["versions"])
                self.assertIn(CURRENT, approved["versions"])
                self.assertNotIn(FUTURE, approved["versions"])

    def test_client_check_set_cannot_be_reused_for_another_candidate_version(self):
        self.set.use_local_engine_rows()
        for row in ("codex-cli-e2e", "claude-code-e2e"):
            self.client(row, lambda report: report.update(date="2026-12-14"))
        set_candidate_version(self.set, FUTURE)
        out = self.assertFails("FAIL acceptance-codex-cli-e2e.json: client report: check_set is not approved for the candidate version")
        self.assertIn("FAIL acceptance-claude-code-e2e.json: client report: check_set is not approved for the candidate version", out)

    def test_check_set_hash_and_name_must_be_approved(self):
        self.client("codex-cli-e2e", lambda report: report["check_set"].update(sha256="0" * 64))
        self.assertFails("FAIL acceptance-codex-cli-e2e.json: client report: check_set.sha256 is not the approved value of its check set")
        self.setUp()
        self.client("codex-cli-e2e", lambda report: report["check_set"].update(name="netops-client-acceptance/0"))
        self.assertFails("client report: check_set.name is not an approved client check set")

    def test_a_self_consistent_subset_of_the_checks_fails(self):
        def drop_secret_gate(report):
            report["checks"] = [check for check in report["checks"] if check["check"] != "session-client-secret-gate"]
            report["check_set"]["count"] = len(report["checks"])
        self.client("claude-code-e2e", drop_secret_gate)
        self.assertFails("client report: check_set.count is not the number of checks of the approved check set")

        def rename_secret_gate(report):
            for check in report["checks"]:
                if check["check"] == "session-client-secret-gate":
                    check["check"] = "session-client-other"
        self.setUp()
        self.client("claude-code-e2e", rename_secret_gate)
        self.assertFails("FAIL acceptance-claude-code-e2e.json: client report: checks are not the checks of the approved check set")

    def test_dates_in_both_client_reports_or_in_neither(self):
        self.client("codex-cli-e2e", lambda report: report.update(date="2026-11-23"))
        self.assertFails("FAIL %s: only some client reports carry a run date" % MANIFEST)
        self.client("claude-code-e2e", lambda report: report.update(date="2026-11-23"))
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)

    def test_candidate_requires_both_run_dates(self):
        sys.path.insert(0, os.path.dirname(GATE))
        import report_gate

        version = "1.0.15"
        check_sets = report_gate.approved_check_sets()
        check_sets["netops-client-acceptance/1"]["versions"].append(version)
        claude, codex = "claude-code-e2e", "codex-cli-e2e"
        valid = "2024-02-29"
        missing = "date is required"
        cases = (
            (None, None, {claude: missing, codex: missing}),
            (valid, None, {codex: missing}),
            (None, valid, {claude: missing}),
            ("2025-02-29", valid, {claude: "date must be a valid calendar day"}),
            (valid, "2024-3-01", {codex: "date must be YYYY-MM-DD"}),
            (valid, "2024-03-01", {}),
        )
        for claude_date, codex_date, expected in cases:
            with self.subTest(claude_date=claude_date, codex_date=codex_date):
                acceptance = AcceptanceDir().complete()
                self.addCleanup(acceptance.close)
                for row, date in ((claude, claude_date), (codex, codex_date)):
                    if date is not None:
                        report = acceptance.load("acceptance-%s.json" % row)
                        report["date"] = date
                        acceptance.set_report(row, report)
                set_candidate_version(acceptance, version)
                with mock.patch.object(report_gate, "approved_check_sets", return_value=check_sets):
                    lines = report_gate.gate(acceptance.path, acceptance=True)
                self.assertEqual(lines, [
                    "FAIL acceptance-%s.json: client report: %s" % (row, finding)
                    for row, finding in expected.items()
                ])

    def test_every_approved_check_set_holds_the_secret_gates(self):
        sys.path.insert(0, os.path.join(os.path.dirname(GATE)))
        import report_gate
        sets = report_gate.approved_check_sets()
        self.assertIn("netops-client-acceptance/1", sets)
        for name, entry in sets.items():
            self.assertLessEqual(set(report_gate.CLIENT_REQUIRED_CHECKS), set(entry["checks"]), name)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "sets.json")
            entry = dict(sets["netops-client-acceptance/1"])
            entry["checks"] = [check for check in entry["checks"] if check != "secret-scan"]
            with open(path, "w", encoding="utf-8") as stream:
                json.dump({"schema": "netops-client-check-sets/1", "sets": {"x": entry}}, stream)
            original = report_gate.CLIENT_CHECK_SETS_FILE
            report_gate.CLIENT_CHECK_SETS_FILE = path
            try:
                with self.assertRaisesRegex(ValueError, "malformed entry"):
                    report_gate.approved_check_sets()
            finally:
                report_gate.CLIENT_CHECK_SETS_FILE = original

    def test_every_approved_check_set_names_its_release_versions(self):
        sys.path.insert(0, os.path.join(os.path.dirname(GATE)))
        import report_gate
        entry = dict(report_gate.approved_check_sets()["netops-client-acceptance/1"])
        original = report_gate.CLIENT_CHECK_SETS_FILE
        self.addCleanup(setattr, report_gate, "CLIENT_CHECK_SETS_FILE", original)
        for versions in (DELETE, "1.0.14", [], ["1.0.14", "1.0.14"], ["1.0"], [14]):
            with self.subTest(versions=versions), tempfile.TemporaryDirectory() as directory:
                changed = dict(entry)
                if versions is DELETE:
                    del changed["versions"]
                else:
                    changed["versions"] = versions
                path = os.path.join(directory, "sets.json")
                with open(path, "w", encoding="utf-8") as stream:
                    json.dump({"schema": "netops-client-check-sets/1", "sets": {"x": changed}}, stream)
                report_gate.CLIENT_CHECK_SETS_FILE = path
                with self.assertRaisesRegex(ValueError, "malformed entry"):
                    report_gate.approved_check_sets()


class EngineRows(AcceptanceSetCase):
    """The engine rows follow the version of the set: actions-<arch>-engine-<role> up to 1.0.17, engine-amd64-<role> from 1.0.18."""

    def gate_version(self, version):
        # The client check set of the fixture is approved for 1.0.13 to 1.0.17; approve it for the tested version too.
        sys.path.insert(0, os.path.dirname(GATE))
        import report_gate

        for row in ("claude-code-e2e", "codex-cli-e2e"):
            report = self.set.load("acceptance-%s.json" % row)
            report["date"] = "2026-12-05"
            self.set.set_report(row, report)
        set_candidate_version(self.set, version)
        check_sets = report_gate.approved_check_sets()
        if version not in check_sets["netops-client-acceptance/1"]["versions"]:
            check_sets["netops-client-acceptance/1"]["versions"].append(version)
        with mock.patch.object(report_gate, "approved_check_sets", return_value=check_sets):
            return report_gate.gate(self.set.path, acceptance=True)

    def manifest(self, version):
        return "netops-%s-acceptance-manifest.json" % version

    def test_common_count_verdicts(self):
        with mock.patch.object(sys, "path", [os.path.dirname(GATE), *sys.path]):
            import report_gate
        for extra, valid in COUNT_CASES:
            for role in ("core", "admin"):
                with self.subTest(role=role, extra=extra):
                    report = engine("engine-amd64-" + role)
                    part = report if role == "core" else report["admin_shards"][2]
                    part["counts"].update(extra)
                    self.assertEqual(not report_gate.engine_findings("amd64", role, report), valid)

    def test_engine_status_cannot_contradict_passed_counts(self):
        with mock.patch.object(sys, "path", [os.path.dirname(GATE), *sys.path]):
            import report_gate
        for change in ({"overall": "FAIL"}, {"status": None}, {"summary": {"FAIL": 1}}, {"summary": None}, {"shard": None}, {"modules": None}):
            with self.subTest(change=change):
                report = engine("engine-amd64-core", **change)
                self.assertTrue(report_gate.engine_findings("amd64", "core", report))

    def test_1018_set_with_the_local_engine_rows_passes(self):
        self.set.use_local_engine_rows()
        self.assertEqual(self.gate_version("1.0.18"), [])

    def test_1018_set_requires_each_local_engine_row(self):
        for row in LOCAL_ENGINE_ROWS:
            with self.subTest(row=row):
                self.setUp()
                self.set.use_local_engine_rows()
                self.set.drop_report(row)
                self.assertEqual(self.gate_version("1.0.18"),
                                 ["FAIL %s: required engine report missing: %s" % (self.manifest("1.0.18"), row)])

    def test_1018_set_does_not_take_the_actions_engine_rows(self):
        # The complete 1.0.13 set as a 1.0.18 set: its GitHub Actions engine reports neither count nor may be signed.
        lines = self.gate_version("1.0.18")
        manifest = self.manifest("1.0.18")
        self.assertEqual(lines, ["FAIL %s: required engine report missing: %s" % (manifest, row) for row in LOCAL_ENGINE_ROWS]
                         + ["FAIL %s: engine report row of another release scheme: %s" % (manifest, row)
                            for row in sorted(ACTIONS_ENGINE_ROWS)])

    def test_1018_engine_report_of_another_candidate_fails(self):
        cases = ((dict(candidate_image="sha256:" + "9" * 64), "report is not for the candidate image index"),
                 (dict(candidate_image=DELETE), "report is not for the candidate image index"),
                 (dict(candidate_commit="b" * 40), "report is not for the candidate commit"),
                 (dict(candidate_commit=DELETE), "report is not for the candidate commit"))
        for row in LOCAL_ENGINE_ROWS:
            for changes, kind in cases:
                with self.subTest(row=row, kind=kind, changes=sorted(changes)):
                    self.setUp()
                    self.set.use_local_engine_rows()
                    self.set.set_report(row, engine(row, **changes))
                    self.assertEqual(self.gate_version("1.0.18"), ["FAIL acceptance-%s.json: %s" % (row, kind)])

    def test_1018_engine_report_is_the_passed_run_of_the_whole_role_on_amd64(self):
        row = "engine-amd64-admin"

        def checks(name="admin-functional-regression", status="PASS"):
            return [{"check": name, "status": status, "detail": "d"}]
        cases = ((dict(architecture="arm64"), "engine report: architecture is not amd64"),
                 (dict(architecture=DELETE), "engine report: architecture is not amd64"),
                 (dict(role="auditor"), "engine report: role is not admin"),
                 (dict(checks=checks("core-functional-regression")), "engine report: checks are not the single check admin-functional-regression"),
                 (dict(checks=checks() + checks("extra")), "engine report: checks are not the single check admin-functional-regression"),
                 (dict(counts=DELETE), "engine report: counts are not test counts"),
                 (dict(counts={"passed": "6165"}), "engine report: counts are not test counts"),
                 (dict(counts={"passed": True}), "engine report: counts are not test counts"),
                 (dict(conditional_skips=DELETE), "engine report: conditional_skips is not a list"),
                 (dict(counts={"passed": 0}), "engine report: PASS without every selected test passed"),
                 (dict(counts={"passed": 6165, "skipped": 1}), "engine report: PASS without every selected test passed"),
                 (dict(counts={"passed": 6165, "deselected": 1}), "engine report: PASS without every selected test passed"),
                 (dict(counts={"passed": 6165, "xfailed": 1}), "engine report: PASS without every selected test passed"),
                 (dict(counts={"passed": 6164, "failed": 1}), "engine report: PASS without every selected test passed"),
                 # Values without a dot: the privacy checks read a dotted name as a host name.
                 (dict(conditional_skips=[{"nodeid": "skipped-case", "reason": "r"}]),
                  "engine report: PASS without every selected test passed"),
                 (dict(shard=1), "engine report: a single shard, not the report of the whole role"),
                 (dict(modules=["admin-shard-module"]), "engine report: a single shard, not the report of the whole role"))
        for changes, kind in cases:
            with self.subTest(kind=kind, changes=sorted(changes)):
                self.setUp()
                self.set.use_local_engine_rows()
                self.set.set_report(row, engine(row, **changes))
                self.assertEqual(self.gate_version("1.0.18"), ["FAIL acceptance-%s.json: %s" % (row, kind)])
        # A failed run that says so is well-formed, but cannot pass the release gate.
        self.setUp()
        self.set.use_local_engine_rows()
        self.set.set_report(row, engine(row, counts={"passed": 6164, "failed": 1}, checks=checks(status="FAIL")))
        self.assertEqual(self.gate_version("1.0.18"), ["FAIL acceptance-%s.json: release result FAIL" % row])
        self.assertEqual(self.gate()[0], 0)

    def direct_admin_run(self):
        """The report of engine_regression.py --role admin: a whole passed run of the role, without admin_shards."""
        sys.path.insert(0, os.path.dirname(GATE))
        import engine_regression

        args = argparse.Namespace(candidate_commit=COMMIT, candidate_image=INDEX)
        return engine_regression.engine_report(args, "admin", {"passed": 6165}, [], True, "amd64")

    def test_1018_admin_row_is_not_the_direct_run_of_the_whole_role(self):
        row = "engine-amd64-admin"
        self.set.use_local_engine_rows()
        self.set.set_report(row, self.direct_admin_run())
        self.assertEqual(self.gate_version("1.0.18"), [
            "FAIL acceptance-%s.json: engine report: no admin_shards, not the merge of the six Admin shards" % row])

    def test_1018_admin_row_requires_the_coverage_of_the_six_shards(self):
        row = "engine-amd64-admin"
        report = engine(row)
        shards = admin_shards(report)

        def entry(number, **changes):
            return [dict(item, **changes) if item["shard"] == number else item for item in shards]
        order = "engine report: admin_shards does not list the shards 1 to 6 once each in order"
        identity = "engine report: an Admin shard of another candidate commit, image index or architecture"
        cases = ((dict(admin_shards=[]), "engine report: no admin_shards, not the merge of the six Admin shards"),
                 (dict(admin_shards={"1": shards[0]}), "engine report: no admin_shards, not the merge of the six Admin shards"),
                 (dict(admin_shards=shards[:5]), "engine report: admin_shards does not list the 6 Admin shards"),
                 (dict(admin_shards=shards + [dict(shards[0], shard=7)]), "engine report: admin_shards does not list the 6 Admin shards"),
                 (dict(admin_shards=shards[:5] + ["admin-6"]), "engine report: admin_shards does not list the 6 Admin shards"),
                 (dict(admin_shards=entry(1, shard=True)), order),
                 (dict(admin_shards=entry(6, shard=7)), order),
                 (dict(admin_shards=entry(2, shard="2")), order),
                 (dict(admin_shards=entry(2, shard=1)), order),
                 (dict(admin_shards=list(reversed(shards))), order),
                 (dict(admin_shards=entry(3, candidate_commit="b" * 40)), identity),
                 (dict(admin_shards=entry(4, candidate_image="sha256:" + "9" * 64)), identity),
                 (dict(admin_shards=entry(5, architecture="arm64")), identity),
                 (dict(admin_shards=entry(1, modules=["admin-shard-module"])),
                  "engine report: an admin_shards entry does not have exactly the fields shard, candidate_commit, "
                  "candidate_image, architecture, module_count, modules_sha256, counts, status"),
                 (dict(admin_shards=entry(2, modules_sha256=shards[0]["modules_sha256"])),
                  "engine report: an Admin shard without its own test modules"),
                 (dict(admin_shards=entry(2, module_count=0)), "engine report: an Admin shard without its own test modules"),
                 (dict(admin_shards=entry(2, module_count=True)), "engine report: an Admin shard without its own test modules"),
                 (dict(admin_shards=entry(3, status="FAIL")), "engine report: Admin shard 3 did not pass every selected test"),
                 (dict(admin_shards=entry(3, counts={"passed": 1027, "failed": 1})),
                  "engine report: Admin shard 3 did not pass every selected test"),
                 (dict(admin_shards=entry(3, counts={"passed": 0})), "engine report: Admin shard 3 did not pass every selected test"),
                 (dict(admin_shards=entry(3, counts={"passed": 1028, "skipped": True})),
                  "engine report: Admin shard 3 did not pass every selected test"),
                 (dict(admin_shards=entry(3, counts={"passed": 1})),
                  "engine report: passed tests differ from the sum of the Admin shards"))
        for changes, kind in cases:
            with self.subTest(kind=kind, changes=changes):
                self.setUp()
                self.set.use_local_engine_rows()
                self.set.set_report(row, engine(row, **changes))
                self.assertEqual(self.gate_version("1.0.18"), ["FAIL acceptance-%s.json: %s" % (row, kind)])

    def test_1018_admin_shards_only_in_the_admin_row(self):
        row = "engine-amd64-core"
        self.set.use_local_engine_rows()
        self.set.set_report(row, engine(row, admin_shards=admin_shards(engine(row))))
        self.assertEqual(self.gate_version("1.0.18"),
                         ["FAIL acceptance-%s.json: engine report: admin_shards in the report of role core" % row])

    def merged_admin_report(self, directory):
        """acceptance-engine-amd64-admin.json written by merge_admin_reports.py from six shard reports of the candidate."""
        sys.path.insert(0, os.path.dirname(GATE))
        import engine_regression

        release = Path(GATE).resolve().parent
        shards = Path(directory) / "shards"
        output = Path(directory) / "merged"
        shards.mkdir()
        output.mkdir()
        args = argparse.Namespace(candidate_commit=COMMIT, candidate_image=INDEX)
        partitions = engine_regression.admin_partitions(release.parent / "components/netops-admin")
        for number, modules in enumerate(partitions, 1):
            report = engine_regression.engine_report(args, "admin", {"passed": 1000 + number}, [], True, "amd64")
            report.update(shard=number, modules=modules)
            (shards / ("admin-%d.json" % number)).write_text(json.dumps(report), encoding="utf-8")
        proc = subprocess.run([sys.executable, "-B", str(release / "merge_admin_reports.py"), str(shards),
                               "--candidate-commit", COMMIT, "--candidate-image", INDEX, "--output-dir", str(output)],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return json.loads((output / "acceptance-engine-amd64-admin.json").read_text(encoding="utf-8"))

    def gate_cli(self, version):
        """report_gate.py --acceptance as a process; the approved client check sets also list this version."""
        for row in ("claude-code-e2e", "codex-cli-e2e"):
            report = self.set.load("acceptance-%s.json" % row)
            report["date"] = "2026-12-05"
            self.set.set_report(row, report)
        set_candidate_version(self.set, version)
        return self.gate_with_test_approval(version)

    def test_1018_signed_set_with_the_merged_admin_report_passes_the_acceptance_gate(self):
        # The set to be signed: engine-amd64-* reports of the candidate commit and image index, the Admin report as
        # merge_admin_reports.py writes it from the six shard reports; report_gate.py --acceptance as a process.
        with tempfile.TemporaryDirectory() as directory:
            merged = self.merged_admin_report(directory)
        self.assertEqual([entry["shard"] for entry in merged["admin_shards"]], [1, 2, 3, 4, 5, 6])
        self.assertEqual({(entry["candidate_commit"], entry["candidate_image"]) for entry in merged["admin_shards"]},
                         {(COMMIT, INDEX)})
        self.set.use_local_engine_rows()
        self.set.set_report("engine-amd64-admin", merged)
        for row in LOCAL_ENGINE_ROWS:
            report = self.set.load("acceptance-%s.json" % row)
            self.assertEqual((report["candidate_commit"], report["candidate_image"]), (COMMIT, INDEX))
        rc, out = self.gate_cli("1.0.18")
        self.assertEqual(rc, 0, out)
        self.assertEqual(failures(out), [])
        self.assertIn("report_gate=PASS", out)

    def test_1018_acceptance_gate_refuses_the_direct_admin_run_in_place_of_the_merge(self):
        self.set.use_local_engine_rows()
        self.set.set_report("engine-amd64-admin", self.direct_admin_run())
        rc, out = self.gate_cli("1.0.18")
        self.assertEqual(rc, 1, out)
        self.assertEqual(failures(out), ["FAIL acceptance-engine-amd64-admin.json: engine report: no admin_shards, "
                                         "not the merge of the six Admin shards"])
        self.assertIn("report_gate=FAIL", out)

    def test_historical_sets_keep_the_actions_engine_rows(self):
        for version in ("1.0.15", "1.0.17"):
            with self.subTest(version=version):
                self.setUp()
                self.assertEqual(self.gate_version(version), [])
                self.setUp()
                self.set.drop_report("actions-arm64-engine-admin")
                self.assertEqual(self.gate_version(version), [
                    "FAIL %s: required engine report missing: actions-arm64-engine-admin" % self.manifest(version)])
                self.setUp()
                self.set.use_local_engine_rows()
                manifest = self.manifest(version)
                self.assertEqual(self.gate_version(version),
                                 ["FAIL %s: required engine report missing: %s" % (manifest, row) for row in ACTIONS_ENGINE_ROWS]
                                 + ["FAIL %s: engine report row of another release scheme: %s" % (manifest, row)
                                    for row in sorted(LOCAL_ENGINE_ROWS)])

    def test_public_1013_set_keeps_its_engine_rows(self):
        # The published 1.0.13 assets, byte for byte: every engine row is present; only the 1.0.14 structure is missing.
        release = AcceptanceDir()
        self.addCleanup(release.close)
        sys.path.insert(0, os.path.dirname(GATE))
        import report_gate

        self.assertEqual(sorted(report_gate.engine_rows("1.0.13")), sorted(ACTIONS_ENGINE_ROWS))
        self.assertEqual(sorted(report_gate.engine_rows("1.0.18")), sorted(LOCAL_ENGINE_ROWS))
        lines = report_gate.gate(release.path, acceptance=True, historical=True)
        self.assertEqual([line for line in lines if "engine" in line], [])
        release.drop_report("actions-amd64-engine-core")
        self.assertIn("FAIL netops-1.0.13-acceptance-manifest.json: required engine report missing: actions-amd64-engine-core",
                      report_gate.gate(release.path, acceptance=True, historical=True))


class ManifestValuesStayPrivate(AcceptanceSetCase):
    """Finding 7: a value of an invalid acceptance manifest entry never reaches the output."""

    VALUE = "build-host-lan"

    def entries(self, change):
        manifest = self.set.load(MANIFEST)
        change(manifest["reports"])
        self.set.write(MANIFEST, manifest)
        self.set.resum()
        return len(manifest["reports"]) - 1

    def test_missing_report_of_an_entry_is_named_by_position(self):
        position = self.entries(lambda reports: reports.append(
            {"row": self.VALUE, "file": "acceptance-%s.json" % self.VALUE, "sha256": "0" * 64}))
        out = self.assertFails("FAIL %s: reports[%d]: declared report is missing" % (MANIFEST, position))
        self.assertNotIn(self.VALUE, out)

    def test_duplicate_and_malformed_rows_are_named_by_position(self):
        position = self.entries(lambda reports: reports.append(dict(reports[0])))
        out = self.assertFails("FAIL %s: reports[%d].row: declared twice" % (MANIFEST, position))
        self.assertNotIn(self.set.load(MANIFEST)["reports"][0]["row"], out)
        for value in ("Build.Host/../x", "build host", [self.VALUE]):
            with self.subTest(value=value):
                self.setUp()
                position = self.entries(lambda reports: reports.append({"row": value, "file": "acceptance-x.json", "sha256": "0" * 64}))
                out = self.assertFails("FAIL %s: reports[%d].row: malformed" % (MANIFEST, position))
                self.assertNotIn(str(value), out)


if __name__ == "__main__":
    unittest.main()
