"""Merge of the six Admin shard reports into the signed row engine-amd64-admin (release/merge_admin_reports.py)."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

RELEASE = Path(__file__).resolve().parents[1]
TOOL = RELEASE / "merge_admin_reports.py"
SPEC = importlib.util.spec_from_file_location("merge_admin_reports_under_test", TOOL)
MERGE = importlib.util.module_from_spec(SPEC)
with patch.object(sys, "path", [str(RELEASE), *sys.path]):
    SPEC.loader.exec_module(MERGE)
ENGINE = sys.modules["engine_regression"]
COMMIT = "a" * 40
IMAGE = "sha256:" + "b" * 64
FOREIGN_IMAGE = "sha256:" + "c" * 64


class MergeAdminReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.partitions = ENGINE.admin_partitions(RELEASE.parent / "components/netops-admin")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.shards = self.root / "shards"
        self.output = self.root / "reports"
        self.shards.mkdir()
        self.output.mkdir()
        self.args = argparse.Namespace(candidate_commit=COMMIT, candidate_image=IMAGE)
        for number in range(1, ENGINE.ADMIN_SHARDS + 1):
            self.write_shard(number)

    def shard(self, number, **changes):
        report = ENGINE.engine_report(self.args, "admin", {"passed": number}, [], True, "amd64")
        report.update(shard=number, modules=self.partitions[number - 1])
        report.update(changes)
        return report

    def write_shard(self, number, name=None, **changes):
        path = self.shards / (name or f"admin-{number}.json")
        path.write_text(json.dumps(self.shard(number, **changes)))
        return path

    def expected_shards(self):
        # admin_shards: the identity and the result of each shard; its modules by count and hash of the sorted list.
        return [{"shard": number, "candidate_commit": COMMIT, "candidate_image": IMAGE, "architecture": "amd64",
                 "module_count": len(modules),
                 "modules_sha256": hashlib.sha256(json.dumps(sorted(modules)).encode("utf-8")).hexdigest(),
                 "counts": {"passed": number}, "status": "PASS"}
                for number, modules in enumerate(self.partitions, 1)]

    def run_tool(self, *extra, image=IMAGE):
        proc = subprocess.run([sys.executable, "-B", str(TOOL), str(self.shards), "--candidate-commit", COMMIT,
                               "--candidate-image", image, "--output-dir", str(self.output), *extra],
                              capture_output=True, text=True, timeout=120)
        return proc.returncode, proc.stdout + proc.stderr

    def assert_refused(self, text, **kwargs):
        rc, out = self.run_tool(**kwargs)
        self.assertEqual(rc, 1, out)
        self.assertIn(text, out)
        self.assertIn("merge_admin_reports=FAIL", out)
        self.assertEqual(list(self.output.iterdir()), [], "a refused merge writes no report")
        return out

    def test_complete_shards_give_the_signed_admin_row_with_commit_digest_and_architecture(self):
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertIn("merge_admin_reports=PASS", out)
        self.assertEqual([path.name for path in self.output.iterdir()], ["acceptance-engine-amd64-admin.json"])
        report = json.loads((self.output / "acceptance-engine-amd64-admin.json").read_text())
        total = sum(range(1, ENGINE.ADMIN_SHARDS + 1))
        self.assertEqual(report, dict(ENGINE.engine_report(self.args, "admin", {"passed": total}, [], True, "amd64"),
                                      admin_shards=self.expected_shards()))
        self.assertEqual((report["candidate_commit"], report["candidate_image"], report["architecture"]),
                         (COMMIT, IMAGE, "amd64"))
        self.assertEqual(report["checks"], [{"check": "admin-functional-regression", "status": "PASS",
                                             "detail": json.dumps({"passed": total}) + "; installed source and runtime data "
                                             "bytes verified; skipped or deselected tests block acceptance"}])
        # The privacy checks of the report gate pass for the merged report, as in the former Actions job.
        gate = subprocess.run([sys.executable, "-B", str(RELEASE / "report_gate.py"), str(self.output)],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)

    def test_missing_shard_is_refused(self):
        (self.shards / "admin-4.json").unlink()
        self.assert_refused("missing ['admin-4.json']")

    def test_unexpected_file_is_refused(self):
        self.write_shard(1, name="admin-7.json")
        self.assert_refused("unexpected ['admin-7.json']")

    def test_duplicate_shard_is_refused(self):
        # The report of shard 2 is a second copy of shard 1 (for example a rerun saved under the next name).
        shutil.copyfile(self.shards / "admin-1.json", self.shards / "admin-2.json")
        self.assert_refused("Admin shard 1 is reported more than once")

    def test_duplicate_file_beside_a_shard_is_refused(self):
        self.write_shard(3, name="admin-3 (1).json")
        self.assert_refused("unexpected ['admin-3 (1).json']")

    def test_report_of_a_foreign_digest_or_commit_is_refused(self):
        self.assert_refused("Admin shard 1 is not a report of the given candidate commit and image index", image=FOREIGN_IMAGE)
        for number, changes in ((5, {"candidate_image": FOREIGN_IMAGE}), (6, {"candidate_commit": "d" * 40})):
            with self.subTest(changes=changes):
                self.setUp()
                self.write_shard(number, **changes)
                self.assert_refused("Admin shard %d is not a report of the given candidate commit and image index" % number)

    def test_shard_of_another_architecture_is_refused(self):
        self.write_shard(2, architecture="arm64")
        self.assert_refused("Admin shard 2 did not run on amd64")
        self.setUp()
        self.write_shard(2)
        rc, out = self.run_tool("--architecture", "arm64")
        self.assertEqual(rc, 1, out)
        self.assertIn("no signed engine row for architecture 'arm64'", out)

    def test_whole_role_reports_have_no_shard_field(self):
        with patch.object(sys, "path", [str(RELEASE), *sys.path]):
            import report_gate
        for role in ("core", "helper", "auditor", "admin"):
            with self.subTest(role=role):
                report = (MERGE.merge(self.shards, COMMIT, IMAGE) if role == "admin" else
                          ENGINE.engine_report(self.args, role, {"passed": 1}, [], True, "amd64"))
                self.assertNotIn("shard", report)
                self.assertEqual(report_gate.engine_findings("amd64", role, report), [])
                self.assertTrue(report_gate.engine_findings("amd64", role, dict(report, shard=None)))

    def test_common_count_verdicts(self):
        with patch.object(sys, "path", [str(RELEASE / "tests"), *sys.path]):
            from acceptance_fixture import COUNT_CASES
        for extra, valid in COUNT_CASES:
            with self.subTest(extra=extra):
                counts = {"passed": 3, **extra}
                data = ENGINE.engine_report(self.args, "admin", counts, [], True, "amd64")
                self.write_shard(3, **data)
                if valid:
                    self.assertEqual(MERGE.merge(self.shards, COMMIT, IMAGE)["counts"]["passed"], 21)
                else:
                    with self.assertRaises(ValueError):
                        MERGE.merge(self.shards, COMMIT, IMAGE)

    def test_shard_that_did_not_pass_every_test_is_refused(self):
        for counts in ({"passed": 0}, {"passed": 1, "failed": 1}, {"passed": 1, "error": 1}, {"passed": 1, "skipped": 1},
                       {"passed": 1, "deselected": 1}, {"passed": 1, "xfailed": 1}, {"passed": "1"}, {}):
            with self.subTest(counts=counts):
                self.setUp()
                self.write_shard(3, counts=counts)
                self.assert_refused("Admin shard 3 must pass every selected test")

    def test_report_with_a_duplicate_json_key_is_refused(self):
        # A second "counts" or "shard" key would otherwise silently replace the first one.
        for key, value in (("counts", '{"passed": 1}'), ("shard", "1"), ("candidate_image", json.dumps(IMAGE))):
            with self.subTest(key=key):
                self.setUp()
                path = self.write_shard(1)
                text = path.read_text()
                path.write_text(text[:-1] + ', "%s": %s}' % (key, value))
                self.assert_refused("admin-1.json: duplicate JSON key %r" % key)
        self.setUp()
        path = self.write_shard(2)
        report = json.loads(path.read_text())
        path.write_text(json.dumps(report).replace('"counts": {"passed": 2}', '"counts": {"passed": 2, "passed": 2}'))
        self.assert_refused("admin-2.json: duplicate JSON key 'passed'")

    def test_shard_id_must_be_an_integer_from_1_to_6(self):
        for value in (True, False, 7, 0, -1, 1.0, "1", None):
            with self.subTest(value=value):
                self.setUp()
                self.write_shard(1, shard=value)
                self.assert_refused("admin-1.json: shard ID %r is not an integer 1 to 6" % (value,))
        self.setUp()
        path = self.write_shard(4)
        report = json.loads(path.read_text())
        del report["shard"]
        path.write_text(json.dumps(report))
        self.assert_refused("admin-4.json: shard ID None is not an integer 1 to 6")

    def test_each_shard_id_exactly_once_in_the_file_of_its_number(self):
        # Shard 5 reported in the files of 5 and 6: 5 twice, 6 missing.
        self.write_shard(5, name="admin-6.json")
        self.assert_refused("Admin shard 5 is reported more than once")
        # Shards 2 and 3 swapped between their files: each once, but not in the file of its number.
        self.setUp()
        self.write_shard(2, name="admin-3.json")
        self.write_shard(3, name="admin-2.json")
        self.assert_refused("admin-2.json holds the report of Admin shard 3")

    def test_shard_with_other_modules_skips_or_checks_is_refused(self):
        for changes in ({"modules": self.partitions[1]},
                        {"conditional_skips": [{"nodeid": "x", "reason": "y"}]}, {"role": "helper"},
                        {"checks": [{"check": "admin-functional-regression", "status": "FAIL", "detail": "x"}]}):
            with self.subTest(changes=sorted(changes)):
                self.setUp()
                self.write_shard(1, **changes)
                self.assert_refused("Admin shard 1 report does not match the expected run and modules")

    def test_engine_regression_merge_admin_option_runs_the_same_merge(self):
        # The Admin job of the 1.0.17 candidate workflow calls engine_regression.py --merge-admin.
        output = self.root / "acceptance-actions-amd64-engine-admin.json"
        command = [sys.executable, "-B", str(RELEASE / "engine_regression.py"), "--merge-admin", str(self.shards),
                   "--candidate-commit", COMMIT, "--candidate-image", IMAGE, "--output", str(output)]
        proc = subprocess.run(command, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        total = sum(range(1, ENGINE.ADMIN_SHARDS + 1))
        self.assertEqual(json.loads(output.read_text()),
                         dict(ENGINE.engine_report(self.args, "admin", {"passed": total}, [], True, "amd64"),
                              admin_shards=self.expected_shards()))
        output.unlink()
        shutil.copyfile(self.shards / "admin-1.json", self.shards / "admin-2.json")
        proc = subprocess.run(command, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("Admin shard 1 is reported more than once", proc.stderr)
        self.assertFalse(output.exists())

    def test_engine_regression_merge_admin_never_replaces_an_existing_output(self):
        output = self.root / "existing-engine-admin.json"
        output.write_text("{}\n")
        command = [sys.executable, "-B", str(RELEASE / "engine_regression.py"), "--merge-admin", str(self.shards),
                   "--candidate-commit", COMMIT, "--candidate-image", IMAGE, "--output", str(output)]
        proc = subprocess.run(command, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("exists and is not replaced", proc.stderr)
        self.assertEqual(output.read_text(), "{}\n")

    def test_merge_admin_is_a_host_only_option_of_the_engine_image(self):
        # The engine image copies engine_regression.py and unit_shards.py, not merge_admin_reports.py
        # (release/engine-regression.Dockerfile): the option reports that instead of a traceback.
        image = self.root / "image-release"
        image.mkdir()
        for name in ("engine_regression.py", "unit_shards.py"):
            shutil.copyfile(RELEASE / name, image / name)
        output = self.root / "image-engine-admin.json"
        proc = subprocess.run([sys.executable, "-B", str(image / "engine_regression.py"), "--merge-admin",
                               str(self.shards), "--candidate-commit", COMMIT, "--candidate-image", IMAGE,
                               "--output", str(output)], capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("runs on the host only", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertFalse(output.exists())

    def test_existing_report_is_not_replaced(self):
        existing = self.output / "acceptance-engine-amd64-admin.json"
        existing.write_text("{}\n")
        rc, out = self.run_tool()
        self.assertEqual(rc, 1, out)
        self.assertIn("merge_admin_reports=FAIL", out)
        self.assertEqual(existing.read_text(), "{}\n")


if __name__ == "__main__":
    unittest.main()
