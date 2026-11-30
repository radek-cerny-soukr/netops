import importlib.util
import io
import json
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "engine_regression.py"
SPEC = importlib.util.spec_from_file_location("engine_result_policy", SOURCE)
ENGINE = importlib.util.module_from_spec(SPEC)
with patch.object(sys, "path", [str(SOURCE.parent), *sys.path]):
    SPEC.loader.exec_module(ENGINE)

class CompleteResult(unittest.TestCase):
    def result(self, **changes):
        result = ENGINE.Results()
        result.counts["passed"] = 1
        result.counts.update(changes)
        return result

    def test_complete_success_is_accepted(self):
        self.assertTrue(ENGINE.complete_result(0, self.result()))

    def test_nonzero_exit_and_empty_collection_are_refused(self):
        for code in (1, 2, 3, 4, 5):
            with self.subTest(code=code):
                self.assertFalse(ENGINE.complete_result(code, self.result()))
        self.assertFalse(ENGINE.complete_result(0, ENGINE.Results()))

    def test_any_skipped_test_blocks_an_otherwise_successful_run(self):
        result = self.result()
        result.pytest_runtest_logreport(SimpleNamespace(
            failed=False, skipped=True, when="setup", nodeid="tests/example.py::case",
            longrepr="missing execution condition"))
        self.assertFalse(ENGINE.complete_result(0, result))
        self.assertEqual(len(result.skips), 1)
        self.assertFalse(ENGINE.complete_result(0, self.result(skipped=1)))
        selected = self.result()
        selected.pytest_deselected([object()])
        self.assertFalse(ENGINE.complete_result(0, selected))

    def test_reported_failure_or_error_also_blocks_success_exit(self):
        for category in ("failed", "error", "deselected"):
            with self.subTest(category=category):
                self.assertFalse(ENGINE.complete_result(0, self.result(**{category: 1})))


class ParallelPytest(unittest.TestCase):
    def test_balances_long_cases_and_keeps_collection_order_in_each_worker(self):
        tests = ["tests/test_slow.py::test_case[b]", "tests/test_fast.py::test_case",
                 "tests/test_slow.py::test_case[a]", "tests/test_other.py::test_case"]
        lanes = ENGINE.pytest_partition(tests, {tests[2]: 30, tests[0]: 9, tests[1]: 10})
        self.assertEqual(lanes, [[tests[2]], [tests[0], tests[1], tests[3]]])
        self.assertCountEqual([name for lane in lanes for name in lane], tests)

    def test_weight_matching_no_collected_test_or_module_warns_on_stderr(self):
        tests = ["tests/test_a.py::test_one", "tests/test_b.py::test_two"]
        weights = {"tests/test_a.py": 5, "tests/test_renamed.py::test_old": 9, "tests/test_gone.py": 4,
                   "tests/test_root.py::test_tmp": 3}
        with patch("sys.stderr", new_callable=io.StringIO) as stderr:
            ENGINE.pytest_partition(tests, weights, {"tests/test_root.py::test_tmp"})
        warnings = stderr.getvalue().splitlines()
        self.assertEqual(len(warnings), 2)
        self.assertIn("tests/test_gone.py", warnings[0])
        self.assertIn("tests/test_renamed.py::test_old", warnings[1])

    def test_matching_weights_do_not_warn(self):
        tests = ["tests/test_a.py::test_one", "tests/test_b.py::test_two"]
        with patch("sys.stderr", new_callable=io.StringIO) as stderr:
            ENGINE.pytest_partition(tests, {"tests/test_a.py": 5, tests[1]: 2})
        self.assertEqual(stderr.getvalue(), "")

    def test_duplicate_collected_test_ids_are_refused(self):
        with self.assertRaisesRegex(ENGINE.ShardError, "is in shards"):
            ENGINE.pytest_partition(["tests/test_a.py::test_case"] * 2, {})


class AdminShards(unittest.TestCase):
    def setUp(self):
        root = SOURCE.parents[1]
        self.distribution = root / "components/netops-admin"
        self.partitions = ENGINE.admin_partitions(self.distribution)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.args = SimpleNamespace(merge_admin=Path(directory.name), candidate_commit="a" * 40,
                                    candidate_image="sha256:" + "b" * 64)

    def write_shard(self, number, **changes):
        report = ENGINE.engine_report(self.args, "admin", {"passed": number}, [], True)
        report.update(shard=number, modules=self.partitions[number - 1])
        report.update(changes)
        path = self.args.merge_admin / f"admin-{number}.json"
        path.write_text(json.dumps(report))
        return path

    def test_partitions_cover_every_admin_module_once(self):
        expected = {path.relative_to(self.distribution).as_posix() for path in
                    (self.distribution / "tests").rglob("*.py")
                    if path.name.startswith("test_") or path.name.endswith("_test.py")}
        self.assertEqual(len(self.partitions), ENGINE.ADMIN_SHARDS)
        self.assertTrue(all(self.partitions))
        self.assertCountEqual([name for shard in self.partitions for name in shard], expected)

    def test_both_workflows_run_every_admin_partition(self):
        for workflow in ("ci.yml", "candidate.yml"):
            source = self.distribution.parents[1] / ".github/workflows" / workflow
            engine = source.read_text().split("\n  engine:\n", 1)[1]
            roles = re.search(r"(?m)^        role: \[([^\]]+)\]$", engine)[1].split(", ")
            self.assertCountEqual(roles, ["core", "helper", "auditor"] +
                                  [f"admin-{n}" for n in range(1, ENGINE.ADMIN_SHARDS + 1)])

    def test_candidate_can_use_successful_reports_during_a_failed_job_rerun(self):
        path = self.distribution.parents[1] / ".github/workflows/candidate.yml"
        upload, aggregate = path.read_text().split("\n  admin-report:\n", 1)
        upload = upload.split("      - name: Keep the Admin shard report\n", 1)[1]
        upload = upload.split("      - name:", 1)[0]
        self.assertIn("name: admin-shard-${{ matrix.arch }}-${{ matrix.role }}", upload)
        self.assertIn("overwrite: true", upload)
        self.assertIn("pattern: admin-shard-${{ matrix.arch }}-*", aggregate)
        self.assertIn('--candidate-commit "$GITHUB_SHA" --candidate-image "$INDEX_DIGEST"', aggregate)

    def test_merge_preserves_the_admin_acceptance_report(self):
        for number in range(1, ENGINE.ADMIN_SHARDS + 1):
            self.write_shard(number)
        result = ENGINE.merge_admin_reports(self.args)
        total = sum(range(1, ENGINE.ADMIN_SHARDS + 1))
        self.assertEqual(result, ENGINE.engine_report(self.args, "admin", {"passed": total}, [], True))

    def test_merge_refuses_incomplete_or_unrelated_shards(self):
        for number in range(1, ENGINE.ADMIN_SHARDS + 1):
            self.write_shard(number)
        self.write_shard(1).unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            ENGINE.merge_admin_reports(self.args)
        for changes in ({"candidate_commit": "b" * 40}, {"candidate_image": "sha256:" + "c" * 64},
                        {"shard": 2}, {"modules": self.partitions[1]}, {"conditional_skips": ["skip"]},
                        {"counts": {"passed": 1, "deselected": 1}}):
            with self.subTest(changes=changes):
                self.write_shard(1, **changes)
                with self.assertRaises(ValueError):
                    ENGINE.merge_admin_reports(self.args)


if __name__ == "__main__":
    unittest.main()
