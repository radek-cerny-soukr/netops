import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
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


class PartitionDiagnostics(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.cgroup = self.root / "sys/fs/cgroup"
        self.cgroup.mkdir(parents=True)

    def failing_partition(self):
        nodeid = "tests/test_example.py::test_failure"

        def pytest_main(_args, plugins):
            # Drive the hooks without requiring pytest in the release tooling environment.
            plugin, = plugins
            if hasattr(plugin, "pytest_runtest_logstart"):
                plugin.pytest_runtest_logstart(nodeid)
            plugin.pytest_runtest_logreport(SimpleNamespace(failed=True, when="call"))
            if hasattr(plugin, "pytest_runtest_logfinish"):
                plugin.pytest_runtest_logfinish(nodeid)
            return 1

        with (patch.dict(os.environ, NETOPS_ENGINE_CGROUP_ROOT=str(self.cgroup)),
              patch.dict(sys.modules, pytest=SimpleNamespace(main=pytest_main)),
              patch("sys.stdout", new_callable=io.StringIO) as stdout):
            result, passed = ENGINE.run_pytest(["tests/test_example.py"], self.root / "pytest")
        self.assertFalse(passed)
        self.assertEqual(result.counts["failed"], 1)
        output = stdout.getvalue()
        self.assertIn(f"pytest partition 1: completed=1/n/a nodeid={nodeid} (failed)", output)
        return output

    def test_failed_partition_reports_cgroup_v2_memory(self):
        for name, value in {"memory.current": "123", "memory.peak": "456", "memory.max": "max",
                            "memory.events": "low 0\noom 3\noom_kill 2\noom_group_kill 1\n"}.items():
            (self.cgroup / name).write_text(value, encoding="ascii")
        output = self.failing_partition()
        self.assertIn("memory.current=123 memory.peak=456 memory.max=max memory.events.oom=3 memory.events.oom_kill=2", output)

    def test_failed_partition_reports_unavailable_cgroup_v2_memory(self):
        output = self.failing_partition()
        self.assertIn("memory.current=n/a memory.peak=n/a memory.max=n/a memory.events.oom=n/a memory.events.oom_kill=n/a",
                      output)

    def test_sigterm_reports_each_active_partition(self):
        script = """
import os
import signal
from engine_regression import Collection, LaneDiagnostics

diagnostics = LaneDiagnostics(os.environ['NETOPS_ENGINE_CGROUP_ROOT'], [2, 1, 1])
with diagnostics.monitor():
    first = Collection(progress=diagnostics.paths[1])
    first.pytest_runtest_logfinish('test_example.py::test_passed')
    first.pytest_runtest_logstart('test_example.py::test_running')
    Collection(progress=diagnostics.paths[2]).pytest_runtest_logstart('test_other.py::test_running')
    with open(os.devnull, 'w') as capture:
        os.dup2(capture.fileno(), 1)
        os.kill(os.getpid(), signal.SIGTERM)
"""
        result = subprocess.run([sys.executable, "-B", "-c", script], cwd=SOURCE.parent, timeout=10,
                                env=dict(os.environ, NETOPS_ENGINE_CGROUP_ROOT=str(self.cgroup)),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 143, result.stderr)
        self.assertIn("pytest SIGTERM | 1: completed=1/2 nodeid=test_example.py::test_running | "
                      "2: completed=0/1 nodeid=test_other.py::test_running | memory.current=n/a",
                      result.stdout)

    def test_forked_child_dies_from_sigterm_without_a_summary(self):
        script = """
import os
import signal
import time
from engine_regression import LaneDiagnostics

diagnostics = LaneDiagnostics(os.environ['NETOPS_ENGINE_CGROUP_ROOT'], [1])
with diagnostics.monitor():
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(reader)
        os.write(writer, b'1')
        os.close(writer)
        # A SIGTERM delivered just before signal.pause() can leave its Python handler pending indefinitely.
        while True:
            time.sleep(0.05)
    os.close(writer)
    # CPython clears pending signal flags in the child before os.fork() returns.
    ready = os.read(reader, 1)
    os.close(reader)
    if ready != b'1':
        raise RuntimeError('forked child did not signal readiness')
    os.kill(pid, signal.SIGTERM)
    _, status = os.waitpid(pid, 0)
    print('child-signal', os.WTERMSIG(status) if os.WIFSIGNALED(status) else 'exit %d' % os.WEXITSTATUS(status))
"""
        result = subprocess.run([sys.executable, "-B", "-c", script], cwd=SOURCE.parent, timeout=20,
                                env=dict(os.environ, NETOPS_ENGINE_CGROUP_ROOT=str(self.cgroup)),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("child-signal 15", result.stdout)
        self.assertNotIn("pytest SIGTERM", result.stdout)

    def test_serial_exception_is_labelled_for_a_serial_run(self):
        def pytest_main(_args, plugins):
            raise RuntimeError("boom")

        with (patch.dict(os.environ, NETOPS_ENGINE_CGROUP_ROOT=str(self.cgroup)),
              patch.dict(sys.modules, pytest=SimpleNamespace(main=pytest_main)),
              patch("sys.stdout", new_callable=io.StringIO) as stdout):
            with self.assertRaises(RuntimeError):
                ENGINE.run_pytest(["tests/test_example.py"], self.root / "pytest")
        self.assertIn("(serial run raised an exception)", stdout.getvalue())
        self.assertNotIn("worker error", stdout.getvalue())

    def test_killed_worker_lane_is_an_error_with_diagnostics(self):
        try:
            import pytest  # noqa: F401
        except ImportError:
            self.skipTest("pytest is available only in the engine image")
        tests = self.root / "cases"
        tests.mkdir()
        (tests / "test_a.py").write_text(
            "import os, signal\n\ndef test_killed():\n    os.kill(os.getpid(), signal.SIGKILL)\n", encoding="utf-8")
        (tests / "test_b.py").write_text(
            "import time\n\ndef test_slow():\n    time.sleep(30)\n", encoding="utf-8")
        script = """
import os
import sys
from pathlib import Path
import engine_regression as engine

results, passed = engine.run_parallel_pytest(['cases'], {}, (), Path(os.environ['CASES_TMP']))
print('RESULT', dict(results.counts), passed)
sys.exit(0 if passed else 1)
"""
        basetemp = self.root / "pytmp"
        basetemp.mkdir()
        result = subprocess.run([sys.executable, "-B", "-c", script], cwd=self.root, timeout=120,
                                env=dict(os.environ, PYTHONPATH=str(SOURCE.parent), CASES_TMP=str(basetemp),
                                         NETOPS_ENGINE_CGROUP_ROOT=str(self.cgroup)),
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"RESULT \{[^}]*'error': 2[^}]*\} False")
        self.assertIn("(worker pool terminated abruptly)", result.stdout)
        self.assertIn("memory.current=", result.stdout)
        self.assertIn("nodeid=", result.stdout)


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
