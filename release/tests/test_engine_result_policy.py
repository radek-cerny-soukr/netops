import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "engine_regression.py"
sys.path.insert(0, str(SOURCE.parent))
import engine_regression as ENGINE  # noqa: E402

PYTEST_STUB = '''"""pytest.main stand-in: collects and runs test_* functions and drives the plugin hooks."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def collect(paths):
    tests = []
    for path in map(Path, paths):
        for module in (sorted(path.glob("test_*.py")) if path.is_dir() else [path]):
            spec = importlib.util.spec_from_file_location(module.stem, module)
            namespace = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(namespace)
            tests += [(f"{module.as_posix()}::{name}", function)
                      for name, function in vars(namespace).items() if name.startswith("test_")]
    return tests


def main(args, plugins):
    plugin, = plugins
    tests = collect([arg for arg in args if not arg.startswith("-") and ":" not in arg])
    items = [SimpleNamespace(nodeid=nodeid) for nodeid, _ in tests]
    plugin.pytest_collection_modifyitems(items)
    plugin.pytest_collection_finish(SimpleNamespace(items=items))
    if "--collect-only" in args:
        return 0
    selected = {item.nodeid for item in items}
    rc = 0
    for nodeid, function in tests:
        if nodeid not in selected:
            continue
        plugin.pytest_runtest_logstart(nodeid)
        plugin.pytest_runtest_logreport(SimpleNamespace(
            nodeid=nodeid, when="setup", failed=False, skipped=False, passed=True, longrepr=None))
        try:
            function()
            failed = False
        except Exception:
            failed, rc = True, 1
        plugin.pytest_runtest_logreport(SimpleNamespace(
            nodeid=nodeid, when="call", failed=failed, skipped=False, passed=not failed, longrepr=None))
        plugin.pytest_runtest_logreport(SimpleNamespace(
            nodeid=nodeid, when="teardown", failed=False, skipped=False, passed=True, longrepr=None))
        plugin.pytest_runtest_logfinish(nodeid)
    return rc
'''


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

    def test_an_expected_failure_is_counted_as_xfailed_not_as_a_skip_and_blocks(self):
        # pytest reports a strict xfail that failed as expected as skipped with wasxfail (exit code 0).
        result = self.result()
        result.pytest_runtest_logreport(SimpleNamespace(
            failed=False, skipped=True, passed=False, when="call", nodeid="tests/example.py::case[gap]",
            wasxfail="credential redaction pending in W1", longrepr=("tests/example.py", 1, "reason: pending")))
        self.assertEqual(result.counts["xfailed"], 1)
        self.assertEqual(result.counts["skipped"], 0)
        self.assertEqual(result.skips, [])
        self.assertEqual(result.expected_failures,
                         [{"nodeid": "tests/example.py::case[gap]", "reason": "credential redaction pending in W1"}])
        self.assertFalse(ENGINE.complete_result(0, result))
        self.assertFalse(ENGINE.complete_result(0, self.result(xfailed=1)))
        with patch("sys.stderr", new_callable=io.StringIO) as stderr:
            ENGINE.report_expected_failures(result)
        self.assertEqual(stderr.getvalue(), "expected failure present: tests/example.py::case[gap] "
                                            "(credential redaction pending in W1)\n")

    def test_a_report_with_an_expected_failure_fails_and_names_the_reason_without_node_ids(self):
        args = SimpleNamespace(candidate_commit="a" * 40, candidate_image="sha256:" + "b" * 64)
        report = ENGINE.engine_report(args, "helper", {"passed": 9, "xfailed": 3}, [], False, "amd64")
        check, = report["checks"]
        self.assertEqual(check["status"], "FAIL")
        self.assertTrue(check["detail"].endswith("; expected failure present: 3 xfail (known gap) blocks acceptance"),
                        check["detail"])
        self.assertNotIn("tests/", check["detail"])
        self.assertEqual(report["counts"], {"passed": 9, "xfailed": 3})
        passed = ENGINE.engine_report(args, "helper", {"passed": 9}, [], True, "amd64")
        self.assertEqual(passed["checks"][0]["detail"], '{"passed": 9}; installed source and runtime data bytes '
                                                        'verified; skipped or deselected tests block acceptance')

    def test_a_non_strict_xpass_is_not_counted_as_passed_and_blocks(self):
        # pytest reports a non-strict XPASS as passed (call) with wasxfail and exit code 0.
        result = self.result()
        result.pytest_runtest_logreport(SimpleNamespace(
            failed=False, skipped=False, passed=True, when="call", nodeid="tests/example.py::case[gap]",
            wasxfail="credential redaction pending in W2", longrepr=None))
        # self.result() starts with one passed test: the XPASS adds no other.
        self.assertEqual((result.counts["passed"], result.counts["xfailed"]), (1, 1))
        self.assertEqual(result.expected_failures, [{"nodeid": "tests/example.py::case[gap]",
                                                     "reason": "XPASS(non-strict) credential redaction pending in W2"}])
        self.assertFalse(ENGINE.complete_result(0, result))
        args = SimpleNamespace(candidate_commit="a" * 40, candidate_image="sha256:" + "b" * 64)
        report = ENGINE.engine_report(args, "helper", dict(result.counts), [], ENGINE.complete_result(0, result),
                                      "amd64")
        self.assertEqual(report["checks"][0]["status"], "FAIL")

    def test_a_strict_xpass_and_a_plain_skip_still_block(self):
        # pytest reports a strict XPASS as failed (call); a plain skip carries no wasxfail.
        xpass = self.result()
        xpass.pytest_runtest_logreport(SimpleNamespace(
            failed=True, skipped=False, passed=False, when="call", nodeid="tests/example.py::case[closed]",
            longrepr="[XPASS(strict)] credential redaction pending in W3"))
        self.assertEqual((xpass.counts["failed"], xpass.counts["xfailed"]), (1, 0))
        self.assertFalse(ENGINE.complete_result(1, xpass))
        skip = self.result()
        skip.pytest_runtest_logreport(SimpleNamespace(
            failed=False, skipped=True, passed=False, when="call", nodeid="tests/example.py::case[skip]",
            longrepr=("tests/example.py", 1, "Skipped: no device")))
        self.assertEqual((skip.counts["skipped"], skip.counts["xfailed"], skip.expected_failures), (1, 0, []))
        self.assertFalse(ENGINE.complete_result(0, skip))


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

    def test_parameter_ids_with_an_at_sign_are_test_ids_not_module_parts(self):
        tests = ["tests/test_a.py::test_case[nonexistent@00:00:5e:00:53:01-create]",
                 "tests/test_a.py::test_case[x@1of2]", "tests/test_b.py::test_two"]
        lanes = ENGINE.pytest_partition(tests, {})
        self.assertCountEqual([name for lane in lanes for name in lane], tests)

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
        # The release tooling CI has no pytest. A minimal pytest.main on PYTHONPATH (also in the spawned
        # lane workers) runs the cases and drives the plugin hooks; the lane worker really dies from SIGKILL.
        stub = self.root / "stub"
        stub.mkdir()
        (stub / "pytest.py").write_text(PYTEST_STUB, encoding="utf-8")
        # The lanes create pytest-<lane> for their TMPDIR under a private root of this run, never under /tmp.
        lane_tmp = self.root / "lane-tmp"
        lane_tmp.mkdir()
        tests = self.root / "cases"
        tests.mkdir()
        (tests / "test_a.py").write_text(
            "import os, signal\n\ndef test_killed():\n    os.kill(os.getpid(), signal.SIGKILL)\n", encoding="utf-8")
        # Keep the second lane pending until the pool breaks. If the pool does not
        # shut down, the subprocess timeout fails this test before the wait ends.
        (tests / "test_b.py").write_text(
            "from threading import Event\n\ndef test_pending():\n    Event().wait(timeout=180)\n"
            "    raise AssertionError('worker pool did not terminate')\n", encoding="utf-8")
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
                                env=dict(os.environ, PYTHONPATH=os.pathsep.join((str(stub), str(SOURCE.parent))),
                                         CASES_TMP=str(basetemp),
                                         NETOPS_ENGINE_LANE_TMP=str(lane_tmp),
                                         NETOPS_ENGINE_CGROUP_ROOT=str(self.cgroup)),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("RESULT {'error': 2} False\n", result.stdout)
        self.assertIn("nodeid=cases/test_a.py::test_killed (worker pool terminated abruptly)", result.stdout)
        self.assertIn("memory.current=", result.stdout)


    def test_every_lane_runs_with_its_own_private_tmpdir(self):
        # Standalone target locks and other temporary files use TMPDIR: two lanes of one container must not share it
        # (TargetBusy across tests). The lanes are real worker processes of run_parallel_pytest.
        stub = self.root / "stub"
        stub.mkdir()
        (stub / "pytest.py").write_text(PYTEST_STUB, encoding="utf-8")
        tests = self.root / "cases"
        tests.mkdir()
        for name in ("a", "b"):
            (tests / f"test_{name}.py").write_text(
                "import os\nimport stat\nfrom pathlib import Path\n\ndef test_tmpdir():\n"
                f"    record = Path(os.environ['CASES_TMP']) / 'tmpdir-{name}'\n"
                "    record.write_text(os.environ['TMPDIR'] + ' ' + oct(stat.S_IMODE(os.stat(os.environ['TMPDIR']).st_mode)))\n",
                encoding="utf-8")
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
                                env=dict(os.environ, PYTHONPATH=os.pathsep.join((str(stub), str(SOURCE.parent))),
                                         CASES_TMP=str(basetemp), NETOPS_ENGINE_LANE_TMP=str(self.root),
                                         NETOPS_ENGINE_CGROUP_ROOT=str(self.cgroup)),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("RESULT {'passed': 2} True\n", result.stdout)
        expected = [self.root / f"pytest-{lane}" for lane in (1, 2)]
        seen = [(basetemp / f"tmpdir-{name}").read_text().split() for name in ("a", "b")]
        self.assertEqual(sorted(Path(directory) for directory, _ in seen), expected, seen)
        for directory, mode in seen:
            with self.subTest(directory=directory):
                self.assertEqual(mode, "0o700")


class ReportIdentity(unittest.TestCase):
    def test_report_names_the_candidate_commit_image_and_architecture(self):
        args = SimpleNamespace(candidate_commit="a" * 40, candidate_image="sha256:" + "b" * 64)
        report = ENGINE.engine_report(args, "core", {"passed": 3}, [], True, "amd64")
        self.assertEqual({key: report[key] for key in ("candidate_commit", "candidate_image", "architecture", "role")},
                         {"candidate_commit": "a" * 40, "candidate_image": "sha256:" + "b" * 64,
                          "architecture": "amd64", "role": "core"})
        self.assertEqual([(check["check"], check["status"]) for check in report["checks"]],
                         [("core-functional-regression", "PASS")])

    def test_machine_architecture_uses_the_release_names(self):
        for machine, expected in (("x86_64", "amd64"), ("AMD64", "amd64"), ("aarch64", "arm64"), ("arm64", "arm64"),
                                  ("riscv64", "riscv64")):
            with self.subTest(machine=machine), patch.object(ENGINE.platform, "machine", return_value=machine):
                self.assertEqual(ENGINE.machine_architecture(), expected)


class AdminShards(unittest.TestCase):
    def setUp(self):
        root = SOURCE.parents[1]
        self.distribution = root / "components/netops-admin"

    def test_partitions_cover_every_admin_module_once(self):
        expected = {path.relative_to(self.distribution).as_posix() for path in
                    (self.distribution / "tests").rglob("*.py")
                    if path.name.startswith("test_") or path.name.endswith("_test.py")}
        with patch("sys.stderr", new_callable=io.StringIO) as stderr:
            partitions = ENGINE.admin_partitions(self.distribution)
        self.assertEqual(len(partitions), ENGINE.ADMIN_SHARDS)
        self.assertTrue(all(partitions))
        self.assertCountEqual([name for shard in partitions for name in shard], expected)
        self.assertFalse(ENGINE.ADMIN_WEIGHTS.keys() - expected)
        defaults = sorted(expected - ENGINE.ADMIN_WEIGHTS.keys())
        self.assertIn(", ".join(defaults), stderr.getvalue())

    def test_missing_weighted_modules_are_rejected(self):
        stale = {"tests/test_gone.py": 17, "tests/old_test.py": 12}
        with patch.dict(ENGINE.ADMIN_WEIGHTS, stale), patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(ENGINE.ShardError) as caught:
                ENGINE.admin_partitions(self.distribution)
        for path in stale:
            self.assertIn(path, str(caught.exception))

    def test_new_module_uses_reported_default_and_first_shard_gets_two_shares(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            default = ENGINE.ADMIN_DEFAULT_WEIGHT
            weights = {f"tests/test_{n}.py": default for n in range(2 * ENGINE.ADMIN_SHARDS - 1)}
            weights["tests/test_heavy.py"] = 2 * default
            for name in [*weights, "tests/new_test.py"]:
                (root / name).touch()
            with (patch.object(ENGINE, "ADMIN_WEIGHTS", weights),
                  patch("sys.stderr", new_callable=io.StringIO) as stderr):
                partitions = ENGINE.admin_partitions(root)
        loads = [sum(weights.get(name, default) for name in shard) for shard in partitions]
        self.assertEqual(loads, [4 * default] + [2 * default] * (ENGINE.ADMIN_SHARDS - 1))
        self.assertIn("tests/new_test.py", stderr.getvalue())
        self.assertNotIn("tests/test_heavy.py", stderr.getvalue())

    def test_no_workflow_runs_the_engine_regression(self):
        # The engine regression of the four roles runs outside GitHub Actions on the amd64 image
        # of the exact candidate index (engine_regression.py --candidate-image); the Admin
        # partitions above stay the local shard and merge contract of that run.
        for workflow in ("ci.yml", "candidate.yml"):
            with self.subTest(workflow=workflow):
                source = (self.distribution.parents[1] / ".github/workflows" / workflow).read_text()
                for removed in ("\n  engine:\n", "\n  admin-report:\n", "admin-shard", "engine_regression.py",
                                "run_engine_container.sh", "engine-regression.Dockerfile"):
                    self.assertNotIn(removed, source)


if __name__ == "__main__":
    unittest.main()
