"""Completion checks of release/engine_regression.py: skipped modules (A1) and plan multiplicities (A9)."""
import importlib.util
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

# pytest.main stand-in on PYTHONPATH (also in the spawned lane workers): it collects test_* functions of the
# modules it is given and drives the hooks of the plugin in the order of pytest: collectreport for a module that
# skips itself, then setup, call and teardown report of each test. A module can name defects in constants:
# SKIP_MODULE (reason), SKIP_SETUP, NO_TEARDOWN, TWICE, CALL_TWICE and NO_CALL (test names), DROP (tests that
# never run). CALL_TWICE and NO_CALL change only the call report; setup and teardown stay correct.
PYTEST_STUB = '''"""pytest.main stand-in that drives the plugin hooks like pytest does."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def report(nodeid, when, *, failed=False, skipped=False, longrepr=None):
    return SimpleNamespace(nodeid=nodeid, when=when, failed=failed, skipped=skipped,
                           passed=not failed and not skipped, longrepr=longrepr)


def collect(paths, plugin):
    tests = []
    for path in map(Path, paths):
        for module in (sorted(path.glob("test_*.py")) if path.is_dir() else [path]):
            spec = importlib.util.spec_from_file_location(module.stem, module)
            namespace = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(namespace)
            reason = getattr(namespace, "SKIP_MODULE", None)
            if reason:
                # pytest calls only the hooks that a plugin defines.
                if hasattr(plugin, "pytest_collectreport"):
                    plugin.pytest_collectreport(SimpleNamespace(
                        nodeid=module.as_posix(), skipped=True, failed=False,
                        longrepr=(str(module), 3, "Skipped: " + reason)))
                continue
            names = [name for name in vars(namespace) if name.startswith("test_")]
            tests += [(f"{module.as_posix()}::{name}", vars(namespace)[name], namespace, name) for name in names]
    return tests


def main(args, plugins):
    plugin, = plugins
    tests = collect([arg for arg in args if not arg.startswith("-") and ":" not in arg], plugin)
    items = [SimpleNamespace(nodeid=nodeid) for nodeid, *_ in tests]
    plugin.pytest_collection_modifyitems(items)
    plugin.pytest_collection_finish(SimpleNamespace(items=items))
    if "--collect-only" in args:
        return 0
    selected = {item.nodeid for item in items}
    rc = 0
    for nodeid, function, namespace, name in tests:
        if nodeid not in selected or name in getattr(namespace, "DROP", ()):
            continue
        plugin.pytest_runtest_logstart(nodeid)
        if name in getattr(namespace, "SKIP_SETUP", ()):
            plugin.pytest_runtest_logreport(report(nodeid, "setup", skipped=True,
                                                   longrepr=(nodeid, 1, "Skipped: no device")))
        else:
            plugin.pytest_runtest_logreport(report(nodeid, "setup"))
            try:
                function()
                failed = False
            except Exception:
                failed, rc = True, 1
            if name not in getattr(namespace, "NO_CALL", ()):
                for _ in range(2 if name in getattr(namespace, "CALL_TWICE", ()) else 1):
                    plugin.pytest_runtest_logreport(report(nodeid, "call", failed=failed))
        if name not in getattr(namespace, "NO_TEARDOWN", ()):
            for _ in range(2 if name in getattr(namespace, "TWICE", ()) else 1):
                plugin.pytest_runtest_logreport(report(nodeid, "teardown"))
        plugin.pytest_runtest_logfinish(nodeid)
    return rc
'''

def private_lane_tmp(case, root):
    """Root of the lane TMPDIR directories (pytest-<lane>) of one test: the test never touches the global /tmp."""
    path = Path(root) / "lane-tmp"
    path.mkdir()
    return path


CLEAN = "def test_one():\n    pass\n\n\ndef test_two():\n    pass\n"


class Cases(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.stub = self.root / "stub"
        self.stub.mkdir()
        (self.stub / "pytest.py").write_text(PYTEST_STUB, encoding="utf-8")
        self.cases = self.root / "cases"
        self.cases.mkdir()
        self.basetemp = self.root / "pytmp"
        self.basetemp.mkdir()
        self.lane_tmp = private_lane_tmp(self, self.root)

    def write(self, name, source):
        (self.cases / name).write_text(source, encoding="utf-8")

    def run_serial(self):
        script = """
import sys
import engine_regression as engine

results, passed = engine.run_pytest(['cases'], 'pytmp/pytest')
print('RESULT', dict(results.counts), [(skip['nodeid'], skip['reason']) for skip in results.skips], passed)
sys.exit(0 if passed else 1)
"""
        return self.execute(script)

    def run_parallel(self):
        script = """
import os
import sys
from pathlib import Path
import engine_regression as engine

results, passed = engine.run_parallel_pytest(['cases'], {}, (), Path(os.environ['CASES_TMP']))
print('RESULT', dict(results.counts), [(skip['nodeid'], skip['reason']) for skip in results.skips], passed)
sys.exit(0 if passed else 1)
"""
        return self.execute(script)

    def execute(self, script):
        return subprocess.run(
            [sys.executable, "-B", "-c", script], cwd=self.root, timeout=120, capture_output=True, text=True,
            env=dict(os.environ, PYTHONPATH=os.pathsep.join((str(self.stub), str(SOURCE.parent))),
                     CASES_TMP=str(self.basetemp), NETOPS_ENGINE_CGROUP_ROOT=str(self.root),
                     NETOPS_ENGINE_LANE_TMP=str(self.lane_tmp)))

    def assert_passes(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(" True\n", result.stdout)

    def assert_blocks(self, result, *texts):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(" False\n", result.stdout)
        for text in texts:
            self.assertIn(text, result.stdout + result.stderr)


class SkippedModule(Cases):
    """A1: a module that skips itself at collection is recorded with its reason and blocks the run."""

    def setUp(self):
        super().setUp()
        self.write("test_a.py", CLEAN)
        self.write("test_b.py", 'SKIP_MODULE = "could not import fastmcp"\n' + CLEAN)

    def test_serial_run_blocks_a_module_skipped_at_collection_and_names_module_and_reason(self):
        self.assert_blocks(self.run_serial(), "'skipped': 1", "cases/test_b.py", "could not import fastmcp")

    def test_parallel_run_blocks_a_module_skipped_at_collection_and_names_module_and_reason(self):
        self.assert_blocks(self.run_parallel(), "'skipped': 1", "cases/test_b.py", "could not import fastmcp")

    def test_a_skip_in_setup_blocks_serial_and_parallel_runs(self):
        self.write("test_b.py", "SKIP_SETUP = ('test_two',)\n" + CLEAN)
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_blocks(run(), "'skipped': 1")

    def test_a_clean_run_passes_serial_and_parallel(self):
        self.write("test_b.py", CLEAN)
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_passes(run())

    def test_the_collect_report_of_a_skipped_module_is_one_line_with_the_reason(self):
        results = ENGINE.Results()
        results.pytest_collectreport(SimpleNamespace(
            nodeid="tests/test_x.py", skipped=True, failed=False,
            longrepr=("/repo/tests/test_x.py", 7, "Skipped: could not import 'fastmcp':\nNo module")))
        results.pytest_collectreport(SimpleNamespace(nodeid="tests/test_y.py", skipped=False, failed=False,
                                                     longrepr=None))
        self.assertEqual(results.skips, [{"nodeid": "tests/test_x.py",
                                          "reason": "Skipped: could not import 'fastmcp': No module"}])
        results.counts["passed"] = 1
        self.assertFalse(ENGINE.complete_result(0, results))


class SkipReason(unittest.TestCase):
    def test_a_missing_longrepr_gets_a_readable_reason_not_the_text_none(self):
        for longrepr in (None, "", ()):
            with self.subTest(longrepr=longrepr):
                reason = ENGINE.skip_reason(longrepr)
                self.assertNotIn("None", reason)
                self.assertIn("no reason", reason)

    def test_a_reason_is_kept_as_one_line(self):
        self.assertEqual(ENGINE.skip_reason(("f.py", 3, "Skipped: a\nb")), "Skipped: a b")
        self.assertEqual(ENGINE.skip_reason("plain\ntext"), "plain text")


class PlanMultiplicity(Cases):
    """A9: plan, collection and final results (teardown included) must have equal multiplicities."""

    def test_a_test_that_never_ran_blocks_serial_and_parallel_runs(self):
        self.write("test_a.py", CLEAN)
        self.write("test_b.py", "DROP = ('test_two',)\n" + CLEAN)
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_blocks(run(), "cases/test_b.py::test_two planned 1x, set up 0x")

    def test_a_test_without_a_teardown_report_blocks_serial_and_parallel_runs(self):
        self.write("test_a.py", CLEAN)
        self.write("test_b.py", "NO_TEARDOWN = ('test_one',)\n" + CLEAN)
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_blocks(run(), "cases/test_b.py::test_one planned 1x, torn down 0x")

    def test_a_test_torn_down_twice_blocks_serial_and_parallel_runs(self):
        self.write("test_a.py", CLEAN)
        self.write("test_b.py", "TWICE = ('test_one',)\n" + CLEAN)
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_blocks(run(), "cases/test_b.py::test_one planned 1x, torn down 2x")

    def test_a_test_with_two_call_results_blocks_serial_and_parallel_runs(self):
        # Plan and setup and teardown are right: only the results of the call phase of test_one are doubled.
        self.write("test_a.py", CLEAN)
        self.write("test_b.py", "CALL_TWICE = ('test_one',)\n" + CLEAN)
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_blocks(run(), "cases/test_b.py::test_one planned 1x, called 2x")

    def test_a_test_without_a_call_result_blocks_serial_and_parallel_runs(self):
        self.write("test_a.py", CLEAN)
        self.write("test_b.py", "NO_CALL = ('test_one',)\n" + CLEAN)
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_blocks(run(), "cases/test_b.py::test_one planned 1x, called 0x")

    def test_the_lanes_keep_their_directories_under_the_private_root_and_leave_a_foreign_one_alone(self):
        self.write("test_a.py", CLEAN)
        self.write("test_b.py", CLEAN)
        foreign = self.lane_tmp / "pytest-9"
        foreign.mkdir()
        (foreign / "keep").write_text("x", encoding="utf-8")
        global_state = [self.state(Path("/tmp") / f"pytest-{index}") for index in (1, 2)]
        self.assert_passes(self.run_parallel())
        self.assertEqual((foreign / "keep").read_text(encoding="utf-8"), "x")
        self.assertEqual(sorted(path.name for path in self.lane_tmp.iterdir() if path != foreign),
                         ["pytest-1", "pytest-2"])
        self.assertEqual(global_state, [self.state(Path("/tmp") / f"pytest-{index}") for index in (1, 2)])

    @staticmethod
    def state(path):
        """What a run must not change of a directory that is not its own (it can exist: another run of this host)."""
        try:
            return sorted(entry.name for entry in path.iterdir()), path.stat().st_mtime_ns
        except OSError:
            return None

    def test_complete_plan_with_teardown_passes_serial_and_parallel_runs(self):
        self.write("test_a.py", CLEAN)
        self.write("test_b.py", CLEAN)
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_passes(run())


class ModuleWithoutIds(Cases):
    """N3 (#23): a selected module that stops yielding test ids blocks the run instead of vanishing from it."""

    def setUp(self):
        super().setUp()
        self.write("test_a.py", CLEAN)
        self.write("test_b.py", CLEAN)

    def test_a_module_without_test_ids_blocks_serial_and_parallel_runs_and_is_named(self):
        self.write("test_old.py", "def old_test():\n    assert False\n")
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_blocks(run(), "cases/test_old.py")

    def test_modules_that_all_yield_test_ids_pass_serial_and_parallel_runs(self):
        for run in (self.run_serial, self.run_parallel):
            with self.subTest(run=run.__name__):
                self.assert_passes(run())

    def test_only_an_explicit_exception_lets_a_module_without_test_ids_pass(self):
        tests = ["cases/test_a.py::test_one", "cases/test_b.py::test_one"]
        self.write("test_old.py", "def old_test():\n    assert False\n")
        self.assertEqual(ENGINE.modules_without_test_ids(["cases"], tests, {}, self.root), ["cases/test_old.py"])
        self.assertEqual(ENGINE.modules_without_test_ids(
            ["cases"], tests, {"cases/test_old.py": "helpers only"}, self.root), [])
        self.assertEqual(ENGINE.modules_without_test_ids(
            ["cases/test_a.py", "cases/test_old.py"], tests, {}, self.root), ["cases/test_old.py"])


class PlanComplete(unittest.TestCase):
    """The plan AB is completed by A and B once each: AA and A are refused, so is a test outside the plan."""

    def results(self, started, finished, called):
        results = ENGINE.Results()
        results.counts["passed"] = len(called)
        results.started.update(started)
        results.finished.update(finished)
        results.called.update(called)
        return results

    def check(self, plan, started, finished, called=None):
        with patch("sys.stderr", new_callable=io.StringIO) as stderr:
            complete = ENGINE.plan_complete(plan, self.results(started, finished,
                                                               finished if called is None else called))
        return complete, stderr.getvalue()

    def test_plan_ab_accepts_exactly_a_and_b(self):
        self.assertEqual(self.check(["A", "B"], ["A", "B"], ["B", "A"]), (True, ""))

    def test_plan_ab_refuses_aa_and_a(self):
        for seen in (["A", "A"], ["A"]):
            with self.subTest(seen=seen):
                complete, message = self.check(["A", "B"], seen, seen)
                self.assertFalse(complete)
                self.assertIn("B planned 1x, set up 0x", message)

    def test_correct_setup_and_teardown_do_not_complete_the_plan_without_the_call_results(self):
        for called in (["A", "A"], ["A"]):
            with self.subTest(called=called):
                complete, message = self.check(["A", "B"], ["A", "B"], ["A", "B"], called)
                self.assertFalse(complete)
                self.assertIn("B planned 1x, called 0x", message)
                self.assertNotIn("set up", message)
                self.assertNotIn("torn down", message)

    def test_the_call_results_of_the_parts_add_up_to_the_plan(self):
        parts = [self.results(["A"], ["A"], ["A"]), self.results(["B"], ["B"], ["B", "B"])]
        total = ENGINE.Results()
        for part in parts:
            total.called.update(part.called)
        with patch("sys.stderr", new_callable=io.StringIO) as stderr:
            self.assertFalse(ENGINE.plan_complete(["A", "B"], total))
        self.assertIn("B planned 1x, called 2x", stderr.getvalue())

    def test_a_result_outside_the_plan_is_refused(self):
        complete, message = self.check(["A"], ["A", "C"], ["A", "C"])
        self.assertFalse(complete)
        self.assertIn("C planned 0x, set up 1x", message)

    def test_a_setup_without_a_teardown_is_refused(self):
        complete, message = self.check(["A", "B"], ["A", "B"], ["A"])
        self.assertFalse(complete)
        self.assertIn("B planned 1x, torn down 0x", message)
        self.assertNotIn("set up", message)

    def test_a_planned_id_that_occurs_twice_needs_two_results(self):
        self.assertTrue(self.check(["A", "A"], ["A", "A"], ["A", "A"])[0])
        self.assertFalse(self.check(["A", "A"], ["A"], ["A"])[0])
        self.assertFalse(self.check(["A", "A"], ["A", "A"], ["A", "A"], ["A"])[0])

    def test_only_the_first_differences_are_listed(self):
        plan = [f"t{n}" for n in range(8)]
        complete, message = self.check(plan, [], [])
        self.assertFalse(complete)
        self.assertIn("and 3 more", message)


def real_pytest():
    return importlib.util.find_spec("pytest") is not None


@unittest.skipUnless(real_pytest(), "pytest is not installed in the release tooling environment")
class RealPytest(unittest.TestCase):
    """The collect report of a real pytest module-level skip reaches the engine plugin (serial and parallel)."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        cases = self.root / "cases"
        cases.mkdir()
        (self.root / "pytmp").mkdir()
        self.lane_tmp = private_lane_tmp(self, self.root)
        (cases / "test_a.py").write_text(CLEAN, encoding="utf-8")
        (cases / "test_b.py").write_text(
            "import pytest\n\nfastmcp = pytest.importorskip('netops_missing_fastmcp')\n\n" + CLEAN, encoding="utf-8")

    def execute(self, call, cwd=None):
        script = f"""
import sys
from pathlib import Path
import engine_regression as engine

results, passed = {call}
print('RESULT', dict(results.counts), [(skip['nodeid'], skip['reason']) for skip in results.skips], passed)
sys.exit(0 if passed else 1)
"""
        return subprocess.run([sys.executable, "-B", "-c", script], cwd=cwd or self.root, timeout=120,
                              capture_output=True, text=True,
                              env=dict(os.environ, PYTHONPATH=str(SOURCE.parent),
                                       NETOPS_ENGINE_CGROUP_ROOT=str(self.root),
                                       NETOPS_ENGINE_LANE_TMP=str(self.lane_tmp)))

    def test_serial_run_blocks_a_module_level_importorskip(self):
        result = self.execute("engine.run_pytest(['cases'], 'pytmp/pytest')")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("'skipped': 1", result.stdout)
        self.assertIn("cases/test_b.py", result.stdout)
        self.assertIn("netops_missing_fastmcp", result.stdout)

    def test_parallel_run_blocks_a_module_level_importorskip(self):
        result = self.execute("engine.run_parallel_pytest(['cases'], {}, (), Path('pytmp'))")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("'skipped': 1", result.stdout)
        self.assertIn("cases/test_b.py", result.stdout)
        self.assertIn("netops_missing_fastmcp", result.stdout)

    def test_clean_modules_pass_serial_and_parallel(self):
        (self.root / "cases/test_b.py").write_text(CLEAN, encoding="utf-8")
        for call in ("engine.run_pytest(['cases'], 'pytmp/pytest')",
                     "engine.run_parallel_pytest(['cases'], {}, (), Path('pytmp'))"):
            with self.subTest(call=call):
                result = self.execute(call)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("'passed': 4", result.stdout)

    def test_test_ids_come_from_the_working_directory_below_a_project(self):
        """#23 N4: a project file above the working directory (TMPDIR inside a working copy) does not move the
        root of the test ids, so the parallel lanes find their modules."""
        (self.root / "pyproject.toml").write_text("[project]\nname = 'outer'\n", encoding="utf-8")
        work = self.root / "work"
        work.mkdir()
        for name in ("cases", "pytmp"):
            (self.root / name).rename(work / name)
        (work / "cases/test_b.py").write_text(CLEAN, encoding="utf-8")
        for call in ("engine.run_pytest(['cases'], 'pytmp/pytest')",
                     "engine.run_parallel_pytest(['cases'], {}, (), Path('pytmp'))"):
            with self.subTest(call=call):
                result = self.execute(call, cwd=work)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("'passed': 4", result.stdout)
                self.assertNotIn("work/cases", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
