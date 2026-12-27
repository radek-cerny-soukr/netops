"""Completion checks for the targeted 1.0.23 parity runner."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SUPPORT = Path(__file__).resolve().parent / "support"
sys.path.insert(0, str(SUPPORT))
import parity_kua as kua  # noqa: E402
sys.path.pop(0)


class Host(unittest.TestCase):
    def run_with(self, role, output, rc=0):
        process = subprocess.CompletedProcess([], rc, output)
        with (patch.dict(os.environ, ENGINE_IMAGE="engine"),
              patch.object(kua.subprocess, "run", return_value=process),
              redirect_stdout(io.StringIO())):
            kua.run(role)

    def test_text_alone_cannot_report_success(self):
        for role in ("core", "transfer"):
            for text in ("", "Ran 0 tests\nOK\n", "OK (expected failures=1)\n", "2 passed in 0.1s\n"):
                with self.subTest(role=role, text=text), self.assertRaises(SystemExit):
                    self.run_with(role, text)

    def test_require_one_complete_record_for_the_requested_role(self):
        plan = kua.SUITES["transfer"]
        line = kua.completion("transfer", plan) + "\n"
        self.run_with("transfer", "test output\n" + line)
        with self.assertRaises(SystemExit):
            self.run_with("transfer", line, rc=1)
        for output in (line + line, line + kua.RESULT_PREFIX + "{", line[:-3],
                       line.replace('"passed"', '"failed"'), line.replace('"transfer"', '"core"'),
                       kua.completion("transfer", []), kua.completion("transfer", [plan[0]] * 2),
                       kua.completion("transfer", [plan[0], plan[1] + "_other"])):
            with self.subTest(output=output), self.assertRaises(SystemExit):
                self.run_with("transfer", output)

    def test_require_all_selectors_and_only_matching_ids(self):
        with patch.dict(kua.SUITES, core=["test_one", "test_two::test_case"]):
            first = "tests/test_one.py::TestGroup::test_case"
            second = "tests/test_two.py::test_case"
            plan = [first, second + "[a]", second + "[b]"]
            record = kua.completion("core", plan)
            self.run_with("core", record)
            with self.assertRaises(SystemExit):
                self.run_with("core", record.replace('"test_one", ', ""))
            for ids in (plan[1:], [first], [first, second + "_other"], [first, second, second],
                        [*plan, "tests/test_other.py::test_case"], [first, None]):
                with self.subTest(ids=ids), self.assertRaises(SystemExit):
                    self.run_with("core", kua.completion("core", ids))


class PytestCompletion(unittest.TestCase):
    def real_pytest(self, extra="", options=""):
        with tempfile.TemporaryDirectory() as work:
            tests = Path(work) / "tests"
            tests.mkdir()
            (tests / "test_sample.py").write_text(
                "import pytest\n@pytest.mark.parametrize('i', [1, 2])\n"
                "def test_case(i):\n    assert i > 0\n" + extra, encoding="utf-8")
            script = """
import parity_kua as kua
kua.SUITES['core'] = ['test_sample']
print(kua.completion('core', kua.run_pytest('core', 'tmp')))
"""
            return subprocess.run([sys.executable, "-B", "-c", script], cwd=work, text=True,
                                  env=dict(os.environ, PYTHONPATH=str(SUPPORT), PYTEST_ADDOPTS=options),
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def test_real_parametrized_plan(self):
        result = self.real_pytest()
        self.assertEqual(result.returncode, 0, result.stdout)
        record = json.loads(result.stdout.splitlines()[-1].removeprefix(kua.RESULT_PREFIX))
        self.assertEqual(record["plan"], ["tests/test_sample.py::test_case[1]", "tests/test_sample.py::test_case[2]"])

    def test_real_incomplete_runs(self):
        for extra, options in (("@pytest.mark.xfail\ndef test_gap(): assert False\n", ""),
                               ("@pytest.mark.xfail\ndef test_gap(): pass\n", ""),
                               ("@pytest.mark.skip\ndef test_gap(): pass\n", ""),
                               ("def test_gap(): pass\n", "-k test_case")):
            with self.subTest(extra=extra):
                result = self.real_pytest(extra, options)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("incomplete pytest run", result.stdout)
                self.assertNotIn(kua.RESULT_PREFIX, result.stdout)

    def test_phase_ids_even_when_counts_match(self):
        first, second = ("tests/test_sample.py::test_case" + suffix for suffix in ("[1]", "[2]"))

        def main(args, plugins):
            results, = plugins
            results.tests = [first, second]
            for when in ("setup", "call", "teardown"):
                for nodeid in (changed if when == phase else results.tests):
                    results.pytest_runtest_logreport(SimpleNamespace(
                        nodeid=nodeid, when=when, passed=True, skipped=False, failed=False))
            return 0

        with patch.dict(kua.SUITES, core=["test_sample"]), patch("pytest.main", main), redirect_stderr(io.StringIO()):
            for phase in ("setup", "call", "teardown"):
                for changed in ([first], [first, first], [first, second + "_other"], [first, second, second]):
                    with self.subTest(phase=phase, changed=changed), self.assertRaises(SystemExit):
                        kua.run_inside("core")


class TransferCompletion(unittest.TestCase):
    def setUp(self):
        self.ids = kua.SUITES["transfer"]

    def case(self, name, outcome="pass"):
        class Method(unittest.TestCase):
            def id(self):
                return name

            def runTest(self):
                if outcome == "skip":
                    self.skipTest("unavailable")
                if outcome == "xfail":
                    self.fail("expected")

        if outcome == "xfail":
            unittest.expectedFailure(Method.runTest)
        return Method()

    def run_suite(self, *cases):
        suite = unittest.TestSuite(unittest.TestSuite([case]) for case in cases)
        with (patch.object(unittest.TestLoader, "loadTestsFromNames", return_value=suite) as load,
              redirect_stderr(io.StringIO())):
            plan = kua.run_transfer()
            load.assert_called_once_with(self.ids)
            return plan

    def test_exact_methods(self):
        self.assertEqual(self.run_suite(*(self.case(name) for name in self.ids)), self.ids)

    def test_incomplete_or_substituted_methods(self):
        first, second = self.ids
        for cases in ([], [self.case(first)], [self.case(first), self.case(first)],
                      [self.case(first), self.case(second + "_other")],
                      [self.case(first), self.case(second, "skip")],
                      [self.case(first), self.case(second, "xfail")]):
            with self.subTest(cases=cases), self.assertRaises(SystemExit):
                self.run_suite(*cases)

    def test_every_event_must_match_each_method(self):
        first, second = self.ids
        for event in ("startTest", "addSuccess", "stopTest"):
            for replacement in (None, first, second + "_other"):
                def change(result, test):
                    if test.id() == first:
                        original(result, test)
                    elif replacement:
                        original(result, self.case(replacement))

                original = getattr(kua.TransferResult, event)
                with (self.subTest(event=event, replacement=replacement),
                      patch.object(kua.TransferResult, event, change), self.assertRaises(SystemExit)):
                    self.run_suite(self.case(first), self.case(second))


if __name__ == "__main__":
    unittest.main()
