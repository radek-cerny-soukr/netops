"""The unit-count part of the unit steps of ci.yml (amd64) and candidate.yml (unit-arm64), run as written in the YAML."""
import os
import re
import subprocess
import tempfile
import textwrap
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BLOCK = re.compile(r"(?m)^( +)total=0\n\1while read -r module; do\n.*?^\1test \"\$status\" -eq 0\n", re.S)


def count_block(workflow):
    with open(os.path.join(ROOT, ".github", "workflows", workflow), encoding="utf-8") as stream:
        blocks = [match.group(0) for match in BLOCK.finditer(stream.read())]
    if len(blocks) != 1:
        raise AssertionError("%s: expected one unit-count block, found %d" % (workflow, len(blocks)))
    return textwrap.dedent(blocks[0])


def run(workflow, logs, status=0):
    """Run the block over fixture logs {module: text}; returns (rc, output, summary)."""
    with tempfile.TemporaryDirectory() as work:
        os.makedirs(os.path.join(work, "test-logs", "unit"))
        temp = os.path.join(work, "tmp")
        os.makedirs(temp)
        for module, text in logs.items():
            with open(os.path.join(work, "test-logs", "unit", module + ".log"), "w", encoding="utf-8") as stream:
                stream.write(text)
        with open(os.path.join(temp, "unit-modules"), "w", encoding="utf-8") as stream:
            stream.write("".join(module + "\n" for module in logs))
        open(os.path.join(temp, "unit-serial"), "w").close()
        script = "set -euo pipefail\nstatus=%d\n%s" % (status, count_block(workflow))
        proc = subprocess.run(["bash", "-c", script], cwd=work, capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, RUNNER_TEMP=temp, SHARD="1", UNIT_SHARDS="1"))
        with open(os.path.join(work, "test-logs", "unit", "summary.txt"), encoding="utf-8") as stream:
            summary = stream.read()
        return proc.returncode, proc.stdout + proc.stderr, summary


def ran(text):
    return "..\n----------------------------------------\nRan %s in 0.1s\n\nOK\n" % text


class UnitCountBlock:
    WORKFLOW = None

    def test_valid_numbers_are_summed_including_one_test_and_leading_zero(self):
        rc, out, summary = run(self.WORKFLOW, {"a": ran("3 tests"), "b": ran("1 test"), "c": ran("08 tests")})
        self.assertEqual(rc, 0, out)
        self.assertIn("12 tests", summary)
        self.assertNotIn("::error::", out)

    def test_missing_summary_makes_the_part_fail(self):
        rc, out, _ = run(self.WORKFLOW, {"a": ran("3 tests"), "b": "Traceback: the module never ran\n"})
        self.assertNotEqual(rc, 0, out)
        self.assertIn("b: expected exactly one", out)

    def test_two_summaries_make_the_part_fail(self):
        rc, out, summary = run(self.WORKFLOW, {"a": ran("3 tests") + ran("5 tests"), "b": ran("2 tests")})
        self.assertNotEqual(rc, 0, out)
        self.assertIn("a: expected exactly one", out)
        self.assertIn("3 5", out)
        self.assertIn("2 tests", summary)  # only the valid number is added

    def test_non_numeric_count_makes_the_part_fail(self):
        rc, out, summary = run(self.WORKFLOW, {"a": ran("x7 tests"), "b": ran("-2 tests")})
        self.assertNotEqual(rc, 0, out)
        self.assertIn("a: expected exactly one", out)
        self.assertIn("b: expected exactly one", out)
        self.assertIn(", 0 tests", summary)

    def test_explicit_zero_is_reported_as_measured_and_unmet_plan(self):
        rc, out, summary = run(self.WORKFLOW, {"a": ran("0 tests"), "b": ran("4 tests")})
        self.assertNotEqual(rc, 0, out)
        self.assertIn("a: measured 0 tests, the plan of a non-empty unit is not met", out)
        self.assertNotIn("b:", out.split("::endgroup::")[-1])
        self.assertIn("4 tests", summary)

    def test_failed_unit_keeps_the_nonzero_status_of_the_part(self):
        rc, out, summary = run(self.WORKFLOW, {"a": ran("3 tests")}, status=1)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("3 tests", summary)
        self.assertIn("Ran 3 tests in 0.1s", out)  # the log is still printed


class CiUnitCountBlock(UnitCountBlock, unittest.TestCase):
    WORKFLOW = "ci.yml"


class CandidateUnitCountBlock(UnitCountBlock, unittest.TestCase):
    WORKFLOW = "candidate.yml"


if __name__ == "__main__":
    unittest.main()
