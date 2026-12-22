"""Exercise the execution gate with verbose unittest output and changed reports."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

RELEASE = Path(__file__).resolve().parents[1]


def report(ids, skips=()):
    lines = []
    for name in ids:
        status = "skipped 'requires the product engine'" if name in skips else "ok"
        lines.append(f"{name.split('.')[-1]} ({name}) ... {status}")
    summary = f"OK (skipped={len(skips)})" if skips else "OK"
    return "\n".join([*lines, f"Ran {len(ids)} tests in 0.1s", "", summary, ""])


class ExecutionIds(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((RELEASE / "transfer-tests.json").read_text())
        self.root = ["unittest.loader.ModuleSkipped." + module for module in self.plan]
        self.transfer = [f"{module}.{method}" for module, entry in self.plan.items()
                         for method in entry["methods"] + entry.get("version_checks", [])]
        self.engine = ["__main__.RealPytest.test_" + suffix for suffix in (
            "clean_modules_pass_serial_and_parallel", "parallel_run_blocks_a_module_level_importorskip",
            "serial_run_blocks_a_module_level_importorskip", "test_ids_come_from_the_working_directory_below_a_project")]

    def check(self, error=None, engine=None, transfer=None):
        with tempfile.TemporaryDirectory() as work:
            args = [sys.executable, "-B", str(RELEASE / "execution_ids.py")]
            for flag, text in (("plan", json.dumps(self.plan)), ("root", report(self.root, self.root)),
                               ("engine", engine or report(self.engine)),
                               ("installed-product-root", transfer or report(self.transfer))):
                path = Path(work) / flag
                path.write_text(text)
                args.extend(["--" + flag, str(path)])
            result = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1 if error else 0, result.stderr)
        if error:
            self.assertIn(error, result.stderr)

    def test_complete(self):
        self.check()

    def test_undeclared_skip(self):
        self.root.append("unittest.loader.ModuleSkipped.test_other")
        self.check("test_other")

    def test_nonexistent_even_with_matching_result(self):
        self.plan["test_export"]["methods"][0] = "ExportTests.test_missing"
        self.transfer[0] = "test_export.ExportTests.test_missing"
        self.check("test_missing")

    def test_environment_missing_or_wrong(self):
        for value in ("", "other"):
            self.plan["test_import"]["environment"] = value
            self.check("environment")

    def test_missing_or_skipped_replacement(self):
        self.check(self.transfer[0], transfer=report(self.transfer[1:]))
        self.check(self.transfer[0], transfer=report(self.transfer, self.transfer[:1]))

    def test_real_pytest_must_run(self):
        for name in self.engine:
            self.check(name.split(".")[-1], engine=report([i for i in self.engine if i != name]))
            self.check(name.split(".")[-1], engine=report(self.engine, [name]))

    def test_duplicate_and_empty(self):
        self.check(self.transfer[0], transfer=report(self.transfer + self.transfer[:1]))
        self.check("count", engine=report([]))


if __name__ == "__main__":
    unittest.main()
