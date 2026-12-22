"""Exercise the release comparison CLI with synthetic observations."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "baseline_compare.py"
CASE = dict(job="unit", role="helper", environment="amd64", id="suite.test_a",
            path="tests/test_exos.py", status="passed")
OTHER = dict(CASE, id="suite.test_b")
FIXTURE = dict(CASE, id="fixtures/exos/a", path="fixtures/exos/a", status="replayed")
LOSS = "| `helper::amd64::suite.test_a` | 3 | merged | suite.test_b |"


class BaselineTest(unittest.TestCase):
    def run_cli(self, old, new, rc, loss=None):
        with tempfile.TemporaryDirectory() as work:
            for name, rows in (("old", old), ("new", new)):
                data = {"revision": "a" * 40, "complete": True, "records": rows}
                Path(work, name).write_text(json.dumps(data), encoding="utf-8")
            if loss is not None:
                path = Path(work, "evidence-1.0.25/ubytek-testu.md")
                path.parent.mkdir()
                path.write_text(loss, encoding="utf-8")
            result = subprocess.run([sys.executable, "-B", str(TOOL), "old", "new"],
                                    cwd=work, capture_output=True, text=True)
            self.assertEqual(result.returncode, rc, result.stderr + result.stdout)
            if rc != 2:
                report = json.loads(result.stdout)
                self.assertEqual(report["result"], "FAIL" if rc else "PASS")
                return report

    def test_self_and_duplicates(self):
        rows = [CASE, FIXTURE, dict(CASE, status="skipped", id="skip")]
        report = self.run_cli(rows, rows + [dict(CASE, job="retry"), FIXTURE], 0)
        self.assertEqual(report["candidate"]["coverage"], {"xt": 2})
        self.assertEqual(report["candidate"]["counts"],
                         dict(executed=1, passed=1, skipped=1, failed=0, replayed=1))

    def test_new_skip(self):
        report = self.run_cli([CASE], [CASE, dict(OTHER, status="skipped")], 1)
        self.assertEqual(report["errors"], ["new skip: helper::amd64::suite.test_b"])

    def test_swap(self):
        report = self.run_cli([CASE], [OTHER], 1)
        self.assertEqual(report["errors"], ["missing pass: helper::amd64::suite.test_a"])

    def test_only_qualified_losses(self):
        spec = importlib.util.spec_from_file_location("baseline_compare", TOOL)
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with tempfile.TemporaryDirectory() as work:
            path = Path(work, "losses.md")
            path.write_text("\n".join(["| ID | point | reason | replacement |", "|---|---|---|---|",
                                       "| helper::::case | 3 | merged | case |", LOSS,
                                       "| core::arm::test.py::case | 3 | merged | case |"]))
            self.assertEqual(tool.allowed_losses(path), {"helper::amd64::suite.test_a", "core::arm::test.py::case"})

    def test_loss(self):
        report = self.run_cli([CASE, OTHER], [OTHER], 1)
        self.assertEqual(len(report["errors"]), 2)

    def test_incomplete_reason(self):
        self.run_cli([CASE], [OTHER], 1, LOSS.replace("merged", ""))

    def test_documented(self):
        self.run_cli([CASE], [OTHER], 0, LOSS)

    def test_family_drop(self):
        moved = dict(FIXTURE, id="fixtures/ios/a", path="fixtures/ios/a")
        report = self.run_cli([CASE, FIXTURE], [OTHER, moved], 1, LOSS)
        self.assertEqual(report["errors"], ["coverage xt: 2 -> 1"])

    def test_environment_and_role(self):
        rows = [CASE, dict(CASE, environment="arm64"), dict(CASE, role="admin")]
        report = self.run_cli(rows, [CASE], 1)
        self.assertEqual(report["baseline"]["counts"]["executed"], 3)
        self.assertEqual(len(report["errors"]), 3)

    def test_families(self):
        paths = ["components/netops-core/src/netops_core/plugins/ft/linux.py",
                 "src/netops_core/plugins/xt/ios.py", "fortinet/linux.py",
                 "ios_junos.py", "components/netops-linux/tests/test.py"]
        rows = [dict(CASE, path=p, id=p) for p in paths]
        report = self.run_cli(rows, rows, 0)
        self.assertEqual(report["baseline"]["coverage"],
                         {"ft-plugin": 1, "xt": 1, "lx": 1, "ambig:cs+ju": 1, "-": 1})

    def test_reject_conflict(self):
        self.run_cli([CASE], [CASE, dict(CASE, status="skipped")], 2)

    def test_reject_empty(self):
        self.run_cli([], [], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
