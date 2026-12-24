"""Exercise the image gate with an isolated installation of the checkout."""

from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
import venv

ROOT = Path(__file__).resolve().parents[2]


class InstalledImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        venv.create(work.name, with_pip=False)
        cls.python = Path(work.name) / "bin/python"
        cls.installed = Path(subprocess.check_output(
            [cls.python, "-B", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"], text=True
        ).strip())
        for source in [ROOT / "src", *(ROOT / "components" / f"netops-{role}" / "src"
                                       for role in ("core", "helper", "auditor", "admin"))]:
            shutil.copytree(source, cls.installed, dirs_exist_ok=True)
        cls.helper = cls.installed / "netops_helper"

    def gate(self, *args):
        return subprocess.run([self.python, "-B", *args], cwd=ROOT / "release", text=True, capture_output=True)

    def test_matching_installation(self):
        result = self.gate("check_installed.py")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("order and slots match", result.stdout)

    def test_missing_file(self):
        path = self.installed / "netops_core/plugins/ft/audit/fortios.json"
        self.addCleanup(path.write_bytes, path.read_bytes())
        path.unlink()
        result = self.gate("check_installed.py")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Installed files differ: components/netops-core/src/netops_core/plugins/ft/audit/fortios.json",
                      result.stderr)

    def test_extra_file(self):
        path = self.helper / "query_catalog/stale.json"
        self.addCleanup(path.unlink, missing_ok=True)
        path.write_text("{}")
        result = self.gate("check_installed.py")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("extra installed file netops_helper/query_catalog/stale.json", result.stderr)

    def snapshots(self):
        # Exercise the second gate independently of the earlier file mismatch.
        return self.gate("-c", "from check_installed import check_snapshots; check_snapshots()")

    def assert_snapshot_rejected(self):
        result = self.snapshots()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("catalog order or slots differ", result.stderr)

    def test_same_queries_in_different_order(self):
        path = self.installed / "netops_core/plugins/lx/read/query_catalog/catalog_linux.py"
        self.addCleanup(path.write_bytes, path.read_bytes())
        lines = path.read_text().splitlines(keepends=True)
        index = next(i for i, line in enumerate(lines) if line.startswith('    "hostname": Query('))
        self.assertTrue(lines[index + 1].startswith('    "kernel": Query('))
        lines[index:index + 2] = reversed(lines[index:index + 2])
        path.write_text("".join(lines))
        self.assert_snapshot_rejected()

    def test_proxy_name_iteration_order_is_irrelevant(self):
        path = self.helper / "proxy.py"
        self.addCleanup(path.write_bytes, path.read_bytes())
        with path.open("a") as script:
            script.write('\nREAD_QUERY_NAMES["linux"] = sorted(READ_QUERY_NAMES["linux"], reverse=True)\n')
        result = self.snapshots()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_changed_slot(self):
        path = self.helper / "proxy.py"
        self.addCleanup(path.write_bytes, path.read_bytes())
        with path.open("a") as script:
            script.write('\nREAD_QUERY_SLOTS["linux"]["service_status"]["service"]["kind"] = "interface"\n')
        self.assert_snapshot_rejected()


if __name__ == "__main__":
    unittest.main()
