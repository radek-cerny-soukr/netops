import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/golden_meta.py"
ADMIN_TESTS = Path("components/netops-admin/tests")


class GoldenMetadata(unittest.TestCase):
    def run_script(self, mode, root=ROOT):
        command = [sys.executable, "-B", str(SCRIPT), mode]
        if root != ROOT:
            command.extend(("--root", str(root)))
        return subprocess.run(
            command, cwd=root, capture_output=True, text=True, timeout=15,
        )

    def test_repository_fixtures_match(self):
        result = self.run_script("--check")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unlisted_fabric_capture_blocks_check_and_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            copied = root / ADMIN_TESTS
            for tree in ("golden", "fixtures/fabric_engine_exec"):
                shutil.copytree(ROOT / ADMIN_TESTS / tree, copied / tree)
            metadata = copied / "golden_meta.py"
            original = (ROOT / ADMIN_TESTS / metadata.name).read_bytes()
            metadata.write_bytes(original)
            capture = copied / "fixtures/fabric_engine_exec/additional.txt"
            capture.write_bytes(b"")
            for mode in ("--check", "--write"):
                with self.subTest(mode=mode):
                    result = self.run_script(mode, root)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("FABRIC_ENGINE_GOLDEN_META", result.stderr)
                    self.assertIn(str(capture.relative_to(copied)), result.stderr)
                    self.assertEqual(metadata.read_bytes(), original)

    def test_check_reports_corrupt_copies_and_write_preserves_capture_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = ROOT / ADMIN_TESTS
            copied = root / ADMIN_TESTS
            shutil.copytree(source / "golden", copied / "golden")
            shutil.copytree(source / "fixtures/fabric_engine_exec", copied / "fixtures/fabric_engine_exec")
            metadata = copied / "golden_meta.py"
            shutil.copyfile(source / metadata.name, metadata)
            original = metadata.read_bytes()

            exos = sorted((copied / "golden/exos").rglob("*.conf"))[0]
            original_exos = exos.read_bytes()
            changed_exos = bytes([original_exos[0] ^ 1]) + original_exos[1:]
            exos.write_bytes(changed_exos)
            fabric = copied / "fixtures/fabric_engine_exec/software-armed.txt"
            original_fabric = fabric.read_bytes()
            changed_fabric = original_fabric + b"\n"
            fabric.write_bytes(changed_fabric)

            result = self.run_script("--check", root)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(f"{exos.relative_to(copied)}: sha256 differs", result.stderr)
            self.assertIn(f"{fabric.relative_to(copied)}: length_bytes, sha256 differ", result.stderr)
            self.assertEqual(metadata.read_bytes(), original)

            result = self.run_script("--write", root)
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = original
            for before, after in ((original_exos, changed_exos), (original_fabric, changed_fabric)):
                old_digest = hashlib.sha256(before).hexdigest().encode()
                new_digest = hashlib.sha256(after).hexdigest().encode()
                self.assertEqual(expected.count(old_digest), 1)
                expected = expected.replace(old_digest, new_digest)
            expected = re.sub(rb'("software-armed\.txt": \("show software", )\d+',
                              rb'\g<1>' + str(len(changed_fabric)).encode(), expected)
            self.assertEqual(metadata.read_bytes(), expected)
            self.assertEqual(exos.read_bytes(), changed_exos)
            self.assertEqual(fabric.read_bytes(), changed_fabric)

            result = self.run_script("--check", root)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = self.run_script("--write", root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(metadata.read_bytes(), expected)

            digest = hashlib.sha256(changed_exos).hexdigest().encode()
            damaged = expected.replace(digest, b"0" * 64, 1)
            metadata.write_bytes(damaged)
            result = self.run_script("--check", root)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(f"{exos.relative_to(copied)}: sha256 differs", result.stderr)
            self.assertEqual(metadata.read_bytes(), damaged)


if __name__ == "__main__":
    unittest.main()
