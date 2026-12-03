"""Verify the assembled kit and exercise the fingerprint command from its instructions."""
import hashlib
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
VERSION = "1.0.16"
SUMS = f"netops-{VERSION}-SHA256SUMS"
KEY_NAME = "netops-test-signing.pub"
TEST_KEY_FIXTURE = b"-----BEGIN PUBLIC KEY-----\nZml4dHVyZQ==\n-----END PUBLIC KEY-----\n"


class TestingKitTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.output = root / "kit"
        self.candidate = root / "candidate"
        self.candidate.mkdir()
        self.key = root / "test.pub"
        self.key.write_bytes(TEST_KEY_FIXTURE)
        self.assets = ("compose.yaml", "env.example", f"netops-{VERSION}-manifest.json")
        for name in self.assets:
            (self.candidate / name).write_text(name, encoding="utf-8")
        self.candidate_sums = "".join(
            f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n" for name in self.assets
        )
        (self.candidate / SUMS).write_text(self.candidate_sums, encoding="utf-8")

    def assemble(self):
        return subprocess.run(
            [sys.executable, "-B", str(ROOT / "release/testing_kit.py"), "--version", VERSION,
             "--candidate", str(self.candidate), "--test-public-key", str(self.key), "--output", str(self.output)],
            capture_output=True, text=True,
        )

    def check_sums(self):
        return subprocess.run(["sha256sum", "-c", SUMS], cwd=self.output, capture_output=True, text=True)

    def test_assembled_kit_checksum_list_covers_all_handed_reports(self):
        reports = ("acceptance-actions-amd64-blackbox.json", "acceptance-blind-install-debian-amd64.json",
                   f"netops-{VERSION}-acceptance-manifest.json")
        for name in reports:
            (self.candidate / name).write_text("{}\n", encoding="utf-8")
        result = self.assemble()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.candidate / SUMS).read_text(encoding="utf-8"), self.candidate_sums)
        checked = self.check_sums()
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertEqual(set(checked.stdout.splitlines()), {f"{name}: OK" for name in (*self.assets, *reports, "TESTING-KIT.md")})
        (self.output / reports[0]).write_text('{"tampered": true}\n', encoding="utf-8")
        checked = self.check_sums()
        self.assertNotEqual(checked.returncode, 0)
        self.assertIn(f"{reports[0]}: FAILED", checked.stdout)

    def test_fresh_kit_covers_its_rendered_instructions(self):
        result = self.assemble()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        checked = self.check_sums()
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertEqual(set(checked.stdout.splitlines()), {f"{name}: OK" for name in (*self.assets, "TESTING-KIT.md")})
        target = self.output / "TESTING-KIT.md"
        template = (ROOT / "release/TESTING-KIT.md").read_text(encoding="utf-8")
        prepared = target.read_text(encoding="utf-8")
        self.assertEqual(prepared, template.replace("<VERSION>", VERSION))
        self.assertNotIn("<SHA256>", prepared)
        target.write_text(prepared + "\nUnverified addition\n", encoding="utf-8")
        checked = self.check_sums()
        self.assertNotEqual(checked.returncode, 0)
        self.assertIn("TESTING-KIT.md: FAILED", checked.stdout)

    def test_fingerprint_command_hashes_the_public_key_file(self):
        result = self.assemble()
        self.assertEqual(result.returncode, 0, result.stderr)
        kit = (self.output / "TESTING-KIT.md").read_text(encoding="utf-8")
        confirmation = kit.split("## Confirm the TEST public key", 1)[1].split("\n## ", 1)[0]
        self.assertIn("separate trusted channel", confirmation)
        self.assertIn("all 64 hexadecimal digits", confirmation)
        self.assertIn("Stop if the values differ", confirmation)
        command = re.findall(r"```sh\n(.*?)\n```", confirmation, re.S)
        self.assertEqual(command, [f"sha256sum {KEY_NAME}"])
        fingerprint = subprocess.check_output(["sh", "-c", command[0]], cwd=self.output, text=True)
        self.assertEqual(fingerprint.split()[0], hashlib.sha256(TEST_KEY_FIXTURE).hexdigest())

    def test_changed_candidate_asset_leaves_no_assembled_kit(self):
        (self.candidate / "compose.yaml").write_text("different", encoding="utf-8")
        result = self.assemble()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("candidate checksum mismatch: compose.yaml", result.stderr)
        self.assertFalse(self.output.exists())

    def test_rejects_non_public_key_input(self):
        self.key.write_bytes(TEST_KEY_FIXTURE + b"unexpected extra data")
        result = self.assemble()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must be a single PEM public key", result.stderr)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
