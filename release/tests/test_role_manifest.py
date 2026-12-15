from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acceptance"))
from verify_state import MAY_CHANGE, diff_manifest, disclosure_files


class RoleManifestDiff(unittest.TestCase):
    def test_start_preserves_disclosure_files_and_does_not_add_sidecars(self):
        mode = [51000, 51000, 0o600, 32, "a" * 64]
        sidecar = [51001, 51001, 0o600, 64, "b" * 64]
        modes_path = "gateway/security-modes.json"
        modes_audit = "gateway/security-modes.audit.jsonl"
        sidecar_path = "helper/baselines/device.disclosure"
        before = {modes_path: mode, modes_audit: mode}
        after = {**before, sidecar_path: sidecar}

        self.assertEqual(disclosure_files({**after, "helper/pseudonym.key": sidecar}), after)
        self.assertEqual(diff_manifest(before, after, MAY_CHANGE), ["new " + sidecar_path])
        self.assertEqual(diff_manifest(after, after, MAY_CHANGE), [])
        self.assertEqual(diff_manifest(after, before, MAY_CHANGE), ["missing " + sidecar_path])
        for path in after:
            with self.subTest(path=path):
                changed = {**after, path: after[path][:4] + ["c" * 64]}
                self.assertEqual(diff_manifest(after, changed, MAY_CHANGE), ["changed " + path])
                unsafe = {**after, path: after[path][:2] + [0o644] + after[path][3:]}
                self.assertEqual(diff_manifest(after, unsafe, MAY_CHANGE), ["owner/mode " + path])


if __name__ == "__main__":
    unittest.main()
