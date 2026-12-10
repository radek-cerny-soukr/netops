from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acceptance"))
from verify_state import MAY_CHANGE, diff_manifest, disclosure_files


class UpgradeRoleManifestDiff(unittest.TestCase):
    def test_1_0_20_start_preserves_disclosure_files_and_does_not_add_sidecars(self):
        mode = [51000, 51000, 0o600, 32, "a" * 64]
        sidecar = [51001, 51001, 0o600, 64, "b" * 64]
        modes_path = "gateway/security-modes.json"
        modes_audit = "gateway/security-modes.audit.jsonl"
        sidecar_path = "helper/baselines/device.disclosure"
        transition = ("1.0.19", "1.0.20")
        before = {modes_path: mode, modes_audit: mode}
        after = {**before, sidecar_path: sidecar}

        self.assertEqual(disclosure_files({**after, "helper/pseudonym.key": sidecar}), after)
        self.assertEqual(diff_manifest(before, after, MAY_CHANGE, upgrade=transition), ["new " + sidecar_path])
        self.assertEqual(diff_manifest(after, after, MAY_CHANGE, upgrade=transition), [])
        self.assertEqual(diff_manifest(after, before, MAY_CHANGE, upgrade=transition), ["missing " + sidecar_path])
        self.assertEqual(diff_manifest(before, {**before, modes_path: mode[:4] + ["c" * 64]},
                                       MAY_CHANGE, upgrade=transition), ["changed " + modes_path])

    def test_only_the_1_0_19_upgrade_may_add_the_private_helper_key(self):
        helper = [51001, 51001, 0o700, None, None]
        private_key = [51001, 51001, 0o600, 32, "a" * 64]
        before = {"helper": helper}
        key_path = "helper/pseudonym.key"
        after = {**before, key_path: private_key}
        transition = ("1.0.18", "1.0.19")

        self.assertEqual(diff_manifest(before, after, MAY_CHANGE, upgrade=transition), [])
        self.assertEqual(diff_manifest(before, after, MAY_CHANGE), ["new " + key_path])
        self.assertEqual(diff_manifest(before, after, MAY_CHANGE, upgrade=("1.0.19", "1.0.20")),
                         ["new " + key_path])
        self.assertEqual(diff_manifest(before, {**after, "helper/other.key": private_key},
                                       MAY_CHANGE, upgrade=transition), ["new helper/other.key"])
        for field, value in ((0, 0), (1, 0), (2, 0o640), (3, None), (3, 31), (4, None)):
            with self.subTest(field=field, value=value):
                unsafe = private_key.copy()
                unsafe[field] = value
                self.assertEqual(diff_manifest(before, {**before, key_path: unsafe}, MAY_CHANGE,
                                               upgrade=transition), ["unsafe private file " + key_path])
        replaced = {**before, key_path: private_key[:4] + ["b" * 64]}
        self.assertEqual(diff_manifest(after, replaced, MAY_CHANGE, upgrade=transition),
                         ["changed " + key_path])


if __name__ == "__main__":
    unittest.main()
