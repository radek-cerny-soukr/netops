from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acceptance"))
from verify_state import MAY_CHANGE, diff_manifest


class UpgradeRoleManifestDiff(unittest.TestCase):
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
