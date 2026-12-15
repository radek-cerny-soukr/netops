"""Checks that tests/v1 skips in the installed image, where docs/ and components/ are absent.

The installed unit layer (tests/v1 in the test image) cannot see these two source trees, so the tests
test_pseudonym_root_backup.QuickstartBlocks.test_quickstart_blocks_are_the_ones_exercised and
test_redaction_secret_class_values.SecretClassValues.test_the_record_copy_is_current skip there. Here, in the source
checkout, they must run and never skip.
"""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
V1 = ROOT / "tests" / "v1"
QUICKSTART = ROOT / "docs" / "quickstart-1.0.md"
RECORD = V1 / "fixtures" / "admin_fortios_record_1_0_18_unknown.json"
SOURCE_RECORD = (ROOT / "components" / "netops-admin" / "tests" / "fixtures" / "fortios_plan_1_0_18"
                 / "record-unknown.json")


def constants(path, names):
    """String constants of a test module by their names, read without importing the product."""
    found = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and getattr(node.targets[0], "id", None) in names:
            found[node.targets[0].id] = ast.literal_eval(node.value)
    return found


class InstalledSkipsRunInTheSource(unittest.TestCase):
    def test_quickstart_blocks_are_the_ones_exercised(self):
        self.assertTrue(QUICKSTART.is_file(), "the quickstart guide is part of the source tree")
        values = constants(V1 / "test_pseudonym_root_backup.py", {"STATE_MANIFEST", "BACKUP_TAR", "RESTORE_TAR"})
        self.assertEqual(sorted(values), ["BACKUP_TAR", "RESTORE_TAR", "STATE_MANIFEST"])
        guide = QUICKSTART.read_text(encoding="utf-8")
        self.assertEqual(guide.count("STATE_MANIFEST='" + values["STATE_MANIFEST"] + "'"), 2)
        self.assertIn(values["BACKUP_TAR"], guide)
        self.assertIn(values["RESTORE_TAR"], guide)

    def test_the_record_copy_is_current(self):
        self.assertTrue(SOURCE_RECORD.is_file(), "the Admin fixture is part of the source tree")
        self.assertTrue(RECORD.is_file())
        self.assertEqual(RECORD.read_bytes(), SOURCE_RECORD.read_bytes())

    def test_the_installed_tests_still_skip_for_the_missing_source_only(self):
        # The installed copies keep their skip, and the reason names the source tree that this test reads.
        backup = (V1 / "test_pseudonym_root_backup.py").read_text(encoding="utf-8")
        record = (V1 / "test_redaction_secret_class_values.py").read_text(encoding="utf-8")
        self.assertIn('self.skipTest("the guide is not part of the installed tests")', backup)
        self.assertIn('self.skipTest("the product image holds tests/v1 without components/")', record)


if __name__ == "__main__":
    unittest.main()
