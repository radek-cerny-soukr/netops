import tempfile
import unittest
from pathlib import Path

from netops_auditor.findings import fingerprint_of
from netops_auditor.import_state import restore
from netops_auditor.store import Store


class SuppressionTests(unittest.TestCase):
    def test_restore_detaches_from_source_run(self):
        row = dict(tenant="default", device="edge", rule_id="example", object_key="item", run_id=99,
                   fingerprint=fingerprint_of("example", 1, "default", "edge", "item"),
                   accepted_at="2026-01-01T00:00:00Z", accepted_by="operator", note="reviewed")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "store.sqlite"
            restore(path, [row])
            with Store(path) as store:
                self.assertEqual(store.baseline_fingerprints("default", "edge"), {row["fingerprint"]})
                self.assertEqual(store.baseline_entries("default", "edge")[0]["run_id"], None)
                self.assertFalse(store.runs_for_device("default", "edge"))

    def test_invalid_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                restore(Path(directory) / "store.sqlite", [{"fingerprint": "bad"}])
