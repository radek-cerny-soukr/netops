"""Public import semantics and the narrow platform match used for backup receipts."""
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from netops import capture, state


class AuditorDefaults(unittest.TestCase):
    def test_missing_and_configured_settings_keep_field_order(self):
        reader = Mock(side_effect=FileNotFoundError)
        defaults = [("tenant", "default"), ("catalog", "fortios")]
        self.assertEqual(list(state.AUDITOR_DEFAULTS.items()), defaults)
        self.assertEqual(list(state.auditor_settings(Path("."), reader).items()), defaults)
        configured = Mock(return_value=b'{"catalog":"linux","tenant":"example","other":1}')
        self.assertEqual(list(state.auditor_settings(Path("."), configured).items()),
                         [("tenant", "example"), ("catalog", "linux")])
        with self.assertRaises(KeyError):
            state.auditor_settings(Path("."), Mock(return_value=b'{"tenant":"example"}'))

    def test_configured_settings_do_not_load_default_catalog(self):
        with patch("netops_core.registry.layer", side_effect=AssertionError("premature catalog lookup")):
            reader = Mock(return_value=b'{"tenant":"example","catalog":"exos"}')
            self.assertEqual(state.auditor_settings(Path("."), reader)["catalog"], "exos")


class BackupReceipt(unittest.TestCase):
    def test_exact_platform_or_declared_helper_alias_for_success_and_busy(self):
        identity = "cfg_" + "a" * 32
        for requested, reported, matches in (
            ("fortinet", "fortios", True), ("fortios", "fortinet", True),
            ("fortiadc", "fortiadc", True), ("linux", "linux", True), ("unknown", "unknown", True),
            ("fortios", "fortiadc", False), ("fortios", "Fortinet", False), ("fortios", " fortinet", False),
            ("exos", "extreme_exos", False), ("voss", "fabric_engine", False), ("unknown", "linux", False),
            ("linux", None, False), ("linux", [], False), ("linux", {}, False),
        ):
            with self.subTest(requested=requested, reported=reported):
                arguments = {"target": "example", "platform": requested}
                base = {"target": "example", "platform": reported}
                stored = {**base, "ok": True, "status": "complete", "snapshot_id": identity}
                busy = {**base, "ok": False, "status": "failed", "error_code": "capture_busy"}
                failure = {"_meta": capture.refusal_meta("config_backup", "capture_busy"),
                           "content": [{"type": "text", "text": "busy"}], "structuredContent": busy}
                seen = set()
                if matches:
                    result = capture._config_outcome(stored, "example", requested, seen)
                    self.assertEqual(list(result.items()), [("status", "ok"), ("snapshot_id", identity)])
                    self.assertEqual(seen, {identity})
                    self.assertIs(capture._tool_failure("config_backup", arguments, failure), busy)
                else:
                    with self.assertRaises(capture.InvalidResponse):
                        capture._config_outcome(stored, "example", requested, seen)
                    self.assertFalse(seen)
                    with self.assertRaises(capture.CallFailed) as refused:
                        capture._tool_failure("config_backup", arguments, failure)
                    self.assertEqual(refused.exception.reason, "effect_unknown")
                    self.assertEqual(refused.exception.details, {})
