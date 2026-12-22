"""Windowed redaction redacts like the full scan at every window edge.

NETOPS_TEST_PART and NETOPS_TEST_PARTS select a zero-based part of the labels and of the known-secret
shifts (branch CI runs the parts in parallel, release/unit_shards.py); the other tests run in part 0.
Without either variable, the module runs every case.
"""
import asyncio
import importlib.util
import os
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from netops import redaction

from loop_handoff import Windows, answered

spec = importlib.util.spec_from_file_location("redaction_full_baseline", Path(__file__).parent / "fixtures" / "redaction_reference.py")
baseline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(baseline)

WINDOW = 262144
EDGES = (16384, 32768, WINDOW, 2 * WINDOW)
# has_candidate: windows 16384 characters apart, 64 more long (a label across the edge).
CANDIDATE_STEP, CANDIDATE_OVERLAP = 16384, 64
LABELS = sorted({variant for field in redaction.SECRET_FIELDS for variant in (field, field.replace("_", "-"), field.upper())}
                | {"passwd", "PASSWD", "community", "Community", "-----BEGIN ", "\\"})
PART = "NETOPS_TEST_PART"
PARTS = "NETOPS_TEST_PARTS"


def partition():
    if PART not in os.environ and PARTS not in os.environ:
        return 0, 1
    part, parts = int(os.environ[PART]), int(os.environ[PARTS])
    if not 0 <= part < parts:
        raise ValueError(f"{PART} must be between 0 and {PARTS} - 1")
    return part, parts


def partitioned(cases):
    """Every case of the selected part, in order; the parts together are every case once."""
    part, parts = partition()
    return [case for index, case in enumerate(cases) if index % parts == part]


class WindowBoundaries(unittest.TestCase):
    def same(self, text, secrets=()):
        """Assert that the windowed redaction equals the full scan; return the windowed result."""
        result = redaction.redact(text, secrets)
        self.assertEqual(result, baseline.redact(text, secrets), repr(text[:40]) + "..." + repr(text[-60:]))
        return result

    def test_every_label_on_every_side_of_a_window_edge_redacts_like_the_full_scan(self):
        for label in partitioned(LABELS):
            value = label + "=synthetic-canary" if label not in ("\\", "-----BEGIN ") else label + "RSA PRIVATE KEY-----x-----END RSA PRIVATE KEY-----"
            for edge in EDGES:
                for shift in (-len(value), -len(label), -1, 0, 1):
                    with self.subTest(label=label, edge=edge, shift=shift):
                        start = edge + shift
                        text = "." * start + " " + value + " " + "." * 100
                        if label.lower() == "passphrase":
                            self.assertEqual(redaction.redact(text),
                                             (text.replace("synthetic-canary", "[REDACTED]"), [[]]))
                        else:
                            self.same(text)

    def test_text_lengths_around_window_multiples_and_label_at_the_very_end(self):
        for length in (0, 1, 16383, 16384, 16385, 32768 + 63, 32768 + 64, WINDOW - 1, WINDOW, WINDOW + 1, 2 * WINDOW, 2 * WINDOW + 63, 2 * WINDOW + 64):
            with self.subTest(length=length):
                self.same("." * length)
                self.same("." * length + " token=synthetic-canary")
                self.same("." * length + "\\")

    def test_known_secret_across_a_window_edge_is_still_redacted(self):
        secret = "synthetic-known-value"
        self.assertIsNone(redaction.CANDIDATE.search(secret))
        for edge, shift in partitioned([(edge, shift) for edge in EDGES for shift in range(-len(secret), 2)]):
            with self.subTest(edge=edge, shift=shift):
                text = "." * (edge + shift) + secret + "." * 50
                # one redaction of the 0.5 MB text serves both assertions (it was computed twice)
                self.assertNotIn(secret, str(self.same(text, (secret,))))

    def test_known_secret_inside_list_items_is_redacted_like_the_full_scan(self):
        secret = "synthetic-known-value"
        for items in (["[x]", secret], [secret] * 3, ["a" * 3, "b" + secret + "c", "[x]"], [["[x]", secret]], [{"note": secret}]):
            with self.subTest(items=items):
                value = {"oids": items}
                self.assertEqual(redaction.redact(value, (secret,)), baseline.redact(value, (secret,)))
                self.assertNotIn(secret, str(redaction.redact(value, (secret,))[0]))

    def test_a_large_neutral_string_does_not_hold_the_loop(self):
        # Nothing is timed: the candidate scan runs in bounded windows (one window holds the
        # interpreter lock at a time) and the loop answers while the scan is half done.
        value = "." * (8 * 1024 * 1024)
        middle = len(value) // CANDIDATE_STEP // 2
        async def run():
            loop, loop_thread, answers = asyncio.get_running_loop(), threading.get_ident(), []
            def during(count):
                if count == middle:
                    answers.append(answered(loop, loop_thread))
            scans = Windows(redaction.CANDIDATE, during)
            with patch.object(redaction, "CANDIDATE", scans):
                result = await asyncio.to_thread(redaction.redact, value)
            return result, scans, answers
        result, scans, answers = asyncio.run(run())
        self.assertEqual(result, (value, []))
        self.assertEqual(answers, [True], "the event loop must run while the text is scanned")
        scans.check(self, len(value), CANDIDATE_STEP, CANDIDATE_OVERLAP)


PARTITIONED_METHODS = (
    "test_every_label_on_every_side_of_a_window_edge_redacts_like_the_full_scan",
    "test_known_secret_across_a_window_edge_is_still_redacted",
)


def load_tests(loader, tests, pattern):
    part, _ = partition()
    if part == 0:
        return tests
    return unittest.TestSuite(WindowBoundaries(name) for name in PARTITIONED_METHODS)


class WindowPartition(unittest.TestCase):
    def test_the_parts_are_every_case_once(self):
        cases = list(range(23))
        with patch.dict(os.environ):
            os.environ.pop(PART, None)
            os.environ.pop(PARTS, None)
            self.assertEqual(partitioned(cases), cases)
        for parts in (1, 2, 4, 5):
            found = []
            for part in range(parts):
                with patch.dict(os.environ, {PART: str(part), PARTS: str(parts)}):
                    found += partitioned(cases)
            self.assertEqual(sorted(found), cases)
        for wrong in ({PART: "4", PARTS: "4"}, {PART: "-1", PARTS: "4"}, {PART: "0"}, {PARTS: "4"}):
            with self.subTest(environment=wrong), patch.dict(os.environ):
                os.environ.pop(PART, None)
                os.environ.pop(PARTS, None)
                os.environ.update(wrong)
                with self.assertRaises((ValueError, KeyError)):
                    partition()


if __name__ == "__main__":
    unittest.main()
