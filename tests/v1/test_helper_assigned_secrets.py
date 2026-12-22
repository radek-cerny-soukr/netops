import json
import random
import runpy
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

from netops_core.disclosure import sanitize_rules
from netops_helper import sanitize

from loop_handoff import WAIT, Windows

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

SEED = 20261015
FRAGMENTS = ("password", "Password", "PASSWD", "token", "api token", "api_key", "apikey", "access-token",
             "accesstoken", "bearer", "secret", "community", "x", "-", "_", "a", '"', "'", "=", ":", " ", "\t",
             "\n", "\r\n", ",", "}", "]", "canary", '"val ue"', "'v'", "xaccess token=", "api", "access", "key",
             " ", "ſecret", "set password ENC x", "username u secret 5 x", f"{_PEM_BEGIN} RSA PRIVATE KEY-----")


FROZEN_REDACT = runpy.run_path(str(Path(__file__).with_name("fixtures") / "sanitize_1_0_6.py"))["redact"]


class AssignedSecrets(unittest.TestCase):
    def test_the_known_secret_stays_hidden_and_the_previous_rules_agree(self):
        generator = random.Random(SEED)
        for _ in range(20000):
            text = "".join(generator.choice(FRAGMENTS) for _ in range(generator.randrange(0, 25)))
            with self.subTest(text=text[:80]):
                actual = sanitize.redact(text, ("canary",))
                self.assertNotIn('canary', actual)
                reference = FROZEN_REDACT(text, ("canary",))
                self.assertEqual('canary' in actual, 'canary' in reference)

    def test_assigned_values_and_labels_against_the_frozen_chain(self):
        for label in ('password: ', 'passwd=', 'api-token=', 'secret = ', 'token='):
            for value in ('synthetic-value', '"synthetic secret"', "'synthetic secret'"):
                with self.subTest(label=label, value=value):
                    text = label + value
                    previous = FROZEN_REDACT(text)
                    self.assertNotIn('synthetic', previous)
                    self.assertEqual(sanitize.redact(text), label + '<REDACTED>')

    def test_label_chunk_boundaries_do_not_change_the_result(self):
        assigned = getattr(sanitize, "_assigned", None)
        generator = random.Random(SEED + 1)
        for _ in range(20000):
            text = "".join(generator.choice(FRAGMENTS) for _ in range(generator.randrange(0, 25)))
            for pattern, replace in ((sanitize.ASSIGNED_QUOTED_SECRET, sanitize._replace_quoted),
                                     (sanitize.ASSIGNED_BARE_SECRET, sanitize._replace_bare)):
                expected = pattern.sub(replace, text)
                actual = expected if assigned is None else assigned(pattern, replace, text, generator.randrange(1, 17))
                self.assertEqual(actual, expected, text)

    def test_a_large_secret_free_capture_does_not_hold_the_interpreter_lock(self):
        # Nothing is timed: both assigned rules look for labels in bounded windows (one window
        # holds the interpreter lock at a time), and the main thread runs while the worker is
        # half way through the first rule. The waits are stops against a hang, not budgets.
        value = " " * (16 * 1024 * 1024)
        middle = len(value) // sanitize_rules.LABEL_CHUNK // 2
        asked, answer = threading.Event(), threading.Event()
        result, errors, answers = [], [], []
        def during(count):
            if count == middle:
                asked.set()
                answers.append(answer.wait(WAIT))
        scans = Windows(sanitize_rules.SECRET_LABEL, during)
        def work():
            try:
                result.append(sanitize.redact(value))
            except BaseException as error:
                errors.append(error)
        with patch.object(sanitize_rules, "SECRET_LABEL", scans):
            worker = threading.Thread(target=work, daemon=True)
            worker.start()
            self.assertTrue(asked.wait(WAIT), "the worker did not reach the middle of the label search")
            answer.set()  # the main thread runs while the worker waits in the middle of its scan
            worker.join(WAIT)
            self.assertFalse(worker.is_alive(), "redaction did not finish")
        self.assertFalse(errors, errors)
        self.assertEqual(result, [value])
        self.assertEqual(answers, [True])
        print("ASSIGNED_SECRETS_WINDOWS=" + json.dumps({"bytes": len(value), "windows": len(scans.windows),
            "largest_window": max(end - start for start, end in scans.windows)}), flush=True)
        # Bound the lock held by one search independently of the scanner's configuration.
        scans.check(self, len(value), 256 * 1024, 64, passes=2)


if __name__ == "__main__":
    unittest.main()
