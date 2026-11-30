import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

from netops.redaction import redact

# The worker counts the interpreter steps of one redaction (work_count, beside this module) and
# stops it after 60 s of CPU time: a hard stop against hangs, not a speed budget.
WORKER = r"""
import hashlib,json,signal,sys
sys.path.insert(0, sys.argv.pop())
from work_count import steps
from netops.redaction import redact
value=json.load(sys.stdin)
class BudgetExceeded(Exception):
    pass
def exceeded(*args):
    raise BudgetExceeded()
signal.signal(signal.SIGPROF, exceeded)
print("START", flush=True)
signal.setitimer(signal.ITIMER_PROF, 60.0)
try:
    (result,paths),counted=steps(redact, value)
except BudgetExceeded:
    signal.setitimer(signal.ITIMER_PROF,0)
    print(json.dumps({"budget_exceeded":True}),flush=True)
    raise SystemExit(2)
signal.setitimer(signal.ITIMER_PROF,0)
print(json.dumps({"sha256":hashlib.sha256(result.encode()).hexdigest(),
                 "paths":paths,"steps":counted}),flush=True)
"""
HERE = str(Path(__file__).resolve().parent)

class PublicRedactionAdversarial(unittest.TestCase):
    def test_private_key_boundaries_and_path_contract(self):
        begin = "-----BEGIN PRIVATE KEY-----"
        end = "-----END PRIVATE KEY-----"
        rsa = "-----BEGIN RSA PRIVATE KEY-----"
        ec_end = "-----END EC PRIVATE KEY-----"
        cases = [
            ("before"+begin+"a\nb"+end+"after", "before[REDACTED]after"),
            (end+"before"+begin+"a"+end, end+"before[REDACTED]"),
            (rsa+"a"+begin+"b"+ec_end+"c"+end, "[REDACTED]c"+end),
            (rsa+"a"+ec_end, "[REDACTED]"),
            (begin+"a\r\nb"+end, "[REDACTED]"),
            (begin+"unterminated", begin+"unterminated"),
            ("-----BEGIN RSA\tPRIVATE KEY-----a"+end,
             "-----BEGIN RSA\tPRIVATE KEY-----a"+end),
            ("-----BEGIN RSA\u00a0PRIVATE KEY-----a"+end,
             "-----BEGIN RSA\u00a0PRIVATE KEY-----a"+end),
            (begin+"a"+end+" / "+begin+"b"+end, "[REDACTED] / [REDACTED]"),
        ]
        for raw, expected in cases:
            with self.subTest(case=cases.index((raw, expected))):
                actual, paths = redact({"data":raw})
                self.assertEqual(actual, {"data":expected})
                self.assertEqual(paths, [["data"]] if raw != expected else [])

    def test_embedded_json_and_known_secret_order(self):
        raw = '{"outer":[{"password":"synthetic-key","info":"synthetic-marker"}]}'
        cleaned, paths = redact({"payload":raw}, ("synthetic-marker",))
        self.assertEqual(cleaned, {"payload":
                         '{"outer":[{"password":"[REDACTED]","info":"[REDACTED]"}]}'})
        self.assertEqual(paths, [
            ["payload","$json","outer","0","password"],
            ["payload","$json","outer","0","info"], ["payload"]])
        marker = "-----BEGIN PRIVATE KEY-----"
        cleaned, paths = redact(marker+"body-----END PRIVATE KEY-----", (marker,))
        self.assertEqual(cleaned, "[REDACTED]body-----END PRIVATE KEY-----")
        self.assertEqual(paths, [[]])

    def test_repeated_capability_prefix_has_1_0_6_work_budget(self):
        reference = str(Path(__file__).parent / "fixtures" / "redaction_1_0_6.py")
        reference_worker = WORKER.replace("from netops.redaction import redact",
            "import runpy\nredact=runpy.run_path(sys.argv[1])['redact']")
        # 256000 repetitions (2.8 MB): quadratic work inside one regular expression scan cannot finish
        # within the 60 s CPU stop on any machine (the review round 2 regression took 16.8 s on a
        # smaller input of this test), linear work needs about a second.
        for count in (16000, 64000, 256000):
            value = "128-length " * count + "passwd: synthetic-test"
            measurements = []
            for script, args in ((WORKER, [HERE]), (reference_worker, [reference, HERE])):
                process = subprocess.run([sys.executable, "-B", "-c", script, *args],
                    input=json.dumps(value), text=True, capture_output=True, timeout=600)
                self.assertEqual(process.returncode, 0, process.stdout[:256] + process.stderr[:256])
                lines = process.stdout.splitlines()
                self.assertEqual(lines[0], "START")
                measurements.append(json.loads(lines[1]))
            actual, original = measurements
            self.assertEqual(actual["sha256"], original["sha256"])
            self.assertEqual(actual["paths"], original["paths"])
            # Counted steps instead of seconds: at most three times the work of 1.0.6 for the same input.
            self.assertLessEqual(actual["steps"], original["steps"] * 3, (actual, original))
            print("CAPABILITY_REDACTION=" + json.dumps({"count": count,
                "steps": actual["steps"], "reference_steps": original["steps"]}), flush=True)

    def test_untrusted_max_strings_finish_within_work_budget(self):
        size = 4 * 1024 * 1024 - 1024
        patterns = [
            ("unterminated_keys", "-----BEGIN PRIVATE KEY-----"),
            ("malformed_header", "-----BEGIN "+"A"*512+"!"),
            ("keyword_no_separator", "token"+" "*512),
            ("whitespace_no_separator", "password"+" "*size),
            ("cli_whitespace_no_password", "set "+" "*size),
            ("cli_prefix_no_password", "encrypted"+" "*512),
        ]
        for name, pattern in patterns:
            with self.subTest(shape=name):
                value = (pattern * (size // len(pattern) + 1))[:size]
                process = subprocess.run(
                    [sys.executable, "-B", "-c", WORKER, HERE],
                    input=json.dumps(value), text=True, capture_output=True, timeout=600)
                lines = process.stdout.splitlines()
                self.assertTrue(lines and lines[0] == "START",
                                "worker did not enter measured redaction phase")
                self.assertEqual(process.returncode, 0, process.stdout[:256])
                result = json.loads(lines[1])
                self.assertEqual(result["sha256"], hashlib.sha256(value.encode()).hexdigest())
                self.assertEqual(result["paths"], [])
                # Finishing at all is the verdict: the worker stops after 60 s of CPU time (exit 2).
                print("ADVERSARIAL_REDACTION=" + json.dumps({"shape": name, "steps": result["steps"]}), flush=True)

if __name__ == "__main__":
    unittest.main()
