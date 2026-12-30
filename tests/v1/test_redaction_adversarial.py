import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

from netops.redaction import redact

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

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
# Initialize lazy rules outside the step count for both implementations.
redact("passwd: synthetic-test")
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
        begin = f"{_PEM_BEGIN} PRIVATE KEY-----"
        end = "-----END PRIVATE KEY-----"
        rsa = f"{_PEM_BEGIN} RSA PRIVATE KEY-----"
        ec_end = "-----END EC PRIVATE KEY-----"
        cases = [
            ("before"+begin+"a\nb"+end+"after", "before[REDACTED]after"),
            (end+"before"+begin+"a"+end, end+"before[REDACTED]"),
            (rsa+"a"+begin+"b"+ec_end+"c"+end, "[REDACTED]c"+end),
            (rsa+"a"+ec_end, "[REDACTED]"),
            (begin+"a\r\nb"+end, "[REDACTED]"),
            (begin+"unterminated", begin+"unterminated"),
            (f"{_PEM_BEGIN} RSA\tPRIVATE KEY-----a"+end,
             f"{_PEM_BEGIN} RSA\tPRIVATE KEY-----a"+end),
            (f"{_PEM_BEGIN} RSA\u00a0PRIVATE KEY-----a"+end,
             f"{_PEM_BEGIN} RSA\u00a0PRIVATE KEY-----a"+end),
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
        marker = f"{_PEM_BEGIN} PRIVATE KEY-----"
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
            # Since 1.0.18 the label stays (hidden with the value in 1.0.6); the paths are those of 1.0.6.
            expected = "128-length " * count + "passwd: [REDACTED]"
            self.assertEqual(actual["sha256"], hashlib.sha256(expected.encode()).hexdigest())
            self.assertEqual(actual["paths"], original["paths"])
            # Counted steps instead of seconds: at most three times the work of 1.0.6 for the same input.
            self.assertLessEqual(actual["steps"], original["steps"] * 3, (actual, original))
            print("CAPABILITY_REDACTION=" + json.dumps({"count": count,
                "steps": actual["steps"], "reference_steps": original["steps"]}), flush=True)

    def test_untrusted_max_strings_finish_within_work_budget(self):
        size = 4 * 1024 * 1024 - 1024
        patterns = [
            ("unterminated_keys", f"{_PEM_BEGIN} PRIVATE KEY-----"),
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


class SecretClassLabels(unittest.TestCase):
    """1.0.18 (secret classes, docs/security/secret-classes.md): the product hides the value, never the label, a vault
    reference or prose without a value, and leaves BGP communities to the client."""

    def test_a_labelled_value_keeps_its_label(self):
        for text, expected in (("password: synthetic-pw", "password: [REDACTED]"),
                               ("token=synthetic-token rest", "token=[REDACTED] rest"),
                               ("shared-secret: synthetic-shared", "shared-secret: [REDACTED]"),
                               ("snmp_community=synthetic-community", "snmp_community=[REDACTED]")):
            with self.subTest(text=text):
                self.assertEqual(redact({"output": text})[0]["output"], expected)

    def test_a_vault_reference_is_no_value_and_secret_colon_elsewhere_is(self):
        reference = "configure radius netlogin primary server 192.0.2.10 1812 shared-secret <vault-secret:TESTRADIUS>"
        result = {"commands": [reference], "passphrase": "<vault-passphrase:WIFI>"}
        self.assertEqual(redact(result), (result, []))
        self.assertEqual(redact({"passphrase": "synthetic-value"}), ({"passphrase": "[REDACTED]"}, [["passphrase"]]))
        self.assertEqual(redact({"output": "secret: synthetic-value"})[0]["output"], "secret: [REDACTED]")
        self.assertEqual(redact({"output": "x-secret:synthetic-value"})[0]["output"], "x-secret:[REDACTED]")

    def test_a_vault_reference_as_the_whole_value_of_a_command_stays(self):
        # Admin preview lines of FortiOS: the reference names the vault entry, the transport puts the value in
        for line in ('    set psksecret "<vault-secret:VPN_PSK>"', '    set passwd "<vault-secret:USER_PW>"',
                     '    set auth-pwd "<vault-secret:SNMP_AUTH>"', "set secret <vault-secret:RADIUS> "):
            with self.subTest(line=line):
                self.assertEqual(redact({"commands": [line]}), ({"commands": [line]}, []))
        # anything beside the reference is still a value
        for line in ('set psksecret "<vault-secret:VPN_PSK>synthetic-value"',
                     'set psksecret "<vault-secret:VPN_PSK> synthetic-value"',
                     'set passwd synthetic-value "<vault-secret:USER_PW>"',
                     "set secret <vault-secret:RADIUS> synthetic-value", 'password: "<vault-secret:A>synthetic-value"',
                     'set passwd "<vault-secret:USER_PW> synthetic-value',
                     'set passwd <vault-secret:USER_PW>" synthetic-value'):
            with self.subTest(line=line):
                self.assertNotIn("synthetic", redact({"output": line})[0]["output"])

    def test_a_url_token_keeps_the_rest_of_the_url(self):
        prefix = 'Redirect: "https://ise.example/portal?token='
        suffix = '&flow=guest#login"'
        self.assertEqual(redact(prefix + "synthetic-token" + suffix)[0], prefix + "[REDACTED]" + suffix)
        redacted = prefix + "<REDACTED>" + suffix
        self.assertEqual(redact(redacted), (redacted, []))

    def test_prose_about_an_encrypted_secret_is_no_value(self):
        prose = ("The check account reads show radius; Admin replaces the encrypted secret value it prints with "
                 "<redacted-secret> right after the read and keeps only the parsed server state.")
        self.assertEqual(redact({"rollback_evidence": prose}), ({"rollback_evidence": prose}, []))
        for text in ("configure x encrypted secret synthetic-value", 'encrypted secret "synthetic value"',
                     "set secret ENC synthetic-value"):
            with self.subTest(text=text):
                self.assertNotIn("synthetic", redact({"output": text})[0]["output"])
        for value, tail in (('synthetic-value', ' subsequent words'), ('"synthetic value"', ' subsequent')):
            for prefix in ('encrypted secret ', '  encrypted secret ', 'configure x encrypted secret '):
                with self.subTest(prefix=prefix, value=value):
                    self.assertEqual(redact(prefix + value + tail)[0], prefix + '[REDACTED]' + tail)

    def test_words_that_contain_a_label_are_no_label(self):
        for text in ("    (root) NOPASSWD: /usr/sbin/sshd -T", "Authorization: PVEAPIToken=ops@pve!api=",
                     "  Community: 65000:100 no-export", "      Extcommunity: RT:65000:20",
                     "BGP community entries 2/80"):
            with self.subTest(text=text):
                self.assertEqual(redact({"output": text}), ({"output": text}, []))

    def test_bare_proxmox_token_keeps_its_id(self):
        prefix = "PVEAPIToken=operator@pve!api="
        text = prefix + "synthetic-token mode=readonly"
        self.assertEqual(redact(text)[0], prefix + "[REDACTED] mode=readonly")
        self.assertEqual(redact(prefix + "<REDACTED>")[0], prefix + "<REDACTED>")

    def test_password_rule_does_not_consume_the_anchor_of_the_next_command(self):
        for text in ("community=publicwordUNSET\tPASSWORD\n    SET \n passwd \tsynthetic-value\r\n",
                     "set passwd synthetic-first    set\nPASSWD\rsynthetic-value\r\n",
                     "status=somewordunset\nPasswd\nUnset\nPASSWD synthetic-value\r\n"):
            with self.subTest(text=text):
                self.assertNotIn("synthetic-value", redact(text)[0])

if __name__ == "__main__":
    unittest.main()
