import random
import re
import unittest
from netops.redaction import private_keys, redact
from work_count import hard_stop

REFERENCE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
FRAGMENTS = ("-----BEGIN ", "-----END ", "RSA ", "EC ", "OPENSSH ", "PRIVATE KEY-----", "PRIVATE KEY", "-----", "-", "A", " ", "\n", "\r\n", "x", "key", "BEGIN", "END")


class PrivateKeyRedaction(unittest.TestCase):
    def test_matches_the_previous_expression_on_generated_and_listed_text(self):
        listed = [
            "",
            "no key here",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
            "a -----BEGIN RSA PRIVATE KEY-----x-----END RSA PRIVATE KEY----- b -----BEGIN EC PRIVATE KEY-----y-----END EC PRIVATE KEY----- c",
            "-----BEGIN PRIVATE KEY----- no end",
            "-----END PRIVATE KEY----- no begin -----BEGIN PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----a-----BEGIN PRIVATE KEY-----b-----END PRIVATE KEY-----c",
            "-----BEGIN PRIVATE KEY-----\r\nz\r\n-----END OPENSSH PRIVATE KEY-----tail",
            "-----BEGIN PRIVATE KEY PRIVATE KEY-----q-----END PRIVATE KEY-----",
        ]
        generator = random.Random(20261015)
        generated = ["".join(generator.choice(FRAGMENTS) for _ in range(generator.randrange(0, 40))) for _ in range(20000)]
        for text in listed + generated:
            with self.subTest(text=text[:80]):
                self.assertEqual(private_keys(text), REFERENCE.sub("[REDACTED]", text))

    def test_redact_still_marks_a_private_key_inside_a_value(self):
        payload, paths = redact({"output": "x -----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY----- y"})
        self.assertEqual(payload["output"], "x [REDACTED] y")
        self.assertEqual(paths, [["output"]])

    def test_many_unterminated_headers_scale_linearly(self):
        # Nothing is timed. The quadratic form searched for the end marker from every header to the
        # end of the text: a number of calls that grows linearly, each scanning up to 4 MiB, so the
        # verdict is the size of the input: quadratic handling of 4 MiB needs hours, linear handling
        # a fraction of a second, and the hard stop lies between them for any runner.
        header = "-----BEGIN A PRIVATE KEY-----"
        text = header * (4194304 // len(header))
        with hard_stop("4 MiB of unterminated private key headers", 120):
            self.assertEqual(private_keys(text), text)


if __name__ == "__main__":
    unittest.main()
