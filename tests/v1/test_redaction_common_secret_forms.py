"""The response redaction of the common secret forms (finding F-07 of the 1.0.21 audit).

`secret <value>` in vendor CLI syntax and in log text, the SNMP community in CLI syntax and tokens of a known shape
(GitHub, GitLab, Slack) are masked: only the value, the label, the type, the token prefix and every
network fact stay. Unicode format characters (category Cf: bidi controls, zero-width characters) are removed before
the rules read the text, so they neither hide a label nor stay in the output. All values are synthetic.
"""
import sys
import unicodedata
import unittest

from netops import redaction, redaction_spans
from netops.redaction import redact

# Synthetic probes are split so secret scanners do not flag them.
_GHP_PREFIX = "".join(('ghp', '_'))
_XOXB_PREFIX = "".join(('xoxb', '-'))
_XOXP_PREFIX = "".join(('xoxp', '-'))
_GITHUB_PAT_PREFIX = "".join(('github_pat', '_'))
_GHR_PREFIX = "".join(('ghr', '_'))
_GHS_PREFIX = "".join(('ghs', '_'))
_GHU_PREFIX = "".join(('ghu', '_'))
_GHO_PREFIX = "".join(('gho', '_'))

TOKEN_TAIL = "FIXTURE0003abcdefghijklmnopqrstuvwxyz"


def masked(text):
    return redact(text)[0]


class SecretWord(unittest.TestCase):
    def test_vendor_cli_values_are_masked_and_labels_stay(self):
        cases = {
            # IOS / IOS XE
            "enable secret 9 $9$fixtureSalt$fixtureHashValue": "enable secret 9 [REDACTED]",
            "username operator privilege 15 secret 9 $9$fixtureSalt$fixtureHash":
                "username operator privilege 15 secret 9 [REDACTED]",
            "username operator secret 0 FixtureClear01": "username operator secret 0 [REDACTED]",
            # EOS
            "username admin role network-admin secret sha512 $6$fixtureSalt$fixtureHash":
                "username admin role network-admin secret sha512 [REDACTED]",
            # Junos display (a value in quotes)
            'secret "$9$fixtureJunosValue"; ## SECRET-DATA': 'secret "[REDACTED]"; ## SECRET-DATA',
            # Switch Engine
            'configure radius primary server 192.0.2.5 client-ip 192.0.2.10 vr VR-Default shared-secret encrypted "fixture"':
                "configure radius primary server 192.0.2.5 client-ip 192.0.2.10 vr VR-Default "
                'shared-secret encrypted "[REDACTED]"',
            # free log text
            "password=x1 secret FixtureSecret0002 token: y": "password=[REDACTED] secret [REDACTED] token: [REDACTED]",
            "client_secret Fixture-Value_3": "client_secret [REDACTED]",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(masked(text), expected)

    def test_a_page_cut_inside_a_line_keeps_the_type_and_a_cut_placeholder(self):
        # A page of a paged read ends after its last line feed, or inside a line that is longer than the page.
        for text in ("username admin privilege 15 role network-admin secret sha512",
                     "username operator secret 5", "enable secret level 15", "secret sha512 <REDA",
                     "secret 5 <REDACTED:cred", "snmp-server community <REDAC", "snmp-server community [REDAC",
                     "configure snmp add community readonly encrypted"):
            with self.subTest(text=text):
                self.assertEqual(masked(text), text)
        # a long numeric secret is no type
        self.assertEqual(masked("secret 12345678"), "secret [REDACTED]")

    def test_prose_addresses_vault_references_and_placeholders_stay(self):
        for text in (
            "RADIUS shared secret mismatch from 192.0.2.5",
            "the secret is invalid; check the secret file",
            "Junos AAA targets require one secret slot",
            "secret 192.0.2.1",
            "secret 192.0.2.0/24 port 1812",
            "## SECRET-DATA",
            "set secret <vault-secret:radius-1>",
            "secret <vault-secret:radius-1>",
            "secret <REDACTED>",
            "secret 5 <REDACTED:credential#1>",
            'username reader secret 9 "<REDACTED>"',
            "set snmp community '<REDACTED>' authorization read-only",
            "secret [REDACTED]",
            "psksecret-mode enable",
        ):
            with self.subTest(text=text):
                self.assertEqual(masked(text), text)


class SnmpCommunity(unittest.TestCase):
    def test_cli_communities_are_masked(self):
        cases = {
            "snmp-server community FixtureCommunity0005 RO": "snmp-server community [REDACTED] RO",
            "snmp-server community public RO 10": "snmp-server community [REDACTED] RO 10",
            "snmp-server community fixture group network-operator": "snmp-server community [REDACTED] group network-operator",
            "set snmp community public authorization read-only": "set snmp community [REDACTED] authorization read-only",
            "rocommunity public 192.0.2.0/24": "rocommunity [REDACTED] 192.0.2.0/24",
            'configure snmp add community readonly encrypted "fixture"':
                'configure snmp add community readonly encrypted "[REDACTED]"',
            "configure snmp add community readwrite hex 0a0b0c": "configure snmp add community readwrite hex [REDACTED]",
            "configure snmp add community readwrite fixture": "configure snmp add community readwrite [REDACTED]",
            "Dec 11 15:00:01 host snmpd: snmp-server community FixtureCommunity0005 RO":
                "Dec 11 15:00:01 host snmpd: snmp-server community [REDACTED] RO",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(masked(text), expected)

    def test_bgp_communities_and_placeholders_stay(self):
        for text in (
            "set community 65000:100 additive",
            "set policy-options community CUSTOMER members 65000:100",
            "Community: 65000:100 no-export",
            "BGP community entries: 3",
            "snmp-server community <REDACTED> RO",
            "snmp-server community <vault-secret:snmp-ro> RO",
        ):
            with self.subTest(text=text):
                self.assertEqual(masked(text), text)


class KnownTokens(unittest.TestCase):
    def test_token_values_are_masked_and_the_prefix_stays(self):
        for prefix in (_GHP_PREFIX, _GHO_PREFIX, _GHU_PREFIX, _GHS_PREFIX, _GHR_PREFIX, _GITHUB_PAT_PREFIX, "glpat-", _XOXB_PREFIX, _XOXP_PREFIX):
            with self.subTest(prefix=prefix):
                text = "header " + prefix + TOKEN_TAIL + " from 192.0.2.9"
                self.assertEqual(masked(text), "header " + prefix + "[REDACTED] from 192.0.2.9")

    def test_an_aws_access_key_id_names_an_account_and_stays(self):
        # secret class credential-attribute: `access-key-id` (the secret key is masked by its label)
        for text in ("key AKIA" + "FIXTURE000000004 used", "set access-key ASIA" + "FIXTURE000000004"):
            with self.subTest(text=text):
                self.assertEqual(masked(text), text)

    def test_short_or_embedded_lookalikes_stay(self):
        for text in (f"{_GHP_PREFIX}short", f"x{_GHP_PREFIX}" + TOKEN_TAIL, "Asia/Tokyo", "glpat-x", "00:00:5e:00:53:01 2001:db8::1"):
            with self.subTest(text=text):
                self.assertEqual(masked(text), text)


class FormatControls(unittest.TestCase):
    def test_the_expression_covers_category_cf_of_the_runtime(self):
        expected = {chr(code) for code in range(sys.maxunicode + 1) if unicodedata.category(chr(code)) == "Cf"}
        actual = {chr(code) for code in range(sys.maxunicode + 1) if redaction.FORMAT_CONTROL.fullmatch(chr(code))}
        self.assertEqual(actual, expected, unicodedata.unidata_version)

    def test_bidi_and_zero_width_characters_are_removed_before_the_rules(self):
        self.assertEqual(redact("bidi:\u202e"), ("bidi:", [[]]))
        self.assertEqual(redact("\u202e"), ("", [[]]))
        self.assertEqual(redact({"note": "a\u2066b\u2069c"}), ({"note": "abc"}, [["note"]]))
        self.assertEqual(masked("pass\u200bword=FixtureHidden01"), "password=[REDACTED]")
        self.assertEqual(masked("snmp-server comm\u00adunity FixtureHidden02 RO"), "snmp-server community [REDACTED] RO")
        self.assertEqual(masked("gh\u200dp_" + TOKEN_TAIL), f"{_GHP_PREFIX}[REDACTED]")
        # an embedded JSON document keeps its structure
        self.assertEqual(masked('{"note":"x\u202ey"}'), '{"note":"xy"}')

    def test_text_without_format_characters_is_unchanged(self):
        text = "Gi0/1 192.0.2.1 00:00:5e:00:53:01 ✓ café"
        self.assertEqual(redact(text), (text, []))


class Idempotence(unittest.TestCase):
    def test_a_second_pass_changes_nothing(self):
        text = (f"password=x1 secret FixtureSecret0002 token: {_GHP_PREFIX}" + TOKEN_TAIL + "\n"
                f"snmp-server community FixtureCommunity0005 RO\nenable secret 9 $9$a$b\n{_XOXB_PREFIX}" + TOKEN_TAIL + "\u202e")
        once = masked(text)
        self.assertEqual(redact(once), (once, []))


class SharedPositions(unittest.TestCase):
    # One computation of the positions (common_secret_form_redaction_spans) serves the response redaction and the
    # Helper logs; each applies them with its own mask through redaction_spans.edits, with the result of the earlier
    # rule.
    TEXT = f'secret "x1" snmp-server community <vault-secret:snmp-ro> RO {_GHP_PREFIX}' + TOKEN_TAIL

    def test_positions_of_each_rule(self):
        self.assertEqual([redaction.common_secret_form_redaction_spans(self.TEXT, pattern)
                          for pattern in redaction.COMMON_SECRET_FORMS],
                         [[(0, 11, 8, 10)], [(12, 56, None, None)], [(60, 101, 64, 101)], [], [], []])
        self.assertEqual(redaction.redact_common_secret_forms(self.TEXT, "<REDACTED>"),
                         f'secret "<REDACTED>" snmp-server community <vault-secret:snmp-ro> RO {_GHP_PREFIX}<REDACTED>')

    def test_tracked_ranges_follow_the_whole_match(self):
        # A range on the label alone (`secret`) still makes the masked value a range, as the replacement of the whole
        # match did before; a range in an unchanged vault reference match and one in a token value keep their places.
        marked = redaction_spans.Marked(self.TEXT, [(0, 6), (16, 20), (64, 70)])
        result = redaction.redact_common_secret_forms(marked)
        self.assertIsInstance(result, redaction_spans.Marked)
        self.assertEqual(result, f'secret "[REDACTED]" snmp-server community <vault-secret:snmp-ro> RO {_GHP_PREFIX}[REDACTED]')
        self.assertEqual(result.spans, ((0, 6, None), (8, 18, None), (24, 28, None), (72, 82, None)))
        # without a match the same object comes back, also with its ranges
        plain = redaction_spans.Marked("set community 65000:100 additive", [(4, 13)])
        self.assertIs(redaction.redact_common_secret_forms(plain), plain)


class PlaceholderPaths(unittest.TestCase):
    def test_strings_with_a_placeholder_inner_paths_first(self):
        document = '{"untrusted_device_output":"password=<REDACTED>","ok":true}'
        value = {"content": [{"type": "text", "text": document}],
                 "structuredContent": {"untrusted_device_output": "key <REDACTED:credential#1>", "ok": True},
                 "other": ["[REDACTED]", "plain", "<PRIVATE-KEY-REDACTED>", "<redacted>"]}
        self.assertEqual(redaction.placeholder_paths(value), [
            ["content", "0", "text", "$json", "untrusted_device_output"], ["content", "0", "text"],
            ["structuredContent", "untrusted_device_output"],
            ["other", "0"], ["other", "2"], ["other", "3"]])
        self.assertEqual(redaction.placeholder_paths({"text": "no placeholder <REDACTED"}), [])


if __name__ == "__main__":
    unittest.main()
