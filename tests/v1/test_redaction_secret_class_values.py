"""The general redaction of the gateway knows the values of the secret classes that 1.0.19 added to the value rules.

The token in the path of an incoming webhook URL, the PagerDuty integration keys routing_key and service_key of a JSON
body and the FortiToken activation code (docs/security/redaction-versions.md, rule 4; docs/security/secret-classes.md)
are masked by every response and audit record of the gateway as well (`netops.redaction.redact`), with the rules of
Core (`netops_core.secret_classes`): defence in depth behind the Admin output projection, also for a device message of
any platform that Admin keeps in `steps[].detail` or `audit_findings`. The label, the host, the IDs and every other
word stay. All values are synthetic.
"""
import json
from pathlib import Path
import unittest

from netops import redaction
from netops_core import secret_classes
from netops.redaction import redact_secret_class_values, redact

# Synthetic probes are split so secret scanners do not flag them.
_DISCORD_WEBHOOK_BASE = "".join(('discord.com', '/api/webhooks/'))
_SLACK_WEBHOOK_BASE = "".join(('hooks.slack.com', '/services/'))

TOKEN = "Pr0bGwT0k3nV4lu3Xq2Lw7Zz"
KEY = "9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a"
CODE = "PRBGW7Q2LM9XC4VN"
# A byte copy of components/netops-admin/tests/fixtures/fortios_plan_1_0_18/record-unknown.json: tests/v1 ships in the
# product image without components/ (the source tree checks that the copy is current).
RECORD = Path(__file__).resolve().parent / "fixtures" / "admin_fortios_record_1_0_18_unknown.json"
SOURCE_RECORD = (Path(__file__).resolve().parents[2] / "components" / "netops-admin" / "tests" / "fixtures"
                 / "fortios_plan_1_0_18" / "record-unknown.json")


class SecretClassValues(unittest.TestCase):
    def test_webhook_tokens_in_a_path_are_masked_and_the_url_stays(self):
        cases = {
            f"https://{_SLACK_WEBHOOK_BASE}T0001/B0002/%s": f"https://{_SLACK_WEBHOOK_BASE}T0001/B0002/",
            f"https://{_DISCORD_WEBHOOK_BASE}1187364520918273645/%s": f"https://{_DISCORD_WEBHOOK_BASE}1187364520918273645/",
            "https://example.webhook.office.com/webhookb2/abc@def/IncomingWebhook/%s": "https://example.webhook.office.com/webhookb2/abc@def/IncomingWebhook/",
            "https://api.telegram.org/bot%s/sendMessage": "https://api.telegram.org/bot",
        }
        for form, kept in cases.items():
            with self.subTest(form=form):
                text = "uri " + form % TOKEN + " is configured"
                cleaned, paths = redact(text)
                self.assertNotIn(TOKEN, cleaned)
                self.assertIn(kept + "[REDACTED]", cleaned)
                self.assertTrue(cleaned.endswith(" is configured"))
                self.assertEqual(paths, [[]])
                self.assertEqual(redact(cleaned), (cleaned, []))

    def test_json_integration_keys_and_the_activation_code(self):
        escaped = 'set http-body "{\\"routing_key\\": \\"%s\\", \\"event_action\\": \\"trigger\\"}"' % KEY
        cases = (
            escaped,
            'body {"service_key": "%s", "event_type": "trigger"} sent' % KEY,
            '{"routing_key": "%s", "event_action": "trigger"}' % KEY,
            'set activation-code "%s"' % CODE,
            "activation-code: %s" % CODE,
        )
        for text in cases:
            with self.subTest(text=text):
                cleaned, paths = redact(text)
                self.assertTrue(KEY not in cleaned and CODE not in cleaned, cleaned)
                self.assertIn("[REDACTED]", cleaned)
                self.assertEqual(redact(cleaned)[0], cleaned)
        self.assertEqual(redact(escaped)[0], escaped.replace(KEY, "[REDACTED]"))
        self.assertEqual(redact({"routing_key": KEY, "activation-code": CODE, "event_action": "trigger"}),
                         ({"routing_key": "[REDACTED]", "activation-code": "[REDACTED]", "event_action": "trigger"},
                          [["routing_key"], ["activation-code"]]))

    def test_text_without_such_a_value_is_unchanged(self):
        for value in ("the webhook of slack and telegram is configured", 'set activation-code ""',
                      f"https://{_DISCORD_WEBHOOK_BASE}", '{"routing_key": "", "event_action": "trigger"}',
                      {"activation-code": "", "routing_key": None}, "service_key rotation pending"):
            with self.subTest(value=value):
                self.assertEqual(redact(value), (value, []))
        self.assertEqual(redact_secret_class_values("activation-code <redacted-secret>", "<redacted-secret>"),
                         "activation-code <redacted-secret>")

    def test_the_candidate_scan_selects_these_strings(self):
        for word in ("routing_key", "SERVICE-KEY", "activation-code", "Webhook", "slack", "telegram"):
            self.assertTrue(redaction.has_candidate("z" * 20000 + word + "z" * 10))

    def test_an_activation_code_in_a_free_text_and_a_plain_json_key(self):
        """The rules of Core without a detour: the plain JSON member as the escaped one, the activation code after its
        label in a FortiOS comment as the Helper value rules mask it."""
        comment = 'set comment "FortiToken Mobile for alice, activation-code %s until Friday"' % CODE
        self.assertEqual(redact(comment), (comment.replace(CODE, "[REDACTED]"), [[]]))
        plain = '{"routing_key": "%s", "event_action": "trigger"}' % KEY
        self.assertEqual(redact_secret_class_values(plain), plain.replace(KEY, "[REDACTED]"))

    def test_a_credential_attribute_value_is_masked_as_the_last_step(self):
        """Class credential-attribute (netops_core.credential_attributes) in the gateway as in the Helper: the case
        of the 1.0.6 floor (proxy-worker path) whose `set passwords "…"` the frozen chain hid."""
        text = 'config system ddns\n    set passwords "CNRY0320255Q"\n    set passwords-expire 90\nend\n'
        cleaned, paths = redact(text)
        self.assertEqual(cleaned, text.replace('"CNRY0320255Q"', '"[REDACTED]"'))
        self.assertEqual(paths, [[]])
        self.assertEqual(redact(cleaned), (cleaned, []))
        for kept in ("set password-policy enable", "    set passwd-time 90"):
            self.assertEqual(redact(kept), (kept, []))

    def test_an_attribute_without_another_candidate_word_is_masked(self):
        """The scan selects the string before the credential-attribute step runs: a line whose only credential word is
        the name of its attribute (no `password`, `secret` or `token` elsewhere) is still masked."""
        for attribute in ("authentication-text", "auth-key", "auth-string", "radius-token", "enckey", "key-string"):
            text = "config system example\n    set %s Abc123Xyz789Val\nend\n" % attribute
            with self.subTest(attribute=attribute):
                self.assertTrue(redaction.has_candidate(text))
                cleaned, paths = redact(text)
                self.assertEqual(cleaned, text.replace("Abc123Xyz789Val", "[REDACTED]"))
                self.assertEqual(paths, [[]])
                self.assertEqual(redact(cleaned), (cleaned, []))
        for kept in ("set keyboard-layout us", "set hash-key 5"):
            self.assertEqual(redact(kept), (kept, []))

    def test_every_credential_name_of_core_is_selected_by_the_scan(self):
        """Whatever name Core's credential_name takes for a credential, the line `set <name> <value>` is a candidate:
        the heads, a modifier after a head, auth/authentication before string/text, with each separator or camelCase."""
        names = set(secret_classes.CREDENTIAL_HEADS)
        for head in secret_classes.CREDENTIAL_HEADS:
            names.add("radius-" + head)
            names.update(head + separator + modifier for separator in ("-", "_", ".") for modifier in
                         secret_classes.CREDENTIAL_MODIFIERS)
            names.add(head + "Hash")
        for word in ("auth", "authentication"):
            names.update(word + separator + modifier for separator in ("-", "_", ".", "") for modifier in
                         ("string", "text"))
            names.update((word + "String", word + "Text"))
        names = {name for name in names if secret_classes.credential_name(name)}
        self.assertGreater(len(names), 100)
        for name in sorted(names):
            with self.subTest(name=name):
                self.assertTrue(redaction.has_candidate("set %s value" % name))

    def test_the_credential_words_are_those_of_core(self):
        self.assertEqual(redaction.CREDENTIAL_CANDIDATES, tuple(sorted(secret_classes.CREDENTIAL_HEADS)))

    def test_the_words_labels_and_rules_are_those_of_core(self):
        self.assertEqual(redaction.SECRET_CLASS_CANDIDATES,
                         (*secret_classes.SECRET_VALUE_LABELS, *secret_classes.WEBHOOK_PATH_WORDS))
        self.assertEqual(redaction.SECRET_CLASS_FIELDS, {"routing_key", "service_key", "activation_code"})
        self.assertIs(redaction._PLACEHOLDER_START, secret_classes.PLACEHOLDER_STARTS)
        self.assertNotIn("_TOKEN_SEPARATOR", Path(redaction.__file__).read_text())

    def test_the_record_copy_is_current(self):
        if not SOURCE_RECORD.is_file():
            self.skipTest("the product image holds tests/v1 without components/")
        self.assertEqual(RECORD.read_bytes(), SOURCE_RECORD.read_bytes())

    def test_a_record_of_admin_1_0_18_through_the_gateway(self):
        """An Admin answer that holds a stored plan of 1.0.18 and a device message of another platform."""
        document = json.loads(RECORD.read_text())["record"]
        values = ("Pr0bAdmRec0rdT0k9Xq2Lw7Z", "4c7d1e0f9a8b7c6d5e4f3a2b1c0d9e8f", "PRB5RECQ2LM9XC4V")
        self.assertTrue(all(value in json.dumps(document, ensure_ascii=False) for value in values))
        document["steps"].append({"step": "change_failed",
                                  "detail": '% error near http-body {"routing_key": "' + KEY + '"}'})
        cleaned, _paths = redact(document)
        published = json.dumps(cleaned, ensure_ascii=False)
        self.assertFalse([value for value in (*values, KEY) if value in published])
        self.assertIn(f"https://{_DISCORD_WEBHOOK_BASE}1187364520918273649/[REDACTED]", published)
        self.assertEqual(cleaned["plan"]["plan_sha256"], document["plan"]["plan_sha256"])


if __name__ == "__main__":
    unittest.main()
