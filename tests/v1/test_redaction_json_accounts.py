"""Account values in embedded JSON through the worker renderer, the redaction record and the copies it makes.

The worker is the last redaction layer before a response is rendered (`_redacted_result`, `_encode_response`). A JSON
document inside a string value keeps its structure: account secrets are hidden by their key or by the FortiOS
`set password` rule, the other values stay, and `_meta.netops/redactions` names every changed path once, the
inner paths before the string that holds them. Redaction parses an embedded document once, serialises it once only
when it changed and copies nothing of a string it leaves unchanged. A document that names a key twice in one object
is read as its pairs in document order: every value is redacted as in any other object and the document keeps all
its pairs (1.0.18: only the affected value is masked, the document is not withheld). All values are synthetic.
"""
import json
import tracemalloc
import unittest
from unittest import mock

from netops import redaction, worker
from netops.redaction import redact
from netops.redaction_spans import Marked

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

ENC_VALUE = "SYNTHETICENCVALUE0001"
FIELD_VALUE = "SYNTHETIC-FIELD-PW-0002"
SESSION_SECRET = "SYNTHETIC-SESSION-0003"
CONFIG = ('config system admin\n    edit "ops"\n        set accprofile "super_admin"\n'
          "        set password ENC " + ENC_VALUE + "\n    next\nend")


def device_result():
    document = {"config": CONFIG,
                "accounts": [{"name": "ops", "password": FIELD_VALUE, "privilege": 15},
                             {"name": "viewer", "description": "rotated with " + SESSION_SECRET, "privilege": 1}]}
    return {"device": "fw-example", "output": json.dumps(document), "complete": True}


class AccountValuesInEmbeddedJson(unittest.TestCase):
    def test_the_rendered_response_keeps_the_structure_and_no_account_value(self):
        result = device_result()
        rendered = worker._encode_response(worker._redacted_result(result, (SESSION_SECRET,)))
        for value in (ENC_VALUE, FIELD_VALUE, SESSION_SECRET):
            with self.subTest(value=value):
                self.assertEqual(rendered.count(value.encode()), 0)
        response = json.loads(rendered)
        document = json.loads(response["output"])
        self.assertEqual(document, {
            "config": CONFIG.replace("set password ENC " + ENC_VALUE, "set password [REDACTED]"),
            "accounts": [{"name": "ops", "password": "[REDACTED]", "privilege": 15},
                         {"name": "viewer", "description": "rotated with [REDACTED]", "privilege": 1}]})
        self.assertEqual(response["device"], "fw-example")
        self.assertIs(response["complete"], True)
        # the record of the renderer: every changed path once, inner paths first, then the string that holds them
        self.assertEqual(response["_meta"]["netops/redactions"], [
            ["output", "$json", "config"],
            ["output", "$json", "accounts", "0", "password"],
            ["output", "$json", "accounts", "1", "description"],
            ["output"]])
        # the input of the renderer is not changed
        self.assertEqual(result, device_result())

    def test_an_unchanged_document_is_returned_as_it_is(self):
        text = json.dumps({"accounts": [{"name": "ops", "token_hint": "none", "privilege": 15}]}, indent=1) + "\n"
        cleaned, paths = redact({"output": text})
        self.assertIs(cleaned["output"], text)
        self.assertEqual(paths, [])


class RedactionCopies(unittest.TestCase):
    def counted(self):
        calls = {"loads": [], "dumps": []}
        def loads(text, **kwargs):
            calls["loads"].append(text)
            return real_loads(text, **kwargs)
        def dumps(value, **kwargs):
            calls["dumps"].append(value)
            return real_dumps(value, **kwargs)
        real_loads, real_dumps = redaction.loads, redaction.dumps
        patches = (mock.patch.object(redaction, "loads", loads), mock.patch.object(redaction, "dumps", dumps))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return calls

    def test_each_embedded_document_is_parsed_once_and_serialised_once_only_when_changed(self):
        calls = self.counted()
        result = device_result()
        redact(result, (SESSION_SECRET,))
        self.assertEqual(calls["loads"], [result["output"]])
        self.assertEqual([value for value in calls["dumps"] if isinstance(value, (dict, list))], [json.loads(
            json.dumps({"config": CONFIG.replace("set password ENC " + ENC_VALUE, "set password [REDACTED]"),
                        "accounts": [{"name": "ops", "password": "[REDACTED]", "privilege": 15},
                                     {"name": "viewer", "description": "rotated with [REDACTED]", "privilege": 1}]}))])
        calls["loads"].clear()
        calls["dumps"].clear()
        unchanged = json.dumps({"accounts": [{"name": "ops", "token_hint": "none"}]})
        self.assertIs(redact(unchanged)[0], unchanged)
        self.assertEqual(calls["loads"], [unchanged])
        self.assertEqual([value for value in calls["dumps"] if isinstance(value, (dict, list))], [])

    def test_a_clean_device_output_is_not_copied(self):
        # a candidate word without a value, a leading and a trailing line break: the JSON check reads it in place
        for text in ("\n" + "token rotation is configured\n" * 100000,
                     " \r\n[device banner]\n" + "community strings are configured\n" * 100000 + "\n"):
            with self.subTest(start=text[:20]):
                tracemalloc.start()
                try:
                    cleaned, paths = redact({"output": text})
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertIs(cleaned["output"], text)
                self.assertEqual(paths, [])
                self.assertLess(peak, len(text) // 8)


class DuplicateKeysInEmbeddedJson(unittest.TestCase):
    """A repeated key must not return the original string with the earlier value (review finding of N34), and the
    document keeps every pair: only the affected values are masked (1.0.18)."""

    def rendered(self, output, secrets=()):
        result = {"device": "fw-example", "output": output, "complete": True}
        rendered = worker._encode_response(worker._redacted_result(result, secrets))
        return rendered, json.loads(rendered)

    def test_a_repeated_key_masks_each_value_and_keeps_the_document(self):
        for label, output, value, expected in (
                ("secret then null", '{"password":"' + FIELD_VALUE + '","password":null}', FIELD_VALUE,
                 [("password", "[REDACTED]"), ("password", None)]),
                ("null first", '{"password":null,"name":"ops","password":null,"secret":"' + FIELD_VALUE + '","secret":null}',
                 FIELD_VALUE, [("password", None), ("name", "ops"), ("password", None), ("secret", "[REDACTED]"),
                               ("secret", None)]),
                ("nested account", json.dumps({"accounts": [{"name": "ops"}]})[:-3]
                 + ', "token": "' + FIELD_VALUE + '", "token": null}]}', FIELD_VALUE,
                 [("accounts", [[("name", "ops"), ("token", "[REDACTED]"), ("token", None)]])]),
                ("FortiOS text, later clean value",
                 '{"config":' + json.dumps(CONFIG) + ',"config":"config system admin\\nend"}', ENC_VALUE,
                 [("config", CONFIG.replace("ENC " + ENC_VALUE, "[REDACTED]")), ("config", "config system admin\nend")]),
                ("session secret, later clean value",
                 '{"note":"rotated with ' + SESSION_SECRET + '","note":"none"}', SESSION_SECRET,
                 [("note", "rotated with [REDACTED]"), ("note", "none")]),
                ("key of the session secret, later clean value",
                 '{"' + SESSION_SECRET + '":1,"' + SESSION_SECRET + '":2}', SESSION_SECRET,
                 [("[REDACTED]", "[REDACTED]"), ("[REDACTED]", "[REDACTED]")])):
            with self.subTest(label=label):
                self.assertIn(value, output)
                rendered, response = self.rendered(output, (SESSION_SECRET,))
                # neither the body nor the metadata of the response carries the value
                self.assertEqual(rendered.count(value.encode()), 0)
                pairs = json.loads(response["output"], object_pairs_hook=lambda items: [tuple(item) for item in items])
                self.assertEqual(json.loads(json.dumps(pairs)), json.loads(json.dumps(expected)))
                self.assertEqual(response["_meta"]["netops/redactions"][-1], ["output"])
                self.assertEqual(response["device"], "fw-example")
                self.assertIs(response["complete"], True)

    def test_the_duplicate_is_found_in_the_single_parse(self):
        calls = RedactionCopies.counted(self)
        text = '{"password":"' + FIELD_VALUE + '","password":null}'
        cleaned, paths = redact({"output": text})
        self.assertEqual(calls["loads"], [text])
        self.assertEqual(cleaned["output"], '{"password":"[REDACTED]","password":null}')
        self.assertEqual(paths, [["output", "$json", "password"], ["output"]])

    def test_a_marked_string_with_a_repeated_key_is_withheld(self):
        text = '{"password":"' + FIELD_VALUE + '","password":null}'
        start = text.index(FIELD_VALUE)
        cleaned, paths = redact({"output": Marked(text, [(start, start + len(FIELD_VALUE))])})
        self.assertNotIn(FIELD_VALUE, cleaned["output"])
        self.assertEqual(paths, [["output"]])

    def test_distinct_keys_keep_the_structure(self):
        text = '{"password":null,"name":"ops","Password":null}'
        cleaned, paths = redact({"output": text})
        self.assertIs(cleaned["output"], text)
        self.assertEqual(paths, [])
        cleaned, paths = redact({"output": '{"name":"ops","password":"' + FIELD_VALUE + '","name2":"ops"}'})
        self.assertEqual(json.loads(cleaned["output"]), {"name": "ops", "password": "[REDACTED]", "name2": "ops"})
        self.assertEqual(paths, [["output", "$json", "password"], ["output"]])



class OnlyTheAffectedValue(unittest.TestCase):
    """1.0.18 (secret classes): an embedded document is never withheld for one value; only that value is masked."""

    def test_a_key_that_holds_a_secret_hides_its_own_value(self):
        text = json.dumps({"name": "ops", "set password x": "y", "rotated with " + SESSION_SECRET: "z"})
        cleaned, _ = redact({"output": text}, (SESSION_SECRET,))
        document = json.loads(cleaned["output"])
        self.assertEqual(document["name"], "ops")
        self.assertNotIn(SESSION_SECRET, cleaned["output"])
        self.assertIn("[REDACTED]", document.values())

    def test_distinct_secret_keys_keep_all_records_after_masking(self):
        source = {"synthetic-one": 1, "synthetic-two": 2, "[REDACTED] (2)": "keep"}
        cleaned, _ = redact(json.dumps(source), ("synthetic-one", "synthetic-two"))
        self.assertEqual(list(json.loads(cleaned).items()),
                         [("[REDACTED]", "[REDACTED]"), ("[REDACTED] (3)", "[REDACTED]"),
                          ("[REDACTED] (2)", "keep")])

    def test_a_private_key_across_string_tokens_masks_those_tokens(self):
        body = "SYNTHETICKEYBODY0004"
        text = json.dumps({"lines": [f"{_PEM_BEGIN} PRIVATE KEY-----", body, "-----END PRIVATE KEY-----"],
                           "host": "fw-example"})
        cleaned, paths = redact({"output": text})
        document = json.loads(cleaned["output"])
        self.assertNotIn(body, cleaned["output"])
        self.assertEqual(document["host"], "fw-example")
        self.assertEqual(document["lines"], ["[REDACTED]", "[REDACTED]", "[REDACTED]"])
        self.assertEqual(paths[-1], ["output"])

    def test_a_known_secret_across_string_tokens_masks_those_tokens(self):
        secret = 'ab","cd'
        text = json.dumps(["xx ab", "cd yy", "visible"], separators=(",", ":"))
        self.assertIn(secret, text)
        cleaned, _ = redact({"output": text}, (secret,))
        self.assertNotIn(secret, cleaned["output"])
        self.assertEqual(json.loads(cleaned["output"]), ["xx [REDACTED]", "[REDACTED] yy", "visible"])

    def test_a_known_secret_across_string_and_number_tokens_masks_every_value(self):
        secret = 'a!",-123.45,"b?'
        text = '["visible a!",-123.45,"b? visible",907]'
        cleaned, _ = redact({"output": text}, (secret,))
        self.assertEqual(json.loads(cleaned["output"]), ["visible [REDACTED]", "[REDACTED]", "[REDACTED] visible", 907])

    def test_a_secret_in_the_punctuation_alone_still_withholds(self):
        # A known secret made of JSON punctuation cannot be masked in a value: the document is withheld.
        cleaned, _ = redact({"output": '["a","b"]'}, ('","',))
        self.assertEqual(cleaned["output"], json.dumps("[REDACTED]"))


if __name__ == "__main__":
    unittest.main()
