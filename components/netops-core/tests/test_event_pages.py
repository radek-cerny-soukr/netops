"""Core modules pages, schema_report and audit_fields without any role (the parity with the Helper engine is in its tests)."""
import json

import pytest

from netops_core import audit_fields, pages, schema_report


def test_page_text_cuts_on_character_and_line_boundaries():
    text = "é" * 1500 + "\n" + "b" * 1500
    page = pages.page_text(text, 0, 1001)
    assert page["returned_bytes"] == 1000 and page["next_offset"] == 1000 and not page["complete"]
    assert pages.page_text(text, 0, 3500, whole_lines=True)["next_offset"] == 3001
    with pytest.raises(ValueError, match="UTF-8 boundary"):
        pages.page_text(text, 1, 1000)
    with pytest.raises(ValueError, match="outside the output"):
        pages.page_text("abc", 4, 1000)
    with pytest.raises(ValueError, match="longer than max_bytes"):
        pages.page_text("x" * 2000 + "\n", 0, 1000, record_lines=True)
    with pytest.raises(ValueError, match="record boundary"):
        pages.page_text("a\nb\n", 1, 1000, record_lines=True)
    with pytest.raises(ValueError, match="max_bytes must be an integer between 1000 and 48000"):
        pages.page_text("a", 0, 999)


def test_schema_page_ends_after_a_comma_before_the_first_change():
    document = json.dumps({"a": ["x"] * 600, "b": "y"}, separators=(",", ":"))
    unchanged = pages.schema_page(document, 0, 48000, lambda text: text)
    assert unchanged["complete"] and unchanged["untrusted_device_output"] == document
    # a layer that changes any page that holds the marker forces a cut after a comma
    cleaned = lambda text: text.replace('"y"', '"Y"')
    page = pages.schema_page(document, 0, 1000, cleaned)
    assert page["untrusted_device_output"].endswith(",") and page["next_offset"] == page["returned_bytes"]


def test_schema_report_masks_secret_values_and_refuses_unverifiable_text():
    class Refused(ValueError):
        pass

    rules = schema_report.SchemaRules(
        text_redact=lambda value, secrets=(): value, product_redact=lambda value, secrets=(): (value, 0),
        sanitize_object=lambda value, secrets=(): value, sanitize_text=lambda text: text,
        json_object=lambda text: json.loads(text), refuse=Refused)
    assert schema_report.redact_schema_report({"a": ["b", 1]}, (), rules) == '{"a":["b",1]}'
    with pytest.raises(Refused, match="could not be verified"):
        schema_report.redact_schema_report({"a": 'x"s', "b": "y"}, ("x\"s",), rules)


def test_audit_fields_keep_only_valid_values():
    rules = audit_fields.AuditRules(
        normalize_platform=lambda value: {"fortios": "fortinet"}.get(value) or (_ for _ in ()).throw(ValueError(value)), query_known=lambda platform, query: query == "q",
        recipe_known=lambda value, platform: value == "ping", probe_target=lambda address: 6,
        wireless_paths={"/p"}, wireless_log="/log", log_mac=lambda path: None,
        transport_error_codes={"timeout"}, digest_text=lambda text: "d:" + text)
    fields = audit_fields.audit_fields(
        {"platform": "fortios", "query": "q", "recipe": "ping", "address": "192.0.2.1", "port": True,
         "since": "2026-1-2 3:04:05", "path": "x", "endpoint": "/p"},
        {"error_code": "timeout", "rc": 0}, rules, "fortinet")
    assert fields == {"channel": "https", "request": "GET /p", "platform": "fortinet", "query": "q", "recipe": "ping",
                      "destination_address": "192.0.2.1", "since": audit_fields.INVALID_AUDIT_VALUE,
                      "path_sha256": "d:x", "detail": "timeout", "rc": 0}
    assert audit_fields.audit_fields({"platform": "x", "query": "q"}, {}, rules) == {
        "platform": "<invalid>", "query": "<invalid>"}


def test_secret_forms_has_one_definition_with_both_variants():
    import ast
    from pathlib import Path
    from netops_core import disclosure_channels as channels

    defined = [
        path.name for path in Path(pages.__file__).parent.rglob("*.py")
        if any(isinstance(node, ast.FunctionDef) and node.name == "secret_forms"
               for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))))
    ]
    assert defined == ["disclosure_channels.py"]
    assert pages.secret_forms is channels.secret_forms
    # The JSON variant (responses) and the line-ending variant (canonical SSH text) differ on purpose.
    secret = 'pw\r\nli"ne'
    assert channels.secret_forms([secret]) != channels.secret_forms([secret], line_endings=True)
    assert channels.secret_forms(["ab", "abc\r\nx", "abc\r"], line_endings=True) == \
        ("abc\r\nx", "abc\nx", "abc\r", "abc")
    assert 'pw\\r\\nli\\"ne' in channels.secret_forms([secret])
    assert 'pw\\r\\nli\\"ne' not in channels.secret_forms([secret], line_endings=True)
    # redact_output applies the line-ending forms.
    seen = []
    cleaned = pages.redact_output("a secret\r\nb", ["secret\r\nb"], redact_response=lambda text, forms: seen.append(forms) or text,
                                  record_redacted=lambda text: None)
    assert cleaned == "a secret\r\nb" and seen == [("secret\r\nb", "secret\nb")]


def _probe_rules(**extra):
    return audit_fields.AuditRules(
        normalize_platform=lambda value: value, query_known=lambda platform, query: True,
        recipe_known=lambda value, platform: True, probe_target=lambda address: 6,
        wireless_paths=set(), wireless_log="/log", log_mac=lambda path: None,
        transport_error_codes=set(), digest_text=lambda text: text, **extra)


def test_audit_fields_take_the_probe_decision_from_the_rules():
    arguments = {"recipe": "ping", "address": "2001:db8::1"}
    # without a decision of the role or the plugin the module records no probe destination at all
    assert "destination_address" not in audit_fields.audit_fields(arguments, {}, _probe_rules(), "fortinet")
    decided = _probe_rules(probe_recorded=lambda platform, recipe: platform == "family-x" and recipe == "ping")
    assert audit_fields.audit_fields(arguments, {}, decided, "family-x")["destination_address"] == "2001:db8::1"
    assert "destination_address" not in audit_fields.audit_fields(arguments, {}, decided, "fortinet")
    assert "destination_address" not in audit_fields.audit_fields({"recipe": "sniffer", "address": "2001:db8::1"},
                                                                  {}, decided, "family-x")
    assert "destination_address" not in audit_fields.audit_fields({"recipe": "ping", "address": "fe80::1%eth0"},
                                                                  {}, decided, "family-x")


def _identity_rules():
    class Refused(ValueError):
        pass

    return Refused, schema_report.SchemaRules(
        text_redact=lambda value, secrets=(): value, product_redact=lambda value, secrets=(): (value, 0),
        sanitize_object=lambda value, secrets=(): value, sanitize_text=lambda text: text,
        json_object=lambda text: json.loads(text), refuse=Refused)


def test_schema_report_shares_the_json_forms_but_keeps_its_own_length_policy():
    import inspect

    from netops_core import disclosure_channels as channels
    assert schema_report.json_forms is channels.json_forms
    assert "[1:-1]" not in inspect.getsource(schema_report)   # no second hand-written variant of the JSON forms
    assert channels.json_forms('é"') == ('é"', '\\u00e9\\"', 'é\\"')
    refused, rules = _identity_rules()
    # the secret of two bytes is below the floor of `secret_forms` ...
    assert channels.secret_forms(("ab",)) == ()
    # ... but the schema still checks it: the rules here cannot settle the leaf, so the report is refused
    with pytest.raises(refused, match="could not be verified"):
        schema_report.redact_schema_report({"a": "ab"}, ("ab",), rules)
    # an unrelated report and an empty secret pass
    assert schema_report.redact_schema_report({"a": "xy"}, ("ab", ""), rules) == '{"a":"xy"}'
    assert schema_report.redact_schema_report({"a": "ab"}, (), rules) == '{"a":"ab"}'
