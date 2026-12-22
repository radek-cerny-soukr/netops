"""Replay the 1.0.23 records against Core and the Helper bindings independently."""
from __future__ import annotations

from netops_core.plugins.ft.read.bindings import _diagnostics
from netops_helper import plugin_host
import json
from dataclasses import replace

import pytest

from netops_core import audit_fields, pages, schema_report
from netops_core.disclosure_channels import secret_forms
from netops_core.plugins.ft.read import slots
from netops_helper import engine
from netops_core.plugins.ft.read import fortiadc_diagnostics, fortios_diagnostics, wifi_rest
from netops_helper.page_metadata import json_object
from netops_helper.proxy_sanitize import sanitize_object, sanitize_text
from netops_helper.query_catalog import READ_QUERIES
from netops_helper.read_policy import normalize_platform, read_query_definition
from netops_helper.sanitize import digest_text, redact, redact_response
from netops.redaction import redact as product_redact
from support.k_parity import dec, digest, load, outcome
from test_schema_read import auth
from test_schema_report_redaction import reports

REFERENCE = load("engine_events")


class Refused(ValueError):
    """The refusal of the schema redaction; the role's own class (`PaginationRefused`) is handed in the same way."""


def test_pagination_helpers_match_the_reference():
    values = [dec(value) for value in REFERENCE["pagination_values"]]
    extra = [dec(value) for value in REFERENCE["timeout_extra_values"]]
    for number, value in enumerate(values):
        assert outcome(pages.bounded_int, value, "n", 0, 10) == REFERENCE["bounded_int"][number], value
        assert outcome(pages.bounded_timeout, value, "t", 1, 60) == REFERENCE["bounded_timeout"][number], value
        for second, size in enumerate(values):
            assert outcome(pages.validate_pagination, value, size) == REFERENCE["validate_pagination"][number][second]
    for number, value in enumerate(extra):
        assert outcome(pages.bounded_timeout, value, "t", 1, 60) == REFERENCE["bounded_timeout_extra"][number], value
    for value, expected in REFERENCE["named_snapshot"]:
        assert pages.named_snapshot(dec(value)) is expected, value
    assert any(item[0] == "error" for item in REFERENCE["bounded_int"]) and any(item[0] == "value" for item in REFERENCE["bounded_int"])


@pytest.mark.parametrize("flag,flags", [("plain", {}), ("whole_lines", {"whole_lines": True}), ("record_lines", {"record_lines": True})])
def test_page_text_matches_the_reference(flag, flags):
    texts = REFERENCE["texts"]
    count = refused = 0
    for index, text in enumerate(texts):
        for offset in (0, 1, 2, 999, 1000, 2999, 3000, 7000, 8000, len(text.encode()) + 1):
            for size in (1000, 1001, 1777, 48000, 999):
                result = outcome(pages.page_text, text, offset, size, **flags)
                assert digest(result)[:16] == REFERENCE["page_text"][f"{flag}|{index}|{offset}|{size}"], (index, offset, size)
                count += 1
                refused += result[0] == "error"
    assert count == 300 and 0 < refused < count


def test_secret_forms_and_redact_output_match_the_reference():
    given = REFERENCE["secret_forms_inputs"]
    output, extra = given["output"], given["extra"]
    forms = lambda *secrets: list(secret_forms(secrets, line_endings=True))
    assert forms(*output, *extra) == REFERENCE["secret_forms"]["with_extra"]
    assert forms(*output) == REFERENCE["secret_forms"]["without_extra"]
    recorded = []
    reference = REFERENCE["redact_output"]
    got = pages.redact_output(reference["text"], output, extra, redact_response=redact_response, record_redacted=recorded.append)
    assert got == reference["expected"] and recorded == reference["recorded"] == [got]
    assert "hunter2" not in got and "show " in got      # the secret value is gone, the surrounding text stays


def _rules():
    return schema_report.SchemaRules(text_redact=redact, product_redact=product_redact, sanitize_object=sanitize_object,
                                     sanitize_text=sanitize_text, json_object=json_object, refuse=Refused)


def test_schema_report_and_its_pages_match_the_reference():
    secrets = tuple(REFERENCE["schema_secrets"])
    assert schema_report.SCHEMA_REDACTION_UNVERIFIED == REFERENCE["schema_constants"]["SCHEMA_REDACTION_UNVERIFIED"]
    assert schema_report.RESPONSE_ROUNDS == REFERENCE["schema_constants"]["RESPONSE_ROUNDS"]
    assert pages.SCHEMA_PAGE_CUT_TRIES == REFERENCE["schema_constants"]["SCHEMA_PAGE_CUT_TRIES"]
    target = replace(auth(), output_secrets=secrets)
    known = target.redaction_secrets

    def cleaned(fragment):
        return product_redact(sanitize_object(fragment, known), known)[0]

    compared = 0
    produced = list(reports())
    assert len(produced) == len(REFERENCE["schema_reports"])
    for report, reference in zip(produced, REFERENCE["schema_reports"]):
        assert digest(report) == reference["report_digest"]            # the same input as when the reference was recorded
        got = outcome(schema_report.redact_schema_report, report, known, _rules())
        bound = outcome(engine._redact_schema_report, report, target)
        if reference["out"][0] == "error":
            assert bound == reference["out"]
            assert got[0] == "error" and got[2] == reference["out"][2]
            continue
        assert bound == got
        document = got[1]
        assert ["value", digest(got[1]), len(got[1])] == reference["out"]
        compared += 1
        for max_bytes in (1000, 1777, 4096, 48000):
            offset, index = 0, 0
            while True:
                page = outcome(pages.schema_page, document, offset, max_bytes, cleaned)
                assert outcome(engine._schema_page, document, offset, max_bytes, target) == page
                assert digest(page)[:16] == reference["pages"][f"{max_bytes}|{index}"]
                if page[0] != "value" or page[1]["complete"]:
                    break
                offset, index = page[1]["next_offset"], index + 1
    assert compared >= 5


def _forms(secret):
    return (secret, json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1])


@pytest.mark.parametrize("case", REFERENCE["schema_cases"], ids=lambda case: case["name"])
def test_schema_report_masks_values_and_really_refuses(case):
    report, secrets, reference = case["report"], tuple(case["secrets"]), case["out"]
    if reference[0] == "error":
        # a refusal is a real one: the report is withheld, with the text of the engine, and not a masked document
        error = Refused if reference[1] == "RedactionUnverified" else ValueError
        with pytest.raises(error) as raised:
            schema_report.redact_schema_report(report, secrets, _rules())
        assert str(raised.value) == reference[2]
        if error is Refused:
            assert str(raised.value) == schema_report.SCHEMA_REDACTION_UNVERIFIED
        return
    document = schema_report.redact_schema_report(report, secrets, _rules())
    assert document == reference[1]
    parsed = json.loads(document)
    for secret in secrets:                                              # the value of the secret is gone
        assert not any(form in document for form in _forms(secret)), secret
    for key in case.get("keys", ()):                                    # the field names stay
        assert key in parsed, key
    for text in case.get("around", ()):                                 # the text around a masked value stays
        assert text in document, text
    if case["secrets"] and any(secret in json.dumps(report) for secret in case["secrets"]):
        assert document != json.dumps(report, separators=(",", ":")) # something was masked


def test_a_short_secret_is_still_checked_by_the_schema_but_not_by_the_default_forms():
    """N5: the schema keeps its own length policy: a non-empty secret below the three bytes of `secret_forms` counts."""
    by_name = {case["name"]: case for case in REFERENCE["schema_cases"]}
    for name in ("two byte secret inside the punctuation", "two byte secret between the leaves"):
        case = by_name[name]
        assert secret_forms(case["secrets"]) == ()                      # the default policy would ignore these secrets
        with pytest.raises(Refused, match="could not be verified"):
            schema_report.redact_schema_report(case["report"], tuple(case["secrets"]), _rules())
    case = by_name["two byte secret between the leaves"]
    assert schema_report.redact_schema_report(case["report"], ("zz",), _rules()) == '{"a":"x","b":"y"}'
    masked = by_name["mask a two byte secret"]
    assert "ab" not in schema_report.redact_schema_report(masked["report"], ("ab",), _rules())


def _audit_rules():
    def recipe_known(value, ssh_platform):
        if value in {"ping", "traceroute", "sniffer", "sessions", "flow", "nslookup", "http_probe",
                     "health_check_verify", "logs"}:
            return True
        return ssh_platform == "fortiadc" and (
            value in fortiadc_diagnostics.RECIPES or value in fortiadc_diagnostics.STATE_RECIPES
            or value in {"disk_usage", "ntp_status", "admin_sessions", fortiadc_diagnostics.PACKET_CAPTURE})

    return audit_fields.AuditRules(
        normalize_platform=normalize_platform,
        query_known=lambda platform, query: read_query_definition(platform, query, catalogue=READ_QUERIES) is not None,
        recipe_known=recipe_known, probe_target=_diagnostics(plugin_host.host()).probe_target,
        wireless_paths=wifi_rest.PATHS, wireless_log=wifi_rest.WIRELESS_LOG, log_mac=wifi_rest._log_mac,
        transport_error_codes=engine._TRANSPORT_ERROR_CODES, digest_text=digest_text,
        probe_recorded=slots.probe_recorded)


def test_audit_fields_match_the_reference():
    rules = _audit_rules()
    assert sorted(engine._TRANSPORT_ERROR_CODES)[0] == REFERENCE["transport_error_code"]
    for case in REFERENCE["audit_fields"]:
        assert engine._audit_fields(case["arguments"], case["result"], case["platform"], tuple(case["names"])) == case["out"]
        assert audit_fields.audit_fields(case["arguments"], case["result"], rules, case["platform"], tuple(case["names"])) == \
            case["out"], case
    assert len(REFERENCE["audit_fields"]) > 1000
    assert any("destination_address" in case["out"] for case in REFERENCE["audit_fields"] if case["platform"] == "fortinet")


def test_the_probe_decision_belongs_to_the_rules_not_to_the_module():
    import inspect
    assert "fortinet" not in inspect.getsource(audit_fields.audit_fields)
    plain = replace(_audit_rules(), probe_recorded=lambda platform, recipe: False)
    arguments = {"recipe": "ping", "address": "2001:db8::1"}
    assert "destination_address" in audit_fields.audit_fields(arguments, {}, _audit_rules(), "fortinet")
    assert "destination_address" not in audit_fields.audit_fields(arguments, {}, plain, "fortinet")
    assert "destination_address" not in audit_fields.audit_fields(arguments, {}, _audit_rules(), "cisco_ios")


def test_audit_wrapper_and_continuation_match_the_reference(monkeypatch):
    target = auth()
    events: list = []
    monkeypatch.setattr(engine, "record", lambda event, **fields: events.append((event, fields)))
    rules = _audit_rules()
    continuation = audit_fields.ContinuationRules(
        continuations=engine._CONTINUATIONS, load=engine._load_continuation,
        normalize_platform=normalize_platform, is_log_query=engine.is_log_query,
        label_preserving=lambda platform, query: audit_fields.label_preserving_ssh_read(
            platform, query, normalize_platform=normalize_platform,
            uses_scoped_ssh_redaction=engine.uses_scoped_ssh_redaction))
    for platform, query, expected in REFERENCE["label_preserving"]:
        assert audit_fields.label_preserving_ssh_read(
            platform, query, normalize_platform=normalize_platform,
            uses_scoped_ssh_redaction=engine.uses_scoped_ssh_redaction) is expected
    for case in REFERENCE["missing_continuation"]:
        assert outcome(engine._missing_continuation, case["event"], target, case["arguments"]) == case["out"]
        assert outcome(audit_fields.missing_continuation, case["event"], target, case["arguments"], continuation) == case["out"]

    def hooks(after, record):
        return audit_fields.AuditHooks(
            record=record,
            fields_of=lambda arguments, result, auth: audit_fields.audit_fields(
                arguments, result, rules, auth.ssh_platform, auth.read_inventory.get("diagnostic_names", ())),
            device_name=lambda event, auth: (engine._overview_redact(auth.alias, auth)
                                             if event == "network_overview" else auth.alias),
            missing=lambda event, auth, arguments: audit_fields.missing_continuation(event, auth, arguments, continuation),
            refuse=engine._pagination_refused, cause=engine._transport_cause,
            operation=engine._fortinet_operation, after=after,
            preflight_error=engine.AuditPreflightError, post_error=engine.AuditPostOperationError)

    def after(event, arguments, result):
        if event == "normalized_query" and engine._PLANNED_SOURCES.get() is not None:
            engine._record_planned_scope(arguments["platform"], arguments["query"], arguments.get("parameters"), result)

    def body(auth, platform=None, query=None, offset=0):
        if platform == "boom":
            raise RuntimeError("failed read")
        return {"ok": platform != "bad", "platform": "fortinet", "total_bytes": 3}

    body.__name__ = "dns_probe"
    record = lambda event, **fields: events.append((event, fields))
    for wrapper in (audit_fields.audit_device_call(body, hooks(after, record)), engine._audit_device_call(body)):
        for case in REFERENCE["audit_wrapper"]:
            events.clear()
            got = outcome(wrapper, target, **case["call"])
            got_events = [[event, {k: v for k, v in fields.items() if k != "operation_id"}] for event, fields in events]
            assert json.loads(json.dumps(got, default=repr)) == case["out"] and json.loads(json.dumps(got_events)) == case["events"]
            assert len(got_events) == 2

    # the audit failing before and after the operation keeps the two distinct refusals
    def failing(event, **fields):
        raise OSError("disk")

    got = outcome(audit_fields.audit_device_call(body, hooks(after, failing)), target, platform="fortinet")
    monkeypatch.setattr(engine, "record", failing)
    assert outcome(engine._audit_device_call(body), target, platform="fortinet") == REFERENCE["audit_failing"]
    assert got == REFERENCE["audit_failing"] and got[1] == "AuditPreflightError"
