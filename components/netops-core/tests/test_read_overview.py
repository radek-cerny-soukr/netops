"""Pinned behaviour of the pure overview frame (K/read/overview.py) and of the record pages (K/read/record_pages.py).

The expected values in fixtures/overview_pins.json were recorded from the Helper 1.0.23 originals with the inputs of
overview_pin_cases.py; nothing here imports a role or recomputes an expectation.
"""
import json
import pathlib
import time
from types import SimpleNamespace

import pytest

from netops_core import domain_schema
from netops_core.disclosure import redaction
from netops_core.read import overview, record_pages

import overview_pin_cases as cases

PINS = json.loads((pathlib.Path(__file__).parent / "fixtures" / "overview_pins.json").read_text())


def _backend():
    def output(plan, completed, secrets, strict):
        return overview.build_output(plan, completed, secrets, cases.fake_redact, strict,
                                     lambda: ("LAYER", "COV"))
    return SimpleNamespace(
        transport_result=overview.transport_result, read_status=overview.read_status, skipped=overview.skipped,
        selected_steps=overview.selected_steps, plain=overview.plain,
        validated=overview.validated, answered=overview.answered, field_value=overview.field_value,
        unexplained_nulls=overview.unexplained_nulls, cut_marker=overview.cut_marker,
        clean_details=overview.clean_details, size_bound=overview.size_bound, summary=overview.summary,
        derive_findings=lambda row, reads: overview.derive_findings(row, reads, cases.FT_EXPIRY),
        assemble_row=overview.assemble_row,
        future=lambda: time.monotonic() + 1000, check_plan=overview.check_plan, output=output)


ACTUAL = {**cases.cases(domain_schema, _backend()), **cases.output_cases(domain_schema, _backend())}
PAGES = cases.page_cases(record_pages)


def test_pins_cover_every_case():
    assert set(PINS["overview"]) == set(ACTUAL)
    assert set(PINS["pages"]) == set(PAGES)
    assert len(ACTUAL) > 100


@pytest.mark.parametrize("name", sorted(PINS["overview"]))
def test_overview_matches_the_pinned_original(name):
    assert ACTUAL[name] == PINS["overview"][name]


@pytest.mark.parametrize("name", sorted(PINS["pages"]))
def test_record_pages_match_the_pinned_original(name):
    assert PAGES[name] == PINS["pages"][name]


def test_pins_hold_the_main_branches_and_the_refusals():
    """The pinned set is not only refusals: the successful assembly, page and bound are in it."""
    ok = PINS["overview"]["assemble_row:ok:ok"]["ok"]
    assert ok["version"] == "7.6" and ok["reads"] and any(f["code"] == "license_expired" for f in ok["findings"])
    assert PINS["overview"]["assemble_row:bad_type:ok"]["ok"]["missing"][-1]["reason"] == "unparsed"
    assert PINS["overview"]["assemble_row:raises:ok"]["ok"]["missing"][0]["reason"] == "internal_error"
    assert PINS["overview"]["output:plain"]["ok"]["summary"]["partial"] == 1
    assert PINS["overview"]["plain:nan"]["error"][0] == "ValueError"
    assert PINS["pages"]["page:limit"]["ok"]["has_more"] is True
    assert PINS["pages"]["page:oversized_row"]["ok"]["error_code"] == "result_too_large"


def test_build_output_masks_enrolled_secrets_before_measuring():
    done = {"sw0": cases.device_row("sw0", model="m-s3cret-token"), "sw1": cases.device_row("sw1")}
    result = overview.build_output(cases.plan(), done, cases.SECRETS, cases.fake_redact, set(), lambda: None)
    assert result["devices"][0]["model"] == "m-***"
    assert "s3cret-token" not in json.dumps(result)


def test_budget_stops_at_the_deadline_and_on_cancel():
    from threading import Event
    cancelled = Event()
    budget = overview.Budget(time.monotonic() + 100, cancelled)
    assert 0 < budget.remaining() <= 100
    budget.begin_read()
    assert budget.end <= time.monotonic() + overview.READ_SECONDS
    cancelled.set()
    with pytest.raises(TimeoutError, match="overview deadline elapsed"):
        budget.remaining()
    with pytest.raises(TimeoutError):
        overview.Budget(time.monotonic() - 1, Event()).begin_read()
    assert not budget.cancel_io and budget.sessions == 0


# ---- 1.0.24 review round: free values of `missing`, family knowledge, value-faithful masking ----

SECRET = cases.SECRETS[0]


def production_redact(value, secrets=()):
    """The value redactor of the K disclosure layer (the role passes its own, which wraps the same one)."""
    return redaction.redact(value, secrets)[0]


def _paths(value):
    if isinstance(value, dict):
        return {(key, *path) for key, item in value.items() for path in ({()} | _paths(item))}
    if isinstance(value, list):
        return {path for item in value for path in _paths(item)}
    return set()


def _page(facts, redact=production_redact, adapter_extra=None):
    """The whole path: adapter facts -> assemble_row -> build_output."""
    scope = domain_schema.Scope("fortinet", ("system_status",), {}, (), False)
    module = SimpleNamespace(assemble=lambda scope, values: facts, **(adapter_extra or {}))
    row = overview.assemble_row("sw0", scope, module, cases.reads(domain_schema), time.monotonic())
    result = overview.build_output(cases.plan(1), {"sw0": row}, list(cases.SECRETS), redact, set(), lambda: None)
    return result["devices"][0], result


@pytest.mark.parametrize("redact", [cases.fake_redact, production_redact], ids=["substring", "production"])
@pytest.mark.parametrize("entry", [
    {"field": "model", "reason": "unparsed", "detail": SECRET},
    {"field": "model", "reason": "unparsed", "detail": {"note": ["x", SECRET]}},
    {"field": "model", "reason": "unparsed", SECRET: "x"},
], ids=["value", "nested-value", "key"])
def test_free_values_of_missing_never_reach_the_page(redact, entry):
    """B1: the adapter's `missing` entries are not redacted by value, so only the known metadata may pass."""
    facts = domain_schema.DeviceFacts(fields={"version": "7.6"}, missing=[entry])
    device, result = _page(facts, redact)
    assert SECRET not in json.dumps(result)
    assert {"field": "device", "reason": "unparsed"} in device["missing"]
    assert device["version"] is None and device["status"] == "partial"


@pytest.mark.parametrize("redact", [cases.fake_redact, production_redact], ids=["substring", "production"])
@pytest.mark.parametrize("extra", [
    {"retry_after_seconds": SECRET}, {"retry_after_seconds": [SECRET]}, {"retry_after_seconds": {"note": SECRET}},
    {"retry_after_seconds": True}, {"retry_after_seconds": -1},
    {"omitted_count": SECRET}, {"omitted_count": [SECRET]}, {"omitted_count": {"note": SECRET}},
    {"omitted_count": True}, {"omitted_count": 2.5}, {"omitted_count": -1},
    {"read_id": [SECRET]},
], ids=["retry-value", "retry-list", "retry-dict", "retry-bool", "retry-negative",
        "omitted-value", "omitted-list", "omitted-dict", "omitted-bool", "omitted-float", "omitted-negative",
        "read-id-list"])
def test_values_of_missing_metadata_never_reach_the_page(redact, extra):
    """B1: the allowed keys of a `missing` entry are checked by type too, the page does not redact them."""
    entry = {"field": "model", "reason": "rate_limited", "read_id": "ifs", **extra}
    facts = domain_schema.DeviceFacts(fields={"version": "7.6"}, missing=[entry])
    device, result = _page(facts, redact)
    assert SECRET not in json.dumps(result)
    assert {"field": "device", "reason": "unparsed"} in device["missing"]
    assert device["version"] is None and device["status"] == "partial"


def test_missing_metadata_of_the_frame_is_kept():
    entry = {"field": "model", "reason": "rate_limited", "read_id": "ifs", "retry_after_seconds": 3, "omitted_count": 2}
    assert overview.validated(domain_schema.DeviceFacts(missing=[dict(entry)]), cases.reads(domain_schema))[1] == [entry]
    device, _ = _page(domain_schema.DeviceFacts(fields={"version": "7.6"}, missing=[dict(entry)]))
    assert entry in device["missing"]
    entry["retry_after_seconds"] = 0.5
    device, _ = _page(domain_schema.DeviceFacts(fields={"version": "7.6"}, missing=[dict(entry)]))
    assert entry in device["missing"]


def test_masking_is_by_value_and_keeps_keys_references_and_plain_values():
    """N3: the production value redactor changes only the secret values; the structure stays."""
    facts = domain_schema.DeviceFacts(
        fields={"version": "7.6", "model": "m-" + SECRET,
                "interfaces": {"scope": "device", "admin_up_down": [{"name": "port1", "read_ids": ["ifs"]}],
                               "with_errors": [{"name": "uplink-" + SECRET, "counters": {"rx": 3}, "read_ids": ["ifs"]}]},
                "temperatures": [{"name": "t1", "state": "failed", "read_ids": ["hw"], "note": ["a", SECRET]}]},
        missing=[{"field": "model", "reason": "unparsed", "read_id": "ifs"}],
        findings=[{"code": "own", "severity": "info", "field": "version", "read_ids": ["identity"],
                   "detail": "seen " + SECRET}])
    plain_device, _ = _page(facts, redact=lambda value, secrets=(): value)
    device, result = _page(facts)
    assert SECRET not in json.dumps(result)
    # the secret values are masked, only in their own value
    assert device["model"].startswith("m-") and device["model"] != "m-" + SECRET
    assert device["interfaces"]["with_errors"][0]["name"].startswith("uplink-")
    assert SECRET not in device["interfaces"]["with_errors"][0]["name"]
    assert device["temperatures"][0]["note"][0] == "a" and device["temperatures"][0]["note"][1] != SECRET
    finding = next(item for item in device["findings"] if item["code"] == "own")
    assert finding["detail"].startswith("seen ") and SECRET not in finding["detail"]
    # keys, references and plain values are exactly those without any redaction
    assert set(device) == set(plain_device)
    for field in plain_device:
        assert _paths(device[field]) == _paths(plain_device[field]), field
    assert device["version"] == "7.6"
    assert device["interfaces"]["admin_up_down"] == plain_device["interfaces"]["admin_up_down"]
    assert [item["read_ids"] for item in device["findings"]] == [item["read_ids"] for item in plain_device["findings"]]
    assert device["missing"] == plain_device["missing"] and device["reads"] == plain_device["reads"]
    assert finding["read_ids"] == ["identity"] and finding["field"] == "version" and finding["severity"] == "info"


def _expiring_row():
    entries = [{"name": "G", "state": "valid", "expires_on": "1999-01-01", "read_ids": ["lic"]}]
    return cases.device_row("sw", fortiguard=entries, licenses=[dict(entries[0], name="L")])


def test_common_findings_know_no_family():
    """N1: licence expiry is common; the expiry of another field comes from the adapter of the family."""
    reads = cases.reads(domain_schema)
    assert not hasattr(overview, "ADAPTERS") and not hasattr(overview, "adapter_name")
    common = overview.derive_findings(_expiring_row(), reads)
    assert [item["code"] for item in common] == ["license_expired"]
    family = overview.derive_findings(_expiring_row(), reads, {"fortiguard": "fortiguard"})
    assert [item["code"] for item in family] == ["license_expired", "fortiguard_expired"]
    assert all(item["severity"] == "critical" and item["read_ids"] == ["lic"] for item in family)
    other = overview.derive_findings(_expiring_row(), reads, {"fortiguard": "support"})
    assert [item["code"] for item in other] == ["license_expired", "support_expired"]


@pytest.mark.parametrize("declared", [True, False])
def test_adapter_module_declares_its_expiry_fields(declared):
    facts = domain_schema.DeviceFacts(fields={"version": "7.6", "fortiguard": _expiring_row()["fortiguard"]})
    device, _ = _page(facts, adapter_extra={"EXPIRY_FINDINGS": {"fortiguard": "fortiguard"}} if declared else None)
    assert ("fortiguard_expired" in {item["code"] for item in device["findings"]}) is declared
