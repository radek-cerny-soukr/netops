"""Diagnostic reads at the boundary between the shared engine and the family rules."""

from dataclasses import replace
import hashlib
import secrets

import pytest

from conftest import _target
from netops_core import registry
from netops_core.read import triage_health, wifi
from netops_helper import engine, plugin_host, wifi_parse


ADMIN = "vdom_admin_global_scope_unavailable"


@pytest.mark.parametrize("reason,detail", [
    ("timeout", True), ("transport_error", True), (ADMIN, True),
    ("vdom_unverified", False), ("vdom_membership_unverified", False), ("permission_denied", False),
])
@pytest.mark.parametrize("code", ["fixed", 1, None])
@pytest.mark.parametrize("restricted", [False, True])
def test_failed_read_keeps_detail_independent_of_the_reason_allowlist(reason, detail, code, restricted):
    answer = {"reason": reason, "error_code": code, "error": "advice"}
    options = {"reasons": {"another_reason"}} if restricted else {}
    expected = {"step": "read", "reason": "device_cli_error" if restricted else reason}
    if detail and isinstance(code, str):
        expected.update(error_code=code, error="advice")
    assert list(triage_health.missing_read("read", answer, **options).items()) == list(expected.items())


def test_extended_reasons_and_unknown_failures():
    expected = frozenset({"timeout", "truncated", "empty", "unsupported", "permission_denied", "device_cli_error",
                          "transport_error", "unparsed", "not_applicable", "vdom_unverified",
                          "vdom_membership_unverified", ADMIN})
    assert triage_health.REASONS == expected
    assert hash(triage_health.REASONS) == hash(expected)
    assert triage_health.REASONS | {"extra"} == expected | {"extra"}
    for answer in (None, {}, {"reason": "other", "error_code": "other"}):
        assert triage_health.missing_read("read", answer) == {"step": "read", "reason": "device_cli_error"}


def test_other_family_timeout_needs_no_extension(monkeypatch):
    exos = plugin_host.xt_layer("read.triage_health_exos")
    monkeypatch.setattr(registry, "layer", lambda *args: pytest.fail("unexpected plugin lookup"))
    extended = triage_health.REASONS | {"extra"}
    assert "extra" in extended and "timeout" in extended
    assert exos.missing_read("version", {"reason": "timeout", "error_code": "timeout"}) == {
        "step": "version", "reason": "timeout", "error_code": "timeout", "error": None}


@pytest.mark.parametrize("description,reason,status,action,expected", [
    ("Client handshake completed", "", "", "", "client_connect"),
    ("Client handshake", "", "deny", "", "client_error"),
    ("DHCP", "NAK", "", "", "client_error"),
    ("DHCP", "", "", "", "client_dhcp"),
    ("Client", "failed", "", "disconnect", "client_disconnect"),
    ("Client", "", "", "roam", "client_roam"),
    ("Rogue AP", "", "failed", "", "rogue_ap"),
    ("Radio", "", "", "", "other"),
])
def test_wireless_event_class_is_shared(description, reason, status, action, expected):
    assert wifi_parse.classify_logdesc is wifi.classify_logdesc
    assert wifi.classify_logdesc(description, reason, status, action) == expected


@pytest.fixture
def trace(monkeypatch):
    events = []
    plan = engine._triage_plan

    def operation(name, **fields):
        events.append(name)
        return plan(name, **fields)

    monkeypatch.setattr(engine, "_triage_plan", operation)
    monkeypatch.setattr(engine, "record", lambda event, **fields: events.append((event, fields)))
    monkeypatch.setattr(secrets, "token_hex", lambda size: "1a" * size)
    monkeypatch.setattr(engine, "read_from_device", lambda *args: pytest.fail("unexpected direct read"))
    monkeypatch.setattr(engine, "_sequence_read", lambda *args: pytest.fail("unexpected unscoped sequence"))
    token = engine._TRIAGE_SCOPE.set({"scope": {"vdom_mode": "multiple", "vdom": "blue"}})
    try:
        yield events
    finally:
        engine._TRIAGE_SCOPE.reset(token)


@pytest.mark.parametrize("local,refused", [(False, False), (False, True), (True, False)])
def test_global_read_and_local_refusal(monkeypatch, trace, local, refused):
    auth = _target("fortinet", "performance")
    holder = engine._TRIAGE_SCOPE.get()
    if local:
        holder["vdom_admin"] = "blue"

    def read(target, profile, command, vdom):
        trace.append((profile, command, vdom))
        if refused:
            raise plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())(ADMIN)
        return 0, "data"

    monkeypatch.setattr(engine, "_global_context_read", read)
    answer = engine.triage_health_read(auth, "fortinet", "performance")
    start, *steps, end = trace
    assert start[0] == end[0] == "triage_health_read"
    assert start[1]["operation_id"] == end[1]["operation_id"] == "op_" + "1a" * 16
    assert start[1]["status"] == "started"
    assert steps[:3] == ["scope_found", "global_context_read", "admin_refused"]
    if local:
        assert steps[3:] == ["vdom_admin_refusal"]
    else:
        assert steps[3:5] == ["context_read", ("fortinet", "get system performance status", "blue")]
        assert steps[5:] == (["refused_result"] if refused else ["redact_ipsec", "vdom_owners", "vdom_result_fields"])
    assert answer["context"] == "global" and answer["vdom"] == "blue"
    if local or refused:
        assert end[1]["status"] == "failed"
        assert holder["vdom_admin"] == "blue"
        assert answer["reason"] == answer["error_code"] == ADMIN
        assert answer["error"] and "text" not in answer
    else:
        assert end[1]["status"] == "ok" and answer["text"] == "data"


def test_membership_is_read_with_the_interface_list(monkeypatch, trace):
    auth = replace(_target("fortinet", "physical_interfaces"), enabled_queries=("physical_interfaces", "interface_vlan_ids"))

    def read(target, profile, vdom, parts, *, sequence, extra):
        trace.append((profile, vdom, parts, sequence, extra))
        return 0, "ports", 7, ('    edit "port1"\n        set vdom "blue"\n    next\n',)

    monkeypatch.setattr(engine, "_vdom_context_read", read)
    result = engine._triage_read(auth, "fortinet", "physical_interfaces")
    assert trace[4] == ("fortinet", "blue", ("get system interface physical",), False, ("show system interface",))
    assert result["interface_vdoms"] == {"port1": "blue"} and result["vdom_index"] == 7
    assert list(result) == ["ok", "platform", "query", "rc", "vdom_mode", "vdom", "vdom_index", "data_scope",
                            "interface_vdoms", "content_sha256", "total_bytes", "text"]


def test_mac_filter_runs_after_masking_and_before_the_digest(monkeypatch, trace):
    mac = "00:00:5e:00:53:01"
    auth = _target("fortinet", "wifi_events")
    first = '1: date=2026-01-02 stamac="' + mac + '"'
    second = '2: date=2026-01-02 stamac="00:00:5e:00:53:02"'

    def read(target, profile, vdom, parts, *, sequence, extra):
        trace.append((vdom, parts, sequence, extra))
        return 0, first + "\n" + second, 2, ()

    monkeypatch.setattr(engine, "_vdom_context_read", read)
    monkeypatch.setattr(engine, "_membership_commands", lambda *args: pytest.fail("membership on a sequence"))
    monkeypatch.setattr(engine, "_redact_output", lambda text, target: text.replace("2026-01-02", "masked"))
    result = engine._triage_read(auth, "fortinet", "wifi_events", {"lines": "20", "mac_literal": mac})
    assert trace[4] == ("blue", ("execute log filter category event", "execute log filter field subtype wireless",
                                "execute log filter view-lines 20", "execute log display"), True, ())
    expected = "\n\n" + first.replace("2026-01-02", "masked") + "\n"
    assert result["text"] == expected
    assert result["total_bytes"] == len(expected) and result["content_sha256"] == hashlib.sha256(expected.encode()).hexdigest()


@pytest.mark.parametrize("overview", [True, False])
def test_ap_ids_are_remembered_only_outside_overview(monkeypatch, trace, overview):
    auth = _target("fortinet", "wifi_ap_status")
    engine._TRIAGE_SCOPE.get()["scope"] = None
    monkeypatch.setattr(engine, "read_from_device", lambda *args: (0, "WTP: FAPEXAMPLE0000001 N/A\n"))
    seen = []
    monkeypatch.setattr(engine, "_remember_wtp_ids", lambda target, serials: seen.append((target.alias, serials)))
    token = engine._OVERVIEW_BUDGET.set({} if overview else None)
    try:
        assert engine._triage_read(auth, "fortinet", "wifi_ap_status")["ok"]
    finally:
        engine._OVERVIEW_BUDGET.reset(token)
    assert seen == ([] if overview else [(auth.alias, ["FAPEXAMPLE0000001"])])


@pytest.mark.parametrize("query,word,role,reason,detail", [
    ("interface_state_all", "netlink", "admin", "permission_denied", "diagnose_not_permitted"),
    ("interface_list", "interface", "read-only", "permission_denied", None),
    ("interface_list", "interface", "admin", "device_cli_error", None),
    ("interface_list", "unrecognized", "read-only", "device_cli_error", None),
])
def test_adc_permission_classification(monkeypatch, trace, query, word, role, reason, detail):
    auth = replace(_target("fortiadc", query), account_role=role)
    text = f"Parsing error at '{word}'. err=1\nCommand fail. Return code is -284 (CLI parsing error.)\n"
    monkeypatch.setattr(engine, "read_from_device", lambda *args: (1, text))
    answer = engine._triage_read(auth, "fortiadc", query)
    assert trace == []
    expected = {"ok": False, "platform": "fortiadc", "query": query, "rc": 1, "reason": reason}
    if reason == "permission_denied":
        expected["error_code"] = reason
    if detail:
        expected["detail"] = detail
    assert list(answer.items()) == list(expected.items())
