"""Boundary cases for SSH page dispatch, including continuations over a single masked capture."""

import hashlib
import secrets
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from conftest import _target
from netops_helper import engine, engine_page, plugin_host, tables


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "read_from_device", lambda *args, **kwargs: pytest.fail("unexpected transport"))


def read(monkeypatch, profile, query, text, rc=0, **flags):
    auth = _target(profile, query)

    def answer(*args):
        engine._READ_SCOPE.get().update(flags)
        return rc, text

    monkeypatch.setattr(engine, "_verified_read", answer)
    return engine._ssh_read_page(auth, profile, query, {}, 0, 1000)


@pytest.mark.parametrize("text,rc,ok", [("\n", 250, True), ("", 250, False), (" \n", 250, False),
                                        ("\n\n", 250, False), ("\n", 1, False), ("Error: failed\n", 250, False)])
def test_exit_status_and_exact_blank_protocol_capture(monkeypatch, text, rc, ok):
    result = read(monkeypatch, "exos", "bfd_sessions", text, rc)
    assert result["ok"] is ok
    if ok:
        assert result["_warnings"] == ["exit_status_250"]
        assert result["complete"] and result["_capture_state"] == "empty"
    else:
        assert result["error_code"] == "device_cli_error"
    assert not engine._SSH_PAGE_CACHE


@pytest.mark.parametrize("profile,query", [("exos", "management"), ("exos", "snmp_targets")])
@pytest.mark.parametrize("complete", [False, True])
def test_management_coverage_attaches_to_every_page(monkeypatch, profile, query, complete):
    text = "Service enabled\n" * 90
    if not complete:
        text += "SNMP Notification Receivers: unknown layout\n"
    first = read(monkeypatch, profile, query, text)
    assert first["next_offset"] and not first["complete"]
    cached, = engine._SSH_PAGE_CACHE.values()
    assert cached[5]["_management_complete"] is complete
    monkeypatch.setattr(engine, "_verified_read", lambda *args: pytest.fail("continuation read"))
    last = engine._ssh_read_page(_target(profile, query), profile, query, {}, first["next_offset"], 1000,
                                 first["content_sha256"])
    assert last["pagination_source"] == "cached" and last["next_offset"] is None
    assert last["complete"] is complete and "_management_complete" not in last
    assert first["_capture_state"] == last["_capture_state"] == ("ok" if complete else "unparsed")
    assert not engine._SSH_PAGE_CACHE


@pytest.mark.parametrize("query", ["route_table", "route_table_vr", "ipv6_route_table", "ipv6_route_table_vr"])
@pytest.mark.parametrize("offset,complete,covered", [(0, True, True), (0, True, False), (0, False, True), (1000, True, True)])
def test_route_normalization_requires_the_whole_capture(monkeypatch, query, offset, complete, covered):
    parsed = {"ok": True, "coverage": {"complete": covered}}
    parse = Mock(return_value=parsed)
    monkeypatch.setattr(tables, "parse", parse)
    p = SimpleNamespace(normalized="exos", query=query, offset=offset, capture_state="ok",
                        cleaned="full routing table", rc=0, command="show route")
    result = {"ok": True, "complete": complete}
    engine_page._family_step(p.normalized, "response")(p, result)
    if not offset and complete:
        parse.assert_called_once_with("exos", "route", query, p.cleaned, rc=0, command=p.command)
    else:
        parse.assert_not_called()
    assert ("normalized" in result) is (not offset and complete and covered)
    if "normalized" in result:
        assert result["normalized"] is parsed


@pytest.mark.parametrize("rc,expected", [(0, "empty"), (1, "incomplete_output")])
def test_adc_empty_interface_evicts_only_the_current_capture(monkeypatch, rc, expected):
    auth = _target("fortiadc", "interface_list")
    prefix = engine._ssh_read_state(auth, "fortiadc", "interface_list", {})[2]
    engine._SSH_PAGE_CACHE.update({(*prefix, hashlib.sha256(b"").hexdigest()): object(), ("other",): object()})
    result = read(monkeypatch, "fortiadc", "interface_list", "", rc)
    assert result["error_code"] == expected and not result["complete"]
    assert list(engine._SSH_PAGE_CACHE) == [("other",)]


@pytest.mark.parametrize("fail", [False, True])
def test_adc_summary_preserves_command_order_and_finally(monkeypatch, fail):
    auth = _target("fortiadc", "interface_summary")
    p = engine_page._page_query(auth, "fortiadc", "interface_summary", {}, 0, 1000, None)
    seen = Mock()
    assert p.sequence and p.transport == engine._SSH_TRANSPORTS["fortiadc"]
    seen.read.side_effect = TimeoutError("timed out") if fail else [(1, "partial", p.commands[-1])]
    monkeypatch.setattr(engine, "_verified_fortiadc_interface_summary", seen.read)
    monkeypatch.setattr(engine, "_ft_call", seen.operation)
    seen.operation.side_effect = [{}, {"error_code": "timeout"}]
    answer = engine_page._page_read(p)
    expected = [call.read(auth, p.commands),
                call.operation("ssh_page.labels", auth, "fortiadc", query=p.query, identity=None, scope=None, index=None)]
    if fail:
        expected.append(call.operation("fortios.transport_failure", auth, "fortiadc", code="timeout", auth=auth))
    assert seen.mock_calls == expected
    if fail:
        assert answer["error_code"] == "timeout" and not answer["complete"]
    else:
        assert answer is None and (p.command, p.output, p.rc) == (p.commands[-1], "partial", 1)


def test_adc_rows_and_hash_refer_to_the_same_text(monkeypatch):
    text = '{"name":"port1","complete":true}\n{"name":"port2","complete":false}\n'
    monkeypatch.setattr(engine, "_verified_fortiadc_interface_summary", lambda *args: (0, text, None))
    result = read(monkeypatch, "fortiadc", "interface_summary", "")
    assert [row["name"] for row in result["interfaces"]] == ["port1", "port2"]
    assert not result["complete"] and result["content_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    assert result["untrusted_device_output"] == text


def test_vdom_failure_keeps_firmware_before_marking_incomplete(monkeypatch):
    refused = plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())
    code = "vdom_operational_scope_unverified"
    monkeypatch.setattr(engine, "_verified_read", Mock(side_effect=refused(code)))
    monkeypatch.setattr(engine, "_ft_call", Mock(side_effect=[{}, {"firmware": "observed"}]))
    reply = engine._ssh_read_page(_target("fortinet", "system_status"), "fortinet", "system_status", {}, 0, 1000)
    assert reply["error_code"] == code and reply["status"] == "incomplete" and not reply["complete"]
    assert list(reply)[-3:] == ["firmware", "status", "complete"]


def test_journal_denial_wins_over_zero_exit_and_empty_stderr(monkeypatch):
    result = read(monkeypatch, "linux", "uptime", "-- No entries --\n", journal_denied=True, unexpected_stderr=True)
    assert result["rc"] == 0 and not result["ok"] and not result["complete"]
    assert result["status"] == result["error_code"] == "permission_denied"
    assert "untrusted_device_output" not in result and not engine._SSH_PAGE_CACHE


@pytest.mark.parametrize("profile,query", [("fortiadc", "interface_list"), ("exos", "log_history"), ("linux", "uptime")])
def test_masked_size_failure_fields(profile, query):
    params = {"source": "nvram", "severity": "warning", "begin_date": "2026-12-05", "begin_time": "00:00:00",
              "end_date": "2026-12-05", "end_time": "23:59:59"} if query == "log_history" else {}
    p = engine_page._page_query(_target(profile, query), profile, query, params, 0, 1000, None)
    p.rc, p.cleaned = 0, "x" * (engine._SSH_CAPTURE_MAX_BYTES + 1)
    result = engine_page._page_masked_text(p)
    assert not result["ok"] and "safety cap" in result["error"]
    assert ("complete" in result) is (profile != "linux")
    assert result.get("status") == ("incomplete" if profile == "exos" else None)


def test_monitor_offset_inside_a_row_is_refused():
    p = SimpleNamespace(normalized="fortinet", cleaned="line one\nline two\n", offset=2, max_bytes=1000,
                        fortios_monitor=True)
    with pytest.raises(ValueError, match="record boundary"):
        engine_page._page_capture_state(p)


def test_filtered_capture_is_hashed_once_before_continuation(monkeypatch):
    auth = _target("fortinet", "wifi_events")
    mac = "00:00:5e:00:53:01"
    params = {"lines": "20", "mac_literal": mac}
    filtered = "event record\n" * 100
    parser = plugin_host.family_layer("fortinet", "read.wifi_parsers")
    select = Mock(return_value=(filtered, {"mac_literal": mac}))
    monkeypatch.setattr(parser, "filter_events_by_mac", select)
    monkeypatch.setattr(engine, "_verified_sequence", lambda *args: (0, "unfiltered events\n"))
    first = engine._ssh_read_page(auth, "fortinet", "wifi_events", params, 0, 1000)
    assert first["content_sha256"] == hashlib.sha256(filtered.encode()).hexdigest()
    last = engine._ssh_read_page(auth, "fortinet", "wifi_events", params, first["next_offset"], 1000,
                                 first["content_sha256"])
    assert first["untrusted_device_output"] + last["untrusted_device_output"] == filtered
    assert last["wifi"]["mac_filter"]["scanned_lines"] is None
    select.assert_called_once_with("unfiltered events\n", mac)
    assert not engine._SSH_PAGE_CACHE


def test_unleashed_settings_reuse_structured_data_after_masking(monkeypatch):
    profile, query = "ruckus_unleashed", "config_settings"
    auth = _target(profile, query)
    text = ("  Name = branch\n" * 110) + "  Passphrase = " + auth.secret + "\n"
    project = Mock(return_value={"wifi": {"records": [{"name": "branch"}]}})
    monkeypatch.setattr(engine._ruckus_ssh(), "_ruckus_wifi_payload", project)
    monkeypatch.setattr(engine._ruckus_ssh(), "firmware_identity", lambda *args, **kwargs: (None, None))
    first = read(monkeypatch, profile, query, text)
    assert first["next_offset"] and auth.secret not in repr(engine._SSH_PAGE_CACHE)
    last = engine._ssh_read_page(auth, profile, query, {}, first["next_offset"], 1000, first["content_sha256"])
    assert auth.secret not in repr(first) + repr(last)
    assert first["wifi"] == last["wifi"] == project.return_value["wifi"]
    assert first["redaction_version"] == last["redaction_version"]
    assert project.call_count == 1 and not engine._SSH_PAGE_CACHE


@pytest.mark.parametrize("profile", ["fabric_engine", "ruckus_zoneflex"])
def test_standalone_last_page_keeps_the_request_and_deadline(monkeypatch, profile):
    auth = _target(profile, "version")
    before = engine._SSH_READ_DEADLINE.get()
    monkeypatch.setattr(engine, "time", SimpleNamespace(monotonic=lambda: 100.0))
    monkeypatch.setattr(secrets, "token_hex", lambda size: "1a" * size)
    audit = []
    monkeypatch.setattr(engine, "record", lambda event, **fields: audit.append((event, fields)))
    text = "item\n" * 240
    digest = hashlib.sha256(text.encode()).hexdigest()
    key = (*engine._ssh_cache_key(auth, profile, "version", {}), digest)
    engine._store_cached_ssh_output(key, 0, text, auth.redaction_secrets)
    request = (auth, "version", {}, 1000, 1000, digest)
    tail = {"ok": True, "complete": True, "offset": 1000, "next_offset": None}

    def standalone(*args, **kwargs):
        assert args == request and engine._SSH_READ_DEADLINE.get() != before
        assert kwargs == ({"services": engine._RUCKUS} if profile == "ruckus_zoneflex" else {})
        return tail

    monkeypatch.setattr(engine, "_fabric_engine_ssh_read", standalone)
    monkeypatch.setattr(engine._ruckus_ssh(), "_zoneflex_ssh_read", standalone)
    assert engine.ssh_read(auth, profile, *request[1:]) is tail
    assert engine._SSH_READ_DEADLINE.get() == before
    assert [(event, row["status"]) for event, row in audit] == [("ssh_read", "started"), ("ssh_read", "ok")]
    assert [row["operation_id"] for _, row in audit] == ["op_" + "1a" * 16] * 2


def test_composed_inventory_and_statistics_keep_their_own_arguments(monkeypatch):
    auth = _target("fortiadc", "certificate_inventory")
    args = (auth, "fortiadc", "certificate_inventory", {}, 1000, 1000, "1" * 64)
    inventory = Mock(return_value={"complete": True, "offset": 1000})
    monkeypatch.setattr(engine, "_adc_certificate_inventory", inventory)
    assert engine_page._family_step("fortiadc", "composed_read")(*args) is inventory.return_value
    inventory.assert_called_once_with(*args)
    result = {"ok": True, "complete": False}
    stats = Mock(return_value={"records": []})
    monkeypatch.setattr(plugin_host, "plugin_call", stats)
    step = engine_page._family_step("fortiadc", "statistics")
    assert step("fortinet", "slb_vs_overview", {}, 0, result) is result
    assert step("fortiadc", "slb_vs_overview", {}, 0, result) is stats.return_value
    stats.assert_called_once_with("fortiadc_catalogue.ssh_statistics", "fortiadc", {
        "platform": "fortiadc", "query": "slb_vs_overview", "parameters": {}, "offset": 0, "result": result})


@pytest.mark.parametrize("query,with_mac", [("stacking_detail", True), ("stacking_ports", True), ("stack_slot_detail", False)])
def test_stack_parsers_receive_only_their_own_services(monkeypatch, query, with_mac):
    stack = plugin_host.xt_layer("read.exos_stack")
    events = []

    def capture(parser, text, state, page):
        events.append((parser.func, parser.keywords))
        return {"chassis": {"complete": False}}

    monkeypatch.setattr(engine_page, "_chassis_page", capture)
    result = read(monkeypatch, "exos", query, "Stack information\n")
    assert result["chassis"] == {"complete": False}
    services = {"scan": tables.scan}
    if with_mac:
        services["normalize_mac"] = engine.normalization.normalize_mac
    assert events == [(stack.PARSERS[query], services)]


def test_vpc_precedes_port_data_only_on_nxos(monkeypatch):
    monkeypatch.setattr(engine, "_nxos_ports_read", lambda *args: {"ports": []})
    result = read(monkeypatch, "cisco_nxos", "vpc_status", "vPC domain id : 1\n")
    assert list(result).index("vpc") < list(result).index("ports")
    assert "vpc" not in read(monkeypatch, "linux", "uptime", "vPC domain id : 1\n")


def test_failed_identity_keeps_the_interface_incomplete(monkeypatch):
    auth = _target("fortiadc", "interface_list")
    failure = engine._ProductIdentityError("fortiadc", 1, "identity_refused")
    monkeypatch.setattr(engine, "_verified_read", Mock(side_effect=failure))
    result = engine._ssh_read_page(auth, "fortiadc", "interface_list", {}, 0, 1000)
    assert result["error_code"] == "product_identity" and result["reason"] == "identity_refused"
    assert not result["complete"] and not engine._SSH_PAGE_CACHE


def test_hostname_supplements_keep_platforms_and_order():
    assert list(engine._HOSTNAME_SUPPLEMENTS.items()) == [("exos", "switch"), ("arista_eos", "hostname")]
