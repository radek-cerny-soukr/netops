"""Parity of netops_core.disclosure_channels with the 1.0.23 role functions it was taken from.

The roles still call their own functions until the integrators connect them to Core; this test runs both over the
same inputs and requires the same results. It is removed together with the role copies.
"""
from __future__ import annotations

import asyncio
import itertools
import json
import time
from types import SimpleNamespace

from fastmcp.tools import ToolResult
from mcp.types import TextContent
import pytest

from netops_core import disclosure_channels as channels
from netops_core import disclosure_strict, security_modes
from netops_core.disclosure_strict import markers
from netops_auditor import disclosure as auditor
from netops_helper import disclosure, strict_tools

SECRET = 'Synth-K3y"\\é-7f3a'
DOCUMENTS = [
    None,
    {"schema": security_modes.SCHEMA},
    {"schema": security_modes.SCHEMA, "disclosure": "standard"},
    {"schema": security_modes.SCHEMA, "devices": {"fw-1": {"disclosure": "standard", "reason": "lab"}}},
    {"schema": security_modes.SCHEMA, "disclosure": "standard",
     "devices": {"core-sw": {"disclosure": "strict", "reason": "production"}}},
]
ARGUMENTS = [
    {}, {"target": "fw-1"}, {"target": "fw-2"}, {"target": "core-sw"}, {"targets": ["fw-1", "lab-sw"]},
    {"targets": ["fw-1", "core-sw"]}, {"targets": ["fw-1"], "groups": ["switch"]},
    {"targets": ["fw-1"], "inventory_groups": ["x"]}, {"targets": [1, "fw-1"]},
    {"groups": ["firewall"], "overview_plan": {"rows": [{"target": "fw-1"}]}},
    {"overview_plan": {"rows": [{"target": "fw-1"}, {"target": "core-sw"}]}},
    {"overview_plan": {"rows": [{"target": 3}]}}, {"overview_plan": {"rows": []}},
]
TEXTS = [
    "",
    "hostname core\n",
    f"config system admin\n    edit \"admin\"\n        set password ENC {SECRET}\n    next\nend\n",
    f"interface Gi0/1\r\n description uplink\r\n snmp-server community {SECRET} RO\r\n\r\nend",
    f"Dec  1 10:00:00 core sshd[1]: Failed password for admin from 192.0.2.1 port 22 ssh2\n{SECRET}\n",
    f"{markers.OPAQUE_LINE}\n<REDACTED>\n  <REDACTED>\nlast line without ending {SECRET}",
]
PLATFORMS = ["fortios", "fortinet", "fortiadc", "cisco_ios", "cisco_nxos", "arista_eos", "exos", "fabric_engine",
             "juniper_junos", "ruckus_unleashed", "linux"]


def _inputs(document):
    if document is None:
        return disclosure.DEFAULT, channels.DEFAULT
    return disclosure.Input(document), channels.Input(document)


def _same_projection(left, right):
    fields = ("text", "provenance", "dropped", "strict_layer", "coverage", "refused")
    assert [getattr(left, name) for name in fields] == [getattr(right, name) for name in fields]


def test_the_shared_constants_are_the_role_constants():
    from netops_helper import proxy_sanitize, read_visibility, tool_visibility
    from netops_helper.query_catalog.model import VISIBILITY_CLASSES

    assert channels.STRICT == disclosure.STRICT == auditor.STRICT
    assert channels.STANDARD == disclosure.STANDARD == auditor.STANDARD
    assert channels.MODES == auditor.MODES and channels.AXIS == disclosure.AXIS
    assert channels.MISSING == disclosure._MISSING
    assert channels.CLASSES == VISIBILITY_CLASSES == auditor.CLASSES
    assert channels.UNCLASSIFIED == read_visibility.UNCLASSIFIED == auditor.UNCLASSIFIED
    assert channels.COVERAGE_ORDER == auditor.COVERAGE_ORDER
    assert channels.WITHHELD_METADATA == strict_tools.WITHHELD_METADATA
    assert channels.PROJECTED_SOURCES == strict_tools.PROJECTED_SOURCES
    assert (channels.NO_DEVICE_TEXT, channels.DERIVED, channels.STATUSES) == (
        strict_tools.NO_DEVICE_TEXT, strict_tools.DERIVED, strict_tools.STATUSES)
    assert channels.RESULT_METADATA == read_visibility.RESULT_METADATA
    assert channels.PAGE_FIELDS == read_visibility.PAGE_FIELDS
    assert channels.TABLE_METADATA == tool_visibility.SWITCH_METADATA
    assert channels.TABLE_COVERAGE == tool_visibility.SWITCH_COVERAGE
    assert set(channels.SENSITIVE_KEYS) == proxy_sanitize.SENSITIVE_KEYS
    assert channels.SNMP_COMMUNITY_KEY.pattern == proxy_sanitize._SNMP_COMMUNITY_KEY.pattern


@pytest.mark.parametrize("value", [
    None, [], {"extra": 1}, {"error": 3}, {"error": "x" * 900}, {"header": {"disclosure": "standard"}},
    {"header": {"x": "strict"}}, {"header": {"disclosure": "strict"}}, {"document": {"schema": "other"}},
    {"document": DOCUMENTS[2], "error": None, "header": {}},
    {"document": DOCUMENTS[4], "header": {"disclosure": "strict", "admin_gate": "enforce"}},
])
def test_parse_and_mode_match_the_helper(value):
    old, new = disclosure.parse(value), channels.parse(value)
    assert (old.document, old.error, old.header) == (new.document, new.error, new.header)
    for target in (None, "fw-1", "core-sw", 3):
        with disclosure.use(old):
            assert disclosure.mode(target) == channels.mode(new, target)


@pytest.mark.parametrize(("document", "arguments"), list(itertools.product(range(len(DOCUMENTS)), ARGUMENTS)))
def test_the_strictest_mode_matches_the_helper(document, arguments):
    old, new = _inputs(DOCUMENTS[document])
    with disclosure.use(old):
        assert strict_tools.disclosure_modes(arguments) == channels.strictest(new, arguments)
        assert strict_tools.strict(arguments) is (channels.strictest(new, arguments)["disclosure"]
                                                  == channels.STRICT)


@pytest.mark.parametrize("value", [None, {}, {"disclosure": "standard"}, {"disclosure": "strict"},
                                   {"disclosure": "x"}, "standard", [("disclosure", "standard")]])
def test_the_requested_mode_and_scope_match_the_auditor(value):
    assert auditor.requested_mode(value) == channels.requested_mode(value)
    scope = channels.Scope("netops_core_parity_scope", channels.STRICT)
    assert auditor.mode() == scope.current()
    with auditor.disclosure_scope(value), scope.use(channels.requested_mode(value)):
        assert auditor.mode() == scope.current()
    assert auditor.mode() == scope.current() == channels.STRICT


def test_the_handling_matches_the_helper():
    for projection, status in itertools.product(
            ("projected:facts", "projected:query", "projected:kind", "projected", "projected:public", "derived",
             "derived:facts", "no-device-text", "", "none"), ("implemented", "pending", "done")):
        assert strict_tools.Handling(projection, status).valid() == channels.Handling(projection, status).valid()
    assert {name: (item.projection, item.status) for name, item in _declared().items()} == {
        name: (item.projection, item.status) for name, item in strict_tools.TOOLS.items()}
    assert {name: (item.projection, item.status) for name, item in channels.tools(
        "derived", "a", "b", status="implemented").items()} == {
        name: (item.projection, item.status) for name, item in strict_tools._tools(
            "derived", "a", "b", status="implemented").items()}


def _declared():
    return {name: channels.Handling(item.projection, item.status) for name, item in strict_tools.TOOLS.items()}


def _results():
    return [
        None, {}, [], "text",
        {"ok": True, "target": "fw-1", "status": "ok", "error_code": None, "error": None, "reason": None,
         "untrusted_device_output": f"set password {SECRET}\n", "records": [{"password": SECRET}]},
    ]


@pytest.mark.parametrize("document", range(len(DOCUMENTS)))
def test_strict_result_matches_the_helper(document):
    old, new = _inputs(DOCUMENTS[document])
    declared = _declared()
    for name, arguments, result in itertools.product(
            [*strict_tools.TOOLS, "undeclared_read"], ARGUMENTS[:6], _results()):
        with disclosure.use(old):
            expected = strict_tools.strict_result(name, arguments, result)
        assert channels.strict_result(declared.get(name, channels.UNDECLARED), new, arguments, result) == expected
    for result in _results():
        assert strict_tools.withheld(result) == channels.withheld(result)


def _middleware_call(old, name, arguments, structured, error):
    """The 1.0.23 StrictTools middleware of the Helper server over one tool response."""
    response = ToolResult(content=[TextContent(type="text", text=json.dumps(structured))],
                          structured_content=structured, is_error=error)
    context = SimpleNamespace(message=SimpleNamespace(name=name, arguments=arguments))

    async def call_next(_context):
        return response

    with disclosure.use(old):
        returned = asyncio.run(strict_tools.middleware().on_call_tool(context, call_next))
    return response, returned


@pytest.mark.parametrize("document", range(len(DOCUMENTS)))
def test_the_tool_payload_matches_the_helper_middleware(document):
    old, new = _inputs(DOCUMENTS[document])
    declared = _declared()
    structured_values = [None, {"ok": True, "target": "fw-1", "untrusted_device_output": SECRET}]
    for name, arguments, structured, error in itertools.product(
            ["ssh_read", "helper_status", "read_query_catalog", "undeclared_read"],
            [None, {}, {"target": "fw-1"}, {"targets": ["core-sw"]}], structured_values, (False, True)):
        response, returned = _middleware_call(old, name, arguments, structured, error)
        payload = channels.tool_payload(declared, name, arguments, structured, error, new)
        if payload is None:
            assert returned is response
        else:
            assert returned is not response and returned.structured_content == payload
            assert returned.is_error is error
            assert json.loads(returned.content[0].text) == payload
            if payload.get("strict_coverage") == "none":
                assert not any(form in returned.content[0].text for form in channels.secret_forms([SECRET]))


@pytest.mark.parametrize("platform", PLATFORMS)
def test_hidden_texts_match_the_helper(platform):
    from netops_helper import read_visibility, tool_visibility

    for text in TEXTS:
        for coverage, reason in ((channels.OPAQUE, channels.OPAQUE), (channels.UNCLASSIFIED, channels.UNCLASSIFIED),
                                 (channels.OPAQUE, channels.LOG)):
            _same_projection(read_visibility._hidden(platform, text, coverage, reason),
                             channels.hidden(platform, text, coverage, reason))
        for kind in (*channels.CLASSES, None, "other"):
            _same_projection(tool_visibility.hidden_text(platform, kind, text),
                             channels.hidden_text(platform, kind, text))
        _same_projection(read_visibility.project_log(platform, text), channels.project_log(platform, text))


def test_the_read_projection_matches_the_helper_for_every_catalogue_query():
    from netops_helper import read_visibility
    from netops_helper.query_catalog import READ_QUERIES

    checked = 0
    for profile, queries in READ_QUERIES.items():
        for query in queries:
            kind = read_visibility.visibility(profile, query)
            assert read_visibility.grammar_kind(profile, query) == channels.grammar_kind(profile, query)
            if kind == channels.FACTS:
                continue
            for text in TEXTS[1:4]:
                _same_projection(read_visibility.project(profile, query, text),
                                 channels.project_read(profile, query, kind, text))
                checked += 1
    assert checked > 100


def test_the_result_metadata_and_pages_match_the_helper():
    from netops_helper import read_visibility

    results = [
        {}, {"ok": True, "normalized": {"x": 1}, "untrusted_device_output": SECRET, "rc": 0, "query": "q"},
        {"target": "fw-1", "records": [SECRET], "complete": False, "firmware_support": {"status": "tested"}},
    ]
    for result in results:
        assert read_visibility._metadata(result) == channels.metadata(result)
    values = [None, SECRET, "core", "", 2, 2.5, True, False, [1, "core", {"a": SECRET}], ("core",),
              {"identity": {"hostname": "core", "secret": SECRET}, "count": 2, "flags": [True, SECRET]},
              {"records": [{"name": "core", "up": False, "note": SECRET}, {"name": SECRET, "up": True}], "ok": False}]
    for value, text in itertools.product(values, ["", "hostname core count 2 true 2.5", f"x {SECRET}"]):
        assert read_visibility._normalized_page(value, text) == channels.normalized_page(value, text)
    for text in ("", "a", "a\n", "a\nb", "a\nb\n", "é\né\n"):
        assert read_visibility._last_line_offset(text) == channels.last_line_offset(text)
    projection = disclosure_strict.project("fortios", "config", TEXTS[2])
    assert read_visibility._strict_fields(projection) == channels.strict_fields(projection)
    for metadata, complete, page_complete in itertools.product(
            ({}, {"pagination_source": "fresh", "target": "fw-1"}), (True, False), (True, False)):
        old = read_visibility._View(1.0, "t", metadata, {"strict_layer": "l"}, complete, frozenset())
        new = channels.View(1.0, "t", metadata, {"strict_layer": "l"}, complete, frozenset())
        page = {"offset": 0, "complete": page_complete, "untrusted_device_output": "t"}
        assert read_visibility._page(old, page, "cached") == channels.page(new, page, "cached")


def test_the_stored_views_match_the_helper(monkeypatch):
    from netops_helper import engine, read_visibility

    monkeypatch.setattr(read_visibility, "_VIEWS", {})
    monkeypatch.setattr(engine, "_SSH_CACHE_MAX_ENTRIES", 2)
    views = channels.Views(lambda: engine._SSH_CACHE_MAX_ENTRIES)
    now = time.monotonic()
    steps = [
        (("a",), (now + 60, f"line {SECRET}\n", {}, {}, True, frozenset({"known-1"}))),
        (("old",), (now - 1, "", {}, {}, True, frozenset())),
        (("b",), (now + 30, "", {}, {}, True, frozenset())),
        (("c",), (now + 90, "", {}, {}, True, frozenset())),
    ]
    for key, fields in steps:
        read_visibility._store(key, read_visibility._View(*fields))
        views.store(key, channels.View(*fields))
        assert set(read_visibility._VIEWS) == set(views.items)
        for name, secrets in itertools.product((("a",), ("old",), ("b",), ("c",)), ([], ["known-1"], [SECRET])):
            old = read_visibility._load(name, secrets)
            new = views.load(name, secrets)
            assert (old is None) == (new is None)
            assert set(read_visibility._VIEWS) == set(views.items)


def test_table_results_match_the_helper(monkeypatch):
    from netops_helper import tool_visibility

    sources = [[{"query": query, "status": "ok", "text": SECRET}] for query in ("system_status", "no_such_query")]
    for profile, source in itertools.product(("fortinet", "cisco_ios", "exos", None), sources):
        result = {"ok": True, "target": "fw-1", "table": "ports", "records": [SECRET], "sources": source,
                  "coverage": {"complete": True, "returned": 1, "text": SECRET}}
        classes = tool_visibility.switch_classes(profile, result)
        with disclosure.use(disclosure.Input({"schema": security_modes.SCHEMA})):
            expected = tool_visibility.switch_read("fw-1", profile, result)
        assert channels.table_result(classes, result) == expected
    for classes in ([], ["facts"], ["facts", None], ["config"]):
        result = {"ok": True, "sources": "not a list", "coverage": [1]}
        # The role supplies the classes of the sources; here they are given directly.
        monkeypatch.setattr(tool_visibility, "switch_classes", lambda _profile, _result, value=classes: value)
        with disclosure.use(disclosure.Input({"schema": security_modes.SCHEMA})):
            expected = tool_visibility.switch_read("fw-1", "fortinet", result)
        assert channels.table_result(classes, result) == expected


def test_the_evidence_projections_match_the_auditor():
    for text in TEXTS:
        for coverage in (channels.FACTS, channels.OPAQUE, channels.UNCLASSIFIED, "allowlist"):
            _same_projection(auditor._same(text, coverage, "reason"), channels.same(text, coverage, "reason"))
            _same_projection(auditor._opaque(text, coverage), channels.opaque(text, coverage))
        for marker in (markers.FORTI_UNCLASSIFIED, markers.OPAQUE_LINE):
            _same_projection(auditor._replaced(text, marker), channels.replaced(text, marker))
    for coverages in ([], ["facts"], ["allowlist", "log"], ["none", "opaque"], ["unclassified", "facts"], ["x"]):
        assert auditor._weakest(coverages) == channels.weakest(coverages)
        assert auditor.annotate_entries({"ok": True}, coverages) == channels.annotate(
            {"ok": True}, channels.weakest(coverages))
    assert auditor.annotate({"a": 1}) == channels.annotate({"a": 1})


KEYS = ["password", "Password", "admin-password", "passwd", "secret", "token", "api_token", "access_token",
        "private_key", "private-key", "auth_context", "password_policy", "passwords", "community", "ro_community",
        "rwcommunity6", "snmp_community_name", "trap_community", "community_string", "read_community",
        "community_list", "bgp_community", "hostname", "token_ref", "x_private_key", "secret_hash"]


@pytest.mark.parametrize("key", KEYS)
def test_credential_keys_match_the_helper(key):
    from netops_helper import proxy_sanitize

    for record in ({}, {"version": "v2c"}, {"protocol": "bgp"}):
        cleaned = proxy_sanitize._sanitize_object({**record, key: "value-1"})
        context = channels.snmp_object({**record, key: "value-1"}) or False
        assert (cleaned[key] == "<REDACTED>") is channels.sensitive_key(key, context)
    assert proxy_sanitize._community_key(key.lower()) == channels.community_key(key.lower())


@pytest.mark.parametrize("record", [
    {}, {"version": "v2c"}, {"version": 3}, {"version": "v3"}, {"version": 1}, {"snmp": True}, {"snmp_engine": 1},
    {"protocol": "BGP"}, {"type": "snmp"}, {"name": "bgp"}, {"as_path": "1 2"}, {"prefix": "p", "next_hop": "n"},
    {"Next-Hop": "n", "prefix": "p"}, {"name": "x"},
])
def test_the_snmp_context_matches_the_helper(record):
    from netops_helper import proxy_sanitize

    assert proxy_sanitize._snmp_object(record) == channels.snmp_object(record)


@pytest.mark.parametrize("secrets", [(), ("ab",), (SECRET,), (SECRET, "abc", 12345, "ab"), ("éé",)])
def test_secret_forms_match_the_helper(secrets):
    from netops_helper import proxy_sanitize

    assert tuple(map(str, proxy_sanitize._normalize_secrets(secrets))) == channels.secret_forms(secrets)


def test_the_error_channel_of_a_withheld_result_is_masked_by_the_role_redaction():
    from netops_helper import proxy_sanitize

    """WITHHELD_METADATA keeps the engine refusal text; a session secret in it is masked by the proxy redaction of
    the Helper (the role envelope), in every form."""
    withheld = channels.withheld({"ok": False, "error": f"login refused for {SECRET}",
                                  "untrusted_device_output": SECRET})
    assert "untrusted_device_output" not in withheld
    cleaned = proxy_sanitize.sanitize_object(withheld, [SECRET])
    text = json.dumps(cleaned, ensure_ascii=False)
    assert not any(form in text or form in json.dumps(cleaned) for form in channels.secret_forms([SECRET]))
