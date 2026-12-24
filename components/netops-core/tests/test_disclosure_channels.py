"""The common disclosure policy of the MCP channels (netops_core.disclosure_channels).

The module is Core: it imports the standard library and Core only, never a role. A synthetic secret must not
reach the client through any channel the policy shapes in the strict mode.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import sys
import time

import pytest

from netops_core import disclosure_channels as channels
from netops_core import disclosure_strict, security_modes
from netops_core.disclosure_strict import markers

MODULE = Path(channels.__file__)
STRICT = channels.Input({"schema": security_modes.SCHEMA})  # no disclosure key: the default (strict)
STANDARD = channels.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})
# A synthetic secret with a quote, a backslash and a non-ASCII letter: its JSON forms differ from the plain one.
SECRET = 'Synth-K3y"\\é-7f3a'
FORMS = channels.secret_forms([SECRET])


def _leaks(value) -> list[str]:
    """The forms of the synthetic secret found in a value as the client would receive it (JSON text)."""
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    plain = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
    return [form for form in FORMS if form in text or form in plain]


def _device_result(**extra):
    return {"ok": True, "target": "fw-1", "status": "ok", "platform": "fortios", "query": "q",
            "untrusted_device_output": f"set password {SECRET}\nhostname core\n",
            "records": [{"name": "admin", "password": SECRET}], "normalized": {"value": SECRET}, **extra}


def test_the_module_imports_only_the_standard_library_and_core():
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.append("." * node.level + (node.module or ""))
    assert imported
    outside = [name for name in imported if not name.startswith(".")
               and name.split(".")[0] not in sys.stdlib_module_names and name.split(".")[0] != "netops_core"]
    assert outside == []
    roles = [name for name in imported if name.lstrip(".").split(".")[0] in (
        "netops", "netops_helper", "netops_auditor", "netops_admin")]
    assert roles == []
    # No dynamic import either.
    assert "importlib" not in imported and "__import__" not in MODULE.read_text(encoding="utf-8")


def test_the_synthetic_secret_has_distinct_json_forms():
    assert SECRET in FORMS
    assert json.dumps(SECRET)[1:-1] in FORMS and json.dumps(SECRET, ensure_ascii=False)[1:-1] in FORMS
    assert len(set(FORMS)) == 3 and list(FORMS) == sorted(FORMS, key=len, reverse=True)
    # The check itself sees the secret in a standard response.
    assert _leaks(_device_result())
    # Values shorter than three bytes are not matched.
    assert channels.secret_forms(["ab", 12, "abc"]) == ("abc",)


def test_the_mode_of_a_call():
    assert channels.parse(None) is channels.DEFAULT
    assert channels.mode(channels.DEFAULT) == channels.STRICT
    assert channels.mode(STRICT, "fw-1") == channels.STRICT
    assert channels.mode(STANDARD, "fw-1") == channels.STANDARD
    # A malformed input or header is the default (strict).
    for value in ([], {"extra": 1}, {"error": 3}, {"header": {"disclosure": "standard"}}, {"header": {"x": 1}}):
        parsed = channels.parse(value)
        assert parsed.document is None and parsed.error and channels.mode(parsed) == channels.STRICT
    # The client header can only make the mode stricter.
    stricter = channels.parse({"document": {"schema": security_modes.SCHEMA, "disclosure": "standard"},
                               "header": {"disclosure": "strict"}})
    assert channels.mode(stricter, "fw-1") == channels.STRICT
    assert channels.parse({"error": "x" * 900}).error == "x" * 512
    # The resolved modes of a worker message: standard only when it says so.
    assert channels.requested_mode({"disclosure": "standard"}) == channels.STANDARD
    for value in (None, {}, {"disclosure": "relaxed"}, [("disclosure", "standard")], "standard"):
        assert channels.requested_mode(value) == channels.STRICT


@pytest.mark.parametrize(("arguments", "expected"), [
    ({"target": "lab-fw"}, channels.STANDARD),
    ({"target": "core-sw"}, channels.STRICT),
    ({"targets": ["lab-fw", "lab-sw"]}, channels.STANDARD),
    ({"targets": ["lab-fw", "core-sw"]}, channels.STRICT),
    ({"targets": ["lab-fw"], "groups": ["switch"]}, channels.STRICT),
    ({}, channels.STRICT),
    ({"groups": ["firewall"], "overview_plan": {"rows": [{"target": "lab-fw"}]}}, channels.STANDARD),
    ({"overview_plan": {"rows": [{"target": "lab-fw"}, {"target": "core-sw"}]}}, channels.STRICT),
])
def test_a_call_takes_the_strictest_mode_of_every_target_it_can_read(arguments, expected):
    value = channels.Input({"schema": security_modes.SCHEMA, "disclosure": "standard",
                            "devices": {"core-sw": {"disclosure": "strict", "reason": "production"}}})
    assert channels.strictest(value, arguments)["disclosure"] == expected


def test_the_scope_of_one_call():
    scope = channels.Scope("netops_core_test_scope", channels.DEFAULT)
    assert scope.current() is channels.DEFAULT
    with scope.use(STANDARD) as value:
        assert value is STANDARD and scope.current() is STANDARD
        with scope.use(STRICT):
            assert scope.current() is STRICT
        assert scope.current() is STANDARD
    assert scope.current() is channels.DEFAULT
    with pytest.raises(RuntimeError):
        with scope.use(STANDARD):
            raise RuntimeError
    assert scope.current() is channels.DEFAULT


def test_the_tool_handling_declaration():
    for value in ("projected:facts", "projected:query", "derived", "no-device-text"):
        assert channels.Handling(value).valid()
    for value in ("projected", "projected:public", "derived:facts", "none", ""):
        assert not channels.Handling(value).valid()
    assert not channels.Handling("derived", "done").valid()
    declared = channels.tools("derived", "a", "b", status=channels.IMPLEMENTED)
    assert declared == {"a": channels.Handling("derived", "implemented"), "b": channels.Handling("derived",
                                                                                                "implemented")}


def test_a_synthetic_secret_does_not_leave_through_a_tool_response_in_strict():
    declared = {**channels.tools("projected:query", "ssh_read", status=channels.IMPLEMENTED),
                **channels.tools("projected:facts", "pending_read"),
                **channels.tools(channels.NO_DEVICE_TEXT, "helper_status", status=channels.IMPLEMENTED)}
    result = _device_result()
    # A pending tool and a tool without a declaration: the result metadata only.
    for name in ("pending_read", "undeclared_read"):
        payload = channels.tool_payload(declared, name, {"target": "fw-1"}, result, False, STRICT)
        assert payload == {"ok": True, "target": "fw-1", "status": "ok",
                           "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "none"}
        assert _leaks(payload) == []
        # The standard mode keeps the response.
        assert channels.tool_payload(declared, name, {"target": "fw-1"}, result, False, STANDARD) is None
    # The error response of a tool without a declaration is withheld like its result, also without content.
    assert channels.tool_payload(declared, "undeclared_read", {}, None, True, STRICT) == {
        "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "none"}
    # An error response of a declared tool and a tool that projects itself are kept for the role.
    assert channels.tool_payload(declared, "pending_read", {}, result, True, STRICT) is None
    assert channels.tool_payload(declared, "ssh_read", {"target": "fw-1"}, result, False, STRICT) is None
    # A tool without device text is named in the global strict mode.
    assert channels.tool_payload(declared, "helper_status", {}, {"ok": True}, False, STRICT) == {
        "ok": True, "strict_layer": channels.NO_DEVICE_TEXT}
    assert channels.tool_payload(declared, "helper_status", {}, {"ok": True}, False, STANDARD) is None
    assert channels.withheld(["x", SECRET]) == {"strict_layer": disclosure_strict.strict_layer(),
                                                "strict_coverage": "none"}


@pytest.mark.parametrize("platform", ["fortios", "fortinet", "cisco_ios", "linux", "exos", "ruckus_unleashed"])
def test_a_synthetic_secret_does_not_leave_through_a_hidden_text(platform):
    text = f"password {SECRET}\r\n\n{SECRET}\n{markers.OPAQUE_LINE}\nlast {SECRET}"
    for projection in (channels.hidden(platform, text, channels.OPAQUE, channels.OPAQUE),
                       channels.hidden_text(platform, None, text),
                       channels.hidden_text(platform, channels.CONFIG, text),
                       channels.hidden_text(platform, channels.OPAQUE, text),
                       channels.project_read(platform, "q", channels.OPAQUE, text),
                       channels.project_read(platform, "q", None, text),
                       channels.opaque(text, channels.OPAQUE),
                       channels.replaced(text, markers.FORTI_UNCLASSIFIED)):
        assert _leaks(projection.text) == []
        # Line structure and endings stay, every line is accounted for.
        assert projection.text.count("\n") == text.count("\n")
        assert len(projection.provenance) == len(text.splitlines())
    hidden = channels.hidden(platform, text, channels.UNCLASSIFIED, channels.UNCLASSIFIED)
    assert hidden.coverage == channels.UNCLASSIFIED and markers.OPAQUE_LINE in hidden.text
    # The value projection keeps blank lines, the read projection hides them too.
    assert channels.opaque("a\n\nb", channels.OPAQUE).text == f"{markers.OPAQUE_LINE}\n\n{markers.OPAQUE_LINE}"


def test_a_log_without_a_grammar_is_hidden_like_opaque():
    layer = disclosure_strict.default_layer()
    platform = "linux"
    assert layer.grammar(platform, channels.LOG) is None
    view = channels.project_log(platform, f"Dec 1 login failed community {SECRET}\n")
    assert view.coverage == channels.OPAQUE and _leaks(view.text) == []


def test_a_synthetic_secret_does_not_leave_through_the_result_metadata():
    result = _device_result()
    kept = channels.metadata(result)
    assert kept["normalized"] == {"identity": None, "sources": [], "coverage": {}, "warnings": []}
    assert set(kept) <= channels.RESULT_METADATA | {"normalized"} and _leaks(kept) == []
    # A table result whose sources are not all facts keeps only the read metadata.
    table = {**result, "table": "ports", "sources": [{"query": "q", "status": "ok", "text": SECRET}],
             "coverage": {"complete": True, "returned": 2, "sample": SECRET}}
    for classes in ([channels.FACTS, channels.CONFIG], [channels.FACTS, None], []):
        view = channels.table_result(classes, table)
        assert _leaks(view) == []
        assert view["sources"] == [{"query": "q", "status": "ok"}]
        assert view["coverage"] == {"complete": True, "returned": 2}
        assert view["strict_coverage"] == (channels.UNCLASSIFIED if None in classes else channels.OPAQUE)
    assert channels.table_result([channels.FACTS], table)["strict_coverage"] == channels.FACTS
    # Normalized values of a facts page stay only when the delivered page shows them.
    normalized = {"identity": {"hostname": "core", "secret": SECRET}, "count": 2, "flags": [True, SECRET]}
    page = channels.normalized_page(normalized, "hostname core count 2 true")
    assert page == {"identity": {"hostname": "core"}, "count": 2, "flags": [True]}
    assert _leaks(page) == []
    # A boolean that the device prints in its own words stays only where the rule of the query finds its statement.
    rows = {"records": [{"name": "core", "up": False, "note": SECRET}, {"name": SECRET, "up": True}], "ok": False}
    assert channels.normalized_page(rows, "core is down") == {"records": [{"name": "core"}]}

    def stated(record, text):
        return ("up",) if "%s is %s" % (record["name"], "up" if record["up"] else "down") in text else ()
    assert channels.normalized_page(rows, "core is down", stated) == {"records": [{"name": "core", "up": False}]}
    assert channels.normalized_page(rows, "core is up", stated) == {"records": [{"name": "core"}]}


def test_a_stored_view_is_dropped_when_a_session_value_learned_later_occurs_in_it():
    views = channels.Views(lambda: 2)
    view = channels.View(time.monotonic() + 60, f"line {SECRET}\n", {"pagination_source": "x"},
                         {"strict_layer": "l", "strict_coverage": "opaque"}, True, frozenset({"known-1"}))
    views.store(("a",), view)
    assert views.load(("a",), ["known-1"]) is view
    assert views.load(("a",), ["known-1", SECRET]) is None
    assert views.load(("missing",), []) is None
    # An expired view is removed; the bound drops the view that expires first.
    views.store(("old",), channels.View(time.monotonic() - 1, "", {}, {}, True, frozenset()))
    assert views.load(("old",), []) is None and ("old",) not in views.items
    views.store(("b",), channels.View(time.monotonic() + 30, "", {}, {}, True, frozenset()))
    views.store(("c",), channels.View(time.monotonic() + 90, "", {}, {}, True, frozenset()))
    assert set(views.items) == {("a",), ("c",)}
    assert channels.page(view, {"content_sha256": "s", "complete": True, "next_offset": None}, "cached") == {
        "pagination_source": "cached", "content_sha256": "s", "complete": True, "next_offset": None,
        "strict_layer": "l", "strict_coverage": "opaque"}
    assert channels.last_line_offset("a\nb\nc\n") == 4
    assert channels.last_line_offset("one line") == len("one line")


def test_the_representation_of_a_stored_view_shows_no_text_and_no_session_value():
    # repr and str reach logs and tracebacks: the stored text, its metadata and the session values stay out.
    view = channels.View(time.monotonic() + 60, f"line {SECRET}\n", {"note": SECRET},
                         {"strict_layer": "l", "detail": SECRET}, True, frozenset({SECRET, "known-1"}))
    views = channels.Views(lambda: 2)
    views.store(("a",), view)
    for shown in (repr(view), str(view), repr(views), repr(views.items)):
        assert _leaks(shown) == []
        assert "known-1" not in shown
    assert repr(view).startswith("View(")


@pytest.mark.parametrize(("key", "snmp_context", "expected"), [
    ("password", False, True), ("Admin-Password", False, True), ("token_ref", False, True),
    ("private-key", False, True), ("auth_context", False, True), ("ro_community", False, True),
    ("snmp_community_name", False, True), ("community", False, False), ("community", True, True),
    ("trap_community", False, True), ("hostname", False, False), ("password_policy", False, True),
    ("passwords", False, False),
])
def test_a_credential_field_is_recognized_by_its_key(key, snmp_context, expected):
    assert channels.sensitive_key(key, snmp_context) is expected


def test_the_snmp_context_of_a_record():
    assert channels.snmp_object({"version": "v2c"}) is True
    assert channels.snmp_object({"snmp_engine": 1}) is True
    assert channels.snmp_object({"protocol": "BGP", "version": "v3"}) is False
    assert channels.snmp_object({"prefix": "192.0.2.0/24", "next_hop": "192.0.2.1"}) is False
    assert channels.snmp_object({"name": "x"}) is None
    assert channels.community_key("read_community") and not channels.community_key("communities")


def test_coverage_and_annotations():
    assert channels.weakest([]) == channels.FACTS
    assert channels.weakest(["allowlist", channels.OPAQUE, channels.FACTS]) == channels.OPAQUE
    assert channels.weakest(["none", channels.UNCLASSIFIED]) == channels.UNCLASSIFIED
    assert channels.annotate({"ok": True}, "allowlist") == {
        "ok": True, "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "allowlist"}
    assert channels.same("a\nb", channels.FACTS, channels.FACTS).text == "a\nb"
