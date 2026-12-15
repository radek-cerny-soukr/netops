"""Regression tests of the MCP capture and its comparison in verify_state.py (plan points E2-E6).

Every test runs the real verify_state.py: `report` as a subprocess over synthetic captures, `mcp` against a fake
transport (only `post`, the network call, is replaced) and the real `decode`/`compare_mcp` functions.
"""
import copy
import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import generate_api_changes as generator  # noqa: E402
import test_verify_state_api_changes as base  # noqa: E402
from mcp_support import BASE_TOOLS, CATALOG, NOT_ENROLLED, mcp, pages, reply, tool  # noqa: E402

VERIFY = HERE.parent / "verify_state.py"


def load_verify(name):
    spec = importlib.util.spec_from_file_location(name, VERIFY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def result_of(capture, name):
    return capture["calls"][name]["reply"]["result"]


def listing(tools, cursor=None):
    result = {"tools": copy.deepcopy(tools)}
    if cursor is not None:
        result["nextCursor"] = cursor
    return {"http": 200, "reply": {"jsonrpc": "2.0", "id": 2, "result": result}}


def prompt_listing(prompts, cursor=None):
    result = {"prompts": prompts}
    if cursor is not None:
        result["nextCursor"] = cursor
    return {"http": 200, "reply": {"jsonrpc": "2.0", "id": 3, "result": result}}


def capabilities(capture, value=None):
    capture["calls"]["initialize"] = {"http": 200, "reply": {"result": {"capabilities": {} if value is None else value}}}
    return capture


class Reports(unittest.TestCase):
    """`report` over two captures, with the fixtures of the existing API-change tests."""
    setUp = base.ApiChanges.setUp
    run_report = base.ApiChanges.run_report
    results = base.ApiChanges.results

    def tools_result(self, before, after, *args, **kwargs):
        (tools, detail), _ = self.results(before, after, *args, **kwargs)
        return tools, detail

    def response_result(self, before, after, *args, **kwargs):
        _, (resp, detail) = self.results(before, after, *args, **kwargs)
        return resp, detail

    def with_rollback(self, before, after, rollback, changes=None):
        """The checks of a report whose work directory also holds a rollback capture of FROM."""
        self.run_report(before, after, changes)
        work = self.root / "work"
        (work / "rollback-version.txt").write_text("1.0.5")
        (work / "rollback-health.txt").write_text("ready")
        (work / "rollback-mcp.json").write_text(json.dumps(rollback))
        return self.run_report(before, after, changes)[0]


class ToolList(Reports):
    """E2: capabilities without tools, name collisions, the continuation of tools/list."""

    def test_capabilities_do_not_stand_in_for_the_tools(self):
        result, detail = self.tools_result(capabilities(mcp([])), capabilities(mcp([])))
        self.assertEqual(result, "FAIL", detail)
        self.assertIn("tools/list", detail)

    def test_an_error_reply_of_tools_list_is_not_an_empty_list(self):
        def broken():
            capture = capabilities(mcp())
            capture["calls"]["tools/list"] = {"http": 200, "reply": {"jsonrpc": "2.0", "id": 2, "error": {"code": -32603, "message": "x"}}}
            return capture
        result, detail = self.tools_result(broken(), broken())
        self.assertEqual(result, "FAIL", detail)
        self.assertIn("tools/list", detail)

    def test_a_tool_name_is_defined_once(self):
        twice = BASE_TOOLS + [dict(tool("ssh_read"), description="second definition")]
        result, detail = self.tools_result(mcp(twice), mcp(twice))
        self.assertEqual(result, "FAIL", detail)
        self.assertIn("ssh_read", detail)

    def test_prompt_and_capability_names_cannot_collide_with_a_tool(self):
        def collide(tool_name):
            capture = capabilities(mcp(BASE_TOOLS + [tool(tool_name)]))
            capture["calls"]["prompts/list"] = prompt_listing([{"name": "wifi"}])
            return capture
        for tool_name in ("prompt:wifi", "mcp:capabilities"):
            with self.subTest(tool=tool_name):
                result, detail = self.tools_result(collide(tool_name), collide(tool_name))
                self.assertEqual(result, "FAIL", detail)
                self.assertIn(tool_name, detail)

    def test_names_follow_the_role_of_the_object(self):
        for label, entry in (("no name", {"description": "x"}), ("empty name", dict(tool("ssh_read"), name="")),
                             ("number as name", dict(tool("ssh_read"), name=7)), ("not an object", "ssh_read")):
            with self.subTest(tool=label):
                result, detail = self.tools_result(mcp(BASE_TOOLS + [entry]), mcp(BASE_TOOLS + [entry]))
                self.assertEqual(result, "FAIL", detail)
        for label, entry in (("no name", {"description": "x"}), ("number as name", {"name": 3})):
            with self.subTest(prompt=label):
                capture = mcp()
                capture["calls"]["prompts/list"] = prompt_listing([entry])
                result, detail = self.tools_result(capture, copy.deepcopy(capture))
                self.assertEqual(result, "FAIL", detail)
                self.assertIn("prompts/list", detail)

    def test_the_second_page_of_tools_list_is_compared(self):
        extra = tool("triage_new_read")

        def paged(second):
            capture = mcp(BASE_TOOLS[:2])
            capture["calls"]["tools/list"] = listing(BASE_TOOLS[:2], "c1")
            capture["calls"]["tools/list_pages"] = [listing(second)]
            return capture
        before = paged(BASE_TOOLS[2:])
        self.assertEqual(self.tools_result(before, paged(BASE_TOOLS[2:]))[0], "OK")
        result, detail = self.tools_result(before, paged(BASE_TOOLS[2:] + [extra]))
        self.assertEqual(result, "FAIL", detail)
        self.assertIn("undeclared: ['triage_new_read added']", detail)
        change = [{"tool": "triage_new_read", "kind": "added", "reason": "new read-only triage tool"}]
        result, detail = self.tools_result(before, paged(BASE_TOOLS[2:] + [extra]), change)
        self.assertEqual(result, "OK", detail)

    def test_a_continuation_that_is_not_captured_or_repeats_fails(self):
        def paged(*pages_):
            capture = mcp(BASE_TOOLS[:2])
            capture["calls"]["tools/list"] = listing(BASE_TOOLS[:2], "c1")
            capture["calls"]["tools/list_pages"] = list(pages_)
            return capture
        cases = {"second page missing": paged(),
                 "cursor loops": paged(listing(BASE_TOOLS[2:3], "c2"), listing(BASE_TOOLS[3:], "c1")),
                 "page error": paged({"http": 500, "reply": None}),
                 "tool repeated on the next page": paged(listing(BASE_TOOLS[1:]))}
        self.assertEqual(self.tools_result(paged(listing(BASE_TOOLS[2:])), paged(listing(BASE_TOOLS[2:])))[0], "OK")
        for label, to in cases.items():
            with self.subTest(case=label):
                result, detail = self.tools_result(paged(listing(BASE_TOOLS[2:])), to)
                self.assertEqual(result, "FAIL", detail)
                self.assertIn("tools/list", detail)

    def test_a_server_without_prompts_lists_none_but_a_prompt_page_chain_is_checked(self):
        for capture in (mcp(), dict(mcp(), calls=dict(mcp()["calls"], **{"prompts/list": {"http": 200, "reply": {"error": {"code": -32601}}}}))):
            self.assertEqual(self.tools_result(mcp(), capture)[0], "OK")
        first = mcp()
        first["calls"]["prompts/list"] = prompt_listing([{"name": "a"}], "p1")
        first["calls"]["prompts/list_pages"] = [prompt_listing([{"name": "b"}])]
        self.assertEqual(self.tools_result(first, copy.deepcopy(first))[0], "OK")
        lost = copy.deepcopy(first)
        del lost["calls"]["prompts/list_pages"]
        result, detail = self.tools_result(first, lost)
        self.assertEqual(result, "FAIL", detail)
        self.assertIn("prompts/list", detail)

    def test_the_tools_of_the_roles_are_required_from_the_product_registry(self):
        """E2: the required names come from the registries of the roles, not from a copy of them in the verifier."""
        verify = load_verify("verify_state_registry")
        required = verify.required_tools()
        for name in ("helper_status", "ssh_read", "target_scope", "audit_status", "admin_status"):
            self.assertIn(name, required)
        by_role = verify.product_tools()
        self.assertEqual(sorted(by_role), ["Admin", "Auditor", "Helper"])
        self.assertEqual(required, sorted(set().union(*by_role.values())))
        self.assertEqual(required, sorted(t["name"] for t in BASE_TOOLS))
        self.assertEqual(verify.definitions(mcp())[1], [])

    def test_the_same_incomplete_list_on_both_sides_fails(self):
        """The reproduction of the review: helper_status alone on both sides, no declared change."""
        for label, listed in (("one tool", [tool("helper_status")]),
                              ("without Auditor", [t for t in BASE_TOOLS if t["name"] not in {"audit_status", "list_rules"}]),
                              ("without Admin", [t for t in BASE_TOOLS if not t["name"].startswith("admin_")]),
                              ("without Helper", [t for t in BASE_TOOLS if t["name"] != "ssh_read"])):
            with self.subTest(case=label):
                result, detail = self.tools_result(mcp(listed), mcp(listed))
                self.assertEqual(result, "FAIL", detail)
                self.assertIn("lacks the tools of the roles", detail)
        result, detail = self.tools_result(mcp([tool("helper_status")]), mcp([tool("helper_status")]))
        for name in ("audit_status", "admin_status", "ssh_read"):
            self.assertIn(name, detail)

    def test_the_target_release_must_list_every_tool_while_the_source_may_lack_an_added_one(self):
        fewer = [t for t in BASE_TOOLS if t["name"] != "admin_poe_status"]
        self.assertEqual(self.tools_result(mcp(fewer), mcp(fewer))[0], "FAIL")
        self.assertEqual(self.tools_result(mcp(BASE_TOOLS), mcp(fewer), [])[0], "FAIL")
        result, detail = self.tools_result(mcp(fewer), mcp(BASE_TOOLS))
        self.assertEqual(result, "FAIL", detail)
        self.assertIn("undeclared: ['admin_poe_status added']", detail)
        change = [{"tool": "admin_poe_status", "kind": "added", "reason": "new Admin tool"}]
        self.assertEqual(self.tools_result(mcp(fewer), mcp(BASE_TOOLS), change)[0], "OK")

    def test_the_rollback_capture_may_lack_what_the_source_lacks_but_not_differ(self):
        fewer = [t for t in BASE_TOOLS if t["name"] != "admin_poe_status"]
        checks = self.with_rollback(mcp(fewer), mcp(BASE_TOOLS), mcp(fewer), [{"tool": "admin_poe_status", "kind": "added", "reason": "new"}])
        self.assertEqual(checks["rollback-FROM"][0], "OK", checks["rollback-FROM"][1])
        checks = self.with_rollback(mcp(fewer), mcp(BASE_TOOLS), mcp(BASE_TOOLS), [{"tool": "admin_poe_status", "kind": "added", "reason": "new"}])
        self.assertEqual(checks["rollback-FROM"][0], "FAIL")

    def test_the_generator_refuses_an_unusable_tool_list(self):
        for label, bad in (("capabilities only", capabilities(mcp([]))),
                           ("duplicate", mcp(BASE_TOOLS + [tool("ssh_read")])),
                           ("tools of the roles missing", mcp([tool("helper_status")]))):
            with self.subTest(case=label), self.assertRaises(ValueError):
                generator.generate(capabilities(mcp()), capabilities(bad), "1.0.5", "1.0.6")
        with self.assertRaises(ValueError):  # the same incomplete list on both sides
            generator.generate(mcp([tool("helper_status")]), mcp([tool("helper_status")]), "1.0.5", "1.0.6")


class FakeServer:
    """The network boundary of verify_state.mcp(): one canned answer per JSON-RPC call."""

    def __init__(self, tool_pages=None, sse=(), fail=None, foreign=(), raises=()):
        self.tool_pages = tool_pages or {None: (BASE_TOOLS, None)}
        self.sse, self.fail, self.foreign, self.raises = set(sse), dict(fail or {}), set(foreign), set(raises)
        self.requests = []

    def label(self, body):
        params = body.get("params") or {}
        return params.get("name") if body.get("method") == "tools/call" else body.get("method")

    def __call__(self, url, body, token=None, session=None, context=None):
        label = self.label(body)
        self.requests.append((label, (body.get("params") or {}).get("cursor")))
        if "id" not in body:
            return 202, {}, b""
        if body.get("method") == "initialize" and token is None:
            return 401, {"content-type": "application/json"}, b"{}"
        if body.get("method") == "initialize" and token != "t" * 16:
            return 401, {"content-type": "application/json"}, b"{}"
        if label in self.raises:
            raise OSError("connection reset")
        if label in self.fail:
            return self.fail[label], {"content-type": "application/json"}, b"{}"
        identifier = 999 if label in self.foreign else body["id"]
        if body["method"] == "tools/list":
            tools, following = self.tool_pages[(body.get("params") or {}).get("cursor")]
            result = {"tools": tools} if following is None else {"tools": tools, "nextCursor": following}
        elif body["method"] == "initialize":
            result = {"capabilities": {"tools": {}}}
        elif body["method"] == "prompts/list":
            result = {"prompts": []}
        elif label == "read_query_catalog":
            result = {"structuredContent": {"queries": {}, "query_metadata": {}, "total": 0, "offset": 0, "returned": 0,
                                            "next_offset": None}, "isError": False}
        else:
            result = {"structuredContent": {"label": label}, "isError": False}
        message = {"jsonrpc": "2.0", "id": identifier, "result": result}
        headers = {"mcp-session-id": "s"}
        if label in self.sse:
            progress = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}
            text = "".join("event: message\ndata: %s\n\n" % json.dumps(event) for event in (progress, message))
            return 200, dict(headers, **{"content-type": "text/event-stream"}), text.replace("\n", self.newline).encode()
        return 200, dict(headers, **{"content-type": "application/json"}), json.dumps(message).encode()

    newline = "\r\n"


def captured(server):
    """(exit code, capture document, verifier module) of `verify_state.py mcp` over a fake transport."""
    verify = load_verify("verify_state_capture")
    verify.post = server
    with tempfile.TemporaryDirectory() as directory:
        token = Path(directory) / "token"
        token.write_text("t" * 16)
        out = Path(directory) / "mcp.json"
        args = types.SimpleNamespace(url="https://localhost:1/mcp", ca=None, token_file=str(token), target="linux-a", out=str(out))
        code = verify.mcp(args)
        return code, json.loads(out.read_text()), verify


class Capture(unittest.TestCase):
    """E2/E6: what `verify_state.py mcp` stores."""

    def capture(self, server):
        return captured(server)

    def test_the_capture_follows_the_cursor_of_tools_list(self):
        server = FakeServer({None: (BASE_TOOLS[:3], "c1"), "c1": (BASE_TOOLS[3:], None)})
        code, document, verify = self.capture(server)
        self.assertEqual(code, 0)
        self.assertEqual(sorted(verify.tool_definitions(document)), sorted([t["name"] for t in BASE_TOOLS] + ["mcp:capabilities"]))
        self.assertEqual(verify.definition_problems(document), [])

    def test_a_cursor_cycle_ends_the_capture_and_is_a_problem(self):
        server = FakeServer({None: (BASE_TOOLS[:3], "c1"), "c1": (BASE_TOOLS[3:], "c1")})
        code, document, verify = self.capture(server)
        self.assertEqual(code, 0)
        self.assertLess(sum(1 for label, _ in server.requests if label == "tools/list"), 6)
        self.assertTrue(any("tools/list" in problem for problem in verify.definition_problems(document)))

    def test_one_failed_call_does_not_lose_the_other_results(self):
        server = FakeServer(fail={"helper_status": 500}, raises={"target_scope"}, foreign={"audit_status"})
        code, document, _ = self.capture(server)
        self.assertEqual(code, 0)
        calls = document["calls"]
        self.assertEqual((calls["helper_status"]["http"], calls["helper_status"]["reply"]), (500, None))
        self.assertIsNone(calls["target_scope"]["reply"])
        self.assertIsNone(calls["audit_status"]["reply"])
        self.assertIn("error", calls["audit_status"])
        self.assertEqual(calls["admin_status"]["reply"]["result"]["structuredContent"], {"label": "admin_status"})
        self.assertIn("read_query_catalog_pages", calls)
        self.assertEqual(calls["ssh_read_not_enrolled"]["reply"]["result"]["structuredContent"], {"label": "ssh_read"})

    def test_an_event_stream_with_any_line_ending_and_an_announcement_before_the_reply(self):
        for newline in ("\n", "\r\n", "\r"):
            with self.subTest(newline=repr(newline)):
                server = FakeServer(sse={"helper_status"})
                server.newline = newline
                _, document, _ = self.capture(server)
                self.assertEqual(document["calls"]["helper_status"]["reply"]["result"]["structuredContent"], {"label": "helper_status"})


class Decode(unittest.TestCase):
    """E6: one normalisation for the event stream, replies paired by the request id."""

    def stream(self, newline, *events):
        text = "".join("event: message\ndata: %s\n\n" % json.dumps(event) for event in events)
        return {"content-type": "text/event-stream"}, text.replace("\n", newline).encode()

    def test_verify_state_decodes_every_line_ending_and_pairs_the_id(self):
        verify = load_verify("verify_state_decode")
        progress = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}
        answer = {"jsonrpc": "2.0", "id": 5, "result": {"ok": True}}
        for newline in ("\n", "\r\n", "\r"):
            with self.subTest(newline=repr(newline)):
                headers, raw = self.stream(newline, progress, answer)
                self.assertEqual(verify.decode(headers, raw, 5), answer)
                with self.assertRaises(ValueError):
                    verify.decode(headers, raw, 6)
                headers, raw = self.stream(newline, progress, dict(answer, id=99))
                with self.assertRaises(ValueError):
                    verify.decode(headers, raw, 5)

    def test_a_json_reply_must_carry_the_requested_id(self):
        verify = load_verify("verify_state_decode_json")
        headers = {"content-type": "application/json"}
        raw = json.dumps({"jsonrpc": "2.0", "id": 7, "result": {}}).encode()
        self.assertEqual(verify.decode(headers, raw, 7)["id"], 7)
        with self.assertRaises(ValueError):
            verify.decode(headers, raw, 8)

    def test_blackbox_uses_the_same_decoder(self):
        sys.path.insert(0, str(HERE.parent))
        import blackbox
        answer = {"jsonrpc": "2.0", "id": 3, "result": {}}
        for newline in ("\n", "\r\n", "\r"):
            headers, raw = self.stream(newline, {"jsonrpc": "2.0", "method": "notifications/message"}, answer)
            self.assertEqual(blackbox.decode_rpc(headers, raw, 3), answer)
            with self.assertRaises(ValueError):
                blackbox.decode_rpc(headers, raw, 4)
        headers, raw = self.stream("\n", [1, 2], answer)
        self.assertEqual(blackbox.decode_rpc(headers, raw, 3), answer)


class MissingReply(Reports):
    """E6: a call without a reply is a finding of that call only."""

    def test_a_missing_reply_fails_only_its_own_check(self):
        broken = mcp()
        broken["calls"]["helper_status"] = {"http": 500, "reply": None}
        checks, doc, _ = self.run_report(mcp(), broken)
        self.assertEqual(checks["mcp-tools-list"][0], "OK", checks["mcp-tools-list"][1])
        self.assertEqual(checks["mcp-role-responses"][0], "FAIL")
        self.assertIn("incomplete catalogue: ['helper_status']", checks["mcp-role-responses"][1])
        self.assertEqual(doc["result"], "FAIL")
        # The other role responses are still compared: a change of another tool is named next to the gap.
        broken["calls"]["target_scope"]["reply"] = reply({"target": "linux-a", "egress": "proxy", "queries": ["kernel"]})
        _, (resp, detail) = self.results(mcp(), broken)
        self.assertIn("target_scope response changed_keys /egress", detail)

    def test_only_the_explicit_unsupported_rpc_means_no_prompts(self):
        """E6: prompts/list of the target with an HTTP or transport error or a foreign id is not "no prompts"."""
        def to_with(entry):
            capture = mcp()
            capture["calls"]["prompts/list"] = entry
            return capture
        valid = {"http": 200, "reply": {"jsonrpc": "2.0", "id": 3, "result": {"prompts": []}}}
        unsupported = {"http": 200, "reply": {"jsonrpc": "2.0", "id": 3, "error": {"code": -32601, "message": "Method not found"}}}
        self.assertEqual(self.tools_result(to_with(valid), to_with(unsupported))[0], "OK")
        self.assertEqual(self.tools_result(to_with(unsupported), to_with(unsupported))[0], "OK")
        for label, entry in (("HTTP 500", {"http": 500, "reply": None}),
                             ("transport error", {"http": None, "reply": None, "error": "transport: OSError"}),
                             ("foreign id", {"http": 200, "reply": None, "error": "undecodable reply: reply of another id"}),
                             ("another error", {"http": 200, "reply": {"jsonrpc": "2.0", "id": 3, "error": {"code": -32603, "message": "x"}}}),
                             ("error code as text", {"http": 200, "reply": {"error": {"code": "-32601"}}}),
                             ("error code true", {"http": 200, "reply": {"error": {"code": True}}}),
                             ("unsupported over an HTTP error", {"http": 500, "reply": {"error": {"code": -32601}}}),
                             ("no list in the result", {"http": 200, "reply": {"result": {}}})):
            for side in ("target", "source"):
                with self.subTest(case=label, failing=side):
                    before, after = (mcp(), to_with(entry)) if side == "target" else (to_with(entry), mcp())
                    result, detail = self.tools_result(before, after)
                    self.assertEqual(result, "FAIL", detail)
                    self.assertIn("prompts/list", detail)

    def test_a_capture_without_any_prompts_list_call_is_incomplete_on_either_side(self):
        """P r3 #3: neither prompts/list nor prompts/list_pages in the capture is a gap of the check, not "no prompts"."""
        def without(*names):
            capture = mcp()
            for name in names:
                capture["calls"].pop(name, None)
            return capture
        empty = mcp()
        empty["calls"]["prompts/list"] = prompt_listing([])
        for label, tolerated in (("-32601", mcp()), ("empty list", empty)):
            with self.subTest(case="tolerated: " + label):
                self.assertEqual(self.tools_result(mcp(), tolerated)[0], "OK")
                self.assertEqual(self.tools_result(tolerated, mcp())[0], "OK")
        for names in (("prompts/list",), ("prompts/list", "prompts/list_pages")):
            for side in ("FROM", "TO"):
                with self.subTest(case="without %s" % "+".join(names), side=side):
                    before, after = (without(*names), mcp()) if side == "FROM" else (mcp(), without(*names))
                    result, detail = self.tools_result(before, after)
                    self.assertEqual(result, "FAIL", detail)
                    self.assertIn("%s prompts/list was not captured" % side, detail)
        both = self.tools_result(without("prompts/list"), without("prompts/list"))
        self.assertEqual(both[0], "FAIL", both[1])

    def test_a_foreign_id_of_prompts_list_in_the_real_capture_is_a_failure_not_an_absence(self):
        code, document, verify = captured(FakeServer(foreign={"prompts/list"}))
        self.assertIsNone(document["calls"]["prompts/list"]["reply"])
        self.assertTrue(any("prompts/list" in problem for problem in verify.definition_problems(document)))
        code, document, verify = captured(FakeServer(fail={"prompts/list": 500}))
        self.assertTrue(any("prompts/list" in problem for problem in verify.definition_problems(document)))
        code, document, verify = captured(FakeServer(raises={"prompts/list"}))
        self.assertTrue(any("prompts/list" in problem for problem in verify.definition_problems(document)))
        code, document, verify = captured(FakeServer())
        self.assertEqual(verify.definition_problems(document), [])

    def test_the_generator_names_a_missing_response(self):
        broken = mcp()
        broken["calls"]["helper_status"] = {"http": 500, "reply": None}
        with self.assertRaisesRegex(ValueError, "missing response: helper_status"):
            generator.generate(mcp(), broken, "1.0.5", "1.0.6")


def five_rows():
    return {"fortios": {"get_status": [], "arp_table": [], "ha_status": []}, "linux": {"kernel": [], "uptime": []}}


class CatalogPages(Reports):
    """E3: the default reply and every page of read_query_catalog."""

    def damaged(self, mutate, catalog=None, **kwargs):
        to = mcp(catalog=catalog, **kwargs)
        mutate(to)
        return self.response_result(mcp(catalog=catalog, **kwargs), to)

    def page(self, capture, number):
        call = capture["calls"]["read_query_catalog"] if number is None else capture["calls"]["read_query_catalog_pages"][number]
        return call["reply"]["result"]["structuredContent"]

    def test_consistent_captures_pass_also_when_the_default_page_is_shorter_than_the_catalogue(self):
        big = {"p%02d" % number: {"q%d" % row: [] for row in range(3)} for number in range(10)}
        resp, detail = self.response_result(mcp(catalog=big), mcp(catalog=big))
        self.assertEqual(resp, "OK", detail)
        resp, detail = self.response_result(mcp(catalog=five_rows()), mcp(catalog=five_rows()))
        self.assertEqual(resp, "OK", detail)

    def test_the_default_call_is_compared_with_the_pages(self):
        def error(capture):
            capture["calls"]["read_query_catalog"]["reply"]["result"]["isError"] = True

        def missing(capture):
            del capture["calls"]["read_query_catalog"]

        def other_http(capture):
            capture["calls"]["read_query_catalog"]["http"] = 500

        def last_rows(capture):
            default = self.page(capture, None)
            for field in ("queries", "query_metadata"):
                default[field] = {"linux": default[field]["linux"]}
            default["returned"] = 2

        def count(capture):
            self.page(capture, None)["returned"] = 3

        def offset(capture):
            self.page(capture, None)["offset"] = 2

        def total(capture):
            self.page(capture, None)["total"] = 9

        def metadata(capture):
            self.page(capture, None)["query_metadata"]["linux"]["kernel"] = {"description": "other"}

        def values(capture):
            self.page(capture, None)["queries"]["linux"]["kernel"] = ["x"]

        def following(capture):
            self.page(capture, None)["next_offset"] = 2

        for mutate in (error, missing, other_http, last_rows, count, offset, total, metadata, values, following):
            with self.subTest(case=mutate.__name__):
                resp, detail = self.damaged(mutate)
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn("incomplete catalogue: ['read_query_catalog']", detail)

    def test_page_counts_offsets_and_content_must_agree(self):
        def swap_counts(capture):
            second, third = (self.page(capture, n) for n in (1, 2))
            for field in ("queries", "query_metadata"):
                second[field], third[field] = third[field], second[field]

        def zero_twice(capture):
            capture["calls"]["read_query_catalog_pages"].insert(1, copy.deepcopy(capture["calls"]["read_query_catalog_pages"][0]))

        def repeat(capture):
            first = self.page(capture, 0)
            second = self.page(capture, 1)
            for field in ("queries", "query_metadata"):
                name = sorted(first[field])[0]
                entry = sorted(first[field][name])[0]
                second[field].setdefault(name, {})[entry] = first[field][name][entry]

        def reorder(capture):
            capture["calls"]["read_query_catalog_pages"].reverse()

        def gap(capture):
            self.page(capture, 1)["offset"] = 3

        def next_gap(capture):
            self.page(capture, 0)["next_offset"] = 3

        def metadata_keys(capture):
            del self.page(capture, 0)["query_metadata"]["fortios"]["get_status"]

        def last_page_continues(capture):
            self.page(capture, 2)["next_offset"] = 5

        for mutate in (swap_counts, zero_twice, repeat, reorder, gap, next_gap, metadata_keys, last_page_continues):
            with self.subTest(case=mutate.__name__):
                resp, detail = self.damaged(mutate, catalog=five_rows())
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn("incomplete catalogue: ['read_query_catalog']", detail)

    def test_a_lost_query_contradicts_the_default_reply(self):
        def lose(capture):  # the same loss in both captures: only the default reply can show it
            second = self.page(capture, 1)
            for field in ("queries", "query_metadata"):
                del second[field]["linux"]["uptime"]
            second["returned"] -= 1
            for number in (0, 1):
                self.page(capture, number)["total"] = 3  # pages and total agree with each other, not with the default reply
        before, after = mcp(), mcp()
        lose(before)
        lose(after)
        resp, detail = self.response_result(before, after)
        self.assertEqual(resp, "FAIL", detail)
        self.assertIn("incomplete catalogue: ['read_query_catalog']", detail)

    def test_a_page_without_next_offset_is_a_failed_check_not_an_exception(self):
        """E3, the review's first reproduction: next_offset removed from the last page."""
        def last(capture):
            del self.page(capture, 1)["next_offset"]

        def first(capture):
            del self.page(capture, 0)["next_offset"]

        def default(capture):
            del self.page(capture, None)["next_offset"]
        for mutate in (last, first, default):
            with self.subTest(case=mutate.__name__):
                resp, detail = self.damaged(mutate)
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn("next_offset is missing", detail)
                checks, doc, _ = self.run_report(mcp(), self.damaged_capture(mutate))
                self.assertEqual(checks["mcp-role-responses"][0], "FAIL")
                self.assertIn("mcp-tools-list", checks)  # the report is complete: no exception ended it
                self.assertEqual(len(doc["checks"]), 19)

    def damaged_capture(self, mutate):
        to = mcp()
        mutate(to)
        return to

    def test_query_metadata_missing_from_some_pages_is_a_failed_check_not_an_exception(self):
        """E3, the second reproduction: query_metadata removed from the first page only."""
        def first(capture):
            del self.page(capture, 0)["query_metadata"]

        def first_and_default(capture):  # kept on the next page only
            del self.page(capture, 0)["query_metadata"]
            del self.page(capture, None)["query_metadata"]

        def second(capture):
            del self.page(capture, 1)["query_metadata"]

        def default(capture):
            del self.page(capture, None)["query_metadata"]
        for mutate in (first, second, default):
            with self.subTest(case=mutate.__name__):
                resp, detail = self.damaged(mutate)
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn("incomplete catalogue: ['read_query_catalog']", detail)
                checks, doc, _ = self.run_report(mcp(), self.damaged_capture(mutate))
                self.assertEqual(len(doc["checks"]), 19)
        with self.subTest(case="first page and default"):
            checks, doc, _ = self.run_report(mcp(), self.damaged_capture(first_and_default))
            self.assertEqual(checks["mcp-role-responses"][0], "FAIL")
            self.assertEqual(len(doc["checks"]), 19)
        with self.subTest(case="none carries it"):
            def none(capture):
                for number in (0, 1):
                    del self.page(capture, number)["query_metadata"]
                del self.page(capture, None)["query_metadata"]
            before = self.damaged_capture(none)
            self.assertEqual(self.response_result(before, copy.deepcopy(before))[0], "OK")

    def test_the_fields_of_the_pages_must_be_the_same_set(self):
        def extra_on_second(capture):
            self.page(capture, 1)["note"] = "x"

        def missing_revision_on_second(capture):
            del self.page(capture, 1)["catalog_sha256"]
        for mutate in (extra_on_second, missing_revision_on_second):
            with self.subTest(case=mutate.__name__):
                resp, detail = self.damaged(mutate)
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn("incomplete catalogue", detail)

    def test_a_boolean_is_not_a_number(self):
        def true_count(capture):
            self.page(capture, 0)["returned"] = True

        def true_next(capture):
            self.page(capture, 0)["next_offset"] = True

        def true_offset(capture):
            self.page(capture, 1)["offset"] = True

        def false_offset(capture):
            self.page(capture, 0)["offset"] = False

        def default_flags(capture):
            self.page(capture, None)["returned"] = True

        for mutate in (true_count, true_next, true_offset, false_offset, default_flags):
            with self.subTest(case=mutate.__name__):
                to = mcp()
                to["calls"]["read_query_catalog_pages"] = pages(CATALOG, size=1)
                first = self.page(to, None)
                first["queries"] = {"fortios": {"arp_table": []}}
                first["query_metadata"] = {"fortios": {"arp_table": {"description": "arp_table"}}}
                first["returned"], first["next_offset"] = 1, 1
                before = copy.deepcopy(to)
                mutate(to)
                resp, detail = self.response_result(before, to)
                self.assertEqual((resp, "incomplete catalogue" in detail), ("FAIL", True), detail)
        with self.subTest(case="true_total"):
            to = mcp()
            to["calls"]["read_query_catalog_pages"] = pages(CATALOG, size=1)
            self.assertEqual(self.response_result(mcp(), to)[0], "OK")
            for number in range(4):
                self.page(to, number)["total"] = True
            self.assertEqual(self.response_result(mcp(), to)[0], "FAIL")


class TypedComparison(Reports):
    """E4: JSON types, absence and null, the approved masks."""

    def status(self, **values):
        return mcp(status=values)

    def test_true_is_not_one_and_false_is_not_zero_at_any_depth(self):
        for label, old, new in (("true/1", {"flag": True}, {"flag": 1}), ("false/0", {"flag": False}, {"flag": 0}),
                                ("list true/1", {"flags": [True, 2]}, {"flags": [1, 2]}),
                                ("list false/0", {"flags": [0]}, {"flags": [False]}),
                                ("nested", {"a": {"b": [{"c": False}]}}, {"a": {"b": [{"c": 0}]}})):
            with self.subTest(case=label):
                resp, detail = self.response_result(self.status(**old), self.status(**new))
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn("helper_status response changed_keys", detail)

    def test_equal_json_values_with_different_float_spelling_still_match(self):
        resp, detail = self.response_result(self.status(count=1, items=[1, 2.5]), self.status(count=1.0, items=[1.0, 2.5]))
        self.assertEqual(resp, "OK", detail)

    def test_absence_null_and_empty_are_three_states(self):
        for label, old, new in (("absent/null", {}, {"a": None}), ("null/absent", {"a": None}, {}),
                                ("null/false", {"a": None}, {"a": False}), ("null/empty", {"a": None}, {"a": {}}),
                                ("empty list/empty object", {"a": []}, {"a": {}})):
            with self.subTest(case=label):
                resp, detail = self.response_result(self.status(**old), self.status(**new))
                self.assertEqual(resp, "FAIL", detail)

    def test_a_null_structured_content_is_not_an_absent_one(self):
        old, new = mcp(), mcp()
        text = [{"type": "text", "text": "null"}]
        old["calls"]["helper_status"]["reply"]["result"] = {"structuredContent": None, "content": text, "isError": False}
        new["calls"]["helper_status"]["reply"]["result"] = {"content": text, "isError": False}
        resp, detail = self.response_result(old, new)
        self.assertEqual(resp, "FAIL", detail)
        self.assertIn("helper_status response", detail)

    def test_only_the_approved_paths_are_masked(self):
        resp, detail = self.response_result(self.status(uptime=5, time="a", version="1.0.5", checked_at=1),
                                            self.status(uptime=9, time="b", version="1.0.6", checked_at=2))
        self.assertEqual(resp, "OK", detail)
        for label, old, new, text in (
                ("nested uptime", {"inner": {"uptime": 5}}, {"inner": {"uptime": 9}}, "/inner/uptime"),
                ("nested time in a list", {"rows": [{"time": "a"}]}, {"rows": [{"time": "b"}]}, "/rows"),
                ("uptime of the wrong shape", {"uptime": "5 days"}, {"uptime": "9 days"}, "/uptime"),
                ("time as a flag", {"time": True}, {"time": False}, "/time"),
                ("version nested", {"inner": {"version": "1.0.5"}}, {"inner": {"version": "1.0.6"}}, "/inner/version"),
                ("version of the wrong shape", {"version": ["1.0.5"]}, {"version": ["1.0.6"]}, "/version")):
            with self.subTest(case=label):
                resp, detail = self.response_result(self.status(**old), self.status(**new))
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn(text, detail)

    def test_the_age_of_an_audit_row_is_masked_only_at_its_path_and_shape(self):
        old, new = mcp(), mcp()
        row = result_of(new, "audit_status")["structuredContent"]["devices"][0]
        row["age_hours"] = 300.5
        self.assertEqual(self.response_result(old, new)[0], "OK")
        row["age_hours"] = "300.5"
        resp, detail = self.response_result(old, new)
        self.assertEqual(resp, "FAIL", detail)
        row["age_hours"] = 1.0
        result_of(old, "audit_status")["structuredContent"]["devices"][0]["inner"] = {"age_hours": 4}
        row["inner"] = {"age_hours": 5}
        resp, detail = self.response_result(old, new)
        self.assertEqual(resp, "FAIL", detail)

    def test_the_catalogue_and_declared_values_keep_the_json_types(self):
        old, new = copy.deepcopy(CATALOG), copy.deepcopy(CATALOG)
        old["linux"]["kernel"], new["linux"]["kernel"] = [True, [0]], [1, [False]]
        resp, detail = self.response_result(mcp(catalog=old), mcp(catalog=new))
        self.assertEqual(resp, "FAIL", detail)
        self.assertIn("/queries/linux/kernel", detail)
        change = [{"tool": "helper_status", "kind": "response", "added_keys": base.keys(flag=True), "reason": "105-X03 abc"}]
        self.assertEqual(self.response_result(mcp(), self.status(flag=True), change)[0], "OK")
        for wrong in (1, "true", [True]):
            with self.subTest(actual=wrong):
                resp, detail = self.response_result(mcp(), self.status(flag=wrong), change)
                self.assertEqual(resp, "FAIL", detail)

    def test_the_generator_records_a_change_of_type(self):
        before, after = mcp(status={"flag": True, "rows": [False]}), mcp(status={"flag": 1, "rows": [0]})
        declaration = generator.generate(before, after, "1.0.5", "1.0.6", {"helper_status response": "Counts replace flags."})
        item, = declaration["changes"]
        self.assertEqual(sorted(item["changed_keys"]), ["/flag", "/rows"])
        self.assertEqual(item["changed_keys"]["/flag"]["value"], 1)
        self.assertEqual(generator.generate(before, copy.deepcopy(before), "1.0.5", "1.0.6")["changes"], [])


class IsErrorTypes(Reports):
    """E4: isError keeps its JSON type and rollback-FROM compares the definitions by type."""

    def with_is_error(self, name, value):
        capture = mcp()
        capture["calls"][name]["reply"]["result"]["isError"] = value
        return capture

    def test_is_error_one_is_not_true_and_zero_is_not_false(self):
        for name in ("helper_status", "target_scope", "audit_status", "admin_status", "read_query_catalog"):
            for old, new in ((False, 0), (0, False), (0, 0)):
                with self.subTest(tool=name, case="%r -> %r" % (old, new)):
                    resp, detail = self.response_result(self.with_is_error(name, old), self.with_is_error(name, new))
                    self.assertEqual(resp, "FAIL", detail)
        for name in ("helper_status", "target_scope"):
            with self.subTest(tool=name, case="false -> false"):
                self.assertEqual(self.response_result(self.with_is_error(name, False), self.with_is_error(name, False))[0], "OK")

    def test_the_refusal_needs_the_boolean_true_on_both_sides(self):
        def refusal(value):
            capture = mcp()
            capture["calls"]["ssh_read_not_enrolled"]["reply"]["result"]["isError"] = value
            return capture
        self.assertEqual(self.response_result(refusal(True), refusal(True))[0], "OK")
        for old, new in ((True, 1), (1, True), (1, 1)):
            with self.subTest(case="%r -> %r" % (old, new)):
                resp, detail = self.response_result(refusal(old), refusal(new))
                self.assertEqual(resp, "FAIL", detail)

    def test_the_generator_does_not_equate_is_error_values(self):
        for old, new in ((False, 0), (0, False)):
            with self.subTest(case="%r -> %r" % (old, new)), self.assertRaisesRegex(ValueError, "changed result state"):
                generator.generate(self.with_is_error("helper_status", old), self.with_is_error("helper_status", new), "1.0.5", "1.0.6", draft=True)

    def test_rollback_from_compares_the_definitions_by_type(self):
        """The reproduction of the review: true in an argument schema of the rollback capture becomes 1."""
        def with_flag(value):
            tools = copy.deepcopy(BASE_TOOLS)
            tools[0]["inputSchema"]["additionalProperties"] = value
            return mcp(tools)
        same = self.with_rollback(with_flag(True), with_flag(True), with_flag(True))
        self.assertEqual(same["rollback-FROM"][0], "OK", same["rollback-FROM"][1])
        for label, source, rolled in (("true/1", True, 1), ("false/0", False, 0), ("1/true", 1, True), ("0/false", 0, False)):
            with self.subTest(case=label):
                checks = self.with_rollback(with_flag(source), with_flag(source), with_flag(rolled))
                self.assertEqual(checks["rollback-FROM"][0], "FAIL")
        checks = self.with_rollback(with_flag(True), with_flag(True), mcp())
        self.assertEqual(checks["rollback-FROM"][0], "FAIL")

    def test_the_modes_of_the_upgrade_to_1_0_20_are_compared_by_type(self):
        """P r3 #1: `admin_gate: true` of FROM is not `admin_gate: 1` of TO (the modes are data carried over)."""
        def scope(gate, disclosure="strict"):
            capture = mcp(scope={"target": "linux-a", "security_modes": dict(
                {"admin_gate": gate, "admin_gate_source": "default"}, **({"disclosure": disclosure, "disclosure_source": "default"} if disclosure else {}))})
            return capture
        params = {"FROM_VERSION": "1.0.19", "TO_VERSION": "1.0.20"}
        def disclosure(before, after):
            return self.run_report(before, after, params=params)[0]["disclosure-after-upgrade"]
        def modes(gate, new_gate):
            old = scope(gate, None)
            return disclosure(old, scope(new_gate))
        for gate in (True, False, "enforce"):
            with self.subTest(case="same %r" % (gate,)):
                result, detail = modes(gate, gate)
                self.assertIn("disclosure files preserved=False", detail)  # no manifests in this fixture
                self.assertIn("strict default with unchanged Admin gate in MCP=True", detail)
        for old, new in ((True, 1), (False, 0), (1, True), (0, False)):
            with self.subTest(case="%r -> %r" % (old, new)):
                result, detail = modes(old, new)
                self.assertEqual(result, "FAIL", detail)
                self.assertIn("strict default with unchanged Admin gate in MCP=False", detail)

    def test_the_gateway_configuration_is_compared_by_type(self):
        """P r3 #1: a setting that turns from `true` to `1` (or `false` to `0`) in the restored configuration changed."""
        import io
        import tarfile

        def archive(name, config):
            work = self.root / "work"
            work.mkdir(exist_ok=True)
            data = json.dumps(config).encode()
            with tarfile.open(work / name, "w") as tar:
                member = tarfile.TarInfo("gateway/config.json")
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))

        def configuration(before, after):
            archive("backup.tar", dict(before, product_version="1.0.5"))
            archive("after-gw.tar", dict(after, product_version="1.0.6"))
            return self.run_report(mcp(), mcp())[0]["configuration-unchanged"]

        for value in (True, False, 1, {"nested": [True]}):
            with self.subTest(case="same %r" % (value,)):
                self.assertEqual(configuration({"flag": value}, {"flag": value})[0], "OK")
        for old, new in ((True, 1), (False, 0), (1, True), (0, False), ({"nested": [True]}, {"nested": [1]})):
            with self.subTest(case="%r -> %r" % (old, new)):
                result, detail = configuration({"flag": old}, {"flag": new})
                self.assertEqual(result, "FAIL", detail)
                self.assertIn("flag", detail)
        self.assertEqual(configuration({"flag": 1}, {"flag": 1.0})[0], "OK")
        self.assertEqual(configuration({"flag": None}, {})[0], "FAIL")


class SshRefusal(Reports):
    """E5: both sides must refuse the not enrolled target with the concrete error."""

    def ssh(self, result):
        capture = mcp()
        capture["calls"]["ssh_read_not_enrolled"]["reply"]["result"] = result
        return capture

    def success(self):
        return {"structuredContent": {"target": "linux-a", "output": "ok"}, "isError": False}

    def other_error(self):
        return {"structuredContent": {"error": "timeout"}, "isError": True}

    def refusal_blocks(self, *extra):
        return {"isError": True, "content": [{"type": "text", "text": NOT_ENROLLED}, *extra]}

    def test_the_concrete_refusal_on_both_sides_passes(self):
        resp, detail = self.response_result(mcp(), mcp())
        self.assertEqual(resp, "OK", detail)
        resp, detail = self.response_result(self.ssh(self.refusal_blocks()), self.ssh(self.refusal_blocks()))
        self.assertEqual(resp, "OK", detail)

    def test_two_successful_reads_are_not_two_refusals(self):
        resp, detail = self.response_result(self.ssh(self.success()), self.ssh(self.success()))
        self.assertEqual(resp, "FAIL", detail)
        self.assertIn("ssh_read_not_enrolled", detail)

    def test_a_change_on_one_side_only_fails(self):
        for label, old, new in (("success after refusal", mcp(), self.ssh(self.success())),
                                ("refusal after success", self.ssh(self.success()), mcp()),
                                ("other error after refusal", mcp(), self.ssh(self.other_error())),
                                ("refusal after other error", self.ssh(self.other_error()), mcp())):
            with self.subTest(case=label):
                resp, detail = self.response_result(old, new)
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn("ssh_read_not_enrolled", detail)

    def test_the_same_other_error_on_both_sides_is_not_the_refusal(self):
        resp, detail = self.response_result(self.ssh(self.other_error()), self.ssh(self.other_error()))
        self.assertEqual(resp, "FAIL", detail)
        blocks = {"isError": True, "content": [{"type": "text", "text": "Connection timed out"}]}
        resp, detail = self.response_result(self.ssh(blocks), self.ssh(copy.deepcopy(blocks)))
        self.assertEqual(resp, "FAIL", detail)

    def test_a_declaration_does_not_turn_another_error_into_the_refusal(self):
        new = self.ssh(self.other_error())
        change = [{"tool": "ssh_read", "kind": "response", "changed_keys": base.keys(error="timeout"), "reason": "x"}]
        resp, detail = self.response_result(mcp(), new, change)
        self.assertEqual(resp, "FAIL", detail)
        self.assertIn("ssh_read_not_enrolled", detail)

    def test_the_refusal_may_gain_a_declared_metadata_block(self):
        mode = {"type": "text", "text": '{"security_modes":{}}'}
        change = [{"tool": "ssh_read", "kind": "response", "added_keys": {"/1": base.fp(mode)}, "reason": "x"}]
        resp, detail = self.response_result(self.ssh(self.refusal_blocks()), self.ssh(self.refusal_blocks(mode)), change)
        self.assertEqual(resp, "OK", detail)


class SourceCapture(unittest.TestCase):
    """E3/E5 for the offline capture of compare_source_api.py: the old declarations stay readable inputs."""

    def test_the_offline_capture_satisfies_the_verifier_contracts(self):
        source = load_compare_source()
        verify = load_verify("verify_state_offline")
        tree = source.SourceTree(source.ROOT, "HEAD")
        capture = source.capture(tree, verify.required_tools())
        self.assertIsNotNone(verify.catalog_payload(capture))
        self.assertEqual(verify.catalog_problems(capture), [])
        self.assertEqual(verify.definition_problems(capture), [])
        self.assertTrue(verify.refused_not_enrolled(verify.tool_payload(capture["calls"]["ssh_read_not_enrolled"]["reply"], "1.0.8")))
        items, problems, _ = verify.load_api_changes(source.ROOT / "release/acceptance/api-changes-1.0.7-1.0.8.json",
                                                    {"FROM_VERSION": "1.0.7", "TO_VERSION": "1.0.8"})
        self.assertEqual(problems, [])
        self.assertTrue(items)

    def test_the_offline_comparison_still_runs_with_the_tools_of_the_roles(self):
        """compare_source_api holds the unrelated tools constant: they must still satisfy the required list."""
        source = load_compare_source()
        result = source.compare(source.ROOT, "HEAD")
        self.assertNotIn("lacks the tools of the roles", result["definitions"]["detail"])
        self.assertNotIn("capture:", result["definitions"]["detail"])


def load_compare_source():
    spec = importlib.util.spec_from_file_location("compare_source_api_under_test", HERE.parent / "compare_source_api.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if __name__ == "__main__":
    unittest.main()
