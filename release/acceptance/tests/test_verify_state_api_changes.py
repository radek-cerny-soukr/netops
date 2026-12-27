import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mcp_support import BASE_TOOLS, CATALOG, mcp, tool

VERIFY = Path(__file__).resolve().parents[1] / "verify_state.py"
DECLARATION = "api-changes-1.0.5-1.0.6.json"
TOKEN = "t0ken-" + "q" * 30
VAULT = "vault-" + "w" * 24


def load_verify(name):
    spec = importlib.util.spec_from_file_location(name, VERIFY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Reuse the verifier's own registry probe for this immutable source tree.
# Every invocation still parses its arguments and reads the captures from disk.
report_cli = load_verify("verify_state_reports")


def report_args(root, out):
    return [str(VERIFY), "report", "--work", str(root / "work"), "--out", str(out),
            "--secret", str(root / "token"), "--secret", str(root / "vault"),
            "--api-changes", str(root / DECLARATION)]


def fp(value):
    out = {"sha256": hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()}
    if value is None or isinstance(value, (bool, int, float)) or isinstance(value, str) and len(value) <= 64:
        out["value"] = value
    return out


def keys(**values):
    return {"/" + k.replace("__", "/"): fp(v) for k, v in values.items()}


def with_tool(name, **changes):
    tools = copy.deepcopy(BASE_TOOLS)
    for t in tools:
        if t["name"] == name:
            for path, value in changes.items():
                node = t
                keys = path.split(".")
                for k in keys[:-1]:
                    node = node[k]
                if value is None:
                    del node[keys[-1]]
                else:
                    node[keys[-1]] = value
    return tools


CA_HINT_CHANGE = {
    "from": "Export the public CA: docker compose run --rm netops ca > netops-ca.pem (add -p <instance> before run for an additional instance)",
    "to": "Export the public CA: docker compose run --rm -T netops ca > netops-ca.pem (add -p <instance> before run for an additional instance)",
    "reason": "The CA export hint runs the ca command with -T."}
CONNECTION_TEMPLATE = ("MCP URL: https://localhost:1/mcp\nAuthorization: Bearer ${NETOPS_TOKEN}\n%s\n"
                       "Claude Code: NODE_EXTRA_CA_CERTS=/absolute/path/netops-ca.pem\n"
                       "Codex: CODEX_CA_CERTIFICATE=/absolute/path/netops-ca.pem\n"
                       "Instance CA valid until 2028-11-24 (%d days).\n")
CONNECTION_1013 = CONNECTION_TEMPLATE % (CA_HINT_CHANGE["from"], 731)
CONNECTION_1014 = CONNECTION_TEMPLATE % (CA_HINT_CHANGE["to"], 730)
ROTATE_HINT = "stop the instance, run `docker compose run --rm netops ca rotate`, export the new CA and update every client"


class ApiChanges(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def run_report(self, from_mcp, to_mcp, changes=None, versions=("1.0.5", "1.0.6"), raw=None, connection=None, params=None):
        work, out = self.root / "work", self.root / "out"
        work.mkdir(exist_ok=True)
        out.mkdir(exist_ok=True)
        for name, text in zip(("from-connection.txt", "to-connection.txt"), connection or ()):
            (work / name).write_text(text)
        (work / "params.json").write_text(json.dumps(dict({"FROM_IMAGE": "f", "TO_IMAGE": "t", "FROM_VERSION": "1.0.5",
                                                           "TO_VERSION": "1.0.6", "SERVER_NAME": "localhost", "PORT": "1", "NONCE": "n"},
                                                          **(params or {}))))
        (work / "from-mcp.json").write_text(json.dumps(from_mcp))
        (work / "to-mcp.json").write_text(json.dumps(to_mcp))
        (work / "to-logs.txt").write_text("log\n")
        (self.root / "token").write_text(TOKEN)
        (self.root / "vault").write_text(VAULT)
        declaration = self.root / DECLARATION
        declaration.unlink(missing_ok=True)
        if raw is not None:
            declaration.write_text(raw)
        elif changes is not None:
            declaration.write_text(json.dumps({"from": versions[0], "to": versions[1], "changes": changes}))
        report = out / "report.json"
        report.unlink(missing_ok=True)
        with mock.patch.object(sys, "argv", report_args(self.root, out)), contextlib.redirect_stdout(io.StringIO()):
            code = report_cli.main()
        doc = json.loads(report.read_text())
        self.assertEqual(code, 0 if doc["result"] == "OK" else 1)
        return {c["check"]: (c["result"], c["detail"]) for c in doc["checks"]}, doc, out

    def test_report_matches_isolated_cli(self):
        _, doc, out = self.run_report(mcp(), mcp(extra=TOKEN))
        isolated = self.root / "isolated"
        isolated.mkdir()
        result = subprocess.run([sys.executable, "-I", "-B", *report_args(self.root, isolated)],
                                capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0 if doc["result"] == "OK" else 1)
        self.assertEqual({p.name: p.read_bytes() for p in out.iterdir()},
                         {p.name: p.read_bytes() for p in isolated.iterdir()})

    def results(self, *args, **kwargs):
        checks = self.run_report(*args, **kwargs)[0]
        return checks["mcp-tools-list"], checks["mcp-role-responses"]

    def test_identical_api_without_declaration_passes(self):
        (tools, d1), (resp, d2) = self.results(mcp(), mcp())
        self.assertEqual((tools, resp), ("OK", "OK"), d1 + d2)

    def test_report_includes_nonempty_role_data_check(self):
        checks, doc, _ = self.run_report(mcp(), mcp())
        self.assertEqual(len(doc["checks"]), 19)
        self.assertIn("nonempty-auditor-admin", {c["check"] for c in doc["checks"]})
        self.assertEqual(len(checks), 19)

    def test_the_seeded_inherent_and_actionable_coverage_gaps_must_survive_the_upgrade(self):
        checks = self.run_report(mcp(), mcp())[0]
        self.assertEqual(checks["auditor-coverage-gaps-after-upgrade"][0], "OK")
        lost = mcp()
        lost["calls"]["audit_status"]["reply"]["result"]["structuredContent"]["devices"][0]["coverage"]["inherent_gaps"] = []
        self.assertEqual(self.run_report(mcp(), lost)[0]["auditor-coverage-gaps-after-upgrade"][0], "FAIL")

    def test_the_admin_seed_uses_a_result_the_admin_role_can_produce(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("populate_roles", VERIFY.parent / "populate_roles.py")
        populate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(populate)
        import inspect
        source = inspect.getsource(populate.seed_admin)
        self.assertIn('"result": "confirmed"', source)
        self.assertNotIn('"applied"', source)

    def test_undeclared_added_tool_fails(self):
        (tools, detail), _ = self.results(mcp(), mcp(BASE_TOOLS + [tool("triage_new_read")]))
        self.assertEqual(tools, "FAIL")
        self.assertIn("undeclared: ['triage_new_read added']", detail)

    def test_declared_added_tool_passes(self):
        change = [{"tool": "triage_new_read", "kind": "added", "reason": "new read-only triage tool"}]
        (tools, detail), (resp, _) = self.results(mcp(), mcp(BASE_TOOLS + [tool("triage_new_read")]), change)
        self.assertEqual((tools, resp), ("OK", "OK"), detail)

    def test_stale_added_declaration_fails(self):
        change = [{"tool": "triage_new_read", "kind": "added", "reason": "new read-only triage tool"}]
        (tools, detail), _ = self.results(mcp(), mcp(), change)
        self.assertEqual(tools, "FAIL")
        self.assertIn("stale declaration: ['triage_new_read added']", detail)

    def test_removed_tool_always_fails(self):
        for changes in (None, [{"tool": "ssh_read", "kind": "added", "reason": "x"}],
                        [{"tool": "ssh_read", "kind": "definition", "removed_keys": ["/name"], "reason": "x"}],
                        [{"tool": "ssh_read", "kind": "removed", "reason": "x"}]):
            with self.subTest(changes=changes):
                (tools, detail), _ = self.results(mcp(), mcp([t for t in BASE_TOOLS if t["name"] != "ssh_read"]), changes)
                self.assertEqual(tools, "FAIL")
                self.assertIn("ssh_read", detail)

    def test_undeclared_input_schema_change_fails(self):
        cases = {"added-param": with_tool("ssh_read", **{"inputSchema.properties.extra": {"type": "string"}}),
                 "removed-param": with_tool("ssh_read", **{"inputSchema.properties.target": None}),
                 "type-change": with_tool("ssh_read", **{"inputSchema.properties.target": {"type": "integer"}}),
                 "required": with_tool("ssh_read", **{"inputSchema.required": []}),
                 "output-schema": with_tool("ssh_read", **{"outputSchema": {"type": "array"}}),
                 "description": with_tool("ssh_read", description="other")}
        for name, tools in cases.items():
            with self.subTest(case=name):
                (result, detail), _ = self.results(mcp(), mcp(tools))
                self.assertEqual(result, "FAIL")
                self.assertIn("ssh_read definition", detail)

    def test_definition_change_declared_by_pointer_passes_and_only_that_pointer(self):
        tools = with_tool("ssh_read", description="new text", **{"inputSchema.properties.extra": {"type": "string"}})
        change = [{"tool": "ssh_read", "kind": "definition", "added_keys": keys(inputSchema__properties__extra={"type": "string"}),
                   "changed_keys": keys(description="new text"), "reason": "new input and description"}]
        (result, detail), _ = self.results(mcp(), mcp(tools), change)
        self.assertEqual(result, "OK", detail)
        tools[2]["inputSchema"]["required"] = []
        (result, detail), _ = self.results(mcp(), mcp(tools), change)
        self.assertEqual(result, "FAIL")
        self.assertIn("ssh_read definition changed_keys /inputSchema/required", detail)

    def test_default_timeout_and_description_need_independent_exact_declarations(self):
        before = with_tool("ssh_read", **{"inputSchema.properties.timeout": {"type": "integer", "default": 5}})
        after = with_tool("ssh_read", description="Timeout defaults to 10 seconds.",
                          **{"inputSchema.properties.timeout": {"type": "integer", "default": 10}})
        pointers = keys(description="Timeout defaults to 10 seconds.", inputSchema__properties__timeout__default=10)
        change = [{"tool": "ssh_read", "kind": "definition", "changed_keys": pointers,
                   "reason": "Reviewed timeout and description change"}]
        for altered in (None, {"/description": pointers['/description']},
                        {**pointers, '/inputSchema/properties/timeout/default': fp(5)},
                        {**pointers, '/description': fp('obsolete text')}):
            declaration = None if altered is None else [dict(change[0], changed_keys=altered)]
            with self.subTest(declaration=declaration):
                (result, _), _ = self.results(mcp(before), mcp(after), declaration)
                self.assertEqual(result, "FAIL")
        (result, detail), _ = self.results(mcp(before), mcp(after), change)
        self.assertEqual(result, "OK", detail)

    def test_wrong_field_or_stale_pointer_fails(self):
        tools = with_tool("ssh_read", **{"inputSchema.properties.extra": {"type": "string"}})
        for change in ([{"tool": "ssh_read", "kind": "definition", "changed_keys": keys(inputSchema__properties__extra={"type": "string"}), "reason": "x"}],
                       [{"tool": "ssh_read", "kind": "definition", "added_keys": keys(inputSchema__properties__extra={"type": "string"}, title="x"), "reason": "x"}]):
            with self.subTest(change=change):
                (result, detail), _ = self.results(mcp(), mcp(tools), change)
                self.assertEqual(result, "FAIL")
                self.assertIn("stale declaration: ['ssh_read definition", detail)

    def test_undeclared_response_key_fails(self):
        cases = {"added": {"target": "linux-a", "egress": "direct", "queries": ["kernel"], "limits": {}},
                 "removed": {"target": "linux-a", "queries": ["kernel"]},
                 "changed": {"target": "linux-a", "egress": "proxy", "queries": ["kernel"]}}
        for name, scope in cases.items():
            with self.subTest(case=name):
                _, (resp, detail) = self.results(mcp(), mcp(scope=scope))
                self.assertEqual(resp, "FAIL")
                self.assertIn("target_scope response", detail)

    def test_declared_response_key_does_not_hide_other_changes(self):
        change = [{"tool": "target_scope", "kind": "response", "added_keys": keys(limits={}), "reason": "new response field"}]
        _, (resp, detail) = self.results(mcp(), mcp(scope={"target": "linux-a", "egress": "direct", "queries": ["kernel"], "limits": {}}), change)
        self.assertEqual(resp, "OK", detail)
        _, (resp, detail) = self.results(mcp(), mcp(scope={"target": "linux-a", "queries": ["kernel"], "limits": {}}), change)
        self.assertEqual(resp, "FAIL")
        self.assertIn("target_scope response removed_keys /egress", detail)
        removed = change + [{"tool": "target_scope", "kind": "response", "removed_keys": ["/egress"], "reason": "105-X01 abc"}]
        _, (resp, detail) = self.results(mcp(), mcp(scope={"target": "linux-a", "queries": ["kernel"], "limits": {}}), removed)
        self.assertEqual(resp, "OK", detail)

    def test_stale_response_declaration_fails(self):
        for change in ([{"tool": "target_scope", "kind": "response", "added_keys": keys(limits={}), "reason": "new response field"}],
                       [{"tool": "read_query_catalog", "kind": "response", "removed_keys": ["/queries/linux/kernel"], "reason": "x"}]):
            with self.subTest(change=change):
                _, (resp, detail) = self.results(mcp(), mcp(), change)
                self.assertEqual(resp, "FAIL")
                self.assertIn("stale declaration: ['%s response" % change[0]["tool"], detail)

    def test_dynamic_key_value_is_masked_but_presence_and_type_compared(self):
        _, (resp, detail) = self.results(mcp(status={"uptime": 5, "time": "a"}), mcp(status={"uptime": 9, "time": "b"}))
        self.assertEqual(resp, "OK", detail)
        for name, (old, new, text) in {
                "added": ({}, {"uptime": 9}, "helper_status response added_keys /uptime"),
                "removed": ({"uptime": 5}, {}, "helper_status response removed_keys /uptime"),
                "type": ({"uptime": 5}, {"uptime": "5 days"}, "helper_status response changed_keys /uptime")}.items():
            with self.subTest(case=name):
                _, (resp, detail) = self.results(mcp(status=old), mcp(status=new))
                self.assertEqual(resp, "FAIL")
                self.assertIn("undeclared: ['%s']" % text, detail)
        change = [{"tool": "helper_status", "kind": "response", "added_keys": keys(uptime="<dynamic:number>"), "reason": "105-X02 abc"}]
        _, (resp, detail) = self.results(mcp(), mcp(status={"uptime": 9}), change)
        self.assertEqual(resp, "OK", detail)
        _, (resp, detail) = self.results(mcp(), mcp(status={"uptime": "9"}), change)
        self.assertEqual(resp, "FAIL")
        self.assertIn("different value: ['helper_status response added_keys /uptime']", detail)

    def test_declared_pointer_with_other_value_fails(self):
        tools = with_tool("ssh_read", description="other text")
        change = [{"tool": "ssh_read", "kind": "definition", "changed_keys": keys(description="new text"), "reason": "x"}]
        (result, detail), _ = self.results(mcp(), mcp(tools), change)
        self.assertEqual(result, "FAIL")
        self.assertIn("different value: ['ssh_read definition changed_keys /description']", detail)
        grown = copy.deepcopy(CATALOG)
        grown["fortios"]["ha_status"] = []
        right = {"queries__fortios__ha_status": [], "query_metadata__fortios__ha_status": {"description": "ha_status"}}
        cases = {"total": (dict(right), dict(catalog_sha256="b" * 64, total=6), "changed_keys /total"),
                 "literal-missing": (dict(right), {"/catalog_sha256": fp("b" * 64), "/total": {"sha256": fp(5)["sha256"]}}, "changed_keys /total"),
                 "literal-type": (dict(right), {"/catalog_sha256": fp("b" * 64), "/total": dict(fp(5), value="5")}, "changed_keys /total"),
                 "added-content": (dict(right, queries__fortios__ha_status=["x"]), dict(catalog_sha256="b" * 64, total=5),
                                   "added_keys /queries/fortios/ha_status")}
        for name, (added, changed, text) in cases.items():
            with self.subTest(case=name):
                c = [{"tool": "read_query_catalog", "kind": "response", "reason": "x", "added_keys": keys(**added),
                      "changed_keys": changed if name.startswith("literal") else keys(**changed)}]
                _, (resp, detail) = self.results(mcp(), mcp(catalog=grown, sha="b" * 64), c)
                self.assertEqual(resp, "FAIL")
                self.assertIn("different value: ['read_query_catalog response %s']" % text, detail)
        _, (resp, detail) = self.results(mcp(), mcp(scope={"target": "linux-a", "egress": "direct", "queries": ["kernel"], "limits": {"max": 1}}),
                                         [{"tool": "target_scope", "kind": "response", "added_keys": keys(limits={}), "reason": "x"}])
        self.assertEqual(resp, "FAIL")
        self.assertIn("different value: ['target_scope response added_keys /limits']", detail)

    def test_catalog_compared_over_all_pages_by_query_id(self):
        grown = copy.deepcopy(CATALOG)
        grown["fortios"]["ha_status"] = []
        added = [{"tool": "read_query_catalog", "kind": "response", "reason": "new query",
                  "added_keys": keys(queries__fortios__ha_status=[], query_metadata__fortios__ha_status={"description": "ha_status"}),
                  "changed_keys": keys(catalog_sha256="b" * 64, total=5)}]
        _, (resp, detail) = self.results(mcp(), mcp(catalog=grown, sha="b" * 64), added)
        self.assertEqual(resp, "OK", detail)
        _, (resp, detail) = self.results(mcp(), mcp(catalog=grown, sha="b" * 64))
        self.assertEqual(resp, "FAIL")
        self.assertIn("read_query_catalog response added_keys /queries/fortios/ha_status", detail)

    def test_removed_query_fails_unless_declared_removed(self):
        shrunk = copy.deepcopy(CATALOG)
        del shrunk["linux"]["kernel"]
        del shrunk["linux"]
        swap = copy.deepcopy(CATALOG)
        del swap["fortios"]["arp_table"]
        swap["fortios"]["ha_status"] = []
        growth_only = [{"tool": "read_query_catalog", "kind": "response", "reason": "x",
                        "added_keys": keys(queries__fortios__ha_status=[], query_metadata__fortios__ha_status={"description": "ha_status"})}]
        _, (resp, detail) = self.results(mcp(), mcp(catalog=swap), growth_only)
        self.assertEqual(resp, "FAIL")
        self.assertIn("read_query_catalog response removed_keys /queries/fortios/arp_table", detail)
        _, (resp, detail) = self.results(mcp(), mcp(catalog=shrunk))
        self.assertEqual(resp, "FAIL")
        self.assertIn("removed_keys /queries/linux", detail)
        declared = growth_only + [{"tool": "read_query_catalog", "kind": "response", "reason": "new query",
                                   "removed_keys": ["/queries/fortios/arp_table", "/query_metadata/fortios/arp_table"]}]
        _, (resp, detail) = self.results(mcp(), mcp(catalog=swap), declared)
        self.assertEqual(resp, "OK", detail)

    def test_query_named_like_a_dynamic_key_is_compared(self):
        shrunk = copy.deepcopy(CATALOG)
        del shrunk["linux"]["uptime"]
        _, (resp, detail) = self.results(mcp(), mcp(catalog=shrunk))
        self.assertEqual(resp, "FAIL")
        self.assertIn("removed_keys /queries/linux/uptime", detail)

    def test_incomplete_catalog_fails(self):
        for to in (mcp(total=9), dict(mcp(), calls=dict(mcp()["calls"], read_query_catalog_pages=mcp()["calls"]["read_query_catalog_pages"][:1]))):
            with self.subTest():
                _, (resp, detail) = self.results(mcp(), to)
                self.assertEqual(resp, "FAIL")
                self.assertIn("incomplete catalogue: ['read_query_catalog']", detail)

    def test_breaking_change_is_listed_in_summary(self):
        tools = with_tool("ssh_read", description="SNMPv3 only")
        change = [{"tool": "ssh_read", "kind": "definition", "changed_keys": keys(description="SNMPv3 only"), "breaking": True,
                   "reason": "SNMP v2c refused before network access"}]
        checks, doc, out = self.run_report(mcp(), mcp(tools), change)
        self.assertEqual(checks["mcp-tools-list"][0], "OK", checks["mcp-tools-list"][1])
        self.assertIn("BREAKING: ['ssh_read']", checks["mcp-tools-list"][1])
        self.assertIn("BREAKING ssh_read definition: SNMP v2c refused before network access", (out / "summary.txt").read_text())

    def test_declaration_does_not_excuse_error_reply(self):
        change = [{"tool": "helper_status", "kind": "response", "changed_keys": keys(note="y"), "reason": "x"}]
        _, (resp, detail) = self.results(mcp(), mcp(status_error=True, extra="y"), change)
        self.assertEqual(resp, "FAIL")
        self.assertIn("isError: ['helper_status']", detail)

    def test_invalid_declarations_fail_both_checks(self):
        good = {"tool": "triage_new_read", "kind": "added", "reason": "new read-only triage tool"}
        keyed = {"tool": "ssh_read", "kind": "definition", "reason": "x", "added_keys": keys(a=1)}
        cases = {"versions": dict(changes=[good], versions=("1.0.4", "1.0.5")),
                 "kind": dict(changes=[dict(good, kind="renamed")]),
                 "old-kind": dict(changes=[dict(good, kind="response-shape")]),
                 "reason": dict(changes=[dict(good, reason=" ")]),
                 "extra-key": dict(changes=[dict(good, note="x")]),
                 "keys-on-added": dict(changes=[dict(good, added_keys=["/a"])]),
                 "no-keys": dict(changes=[good, dict(keyed, added_keys={})]),
                 "bad-pointer": dict(changes=[good, dict(keyed, added_keys={"a": fp(1)})]),
                 "pointer-list-without-value": dict(changes=[good, dict(keyed, added_keys=["/a"])]),
                 "bad-sha": dict(changes=[good, dict(keyed, added_keys={"/a": {"sha256": "x"}})]),
                 "no-sha": dict(changes=[good, dict(keyed, changed_keys={"/a": {"value": 1}})]),
                 "extra-expectation-key": dict(changes=[good, dict(keyed, added_keys={"/a": dict(fp(1), note=1)})]),
                 "removed-with-values": dict(changes=[good, dict(keyed, added_keys={}, removed_keys=keys(a=1))]),
                 "removed-not-list": dict(changes=[good, dict(keyed, removed_keys=7)]),
                 "duplicate-json-key": dict(raw='{"from": "1.0.5", "to": "1.0.6", "changes": [], "changes": []}'),
                 "breaking-type": dict(changes=[dict(good, breaking="yes")]),
                 "duplicate": dict(changes=[good, good]),
                 "duplicate-pointer": dict(changes=[good, keyed, dict(keyed, reason="y")]),
                 "not-json": dict(raw="{"),
                 "shape": dict(raw=json.dumps({"from": "1.0.5", "to": "1.0.6", "changes": [good], "extra": 1}))}
        for name, kwargs in cases.items():
            with self.subTest(case=name):
                (tools, detail), (resp, _) = self.results(mcp(), mcp(BASE_TOOLS + [tool("triage_new_read")]), **kwargs)
                self.assertEqual((tools, resp), ("FAIL", "FAIL"), detail)
                self.assertIn("declaration", detail)

    def test_source_registration_does_not_declare_a_served_tool(self):
        raw = json.dumps({"from": "1.0.5", "to": "1.0.6", "changes": [],
                          "source_registrations": {"gateway": "Register role filtering."}})
        (tools, detail), (responses, _) = self.results(mcp(), mcp(), raw=raw)
        self.assertEqual((tools, responses), ("OK", "OK"), detail)
        (tools, detail), _ = self.results(mcp(), mcp(BASE_TOOLS + [tool("triage_new_read")]), raw=raw)
        self.assertEqual(tools, "FAIL")
        self.assertIn("triage_new_read added", detail)

    def test_admin_profiles_document_a_profile_and_excuse_no_served_change(self):
        profiles = {"exos/stpd-vlan-port": {"key": "DOMAIN:VLAN:PORT", "tools": ["admin_preview"]}}
        raw = json.dumps({"from": "1.0.5", "to": "1.0.6", "changes": [], "admin_profiles": profiles})
        (tools, detail), (responses, _) = self.results(mcp(), mcp(), raw=raw)
        self.assertEqual((tools, responses), ("OK", "OK"), detail)
        (tools, detail), _ = self.results(mcp(), mcp(BASE_TOOLS + [tool("triage_new_read")]), raw=raw)
        self.assertEqual(tools, "FAIL")
        self.assertIn("triage_new_read added", detail)
        for broken in ([], {"exos/stpd-vlan-port": {}}, {"stpd-vlan-port": {"key": "x"}}, {"exos/x": ["key"]}):
            with self.subTest(admin_profiles=broken):
                raw = json.dumps({"from": "1.0.5", "to": "1.0.6", "changes": [], "admin_profiles": broken})
                (tools, detail), (responses, _) = self.results(mcp(), mcp(), raw=raw)
                self.assertEqual((tools, responses), ("FAIL", "FAIL"), detail)
                self.assertIn("admin_profiles", detail)

    def test_release_declaration_1023_records_the_retired_fortios_reason(self):
        module = load_verify("verify_state_1023")
        path = VERIFY.parent / "api-changes-1.0.22-1.0.23.json"
        _, problems, info = module.load_api_changes(path, {"FROM_VERSION": "1.0.22", "TO_VERSION": "1.0.23"})
        self.assertIsNotNone(info)
        self.assertEqual(problems, [])
        document = json.loads(path.read_text(encoding="utf-8"))
        legacy = document["admin_profiles"]["fortios/legacy-plan"]
        self.assertIn("fortios_legacy_plan_offline", legacy["removed_reason_codes"])

    def test_release_declaration_1021_is_valid(self):
        module = load_verify("verify_state_1021")
        path = VERIFY.parent / "api-changes-1.0.20-1.0.21.json"
        entries, problems, info = module.load_api_changes(path, {"FROM_VERSION": "1.0.20", "TO_VERSION": "1.0.21"})
        self.assertEqual(problems, [])
        # The upgrade check captures of 1.0.20 and 1.0.21: the Helper query catalog gains the FortiOS queries.
        self.assertEqual([(entry["tool"], entry["kind"]) for entry in entries], [("read_query_catalog", "response")])
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(set(document["source_registrations"]), {"gateway"})  # read token middleware
        self.assertIn("exos/stpd-vlan-port", document["admin_profiles"])

    def connection_check(self, before, after, declared=None, changes=None, versions=("1.0.5", "1.0.6")):
        raw = None
        if declared is not None:
            raw = json.dumps({"from": versions[0], "to": versions[1], "changes": changes or [], "connection": declared})
        checks = self.run_report(mcp(), mcp(), raw=raw, connection=(before, after))[0]
        return checks["connection-identical"], (checks["mcp-tools-list"], checks["mcp-role-responses"])

    def test_identical_connection_output_passes_without_declaration(self):
        (result, detail), _ = self.connection_check(CONNECTION_1013, CONNECTION_1013)
        self.assertEqual(result, "OK", detail)
        self.assertIn("5 lines without CA days", detail)

    def test_declared_changed_ca_hint_line_passes(self):
        # The diff of the 1.0.13 -> 1.0.14 acceptance: only the CA export hint gained -T.
        (result, detail), (tools, resp) = self.connection_check(CONNECTION_1013, CONNECTION_1014, [CA_HINT_CHANGE])
        self.assertEqual(result, "OK", detail)
        self.assertIn("declared changed lines: 1; stale declaration: none", detail)
        self.assertEqual((tools[0], resp[0]), ("OK", "OK"), tools[1] + resp[1])

    def test_undeclared_connection_change_fails(self):
        (result, detail), _ = self.connection_check(CONNECTION_1013, CONNECTION_1014)
        self.assertEqual(result, "FAIL")
        self.assertIn("undeclared difference", detail)
        other = CONNECTION_1014.replace("Codex: CODEX_CA_CERTIFICATE", "Codex: CODEX_CA_FILE")
        (result, detail), _ = self.connection_check(CONNECTION_1013, other, [CA_HINT_CHANGE])
        self.assertEqual(result, "FAIL")
        self.assertIn("FROM line 5 (1) -> TO line 5 (1)", detail)
        self.assertNotIn("CODEX_CA", detail)
        (result, detail), _ = self.connection_check(CONNECTION_1013, CONNECTION_1014 + "Extra line.\n", [CA_HINT_CHANGE])
        self.assertEqual(result, "FAIL")
        self.assertIn("FROM line none (0) -> TO line 7 (1)", detail)
        self.assertNotIn("Extra line", detail)

    def test_connection_difference_names_positions_and_never_the_content_of_a_line(self):
        # A version that printed a real token by mistake must not carry it into report.json or summary.txt.
        leaked = CONNECTION_1014.replace("Bearer ${NETOPS_TOKEN}", "Bearer " + TOKEN)
        checks, doc, out = self.run_report(mcp(), mcp(), raw=json.dumps(
            {"from": "1.0.5", "to": "1.0.6", "changes": [], "connection": [CA_HINT_CHANGE]}),
            connection=(CONNECTION_1013, leaked))
        result, detail = checks["connection-identical"]
        self.assertEqual(result, "FAIL")
        self.assertIn("FROM line 2 (1) -> TO line 2 (1)", detail)
        for name in ("report.json", "summary.txt"):
            data = (out / name).read_text()
            self.assertNotIn(TOKEN, data)
            self.assertNotIn("Bearer " + TOKEN[:6], data)

    def test_one_declaration_covers_exactly_one_occurrence_of_a_repeated_line(self):
        twice = lambda text, hint: text.replace(hint + "\n", hint + "\n" + hint + "\n", 1)
        before, after = twice(CONNECTION_1013, CA_HINT_CHANGE["from"]), twice(CONNECTION_1014, CA_HINT_CHANGE["to"])
        (result, detail), _ = self.connection_check(before, after, [CA_HINT_CHANGE])
        self.assertEqual(result, "FAIL", detail)
        self.assertIn("declared changed lines: 1; stale declaration: none", detail)
        self.assertIn("FROM line 4 (1) -> TO line 4 (1)", detail)
        # The repeated line itself is compared like every other line when it does not change.
        (result, detail), _ = self.connection_check(before, twice(CONNECTION_1014, CA_HINT_CHANGE["to"]).replace(
            CA_HINT_CHANGE["to"] + "\n", CA_HINT_CHANGE["from"] + "\n", 2).replace(
            CA_HINT_CHANGE["from"] + "\n", CA_HINT_CHANGE["to"] + "\n", 1), [CA_HINT_CHANGE])
        self.assertEqual(result, "OK", detail)

    def test_only_the_ca_lifetime_lines_of_netops_connection_are_left_out(self):
        for lifetime in ("Instance CA valid until 2028-11-24 (%d days).",
                         "Instance CA valid until 2028-11-24 (%d days). Rotate it now: " + ROTATE_HINT + "."):
            with self.subTest(lifetime=lifetime):
                before = CONNECTION_1013.replace("Instance CA valid until 2028-11-24 (731 days).", lifetime % 31)
                after = CONNECTION_1014.replace("Instance CA valid until 2028-11-24 (730 days).", lifetime % 30)
                (result, detail), _ = self.connection_check(before, after, [CA_HINT_CHANGE])
                self.assertEqual(result, "OK", detail)
                self.assertIn("5 lines without CA days", detail)
        expired = "Instance CA expired on 2026-11-24; " + ROTATE_HINT + "."
        (result, detail), _ = self.connection_check(
            CONNECTION_1013, CONNECTION_1014.replace("Instance CA valid until 2028-11-24 (730 days).", expired), [CA_HINT_CHANGE])
        self.assertEqual(result, "OK", detail)
        # Any other line that mentions days or expiry is compared.
        for line in ("Audit kept for 7 days.", "Token expires never.", "Instance CA valid for 730 more days."):
            with self.subTest(line=line):
                (result, detail), _ = self.connection_check(CONNECTION_1013, CONNECTION_1014 + line + "\n", [CA_HINT_CHANGE])
                self.assertEqual(result, "FAIL", detail)
                self.assertIn("FROM line none (0) -> TO line 7 (1)", detail)
                (result, detail), _ = self.connection_check(CONNECTION_1013 + line + "\n", CONNECTION_1014 + line + "\n",
                                                            [CA_HINT_CHANGE])
                self.assertEqual(result, "OK", detail)
                self.assertIn("6 lines without CA days", detail)

    def test_stale_connection_declaration_fails(self):
        (result, detail), _ = self.connection_check(CONNECTION_1013, CONNECTION_1013, [CA_HINT_CHANGE])
        self.assertEqual(result, "FAIL")
        self.assertIn("stale declaration: connection[0]: to not in TO (index in connection, content not shown)", detail)
        self.assertNotIn("Export the public CA", detail)
        (result, detail), _ = self.connection_check(CONNECTION_1014, CONNECTION_1014, [CA_HINT_CHANGE])
        self.assertEqual(result, "FAIL")
        self.assertIn("stale declaration: connection[0]: from not in FROM (index", detail)
        (result, detail), _ = self.connection_check(CONNECTION_1013, CONNECTION_1014, [
            CA_HINT_CHANGE, dict(CA_HINT_CHANGE, **{"from": "Gone line.", "to": "New line."})])
        self.assertEqual(result, "FAIL")
        self.assertIn("declared changed lines: 1; stale declaration: connection[1]: from not in FROM, to not in TO",
                      detail)
        self.assertNotIn("line.", detail)

    def test_stale_connection_declaration_never_shows_the_declared_or_output_line(self):
        # A declaration that captured a real token in `from` matches the FROM line, but its `to` is missing in TO:
        # neither report.json nor summary.txt may carry the declared text.
        # The token is not passed as --secret, so masking cannot hide it: only the detail rule keeps it out.
        synthetic = "synt0ken-" + "z" * 28
        leaked_line = "  Authorization: Bearer " + synthetic
        before = CONNECTION_1013 + leaked_line + "\n"
        declared = [CA_HINT_CHANGE, {"from": leaked_line, "to": "  Authorization: Bearer ${NETOPS_TOKEN}",
                                     "reason": "The token is no longer printed."}]
        checks, doc, out = self.run_report(mcp(), mcp(), raw=json.dumps(
            {"from": "1.0.5", "to": "1.0.6", "changes": [], "connection": declared}),
            connection=(before, CONNECTION_1014 + leaked_line + "\n"))
        result, detail = checks["connection-identical"]
        self.assertEqual(result, "FAIL")
        self.assertIn("stale declaration: connection[1]: to not in TO", detail)
        self.assertNotIn(synthetic, detail)
        self.assertNotIn("Bearer", detail)
        self.assertNotIn(synthetic, (out / "summary.txt").read_text())
        report = json.loads((out / "report.json").read_text())
        self.assertNotIn(synthetic, json.dumps(report["checks"]))

    def test_invalid_connection_declaration_excuses_nothing_and_fails_both_api_checks(self):
        cases = {"same": [dict(CA_HINT_CHANGE, to=CA_HINT_CHANGE["from"])],
                 "no-reason": [dict(CA_HINT_CHANGE, reason=" ")],
                 "placeholder": [dict(CA_HINT_CHANGE, reason="TODO(api-review): describe this change")],
                 "extra-key": [dict(CA_HINT_CHANGE, note="x")],
                 "duplicate": [CA_HINT_CHANGE, CA_HINT_CHANGE],
                 "not-list": {"from": "a", "to": "b", "reason": "c"}}
        for name, declared in cases.items():
            with self.subTest(case=name):
                (result, detail), (tools, resp) = self.connection_check(CONNECTION_1013, CONNECTION_1014, declared)
                self.assertEqual((result, tools[0], resp[0]), ("FAIL", "FAIL", "FAIL"), detail)
                self.assertIn("declaration", tools[1])
        (result, detail), _ = self.connection_check(CONNECTION_1013, CONNECTION_1014, [CA_HINT_CHANGE], versions=("1.0.4", "1.0.5"))
        self.assertEqual(result, "FAIL", detail)

    def test_release_declaration_names_the_changed_ca_hint_of_netops_connection(self):
        verify = load_verify("verify_state_release")
        path = VERIFY.parent / "api-changes-1.0.13-1.0.14.json"
        _, problems, info = verify.load_api_changes(path, {"FROM_VERSION": "1.0.13", "TO_VERSION": "1.0.14"})
        self.assertEqual(problems, [])
        self.assertEqual([(i["from"], i["to"]) for i in info["connection"]], [(CA_HINT_CHANGE["from"], CA_HINT_CHANGE["to"])])
        before, after = CONNECTION_1013.splitlines(), CONNECTION_1014.splitlines()
        self.assertEqual(verify.compare_connection(before, after, info, problems)[0], True)

    def test_mcp_outputs_are_kept_masked_and_secret_in_reply_fails(self):
        checks, doc, out = self.run_report(mcp(), mcp())
        self.assertEqual(checks["no-token-or-password-in-logs"][0], "OK")
        self.assertTrue((out / "mcp-from.json").exists() and (out / "mcp-to.json").exists())
        checks, doc, out = self.run_report(mcp(extra=VAULT), mcp(extra=TOKEN))
        self.assertEqual(checks["no-token-or-password-in-logs"][0], "FAIL")
        for name in ("mcp-from.json", "mcp-to.json"):
            data = (out / name).read_text()
            self.assertNotIn(TOKEN, data)
            self.assertNotIn(VAULT, data)
            self.assertIn("<masked>", data)


class SourceApi(unittest.TestCase):
    """Run the offline comparison with on-disk, paginated verifier captures."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        spec = importlib.util.spec_from_file_location("source_api", VERIFY.with_name("compare_source_api.py"))
        self.source = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.source)
        # Share the real verifier's registry probe across comparisons of this checkout.
        self.enterContext(mock.patch.object(self.source, "load_verify", return_value=report_cli))
        self.declaration = self.root / "review.json"
        self.declare([])

    def declare(self, changes):
        self.declaration.write_text(json.dumps({"from": "1.0.26", "to": "1.0.27", "changes": changes}))

    def compare(self, before, after, code):
        paths = [self.root / name for name in ("before.json", "after.json")]
        for path, capture in zip(paths, (before, after)):
            path.write_text(json.dumps(capture))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = self.source.main(["--captures", *map(str, paths), "--from-version", "1.0.26",
                                   "--to-version", "1.0.27", "--declaration", str(self.declaration)])
        self.assertEqual(rc, code, out.getvalue())
        return json.loads(out.getvalue())

    def test_source_enumerates_the_server_tables_and_all_catalogue_pages(self):
        tables, pages, default = self.source.public_contract(self.source.SourceTree(self.source.ROOT, None))
        self.assertIn("interface", tables)
        self.assertIn("system_support", tables)
        self.assertNotIn("unknown_table", tables)
        self.assertGreater(len(pages), 1)
        capture = {"calls": {"read_query_catalog": default, "read_query_catalog_pages": pages}}
        self.assertEqual(report_cli.catalog_problems(capture), [])

    def test_same_version_source_comparison_requires_parity_before_the_version_bump(self):
        result = self.source.compare(self.source.ROOT, None)
        self.assertEqual(result["from_version"], result["to_version"])
        self.assertIsNone(result["declaration"])
        self.assertEqual(result["definitions"]["result"], "PASS", result)
        self.assertEqual(result["responses"]["result"], "PASS", result)

    def test_source_versions_must_match_each_tree(self):
        # Compare the working tree with itself, including in an unpacked source archive.
        version = self.source.SourceTree(self.source.ROOT, None).version()
        self.enterContext(mock.patch.object(self.source, "PREDECESSOR", None))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.source.main(["--from-version", version, "--to-version", version]), 0)
        for flag in ("--from-version", "--to-version"):
            error = io.StringIO()
            with self.subTest(flag=flag), contextlib.redirect_stderr(error), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as refused:
                    self.source.main([flag, "0.0.0"])
                self.assertEqual(refused.exception.code, 2)
                self.assertIn(f"{flag} 0.0.0 does not match source version {version}", error.getvalue())

    def test_source_legacy_pair_uses_the_shipped_declaration(self):
        # The release enums are small enough to exercise the exact digest even in a shallow checkout.
        old = ["interface", "vlan", "mac_entry", "neighbor_l3", "lldp_neighbor", "route", "ospf_neighbor",
               "bgp_peer", "lag", "stp_port", "aggregate", "port_vlan", "ip_interface", "interface_errors"]
        calls = mcp()["calls"]
        contracts = [(tables, calls["read_query_catalog_pages"], calls["read_query_catalog"])
                     for tables in (old, old + ["cdp_neighbor"])]
        with mock.patch.object(self.source.SourceTree, "version", side_effect=["1.0.7", "1.0.8"]), \
                mock.patch.object(self.source, "public_contract", side_effect=contracts):
            result = self.source.compare(self.source.ROOT, None, from_version="1.0.7", to_version="1.0.8")
        self.assertEqual(result["declaration"], "api-changes-1.0.7-1.0.8.json")
        self.assertEqual(result["definitions"]["result"], "PASS", result)
        self.assertEqual(result["responses"]["result"], "PASS", result)

    def test_table_addition_needs_the_exact_reviewed_enum(self):
        def capture(tables):
            return mcp(with_tool("switch_read", **{"inputSchema.properties.table": {"type": "string", "enum": tables}}))

        old = ["interface", "route"]
        new = old + ["system_support"]
        before, after = capture(old), capture(new)
        result = self.compare(before, after, 1)
        self.assertIn("undeclared: ['switch_read definition changed_keys /inputSchema/properties/table/enum']",
                      result["definitions"]["detail"])
        self.declare([{"tool": "switch_read", "kind": "definition", "reason": "Add the Linux table.",
                       "changed_keys": keys(inputSchema__properties__table__enum=new)}])
        self.compare(before, after, 0)
        result = self.compare(before, capture(old + ["unknown_table"]), 1)
        self.assertIn("different value: ['switch_read definition", result["definitions"]["detail"])
        self.assertIn("stale declaration: ['switch_read definition", self.compare(after, after, 1)["definitions"]["detail"])

    def test_non_switch_input_on_a_continuation_page(self):
        def capture(kind):
            data = mcp(with_tool("ssh_read", **{"inputSchema.properties.target.type": kind}))
            calls = data["calls"]
            result = calls["tools/list"]["reply"]["result"]
            tail = result["tools"][2:]
            result.update(tools=result["tools"][:2], nextCursor="next")
            calls["tools/list_pages"] = [{"reply": {"result": {"tools": tail}}}]
            return data

        before, after = capture("string"), capture("integer")
        self.assertIn("ssh_read definition changed_keys /inputSchema/properties/target/type",
                      self.compare(before, after, 1)["definitions"]["detail"])
        self.declare([{"tool": "ssh_read", "kind": "definition", "reason": "Change the argument type.",
                       "changed_keys": keys(inputSchema__properties__target__type="integer")}])
        self.compare(before, after, 0)
        del before["calls"]["tools/list_pages"]
        self.assertIn("next page was not captured", self.compare(before, after, 1)["definitions"]["detail"])

    def test_missing_input_schema_on_both_sides_is_not_parity(self):
        data = mcp(with_tool("admin_status", inputSchema=None))
        self.assertIn("admin_status", self.compare(data, data, 1)["definitions"]["detail"])

    def test_missing_last_catalogue_page_on_either_side_fails(self):
        missing = mcp()
        missing["calls"]["read_query_catalog_pages"].pop()
        for before, after in ((missing, mcp()), (mcp(), missing)):
            self.assertIn("last page announces", self.compare(before, after, 1)["responses"]["detail"])

    def test_explicit_declaration_must_exist_parse_and_match_the_pair(self):
        self.declaration.unlink()
        data = mcp()
        for raw, message in (
            (None, "missing API change declaration"),
            ("{", "declaration is not JSON: Expecting property name enclosed in double quotes: line 1 column 2 (char 1)"),
            ('{"from":"1.0.7","to":"1.0.8","changes":[]}', "declaration is for 1.0.7 -> 1.0.8, not 1.0.26 -> 1.0.27"),
        ):
            with self.subTest(raw=raw):
                if raw:
                    self.declaration.write_text(raw)
                result = self.compare(data, data, 1)
                for check in ("definitions", "responses"):
                    self.assertEqual(result[check]["result"], "FAIL")
                    self.assertEqual(result[check]["detail"].partition("; declaration: ")[2], message)


if __name__ == "__main__":
    unittest.main()
