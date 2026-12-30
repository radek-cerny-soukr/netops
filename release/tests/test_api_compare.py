import ast
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "release"))
sys.path.insert(0, str(ROOT))
import api_compare  # noqa: E402
from git_tree import Tree  # noqa: E402
from release.acceptance.verify_state import load_api_changes  # noqa: E402

FIXTURES = HERE / "fixtures" / "docs-gate"
TOOL = ROOT / "release" / "api_compare.py"
GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
ENROLLMENT = "components/netops-admin/src/netops_admin/enrollment.py"
CHANGESET = Path(api_compare.SERVERS[2][1]).parent / "changeset"
SOURCES = [path for _, path in api_compare.SERVERS] + [api_compare.PROXY, api_compare.WORKER, api_compare.PROMPTS,
                                                         api_compare.GATEWAY, api_compare.LOCK, ENROLLMENT,
                                                         CHANGESET / "__init__.py"]


def snapshot(version):
    return json.loads((FIXTURES / ("api-%s.json" % version)).read_text(encoding="utf-8"))


def declared(old, new):
    document = json.loads((ROOT / "release" / "acceptance" / ("api-changes-%s-%s.json" % (old, new))).read_text())
    return {(item["tool"], item["kind"]) for item in document["changes"] if item["kind"] != "response"}


GATEWAY_REGISTRATION = "mcp:registration:gateway"
GATEWAY_REGISTRATION_1022 = (  # registrations() of src/netops/gateway.py at v1.0.22
    "d80a010c38b269d97fd39d55ca8ce44fc2086328f3c5a17de15d1ae32f389dcd")


def declared_registrations(old, new):
    path = ROOT / "release" / "acceptance" / ("api-changes-%s-%s.json" % (old, new))
    return json.loads(path.read_text()).get("source_registrations", {}) if path.is_file() else {}


def api_gate(before, after, old, new, tree):
    """FAIL rows of the comparison of two snapshots against the declaration old -> new of the compared tree."""
    path, entries = api_compare.declaration(tree, None, old, new)
    return [row for row in api_compare.check_declaration(api_compare.compare(before, after), entries, path)
            if row[0] == "FAIL"]


def declaration_chain(tree, first):
    """Release pairs from `first` up to the API version of the tested tree: (old, new) for every release between."""
    last = api_compare.api_version(tree)
    links = {}
    for name in tree.files("release/acceptance"):
        match = re.fullmatch(r"api-changes-(\d+\.\d+\.\d+)-(\d+\.\d+\.\d+)\.json", name)
        if match:
            old, new = match.groups()
            if api_compare.version_key(old) < api_compare.version_key(new) <= api_compare.version_key(last):
                links.setdefault(old, []).append(new)
    pairs = []
    current = first
    while current != last:
        targets = links.get(current, [])
        if not targets:
            raise AssertionError(f"missing API change declaration from {current} towards {last}")
        if len(targets) != 1:
            raise AssertionError(f"ambiguous API change declarations from {current}: {targets}")
        new, = targets
        pairs.append((current, new))
        current = new
    return pairs


def chain_gate(before, after, first, tree):
    """FAIL rows of the comparison of a release snapshot with the tested tree against every declaration of the
    releases between them: a change of a later release is declared in its own pair, never in an earlier one."""
    declared, paths = {}, []
    for old, new in declaration_chain(tree, first):
        path, entries = api_compare.declaration(tree, None, old, new)
        if entries is None:
            return [("FAIL", "missing API change declaration " + path)]
        paths.append(path)
        for key, items in entries.items():
            declared.setdefault(key, []).extend(items)
    return [row for row in api_compare.check_declaration(api_compare.compare(before, after), declared,
                                                         " or ".join(paths)) if row[0] == "FAIL"]


def has_tag(tag):
    return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet",
                           f"refs/tags/{tag}^{{commit}}"], capture_output=True).returncode == 0


class ReleasedApi(unittest.TestCase):
    """Source snapshots of the release tags against the reviewed declarations of the same upgrades."""

    @classmethod
    def setUpClass(cls):
        cls.current = api_compare.snapshot(Tree(ROOT))

    def test_disclosure_success_response_contract_covers_published_tools(self):
        path = ROOT / "release/acceptance/api-changes-1.0.19-1.0.20.json"
        _, problems, info = load_api_changes(path, {"FROM_VERSION": "1.0.19", "TO_VERSION": "1.0.20"})
        self.assertEqual(problems, [])
        declared = info["successful_responses"]
        tree = Tree(ROOT)
        tools = {name for name, tool in self.current["api"].items()
                 if tool["source"] in {"helper", "helper-proxy", "auditor", "admin"}}
        auditor = ast.parse(tree.text(dict(api_compare.SERVERS)["auditor"]))
        tools.add(ast.literal_eval(api_compare._assignments(auditor)["DELEGATED_TOOL_NAME"].value))
        self.assertEqual(set(declared["tools"]), tools - {"ftp_list"})
        gateway = ast.parse(tree.text(api_compare.GATEWAY))
        projection = ast.literal_eval(api_compare._assignments(gateway)["PROJECTION_DEFAULTS"].value)
        self.assertEqual(set(declared["added_keys"]), {"/" + key for key in projection} | {
            "/security_modes/disclosure", "/security_modes/disclosure_source"})

    def test_fabric_engine_response_reasons_are_in_the_admin_contract(self):
        declaration = ROOT / "release" / "acceptance" / "api-changes-1.0.15-1.0.16.json"
        changes, problems, _ = load_api_changes(declaration, {"FROM_VERSION": "1.0.15", "TO_VERSION": "1.0.16"})
        self.assertEqual(problems, [])
        codes = {code for entry in changes for code in re.findall(r"\bfabric_engine_[a-z_]+\b", entry["reason"])}
        self.assertEqual(codes, {
            "fabric_engine_account_login_unverified", "fabric_engine_account_recovery_unverified",
            "fabric_engine_account_still_present", "fabric_engine_account_usm_changed",
            "fabric_engine_management_unverified", "fabric_engine_system_id_unverified",
            "fabric_engine_pair_failed", "fabric_engine_timer_unreadable",
        })
        documentation = (ROOT / "docs" / "admin-configuration.md").read_text(encoding="utf-8")
        for code in codes:
            with self.subTest(code=code):
                self.assertIn(f"| `{code}` |", documentation)

    def test_1013_has_the_documented_50_tools(self):
        api = snapshot("1.0.13")["api"]
        tools = [name for name, item in api.items() if item["source"] in ("helper", "auditor", "admin", "helper-proxy")]
        self.assertEqual(len(tools), 50)  # notes 1.0.13: 50 MCP tools (32 Helper, 8 Auditor and 10 Admin)
        counts = {role: sum(1 for item in api.values() if item["source"] == role) for role in ("helper", "auditor", "admin")}
        self.assertEqual(counts, {"helper": 31, "auditor": 8, "admin": 10})  # + target_scope of the Helper proxy
        self.assertEqual(sum(1 for name in api if name.startswith("prompt:")), 5)

    def test_source_changes_1012_to_1013_equal_the_declaration(self):
        changes = api_compare.compare(snapshot("1.0.12"), snapshot("1.0.13"))
        tools = {(c["object"], c["kind"]) for c in changes if ":" not in c["object"]}
        self.assertEqual(tools, declared("1.0.12", "1.0.13"))
        parts = {c["object"]: c["parts"] for c in changes}
        self.assertEqual(parts["audit_status"], ["parameters(+platform)"])
        self.assertEqual(parts["admin_schema_apply"], ["description", "parameters(+expected_plan_sha256)"])
        self.assertEqual(parts["mcp:capabilities"], ["pins(fastmcp 4.1.3 -> 4.2.4, mcp 2.2.0 -> 2.3.0)"])
        rows = api_compare.check_declaration(changes, declared("1.0.12", "1.0.13"), "declaration")
        self.assertEqual([r for r in rows if r[0] == "FAIL"], [])

    def test_source_changes_1011_to_1012_equal_the_declaration(self):
        changes = api_compare.compare(snapshot("1.0.11"), snapshot("1.0.12"))
        tools = {(c["object"], c["kind"]) for c in changes if ":" not in c["object"]}
        self.assertEqual(tools, declared("1.0.11", "1.0.12"))
        self.assertEqual(len([t for t in tools if t[1] == "added"]), 8)

    def test_admin_source_without_slots_keeps_released_tools_and_adds_submission(self):
        admin = ROOT / api_compare.SERVERS[2][1]
        source = admin.read_text(encoding="utf-8")
        released = {name: item for name, item in snapshot("1.0.13")["api"].items() if item["source"] == "admin"}
        unslotted = api_compare.server_tools("admin", source, read_text=lambda path: None)
        added = {tool for tool, kind in declared("1.0.15", "1.0.16")
                 if kind == "added" and tool.startswith("admin_")}
        self.assertEqual(set(unslotted), set(released) | added)
        changes = api_compare.compare({"api": released}, {"api": unslotted})
        # every later definition change of an Admin tool is declared too (1.0.19: admin_gate of admin_schema_*)
        allowed = set().union(*(declared(old, new) for old, new in (
            ("1.0.13", "1.0.14"), ("1.0.14", "1.0.15"), ("1.0.15", "1.0.16"), ("1.0.16", "1.0.17"),
            ("1.0.17", "1.0.18"), ("1.0.18", "1.0.19"))))
        rows = api_compare.check_declaration(changes, allowed, "declaration")
        self.assertEqual([row for row in rows if row[0] == "FAIL"], [])
        self.assertEqual(api_compare.digest(api_compare.registrations(source)),
                         snapshot("1.0.13")["api"]["mcp:registration:admin"]["definition"])

    def test_1016_declaration_pins_the_registered_admin_status_description(self):
        source = (ROOT / api_compare.SERVERS[2][1]).read_text(encoding="utf-8")
        tools = api_compare.server_tools("admin", source, read_text=lambda path: (ROOT / path).read_text(encoding="utf-8"))
        path = ROOT / "release" / "acceptance" / "api-changes-1.0.15-1.0.16.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        entry = next(item for item in document["changes"] if item["tool"] == "admin_status")
        self.assertIn("changeset_id", tools["admin_status"]["parameters"])
        self.assertEqual(tools["admin_status"]["description"], entry["changed_keys"]["/description"]["sha256"])

    def test_registered_tool_descriptions_match_latest_declarations(self):
        tree = Tree(ROOT)
        expected = {}
        for old, new in (("1.0.15", "1.0.16"), ("1.0.16", "1.0.17"), ("1.0.17", "1.0.18"), ("1.0.18", "1.0.19"),
                         ("1.0.19", "1.0.20"), ("1.0.20", "1.0.21"), ("1.0.21", "1.0.22"),
                         *declaration_chain(tree, "1.0.27")):
            path = ROOT / "release" / "acceptance" / f"api-changes-{old}-{new}.json"
            self.assertTrue(path.is_file(), path)
            entries, problems, _ = load_api_changes(path, {"FROM_VERSION": old, "TO_VERSION": new})
            self.assertEqual(problems, [], path)
            for entry in entries:
                description = entry.get("changed_keys", {}).get("/description")
                if entry["kind"] == "definition" and description:
                    expected[entry["tool"]] = description["sha256"]

        tools = {}
        for role, source in api_compare.SERVERS:
            tools.update(api_compare.server_tools(role, tree.text(source), read_text=tree.text))
        for name, sha256 in expected.items():
            with self.subTest(tool=name):
                self.assertIn(name, tools)
                self.assertEqual(tools[name]["description"], sha256)

    def test_1020_declares_the_strict_disclosure_parameter_of_every_helper_and_auditor_tool(self):
        path = ROOT / "release" / "acceptance" / "api-changes-1.0.19-1.0.20.json"
        entries, problems, _ = load_api_changes(path, {"FROM_VERSION": "1.0.19", "TO_VERSION": "1.0.20"})
        self.assertEqual(problems, [])
        tools = {}
        for role, source in api_compare.SERVERS[:2]:
            tools.update(api_compare.server_tools(role, (ROOT / source).read_text(encoding="utf-8")))
        taking = {name for name, item in tools.items() if "disclosure" in item["parameters"]}
        self.assertEqual(taking, set(tools))
        # one declared schema for all of them: the parameter is declared with the same annotation everywhere
        self.assertEqual(len({item["parameters"]["disclosure"] for item in tools.values()}), 1)
        disclosure = [item for item in entries if "/inputSchema/properties/disclosure" in item.get("added_keys", {})]
        self.assertEqual({item["tool"] for item in disclosure}, taking)
        self.assertEqual({item["kind"] for item in disclosure}, {"definition"})
        self.assertEqual(len({item["added_keys"]["/inputSchema/properties/disclosure"]["sha256"] for item in disclosure}), 1)

    def test_source_api_of_1022_against_the_tested_tree(self):
        # the tag v1.0.22 is fetched by the CI tooling job; a source archive has no tag and may skip, the CI must not
        if not has_tag("v1.0.22"):
            if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
                self.fail("the release tag v1.0.22 is missing in CI (git fetch --no-tags --depth=1 origin "
                          "refs/tags/v1.0.22:refs/tags/v1.0.22)")
            self.skipTest("needs the release tag v1.0.22 (git fetch --no-tags --depth=1 origin "
                          "refs/tags/v1.0.22:refs/tags/v1.0.22); a source archive has none")
        released, tree = Tree(ROOT, "v1.0.22"), Tree(ROOT)
        before, after = api_compare.snapshot(released), self.current
        # fixed sample of 1.0.22: the two tool descriptions declared for it
        declared_1022 = declared("1.0.21", "1.0.22")
        self.assertEqual(declared_1022, {("admin_apply", "definition"), ("admin_preview", "definition")})
        document = json.loads((ROOT / "release" / "acceptance" / "api-changes-1.0.21-1.0.22.json").read_text())
        for item in document["changes"]:
            self.assertEqual(before["api"][item["tool"]]["description"], item["changed_keys"]["/description"]["sha256"])
        # fixed sample of the registration of 1.0.22 (gateway): the pinned digest does not come from the list of
        # sources of the tool under test, and the comparison of the tested tree must give exactly what the
        # declarations from 1.0.22 -> 1.0.23 up to the tested version say about it
        self.assertEqual(before["api"][GATEWAY_REGISTRATION]["definition"], GATEWAY_REGISTRATION_1022)
        chain = declaration_chain(tree, "1.0.22")
        self.assertEqual(chain[0], ("1.0.22", "1.0.23"))
        declared_gateway = any("gateway" in declared_registrations(old, new) for old, new in chain)
        expected = [GATEWAY_REGISTRATION] if declared_gateway else []
        self.assertEqual([c["object"] for c in api_compare.compare(before, after) if c["object"] == GATEWAY_REGISTRATION],
                         expected)
        # the comparison itself is the gate: every change of the tree against 1.0.22 must be declared for the release
        # that made it (1.0.22 -> 1.0.23, ..., the pair of the tested version)
        self.assertEqual(chain_gate(before, after, "1.0.22", tree), [])

    def test_a_change_of_a_later_release_is_declared_in_its_own_pair_only(self):
        """The gate of a release snapshot takes the declarations of every later pair and nothing else."""
        before = {"api": {"tool_a": {"source": "admin", "description": "a"}}}
        after = {"api": {"tool_a": {"source": "admin", "description": "b"}}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "release" / "acceptance").mkdir(parents=True)
            (root / "CHANGELOG.md").write_text("# Changelog\n\n## 1.0.3 - TODO(release-date)\n", encoding="utf-8")
            (root / "pyproject.toml").write_text('[project]\nname = "netops"\nversion = "1.0.2"\n',
                                                 encoding="utf-8")
            declarations = {("1.0.1", "1.0.2"): [], ("1.0.2", "1.0.3"): [{"tool": "tool_a", "kind": "definition",
                                                                           "reason": "Changed in 1.0.3.",
                                                                           "removed_keys": ["/description"]}]}
            for (old, new), changes in declarations.items():
                (root / "release" / "acceptance" / ("api-changes-%s-%s.json" % (old, new))).write_text(
                    json.dumps({"from": old, "to": new, "changes": changes}), encoding="utf-8")
            tree = Tree(root)
            self.assertEqual(declaration_chain(tree, "1.0.1"), [("1.0.1", "1.0.2"), ("1.0.2", "1.0.3")])
            # the first pair alone (the former gate) does not declare it, the chain does
            self.assertEqual(len(api_gate(before, after, "1.0.1", "1.0.2", tree)), 1)
            self.assertEqual(chain_gate(before, after, "1.0.1", tree), [])
            (root / "release" / "acceptance" / "api-changes-1.0.2-1.0.3.json").write_text(
                json.dumps({"from": "1.0.2", "to": "1.0.3", "changes": []}), encoding="utf-8")
            self.assertEqual(len(chain_gate(before, after, "1.0.1", tree)), 1)

    def test_declaration_chain_follows_transfer_order(self):
        tree = Tree(ROOT)
        order = [item["version"] for item in json.loads((HERE / "fixtures/transfer-order.json").read_text())]
        self.assertEqual(order[-1], tree.version())
        self.assertEqual(declaration_chain(tree, order[0]), list(zip(order, order[1:])))

    def test_candidate_chain_ignores_future_and_reverse_links_and_rejects_shortcuts(self):
        current = Tree(ROOT).version()
        series, patch = current.rsplit(".", 1)
        older, previous, future = (f"{series}.{int(patch) + delta}" for delta in (-2, -1, 1))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pyproject.toml").write_text(f'[project]\nversion = "{current}"\n')
            folder = root / "release" / "acceptance"
            folder.mkdir(parents=True)
            expected = [(older, previous), (previous, current)]
            for old, new in [*expected, (previous, future), (previous, older)]:
                (folder / f"api-changes-{old}-{new}.json").write_text(
                    json.dumps({"from": old, "to": new, "changes": []}))
            self.assertEqual(declaration_chain(Tree(root), older), expected)
            (folder / f"api-changes-{older}-{current}.json").write_text(
                json.dumps({"from": older, "to": current, "changes": []}))
            with self.assertRaisesRegex(AssertionError, "ambiguous API change declarations"):
                declaration_chain(Tree(root), older)

    def test_missing_declaration_link(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pyproject.toml").write_text('version = "1.0.3"\n')
            with self.assertRaisesRegex(AssertionError, "missing API change declaration from 1.0.2"):
                declaration_chain(Tree(root), "1.0.2")

    def test_minor_declaration_link(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pyproject.toml").write_text('version = "1.1.0"\n')
            folder = root / "release" / "acceptance"
            folder.mkdir(parents=True)
            (folder / "api-changes-1.0.25-1.1.0.json").write_text(
                json.dumps({"from": "1.0.25", "to": "1.1.0", "changes": []}))
            self.assertEqual(declaration_chain(Tree(root), "1.0.25"), [("1.0.25", "1.1.0")])

    def test_reviewed_reason_changes_are_directional(self):
        path, entries = api_compare.declaration(Tree(ROOT), None, "1.0.24", "1.0.25")
        changes = [{"object": "reason:page_limit", "kind": "removed"},
                   {"object": "reason:target_missing", "kind": "added"},
                   {"object": "reason:page_limit", "kind": "added"}]
        rows = api_compare.check_declaration(changes, entries, path)
        reasons = [message for level, message in rows if level == "INFO" and message.startswith("reason code")
                   and "is declared" not in message]
        self.assertEqual(len(reasons), 1)
        self.assertIn("page_limit added", reasons[0])

    def test_reason_code_declarations_are_keyed_by_operation(self):
        path, entries = api_compare.declaration(Tree(ROOT), None, "1.0.24", "1.0.25")
        codes = {name for name, _ in entries if "reason:" in name}
        self.assertIn("capture:reason:invalid_response", codes)
        self.assertIn("admin_undo:reason:unknown_change_id", codes)
        self.assertFalse(any(name.startswith("reason:") for name in codes))
        # One code declared for two operations stays two declarations, and both operations are named.
        document = {"from": "1.0.24", "to": "1.0.25", "changes": [], "behavior": [
            {"operation": operation, "aspect": "rejection", "point": "reason_codes", "before": [],
             "after": ["shared_code"], "reason": "Shared code."} for operation in ("capture", "admin_undo")]}
        with tempfile.TemporaryDirectory() as directory:
            declaration = Path(directory) / "api-changes.json"
            declaration.write_text(json.dumps(document), encoding="utf-8")
            path, entries = api_compare.declaration(Tree(ROOT), str(declaration), "1.0.24", "1.0.25")
        self.assertEqual({key for key in entries}, {("capture:reason:shared_code", "added"),
                                                   ("admin_undo:reason:shared_code", "added")})
        rows = api_compare.check_declaration(
            [{"object": "reason:shared_code", "kind": "added", "documentation": ["docs/guide.md:7"]}], entries, path)
        self.assertEqual(rows, [("INFO", "reason code shared_code added is declared for admin_undo, capture; "
                                         "review the documentation that names it: docs/guide.md:7")])

    def test_declared_reason_code_without_such_change_is_reported(self):
        path, entries = api_compare.declaration(Tree(ROOT), None, "1.0.24", "1.0.25")
        changes = [{"object": "reason:" + code, "kind": "added", "documentation": []}
                   for code in ("target_missing", "backup_failed", "invalid_response", "unconfirmed_write",
                                "invalid_change_id")]
        rows = api_compare.check_declaration(changes, entries, path)
        missing = [message for level, message in rows
                   if message.startswith("reason code") and "shows no such change" in message]
        self.assertEqual(missing, [
            "reason code page_limit removed is declared for capture, but the comparison shows no such change. "
            "A removed code can still be used by another operation; check the declaration.",
            "reason code unknown_change_id added is declared for admin_undo, but the comparison shows no such "
            "change. Check the declaration.",
            "reason code unspecified_refusal removed is declared for admin_undo, but the comparison shows no such "
            "change. A removed code can still be used by another operation; check the declaration."])
        self.assertTrue(all(level == "INFO" for level, message in rows if message.startswith("reason code")))
        declared = [message for level, message in rows if "invalid_response added is declared" in message]
        self.assertEqual(declared, ["reason code invalid_response added is declared for capture; review the "
                                    "documentation that names it: not named in README, docs or the release notes"])

    def test_candidate_declaration_of_this_tree_is_in_the_changelog(self):
        tree = Tree(ROOT)
        path, entries, document = api_compare.read_declaration(tree, None, "1.0.24", "1.0.25", source=True)
        self.assertEqual(api_compare.candidate_declaration_rows(tree, path, document, entries, "1.0.24", "1.0.25"),
                         [])
        # Each declared reason code is named in the CHANGELOG section of the release; the capture codes in the
        # entry of the state capture reasons.
        section = next(part for part in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").split("\n## ")
                       if part.startswith("1.0.25 - "))
        entry = next(line for line in section.splitlines() if line.startswith("- State capture reports"))
        for code in ("page_limit", "target_missing", "backup_failed", "invalid_response", "unconfirmed_write"):
            self.assertIn(f"`{code}`", entry)
        changelog = tree.text("CHANGELOG.md").replace("`invalid_response`", "`other`")
        tree.text = lambda name, original=tree.text: changelog if name == "CHANGELOG.md" else original(name)
        self.assertEqual(api_compare.candidate_declaration_rows(tree, path, document, entries, "1.0.24", "1.0.25"),
                         [("FAIL", "capture:reason:invalid_response is missing from CHANGELOG.md for 1.0.25")])

    def test_1024_declaration_loads(self):
        path = ROOT / "release/acceptance/api-changes-1.0.23-1.0.24.json"
        _, problems, _ = load_api_changes(path, {"FROM_VERSION": "1.0.23", "TO_VERSION": "1.0.24"})
        self.assertEqual(problems, [])

    def test_catalogue_response_pins_paths_and_values_including_slots(self):
        catalog = api_compare.catalog_snapshot(Tree(ROOT))
        before = json.loads(json.dumps(catalog))
        slot = "/query_metadata/fortinet/interface_details/parameters/interface/kind"
        before["query_metadata"]["fortinet"]["interface_details"]["parameters"]["interface"]["kind"] = "changed"
        change, rows = api_compare.catalog_change(before, catalog, {})
        self.assertIn("changed " + slot, change["parts"])
        self.assertTrue(any(status == "FAIL" and slot in message for status, message in rows))
        value = catalog["query_metadata"]["fortinet"]["interface_details"]["parameters"]["interface"]["kind"]
        digest = hashlib.sha256(json.dumps(value).encode()).hexdigest()
        for sha, expected in (("0" * 64, value), (digest, "changed"), (digest, value)):
            with self.subTest(sha=sha, expected=expected):
                entry = {"changed_keys": {slot: {"sha256": sha, "value": expected}}}
                declaration = {("read_query_catalog", "response"): [entry]}
                _, rows = api_compare.catalog_change(before, catalog, declaration)
                failures = [message for status, message in rows if status == "FAIL"]
                self.assertEqual(failures, [] if (sha, expected) == (digest, value) else
                                 ["read_query_catalog value differs from declaration at " + slot])

    def test_catalogue_rejects_unfulfilled_changes_and_keeps_import_path_stable(self):
        entry = {"added_keys": {"/new": {}}, "changed_keys": {"/total": {}}, "removed_keys": ["/old"]}
        declaration = {("read_query_catalog", "response"): [entry]}
        catalog = {"total": 1, "old": []}
        _, rows = api_compare.catalog_change(catalog, catalog, declaration)
        self.assertCountEqual(rows, [
            ("FAIL", "read_query_catalog has no declared added change at /new"),
            ("FAIL", "read_query_catalog has no declared changed change at /total"),
            ("FAIL", "read_query_catalog has no declared removed change at /old"),
        ])
        paths = sys.path.copy()
        api_compare.catalog_change(catalog, catalog, declaration)
        self.assertEqual(sys.path, paths)

    def test_1021_declaration_loads(self):
        path = "release/acceptance/api-changes-1.0.20-1.0.21.json"
        entries, problems, _ = load_api_changes(ROOT / path, {"FROM_VERSION": "1.0.20", "TO_VERSION": "1.0.21"})
        self.assertEqual(problems, [])
        self.assertTrue(entries)

    def test_1016_source_registrations_are_compared_only_as_source(self):
        tree = Tree(ROOT)
        path = "release/acceptance/api-changes-1.0.15-1.0.16.json"
        changes = [{"object": "mcp:registration:" + role, "kind": "definition", "parts": ["definition"]}
                   for role in ("gateway", "worker")]
        _, source = api_compare.declaration(tree, path, "1.0.15", "1.0.16")
        _, captures = api_compare.declaration(tree, path, "1.0.15", "1.0.16", source=False)
        self.assertFalse(any(row[0] == "FAIL" for row in api_compare.check_declaration(changes, source, path)))
        self.assertTrue(all((change["object"], change["kind"]) not in captures for change in changes))

    def test_1016_declares_the_ruckus_undo_impact_in_both_tools(self):
        source = (ROOT / api_compare.SERVERS[2][1]).read_text(encoding="utf-8")
        tools = api_compare.server_tools("admin", source)
        path = ROOT / "release" / "acceptance" / "api-changes-1.0.15-1.0.16.json"
        entries = {item["tool"]: item for item in json.loads(path.read_text(encoding="utf-8"))["changes"]}
        for name in ("admin_undo_preview", "admin_undo"):
            with self.subTest(tool=name):
                self.assertIn("endpoint_impact", tools[name]["parameters"])
                self.assertEqual(entries[name]["kind"], "definition")
                self.assertEqual(set(entries[name]["added_keys"]), {"/inputSchema/properties/endpoint_impact"})
                self.assertEqual(tools[name]["description"], entries[name]["changed_keys"]["/description"]["sha256"])

    def test_missing_declaration_entry_fails(self):
        changes = api_compare.compare(snapshot("1.0.12"), snapshot("1.0.13"))
        partial = declared("1.0.12", "1.0.13") - {("audit_status", "definition")}
        rows = api_compare.check_declaration(changes, partial, "api-changes-1.0.12-1.0.13.json")
        self.assertIn(("FAIL", "audit_status definition is not declared in api-changes-1.0.12-1.0.13.json"), rows)
        self.assertEqual(api_compare.check_declaration(changes, None, "x.json")[0][0], "FAIL")
        self.assertEqual(api_compare.check_declaration([], None, "x.json"), [])

    def test_definition_or_response_without_keys_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            for kind in ("definition", "response"):
                path = Path(temporary) / (kind + ".json")
                path.write_text(json.dumps({"from": "1.0.0", "to": "1.0.1", "changes": [
                    {"tool": "admin_apply", "kind": kind, "reason": "behaviour only"}]}), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "invalid item admin_apply " + kind):
                    api_compare.declaration(None, str(path), "1.0.0", "1.0.1")
                path.write_text(json.dumps({"from": "1.0.0", "to": "1.0.1", "changes": [
                    {"tool": "admin_apply", "kind": kind, "reason": "new key",
                     "added_keys": {"/x": {"sha256": "0" * 64}}}]}), encoding="utf-8")
                self.assertIn((("admin_apply", kind)), api_compare.declaration(None, str(path), "1.0.0", "1.0.1")[1])

    def test_declared_change_without_source_change_is_information(self):
        rows = api_compare.check_declaration([], {("network_overview", "added")}, "d.json")
        self.assertEqual([r[0] for r in rows], ["INFO"])


class AdminDescriptions(unittest.TestCase):
    adapter = api_compare.CORE + "/plugins/cs/adapter/acli.py"

    def test_adapter_edit_changes_only_the_affected_description(self):
        tree = Tree(ROOT)
        source = tree.text(dict(api_compare.SERVERS)["admin"])
        adapter = tree.text(self.adapter)
        before = api_compare.server_tools("admin", source, tree.text)
        for tool, fragment in (
            ("admin_apply", "Cisco BGP soft refresh returns"),
            ("admin_preview", "An explicit NX-OS impact check"),
            ("admin_changeset_preview", "Cisco checkpoints and upgrades"),
        ):
            with self.subTest(tool=tool):
                self.assertIn(fragment, adapter)
                edited = adapter.replace(fragment, "Changed " + fragment, 1)
                after = api_compare.server_tools("admin", source,
                                                 lambda path: edited if path == self.adapter else tree.text(path))
                self.assertEqual(api_compare.compare({"api": before}, {"api": after}),
                                 [{"object": tool, "kind": "definition", "parts": ["description"]}])

    def test_invalid_adapter_fragments_fail(self):
        for expression, adapter in (
            ('parts["x"]', 'other = {"x": "text"}'),
            ('parts["missing"]', 'mcp_server__admin_apply = {"x": "text"}'),
            ('parts[key()]', 'mcp_server__admin_apply = {"x": "text"}'),
            ('parts["x"]', 'mcp_server__admin_apply = {"x": build()}'),
            ('parts["x"]', 'mcp_server__admin_apply = {"x": 42}'),
            ('parts["x"]', 'mcp_server__admin_apply = "text"'),
        ):
            with self.subTest(expression=expression, adapter=adapter), self.assertRaises(ValueError):
                source = ("parts = _acli().mcp_server__admin_apply\n"
                          f"@mcp.tool(description={expression})\ndef tool(): pass")
                api_compare.server_tools("admin", source, {self.adapter: adapter}.get)

        source = '@mcp.tool(description=_acli().mcp_server__CHANGESET_PREVIEW_DESCRIPTION)\ndef tool(): pass'
        for value in ("build()", "42"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                adapter = "mcp_server__CHANGESET_PREVIEW_DESCRIPTION = " + value
                api_compare.server_tools("admin", source, {self.adapter: adapter}.get)

    def test_unresolved_adapter_reference_changes_the_digest(self):
        source = ('parts = _acli().mcp_server__admin_preview\n'
                  '@mcp.tool(description="Plan " + parts["x"])\ndef tool(): pass')
        read_text = {self.adapter: 'mcp_server__admin_preview = {"x": "changes"}'}.get
        expected = api_compare.digest("Plan changes")
        self.assertEqual(api_compare.server_tools("admin", source, read_text)["tool"]["description"], expected)
        for code, reader in ((source, {}.get), (source.replace("_acli()", "_acli(arg)"), read_text),
                             (source.replace("admin_preview", "unknown"), read_text)):
            with self.subTest(code=code):
                self.assertNotEqual(api_compare.server_tools("admin", code, reader)["tool"]["description"], expected)


class SourceTree(unittest.TestCase):
    """The real server sources of this tree in a Git repository, then one change at a time."""

    @classmethod
    def setUpClass(cls):
        # The tagged release never varies. Copy its working tree and Git
        # metadata together so even tests that delete tags stay isolated.
        cls.template = repo = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        for path in SOURCES:
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, repo / path)
        (repo / "pyproject.toml").write_text('[project]\nname = "netops"\nversion = "1.0.13"\n')
        (repo / "docs").mkdir()
        (repo / "docs" / "guide.md").write_text("Use `helper_status` first.\n\nThen `admin_status`.\n\n"
                                                "| `enrollment_required` | Enroll the device. |\n")
        (repo / "docs" / "changelog-archive.md").write_text("`helper_status` in an old release.\n")
        for args in (("init", "-q"), ("add", "-A"), ("commit", "-q", "-m", "release"), ("tag", "v1.0.13")):
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=GIT_ENV)
        cls.released = api_compare.snapshot(Tree(repo, "v1.0.13"))

    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(self.template, self.repo, dirs_exist_ok=True)
        self.base = copy.deepcopy(self.released)

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True, env=GIT_ENV)

    def edit(self, path, old, new):
        file = self.repo / path
        text = file.read_text(encoding="utf-8")
        self.assertIn(old, text, path)
        file.write_text(text.replace(old, new, 1), encoding="utf-8")

    def changes(self):
        return {c["object"]: (c["kind"], c["parts"]) for c in api_compare.compare(self.base, api_compare.snapshot(Tree(self.repo)))}

    def static_command(self):
        # The small source fixture only includes the modules needed for static API extraction.
        return [sys.executable, "-B", str(TOOL), "--root", str(self.repo), "--no-check-catalog"]

    def test_unchanged_tree(self):
        self.assertEqual(self.changes(), {})

    def test_snapshot_with_previous_fingerprints_requires_regeneration(self):
        path = self.repo / "previous.json"
        path.write_text(json.dumps({**self.base, "schema": "netops-api-source/2"}))
        args = [sys.executable, "-B", str(TOOL), "--root", str(self.repo), "--from-snapshot", str(path)]
        result = subprocess.run(args, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("--write-snapshot", result.stdout)
        self.assertIn("netops-api-source/3", result.stdout)

    def test_source_comparison_checks_catalogue_by_default(self):
        for path in (api_compare.CORE, api_compare.HELPER, "src/netops"):
            shutil.copytree(ROOT / path, self.repo / path, dirs_exist_ok=True)
        self.git("add", "-A")
        self.git("commit", "-qm", "complete source tree")
        path = self.repo / "changes.json"
        path.write_text(json.dumps({"changes": [{"tool": "read_query_catalog", "kind": "response",
                                                "removed_keys": ["/queries/fortinet/interface_details"]}]}))
        args = [sys.executable, "-B", str(TOOL), "--root", str(self.repo), "--from-ref", "HEAD",
                "--declaration", str(path), "--enforce"]
        result = subprocess.run(args, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("FAIL read_query_catalog has no declared removed change", result.stdout)
        skipped = subprocess.run(args + ["--no-check-catalog"], capture_output=True, text=True, timeout=120)
        self.assertEqual(skipped.returncode, 0, skipped.stdout + skipped.stderr)
        self.assertIn("WARN read_query_catalog", skipped.stdout)
        path.write_text(json.dumps({"changes": []}))
        self.edit(api_compare.CORE + "/plugins/ft/read/query_catalog/fortinet.py",
                  'Slot("interfaces", "fortios_interface")', 'Slot("interfaces", "fortios_physical_interface")')
        result = subprocess.run(args, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("FAIL read_query_catalog changed /query_metadata/fortinet/interface_details/"
                      "parameters/interface/kind is not declared", result.stdout)

    def test_same_timeout_moved_from_registry_to_core_has_no_api_diff(self):
        server = self.repo / api_compare.SERVERS[0][1]
        source = server.read_text(encoding="utf-8")
        self.assertIn("tools.DEFAULT_TIMEOUT_SECONDS", source)
        self.edit(api_compare.SERVERS[0][1], "from netops_core import tools",
                  "from netops_core import tools\nfrom . import registry")
        server.write_text(server.read_text(encoding="utf-8").replace(
            "tools.DEFAULT_TIMEOUT_SECONDS", "registry.DEFAULT_TIMEOUT_SECONDS"), encoding="utf-8")
        registry = self.repo / api_compare.HELPER / "registry.py"
        registry.write_text("DEFAULT_TIMEOUT_SECONDS = 45\n")
        before = api_compare.snapshot(Tree(self.repo))
        tools = self.repo / api_compare.CORE / "tools.py"
        tools.parent.mkdir(parents=True)
        registry.rename(tools)
        server.write_text(source, encoding="utf-8")
        self.assertEqual(api_compare.compare(before, api_compare.snapshot(Tree(self.repo))), [])

    def test_moved_helper_constants_are_compared_by_definition(self):
        core = "components/netops-core/src/netops_core/tools.py"
        (self.repo / core).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / core, self.repo / core)
        config = Path(core).parent / "config/__init__.py"
        (self.repo / config).parent.mkdir()
        shutil.copyfile(ROOT / config, self.repo / config)
        before = api_compare.snapshot(Tree(self.repo))
        self.edit(core, "DEFAULT_TIMEOUT_SECONDS = 45", "DEFAULT_TIMEOUT_SECONDS = 46")
        changes = api_compare.compare(before, api_compare.snapshot(Tree(self.repo)))
        self.assertEqual({row["object"] for row in changes}, {"history_capture", "topology"})
        self.assertTrue(any(status == "FAIL" for status, _ in api_compare.check_declaration(changes, {}, "empty")))
        self.edit(core, "DEFAULT_TIMEOUT_SECONDS = 46", "DEFAULT_TIMEOUT_SECONDS = 45")
        self.edit(config, "MAX_INVENTORY_GROUPS = 8", "MAX_INVENTORY_GROUPS = 9")
        self.assertIn("network_overview", {row["object"] for row in api_compare.compare(
            before, api_compare.snapshot(Tree(self.repo)))})

    def test_docstring_description_and_new_parameter(self):
        self.edit(api_compare.SERVERS[0][1], '"""Return internal Helper capabilities without contacting a device."""',
                  '"""Return internal Helper capabilities and limits without contacting a device."""')
        self.edit(api_compare.SERVERS[0][1], 'def helper_status(disclosure: Disclosure = "strict") ->',
                  'def helper_status(disclosure: Disclosure = "strict", verbose: bool = False) ->')
        self.assertEqual(self.changes(), {"helper_status": ("definition", ["description", "parameters(+verbose)"])})

    def test_decorator_description_and_added_tool(self):
        self.edit(api_compare.SERVERS[1][1], 'description="List the rules of the configured catalog',
                  'description="List every rule of the configured catalog')
        self.edit(api_compare.SERVERS[2][1], "\n@mcp.tool(\n", '\n@mcp.tool(name="admin_extra")\ndef admin_extra() -> dict:\n'
                  '    """Extra."""\n    return {}\n\n\n@mcp.tool(\n')
        self.assertEqual(self.changes(), {"list_rules": ("definition", ["description"]), "admin_extra": ("added", [])})

    def test_module_level_type_of_a_parameter(self):
        self.edit(api_compare.SERVERS[0][1], "OverviewTimeout = Annotated[int, Field(strict=True, ge=5, le=120)]",
                  "OverviewTimeout = Annotated[int, Field(strict=True, ge=5, le=180)]")
        # Every tool that uses the type changes with it (the multi-target tools share the overview types).
        self.assertEqual(self.changes(), {name: ("definition", ["types"])
                                          for name in ("network_overview", "history_capture", "topology")})

    def test_prompts_bridge_and_capability_pins(self):
        self.edit(api_compare.PROMPTS, "'Investigate slow applications through a FortiGate.'",
                  "'Investigate slow applications.'")
        self.edit(api_compare.WORKER, 'schema["additionalProperties"] = False', 'schema["additionalProperties"] = True')
        self.edit(api_compare.LOCK, "\nfastmcp==", "\nfastmcp==9.9.9 \\\n    # was ")
        changes = self.changes()
        self.assertEqual(changes["prompt:everything_slow"], ("definition", ["description"]))
        self.assertEqual(changes[api_compare.HELPER_BRIDGE], ("definition", ["definition"]))
        self.assertEqual(changes["mcp:capabilities"][0], "definition")
        self.assertIn("fastmcp", changes["mcp:capabilities"][1][0])

    def test_removed_prompt_registration_removes_the_prompts(self):
        # Review O4 finding 4: removing the registration of the Helper prompts in the gateway gave changes=0.
        self.edit(api_compare.GATEWAY, """    if "helper" in roles:
        from .prompts import register
        register(gateway)
        gateway.add_middleware(PromptArgumentsMiddleware())
""", "")
        changes = self.changes()
        prompts = sorted(name for name in changes if name.startswith("prompt:"))
        self.assertEqual(len(prompts), 5)
        self.assertEqual({changes[name][0] for name in prompts}, {"removed"})
        self.assertEqual(changes["mcp:registration:gateway"], ("definition", ["definition"]))
        proc = subprocess.run(self.static_command() + ["--from-ref", "v1.0.13", "--enforce"],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("api_compare: REMOVED prompt:everything_slow", proc.stdout)
        self.assertIn("api_compare=FAIL", proc.stdout)

    def test_registration_outside_decorators(self):
        self.edit(api_compare.GATEWAY, "gateway.add_tool(RemoteTool(name=descriptor[\"name\"]",
                  "gateway.add_tool(RemoteTool(name=descriptor[\"title\"]")
        self.assertEqual(self.changes(), {"mcp:registration:gateway": ("definition", ["definition"])})
        self.assertTrue(any("for descriptor in reply['tools']" in call and "add_tool" in call
                            for call in api_compare.registrations((self.repo / api_compare.GATEWAY).read_text())))

    def gate(self):
        tree = Tree(self.repo)
        return api_gate(self.base, api_compare.snapshot(tree), "1.0.13", "1.0.14", tree)

    def declare(self, changes, registrations=None):
        path = self.repo / "release" / "acceptance" / "api-changes-1.0.13-1.0.14.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"from": "1.0.13", "to": "1.0.14", "changes": changes,
                                    "source_registrations": registrations or {}}))

    def test_undeclared_description_change_fails_the_gate_and_the_declaration_passes_it(self):
        self.assertEqual(self.gate(), [])
        self.edit(api_compare.SERVERS[0][1], '"""Return internal Helper capabilities without contacting a device."""',
                  '"""Return internal Helper capabilities and limits without contacting a device."""')
        self.assertEqual(self.gate(), [("FAIL", "1 API changes but no declaration "
                                                "release/acceptance/api-changes-1.0.13-1.0.14.json")])
        self.declare([{"tool": "admin_status", "kind": "added", "reason": "Another change."}])
        self.assertEqual(self.gate(), [("FAIL", "helper_status definition is not declared in "
                                                "release/acceptance/api-changes-1.0.13-1.0.14.json")])
        self.declare([{"tool": "helper_status", "kind": "definition", "reason": "Longer description.",
                       "changed_keys": {"/description": {"sha256": "0" * 64}}}])
        self.assertEqual(self.gate(), [])

    def test_undeclared_added_and_removed_tools_fail_the_gate(self):
        self.edit(api_compare.SERVERS[2][1], "\n@mcp.tool(\n", '\n@mcp.tool(name="admin_extra")\ndef admin_extra() -> dict:\n'
                  '    """Extra."""\n    return {}\n\n\n@mcp.tool(\n')
        self.declare([{"tool": "admin_status", "kind": "definition", "reason": "Another change.",
                       "changed_keys": {"/description": {"sha256": "0" * 64}}}])
        self.assertEqual([row[1].split(" is not")[0] for row in self.gate()], ["admin_extra added"])
        self.declare([{"tool": "admin_extra", "kind": "added", "reason": "New tool."}])
        self.assertEqual(self.gate(), [])
        self.edit(api_compare.GATEWAY, """    if "helper" in roles:
        from .prompts import register
        register(gateway)
        gateway.add_middleware(PromptArgumentsMiddleware())
""", "")
        rows = [row[1].split(" is not")[0] for row in self.gate()]
        self.assertEqual(len(rows), 6, rows)  # the five prompts removed and the changed gateway registration
        self.assertIn("mcp:registration:gateway definition", rows)
        self.assertEqual(sum(row.endswith(" removed") for row in rows), 5)

    def test_changed_registration_with_the_same_name_fails_the_gate_unless_declared(self):
        self.assertEqual(self.base["api"][GATEWAY_REGISTRATION]["source"], "registration")
        self.edit(api_compare.GATEWAY, "gateway.add_tool(RemoteTool(name=descriptor[\"name\"]",
                  "gateway.add_tool(RemoteTool(name=descriptor[\"title\"]")
        after = api_compare.snapshot(Tree(self.repo))
        self.assertEqual(after["api"][GATEWAY_REGISTRATION]["source"], "registration")
        self.assertNotEqual(after["api"][GATEWAY_REGISTRATION], self.base["api"][GATEWAY_REGISTRATION])
        self.assertEqual(self.gate(), [("FAIL", "1 API changes but no declaration "
                                                "release/acceptance/api-changes-1.0.13-1.0.14.json")])
        self.declare([], {"worker": "Another source."})
        self.assertEqual(self.gate(), [("FAIL", GATEWAY_REGISTRATION + " definition is not declared in "
                                                "release/acceptance/api-changes-1.0.13-1.0.14.json")])
        self.declare([], {"gateway": "The gateway registers the tools by title."})
        self.assertEqual(self.gate(), [])

    def test_slot_tools_are_api_only_with_their_implementation(self):
        admin = api_compare.SERVERS[2][1]
        self.edit(admin, 'CHANGESET_UNDO_DESCRIPTION = (\n    "Return the applied steps',
                  'CHANGESET_UNDO_DESCRIPTION = (\n    "Return all applied steps')
        self.assertEqual(self.changes(), {})
        implementation = self.repo / CHANGESET / "run.py"
        implementation.write_text("def preview(runtime, document, *, issue):\n    return {}\n")
        self.assertEqual(self.changes(), {})
        command = implementation.with_name("cli.py")
        command.write_text("def run(runtime, args):\n    return {}\n")
        self.assertEqual(self.changes(), {})
        with implementation.open("a") as stream:
            for name in ("apply", "undo_preview", "undo", "status", "listing"):
                stream.write(f"def {name}(*args, **kwargs):\n    return {{}}\n")
        command.unlink()
        self.assertEqual(self.changes(), {})
        command.write_text("run = None\n")
        self.assertEqual(self.changes(), {})
        command.write_text("def run(runtime, args):\n    return {}\n")
        changes = self.changes()
        self.assertEqual(changes, {
            "admin_changeset_preview": ("added", []), "admin_changeset_apply": ("added", []),
            "admin_changeset_undo_preview": ("added", []), "admin_changeset_undo": ("added", []),
            "admin_status": ("definition", ["description", "parameters(+changeset_id)"])})
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "published")
        self.git("tag", "v1.0.14")
        published = api_compare.snapshot(Tree(self.repo, "v1.0.14"))
        self.edit(admin, '"Return all applied steps', '"Return every applied step')
        self.assertEqual(api_compare.compare(published, api_compare.snapshot(Tree(self.repo))),
                         [{"object": "admin_changeset_undo", "kind": "definition", "parts": ["description"]}])
        # the registrar's own calls are the slot tools, a registration elsewhere is still a registration change
        self.assertFalse(any("register_changeset" in call for call in api_compare.registrations(
            (self.repo / admin).read_text())))
        self.edit(admin, "\nif changeset.implementation() is not None:\n    register_changeset(mcp)\n",
                  "\nif changeset.implementation() is not None:\n    register_changeset(mcp)\n"
                  "    mcp.add_tool(admin_status_changeset)\n")
        self.assertEqual(api_compare.compare(published, api_compare.snapshot(Tree(self.repo)))[-1],
                         {"object": "mcp:registration:admin", "kind": "definition", "parts": ["definition"]})

    def test_a_malformed_slot_is_an_error(self):
        admin = api_compare.SERVERS[2][1]
        implementation = self.repo / CHANGESET / "run.py"
        implementation.write_text("".join(f"def {name}(): pass\n" for name in
                                          ("preview", "apply", "undo_preview", "undo", "status", "listing")))
        implementation.with_name("cli.py").write_text("def run(): pass\n")
        self.edit(admin, '    ("admin_status", admin_status_changeset, CHANGESET_STATUS_DESCRIPTION),\n',
                  '    ("admin_status", missing_function, CHANGESET_STATUS_DESCRIPTION),\n')
        with self.assertRaisesRegex(ValueError, "slot CHANGESET_TOOLS holds an entry"):
            api_compare.snapshot(Tree(self.repo))

    def test_renamed_reason_code_is_listed_with_its_documentation(self):
        # Review O4 finding 4: renaming enrollment_required kept the same changes and did not list the table row.
        self.assertIn("reason:enrollment_required", self.base["api"])
        enrollment = self.repo / ENROLLMENT
        enrollment.write_text(enrollment.read_text(encoding="utf-8").replace(
            'reason_codes=["enrollment_required"]', 'reason_codes=["enrollment_needed"]'), encoding="utf-8")
        self.assertEqual(self.changes(), {"reason:enrollment_required": ("removed", []),
                                          "reason:enrollment_needed": ("added", [])})
        proc = subprocess.run(self.static_command() + ["--from-ref", "v1.0.13"],
                              capture_output=True, text=True, timeout=120)
        self.assertIn("api_compare: REMOVED reason:enrollment_required; documentation: docs/guide.md:5", proc.stdout)
        self.assertIn("api_compare: INFO reason code enrollment_required removed; review the documentation that names "
                      "it: docs/guide.md:5", proc.stdout)

    def test_reason_codes_of_variables_and_constants(self):
        source = ('CODES = {"eos": "eos_save_preview_required"}\n'
                  'def f(op):\n    reason = CODES.get(op, "plan_changed")\n'
                  '    raise Rejected(["x"], reason_codes=[reason])\n'
                  'def g():\n    return {"reason_code": "device_blocked", "detail": "not a code", "reason": "free text"}\n')
        (self.repo / "src" / "netops" / "codes.py").write_text(source)
        codes = api_compare.reason_codes(Tree(self.repo))
        for code in ("eos_save_preview_required", "plan_changed", "device_blocked"):
            self.assertIn(code, codes)
        self.assertNotIn("eos", codes)
        self.assertNotIn("free text", codes)

    def test_snapshot_integrity_reason_survives_collector_refactor(self):
        collector = self.repo / "components/netops-auditor/src/netops_auditor/collect.py"
        collector.write_text('def read_failure():\n    reason = "pager"\n    return reason\n')
        before = api_compare.snapshot(Tree(self.repo))
        self.assertIn("reason:pager", before["api"])

        collector.write_text('def snapshot():\n    return SnapshotMetadata("exos", integrity_reason="pager")\n')
        self.assertEqual(api_compare.compare(before, api_compare.snapshot(Tree(self.repo))), [])

        collector.unlink()
        self.assertEqual(api_compare.compare(before, api_compare.snapshot(Tree(self.repo))),
                         [{"object": "reason:pager", "kind": "removed", "parts": []}])

    def test_cli_lists_documentation_and_enforces_the_declaration(self):
        self.edit(api_compare.SERVERS[0][1], 'def helper_status(disclosure: Disclosure = "strict") ->',
                  'def helper_status(disclosure: Disclosure = "strict", verbose: bool = False) ->')
        output = self.repo / "result.json"
        args = self.static_command() + ["--from-ref", "v1.0.13", "--output", str(output)]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("api_compare: DEFINITION helper_status parameters(+verbose); documentation: docs/guide.md:1", proc.stdout)
        self.assertNotIn("changelog-archive", proc.stdout)
        self.assertIn("api_compare: FAIL 1 API changes but no declaration release/acceptance/api-changes-1.0.13-1.0.13.json",
                      proc.stdout)
        self.assertIn("api_compare=FAIL", proc.stdout)
        self.assertEqual(json.loads(output.read_text())["changes"][0]["documentation"], ["docs/guide.md:1"])
        proc = subprocess.run(args + ["--enforce"], capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        declaration = self.repo / "release" / "acceptance" / "api-changes-1.0.13-1.0.13.json"
        declaration.parent.mkdir(parents=True)
        declaration.write_text(json.dumps({"from": "1.0.13", "to": "1.0.13", "changes": [
            {"tool": "helper_status", "kind": "definition", "reason": "Accept verbose.",
             "added_keys": {"/inputSchema/properties/verbose": {"sha256": "0" * 64}}}]}))
        proc = subprocess.run(args + ["--enforce"], capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("api_compare=PASS", proc.stdout)

    def test_pending_release_checks_the_declaration_before_the_version_bump(self):
        self.edit("pyproject.toml", "1.0.13", "1.0.23")
        self.git("commit", "-qam", "release")
        (self.repo / "CHANGELOG.md").write_text("## 1.0.24 - TODO(release-date)\n")
        args = self.static_command() + ["--from-ref", "HEAD", "--enforce"]
        missing = subprocess.run(args, capture_output=True, text=True, timeout=120)
        self.assertEqual(missing.returncode, 1, missing.stdout)
        self.assertIn("api-changes-1.0.23-1.0.24.json", missing.stdout)
        declaration = self.repo / "release/acceptance/api-changes-1.0.23-1.0.24.json"
        declaration.parent.mkdir(parents=True)
        declaration.write_text(json.dumps({"from": "1.0.23", "to": "1.0.24", "changes": []}))
        output = self.repo / "api.json"
        valid = subprocess.run(args + ["--write-snapshot", str(output)], capture_output=True, text=True, timeout=120)
        self.assertEqual(valid.returncode, 0, valid.stdout)
        self.assertEqual(json.loads(output.read_text())["version"], "1.0.24")

    def test_next_release_requires_its_own_canonical_declaration(self):
        self.edit("pyproject.toml", "1.0.13", "1.0.24")
        self.git("commit", "-qam", "previous release")
        self.git("tag", "v1.0.24")
        self.edit("pyproject.toml", "1.0.24", "1.0.25")
        args = self.static_command() + ["--enforce"]
        path = self.repo / "release/acceptance/api-changes-1.0.24-1.0.25.json"
        path.parent.mkdir(parents=True)
        missing = subprocess.run(args, capture_output=True, text=True, timeout=120)
        self.assertEqual(missing.returncode, 1, missing.stdout)
        self.assertIn(path.name, missing.stdout)
        path.write_text(json.dumps({"from": "1.0.24", "to": "1.0.25", "changes": []}))
        valid = subprocess.run(args, capture_output=True, text=True, timeout=120)
        self.assertEqual(valid.returncode, 0, valid.stdout)
        copy = self.repo / "copy.json"
        shutil.copyfile(path, copy)
        self.edit(path, "1.0.24", "1.0.23")
        for extra in ([], ["--declaration", str(copy)]):
            proc = subprocess.run(args + extra, capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn(path.name, proc.stdout)

    def test_1024_breaking_change_needs_declaration_and_current_changelog(self):
        self.edit("pyproject.toml", "1.0.13", "1.0.23")
        self.git("commit", "-qam", "previous release")
        self.git("tag", "v1.0.23")
        self.edit("pyproject.toml", "1.0.23", "1.0.24")
        path = self.repo / "release/acceptance/api-changes-1.0.23-1.0.24.json"
        path.parent.mkdir(parents=True)
        document = {"from": "1.0.23", "to": "1.0.24", "changes": []}
        path.write_text(json.dumps(document))
        changelog = self.repo / "CHANGELOG.md"
        changelog.write_text("## 1.0.24 - 2026-12-15\nOther changes.\n## 1.0.23 - 2026-12-14\nhelper_status\n")

        def verify(rc, message, *extra):
            proc = subprocess.run(self.static_command() + ["--enforce", *extra],
                                  capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, rc, proc.stdout + proc.stderr)
            self.assertIn(message, proc.stdout)

        verify(0, "api_compare=PASS")
        self.edit(api_compare.SERVERS[0][1], 'def helper_status(disclosure: Disclosure = "strict") ->',
                  'def helper_status() ->')
        verify(1, "helper_status definition is not declared")
        document["changes"].append({"tool": "helper_status", "kind": "definition", "breaking": True,
                                    "removed_keys": ["/inputSchema/properties/disclosure"],
                                    "reason": "Remove the disclosure parameter."})
        path.write_text(json.dumps(document))
        verify(1, "CHANGELOG.md")
        self.edit("CHANGELOG.md", "Other changes.", "Remove disclosure from `helper_status`.")
        verify(0, "api_compare=PASS")
        copy = self.repo / "copy.json"
        shutil.copyfile(path, copy)
        verify(0, "api_compare=PASS", "--declaration", str(copy))
        self.edit(path, "1.0.23", "1.0.22")
        verify(1, "1.0.23")
        verify(1, "1.0.23", "--declaration", str(copy))

    def test_cli_without_previous_tag_is_rc_2(self):
        self.git("tag", "-d", "v1.0.13")
        proc = subprocess.run([sys.executable, "-B", str(TOOL), "--root", str(self.repo)],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertIn("api_compare=ERROR", proc.stdout)


class Captures(unittest.TestCase):
    """verify_state capture shape (tools/list, prompts/list, initialize) for --captures."""

    def capture(self, directory, name, tools, prompts=(), capabilities=None, instructions=None):
        calls = {"tools/list": {"http": 200, "reply": {"result": {"tools": tools}}},
                 "prompts/list": {"http": 200, "reply": {"result": {"prompts": list(prompts)}}}}
        if capabilities is not None:
            calls["initialize"] = {"http": 200, "reply": {"result": {"capabilities": capabilities}}}
            if instructions is not None:
                calls["initialize"]["reply"]["result"]["instructions"] = instructions
        path = Path(directory, name)
        path.write_text(json.dumps({"calls": calls}))
        return path

    def test_incomplete_captures_are_refused(self):
        tools = [{"name": "audit_status", "inputSchema": {"type": "object"}}]
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "initialize has no capabilities"):
                api_compare.capture_snapshot(self.capture(directory, "a.json", tools))
            path = self.capture(directory, "b.json", tools, capabilities={"tools": {}, "prompts": {}})
            value = json.loads(path.read_text())
            del value["calls"]["prompts/list"]
            path.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, "offers prompts, but prompts/list is missing"):
                api_compare.capture_snapshot(path)

    def test_capability_change_in_captures_must_be_declared(self):
        # Review O4 finding 4, reproduction: an added /tools/listChanged gave only INFO and rc 0 with --enforce.
        tools = [{"name": "helper_status", "inputSchema": {"type": "object"}}]
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory, "repo")
            repo.mkdir()
            (repo / "pyproject.toml").write_text('[project]\nname = "netops"\nversion = "1.0.13"\n')
            declaration = repo / "release" / "acceptance" / "api-changes-1.0.12-1.0.13.json"
            declaration.parent.mkdir(parents=True)
            declaration.write_text(json.dumps({"from": "1.0.12", "to": "1.0.13", "changes": [
                {"tool": "network_overview", "kind": "added", "reason": "x"}]}))
            for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "c"], ["tag", "v1.0.12"]):
                subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=GIT_ENV)
            before = self.capture(directory, "a.json", tools, capabilities={"tools": {"listChanged": False}},
                                  instructions="old")
            after = self.capture(directory, "b.json", tools, capabilities={"tools": {"listChanged": True}},
                                 instructions="old")
            args = [sys.executable, "-B", str(TOOL), "--root", str(repo), "--captures", str(before), str(after), "--enforce"]
            proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("api_compare: FAIL mcp:capabilities definition is not declared", proc.stdout)
            self.assertNotIn("dependency pins changed", proc.stdout)
            changes = json.loads(declaration.read_text())
            changes["changes"].append({"tool": "mcp:capabilities", "kind": "definition", "reason": "y",
                                       "changed_keys": {"/prompts": {}}})
            declaration.write_text(json.dumps(changes))
            proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("mcp:capabilities changed at /tools/listChanged, not named in changed_keys", proc.stdout)
            changes["changes"][-1]["changed_keys"] = {"/tools/listChanged": {}}
            declaration.write_text(json.dumps(changes))
            proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stdout)
            after = self.capture(directory, "b.json", tools, capabilities={"tools": {"listChanged": True}},
                                 instructions="new")
            proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("api_compare: FAIL mcp:instructions definition is not declared", proc.stdout)

    def test_capture_comparison(self):
        old = [{"name": "audit_status", "inputSchema": {"type": "object", "properties": {}}}]
        new = [{"name": "audit_status", "inputSchema": {"type": "object", "properties": {"platform": {"type": "string"}}}},
               {"name": "network_overview", "inputSchema": {"type": "object"}}]
        with tempfile.TemporaryDirectory() as directory:
            before = api_compare.capture_snapshot(self.capture(directory, "a.json", old, capabilities={"tools": {}}))
            after = api_compare.capture_snapshot(self.capture(directory, "b.json", new, [{"name": "everything_slow"}],
                                                              capabilities={"tools": {}, "prompts": {}}))
            empty = self.capture(directory, "c.json", [])
            with self.assertRaises(ValueError):
                api_compare.capture_snapshot(empty)
        changes = {c["object"]: (c["kind"], c["parts"]) for c in api_compare.compare_captures(before, after)}
        self.assertEqual(changes["audit_status"], ("definition", ["added /inputSchema/properties/platform"]))
        self.assertEqual(changes["network_overview"], ("added", []))
        self.assertEqual(changes["prompt:everything_slow"], ("added", []))
        self.assertEqual(changes["mcp:capabilities"], ("definition", ["added /prompts"]))

    def run_comparison(self, directory, before, after, changes):
        declaration = Path(directory, "declaration.json")
        declaration.write_text(json.dumps({"changes": changes}))
        return subprocess.run([sys.executable, "-B", str(TOOL), "--root", directory, "--captures", str(before),
                               str(after), "--declaration", str(declaration), "--enforce"],
                              capture_output=True, text=True, timeout=120)

    def test_added_capability_requires_the_exact_declared_pointer(self):
        tools = [{"name": "helper_status", "inputSchema": {"type": "object"}}]
        with tempfile.TemporaryDirectory() as directory:
            before = self.capture(directory, "a.json", tools, capabilities={"tools": {}})
            after = self.capture(directory, "b.json", tools, capabilities={"tools": {"listChanged": True}})
            proc = self.run_comparison(directory, before, after, [])
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("mcp:capabilities definition is not declared", proc.stdout)
            expected = {"sha256": hashlib.sha256(b"true").hexdigest(), "value": True}
            entry = {"tool": "mcp:capabilities", "kind": "definition", "reason": "Announce tool list changes",
                     "added_keys": {"/tools/other": expected}}
            proc = self.run_comparison(directory, before, after, [entry])
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("/tools/listChanged, not named in added_keys", proc.stdout)
            entry["added_keys"] = {"/tools/listChanged": expected}
            proc = self.run_comparison(directory, before, after, [entry])
            self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_next_cursor_makes_a_tools_capture_incomplete(self):
        first = {"name": "helper_status", "inputSchema": {"type": "object"}}
        extra = {"name": "network_overview", "inputSchema": {"type": "object"}}
        capabilities = {"tools": {}}
        with tempfile.TemporaryDirectory() as directory:
            before = self.capture(directory, "a.json", [first], capabilities=capabilities)
            after = self.capture(directory, "b.json", [first], capabilities=capabilities)
            capture = json.loads(after.read_text())
            capture["calls"]["tools/list"]["reply"]["result"]["nextCursor"] = "next-page"
            after.write_text(json.dumps(capture))
            proc = self.run_comparison(directory, before, after, [])
            self.assertEqual(proc.returncode, 2, proc.stdout)
            self.assertIn("tools/list has a nextCursor", proc.stdout)
            after = self.capture(directory, "b.json", [first, extra], capabilities=capabilities)
            proc = self.run_comparison(directory, before, after, [])
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("network_overview added is not declared", proc.stdout)


if __name__ == "__main__":
    unittest.main()
