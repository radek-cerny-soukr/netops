"""Regression tests of generate_api_changes.py (plan point E1): every reviewed section survives, writes are atomic."""
import ast
import contextlib
import copy
import io
import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))
import generate_api_changes as generator  # noqa: E402
import verify_state as verify  # noqa: E402
from mcp_support import BASE_TOOLS, mcp, tool  # noqa: E402

BASE_KEYS = {"from", "to", "changes", "inputs"}  # "inputs" is generator metadata, not a reviewed section
SCOPE_LIMITS = {"target": "linux-a", "egress": "direct", "queries": ["kernel"], "limits": {}}
CONNECTION = [{"from": "Export the public CA: netops ca", "to": "Export the public CA: netops ca -T",
               "reason": "The hint runs ca with -T."}]
SECTIONS = {"connection": CONNECTION,
            "source_registrations": {"gateway": "Register role filtering."},
            "successful_responses": {"tools": ["helper_status"], "added_keys": ["/security_modes"], "reason": "Modes added."},
            "admin_profiles": {"exos/stpd-vlan-port": {"key": "DOMAIN:VLAN:PORT", "tools": ["admin_preview"]}}}


def inputs_of(before, after, versions=("1.0.5", "1.0.6")):
    """The fingerprints of the inputs the generator records for this pair of captures."""
    return generator.generate(before, after, *versions, draft=True)["inputs"]


def released():
    """The declarations of the tree: the patterns the generator must not damage."""
    return sorted(path for path in HERE.glob("api-changes-*.json"))


def run(before, after, versions, out, reasons=None, draft=False, *, isolated=False):
    work = Path(out).parent
    (work / "before.json").write_text(json.dumps(before))
    (work / "after.json").write_text(json.dumps(after))
    command = [str(HERE / "generate_api_changes.py"), str(work / "before.json"), str(work / "after.json"),
               "--from-version", versions[0], "--to-version", versions[1], "--out", str(out)]
    if reasons:
        command += ["--reasons", str(reasons)]
    if draft:
        command.append("--draft")
    if isolated:
        return subprocess.run([sys.executable, "-B", *command], capture_output=True, text=True, cwd=HERE, timeout=60)
    # Run the complete script with fresh globals but reuse verify_state's registry.
    stderr = io.StringIO()
    code = 0
    with contextlib.chdir(HERE), mock.patch.object(sys, "argv", command), contextlib.redirect_stderr(stderr):
        try:
            runpy.run_path(command[0], run_name="__main__")
        except SystemExit as error:
            if isinstance(error.code, str):
                print(error.code, file=sys.stderr)
                code = 1
            else:
                code = error.code or 0
    return subprocess.CompletedProcess(command, code, stderr=stderr.getvalue())


class Sections(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def declaration(self, versions=("1.0.5", "1.0.6"), inputs=None, **sections):
        """A declaration with reviewed sections; `inputs` binds them to the captures they were reviewed for."""
        document = dict({"from": versions[0], "to": versions[1], "changes": []}, **sections)
        if inputs is not None:
            document["inputs"] = inputs
        return document

    def test_the_tree_holds_declarations_with_every_kind_of_section(self):
        kinds = set()
        for path in released():
            kinds |= set(json.loads(path.read_text())) - BASE_KEYS
        self.assertEqual(kinds, set(verify.DECLARATION_SECTIONS))

    def test_regenerating_any_declaration_of_the_tree_keeps_all_its_sections_bound_to_the_inputs(self):
        withsections = [path for path in released() if set(json.loads(path.read_text())) - BASE_KEYS]
        self.assertGreaterEqual(len(withsections), 5)
        for path in withsections:
            with self.subTest(declaration=path.name):
                document = json.loads(path.read_text())
                versions = (document["from"], document["to"])
                out = self.work / path.name
                # As released the sections are bound to no inputs: they are not carried into a new generation.
                out.write_text(path.read_text())
                refused = run(mcp(), mcp(), versions, out, reasons=out)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("a new review is required", refused.stderr)
                self.assertEqual(out.read_text(), path.read_text())
                # Bound to the inputs they were reviewed for, every section survives.
                out.write_text(json.dumps(dict(document, inputs=inputs_of(mcp(), mcp(), versions))))
                done = run(mcp(), mcp(), versions, out, reasons=out)
                self.assertEqual(done.returncode, 0, done.stderr)
                again = json.loads(out.read_text())
                for key in set(document) - BASE_KEYS:
                    self.assertEqual(again.get(key), document[key], key)
                self.assertEqual(set(again), set(document) | {"inputs"})
                self.assertEqual(again["changes"], [])

    def test_every_section_is_kept_and_checked_again_by_the_verifier(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        out.write_text(json.dumps(self.declaration(inputs=inputs_of(mcp(), mcp()), **copy.deepcopy(SECTIONS))))
        done = run(mcp(), mcp(), ("1.0.5", "1.0.6"), out, reasons=out)
        self.assertEqual(done.returncode, 0, done.stderr)
        again = json.loads(out.read_text())
        self.assertEqual({k: again[k] for k in SECTIONS}, SECTIONS)
        _, problems, _ = verify.load_api_changes(str(out), {"FROM_VERSION": "1.0.5", "TO_VERSION": "1.0.6"})
        self.assertEqual(problems, [])

    def test_generating_twice_gives_the_same_bytes(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        after = mcp(scope=SCOPE_LIMITS)
        out.write_text(json.dumps(self.declaration(inputs=inputs_of(mcp(), after), **copy.deepcopy(SECTIONS))))
        reasons = self.work / "reasons.json"
        reasons.write_text(json.dumps({"target_scope response": "Limits added."}))
        self.assertEqual(run(mcp(), after, ("1.0.5", "1.0.6"), out, reasons=reasons, isolated=True).returncode, 0)
        first = out.read_bytes()
        self.assertEqual(run(mcp(), after, ("1.0.5", "1.0.6"), out, reasons=reasons).returncode, 0)
        self.assertEqual(out.read_bytes(), first)
        declaration = json.loads(first)
        self.assertEqual([(c["tool"], c["kind"]) for c in declaration["changes"]], [("target_scope", "response")])
        self.assertEqual({k: declaration[k] for k in SECTIONS}, SECTIONS)

    def test_a_changed_input_does_not_inherit_the_review(self):
        """The reproduction of the review: the target capture changes target_scope.egress from direct to proxy."""
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        reviewed = mcp(scope=SCOPE_LIMITS)
        text = json.dumps(self.declaration(inputs=inputs_of(mcp(), reviewed), **copy.deepcopy(SECTIONS)))
        reasons = self.work / "reasons.json"
        reasons.write_text(json.dumps({"target_scope response": "Limits added.", "new_read_tool added": "New tool."}))
        for label, before, after in (("target egress", mcp(), mcp(scope=dict(SCOPE_LIMITS, egress="proxy"))),
                                     ("source side", mcp(scope={"target": "linux-a", "egress": "proxy", "queries": ["kernel"]}), reviewed),
                                     ("definition", mcp(), mcp(scope=SCOPE_LIMITS, tools=BASE_TOOLS + [tool("new_read_tool")]))):
            with self.subTest(changed=label):
                out.write_text(text)
                done = run(before, after, ("1.0.5", "1.0.6"), out, reasons=reasons)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("a new review is required", done.stderr)
                self.assertEqual(out.read_text(), text)

    def test_sections_that_were_never_bound_to_inputs_are_not_carried(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        text = json.dumps(self.declaration(**copy.deepcopy(SECTIONS)))
        out.write_text(text)
        done = run(mcp(), mcp(), ("1.0.5", "1.0.6"), out, isolated=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("records none", done.stderr)
        self.assertEqual(out.read_text(), text)

    def test_without_reviewed_sections_a_changed_input_is_regenerated_and_recorded(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        reasons = self.work / "reasons.json"
        reasons.write_text(json.dumps({"target_scope response": "Limits added."}))
        self.assertEqual(run(mcp(), mcp(scope=SCOPE_LIMITS), ("1.0.5", "1.0.6"), out, reasons=reasons).returncode, 0)
        first = json.loads(out.read_text())
        self.assertEqual(first["inputs"], inputs_of(mcp(), mcp(scope=SCOPE_LIMITS)))
        self.assertEqual(run(mcp(), mcp(scope=dict(SCOPE_LIMITS, egress="proxy")), ("1.0.5", "1.0.6"), out, reasons=reasons).returncode, 0)
        self.assertNotEqual(json.loads(out.read_text())["inputs"], first["inputs"])

    def test_a_dynamic_value_does_not_change_the_inputs(self):
        self.assertEqual(inputs_of(mcp(status={"uptime": 5}), mcp()), inputs_of(mcp(status={"uptime": 99}), mcp()))

    def test_an_unknown_or_repeated_key_in_the_existing_file_is_an_error(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        for label, text in (("unknown", json.dumps(dict(self.declaration(inputs=inputs_of(mcp(), mcp())), mystery={}))),
                            ("repeated", '{"from": "1.0.5", "to": "1.0.6", "changes": [], "connection": [], "connection": []}')):
            with self.subTest(case=label):
                out.write_text(text)
                done = run(mcp(), mcp(), ("1.0.5", "1.0.6"), out)
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(out.read_text(), text)

    def test_a_declaration_of_another_pair_is_neither_reused_nor_overwritten(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        original = json.dumps(self.declaration(**copy.deepcopy(SECTIONS)))
        out.write_text(original)
        done = run(mcp(), mcp(), ("1.0.6", "1.0.7"), out)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("1.0.5", done.stderr)
        self.assertEqual(out.read_text(), original)

    def test_an_invalid_reviewed_section_stops_the_generation_without_touching_the_file(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        for label, broken in (("connection", {"connection": [dict(CONNECTION[0], to=CONNECTION[0]["from"])]}),
                              ("profiles", {"admin_profiles": {"exos": {"key": "x"}}}),
                              ("behavior type", {"behavior": {}}),
                              ("behavior fields", {"behavior": [{}]}),
                              ("responses", {"successful_responses": {"tools": []}})):
            with self.subTest(section=label):
                text = json.dumps(self.declaration(inputs=inputs_of(mcp(), mcp()), **broken))
                out.write_text(text)
                done = run(mcp(), mcp(), ("1.0.5", "1.0.6"), out)
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(out.read_text(), text)

    def test_an_unreadable_existing_file_is_an_error_not_an_empty_start(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        out.write_text("{")
        done = run(mcp(), mcp(), ("1.0.5", "1.0.6"), out)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(out.read_text(), "{")

    def test_a_missing_reason_leaves_the_existing_declaration_untouched(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        after = mcp(scope=SCOPE_LIMITS)
        text = json.dumps(self.declaration(inputs=inputs_of(mcp(), after), **copy.deepcopy(SECTIONS)))
        out.write_text(text)
        done = run(mcp(), after, ("1.0.5", "1.0.6"), out)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("no reviewed reason for: target_scope response", done.stderr)
        self.assertEqual(out.read_text(), text)

    def test_the_declaration_is_replaced_atomically(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        text = json.dumps(self.declaration(**copy.deepcopy(SECTIONS)))
        out.write_text(text)
        result = generator.generate(mcp(), mcp(), "1.0.5", "1.0.6", sections=copy.deepcopy(SECTIONS),
                                    recorded_inputs=inputs_of(mcp(), mcp()))
        with mock.patch("os.replace", side_effect=OSError("disk full")), self.assertRaises(OSError):
            generator.write_declaration(out, result)
        self.assertEqual(out.read_text(), text)
        self.assertEqual(sorted(path.name for path in self.work.iterdir()), [out.name])
        generator.write_declaration(out, result)
        self.assertEqual(json.loads(out.read_text()), result)
        self.assertEqual(sorted(path.name for path in self.work.iterdir()), [out.name])
        self.assertTrue(out.read_text().endswith("\n"))

    def test_the_declaration_is_world_readable_whatever_the_umask(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        result = generator.generate(mcp(), mcp(), "1.0.5", "1.0.6", sections=copy.deepcopy(SECTIONS),
                                    recorded_inputs=inputs_of(mcp(), mcp()))
        previous = os.umask(0o077)
        try:
            generator.write_declaration(out, result)
        finally:
            os.umask(previous)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o644)

    def test_the_mode_is_not_an_octal_literal_that_code_scanning_flags(self):
        """CodeQL py/overly-permissive-file reports a chmod whose literal mask makes a file world readable."""
        tree = ast.parse(Path(generator.__file__).read_text())
        flagged = [node.lineno for node in ast.walk(tree)
                   if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                   and node.func.attr in ("chmod", "fchmod", "lchmod") and len(node.args) > 1
                   and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, int)
                   and node.args[1].value & 0o007]
        self.assertEqual(flagged, [])

    def test_a_draft_still_carries_the_sections_but_the_verifier_refuses_it(self):
        out = self.work / "api-changes-1.0.5-1.0.6.json"
        after = mcp(scope=SCOPE_LIMITS)
        out.write_text(json.dumps(self.declaration(inputs=inputs_of(mcp(), after), **copy.deepcopy(SECTIONS))))
        done = run(mcp(), after, ("1.0.5", "1.0.6"), out, draft=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        draft = json.loads(out.read_text())
        self.assertEqual({k: draft[k] for k in SECTIONS}, SECTIONS)
        _, problems, _ = verify.load_api_changes(str(out), {"FROM_VERSION": "1.0.5", "TO_VERSION": "1.0.6"})
        self.assertTrue(any("placeholder" in problem for problem in problems))


if __name__ == "__main__":
    unittest.main()
