"""Small exports for the vendor gate. None of their Python code may run."""

from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("vendor_gate", ROOT / "release/check_vendor_logic.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class VendorLogic(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for directory in (*gate.SOURCES, "src/netops"):
            (self.root / directory).mkdir(parents=True)
        self.write(gate.LIST, "{}")
        self.write(gate.PLUGINS / "__init__.py", 'PACKAGE_NAMES = ("xt", "ft")')
        self.write(gate.PLUGINS / "xt/__init__.py", "FAMILY: Family = Family.EXTREME")
        self.write(gate.PLUGINS / "ft/__init__.py", "FAMILY = Family.FORTINET")
        self.write(gate.CORE / "platforms.py", '''
            raise AssertionError("manifest was executed")
            records = (
                Platform("exos", "extreme", "exos", aliases=("other_os",), admin="switch_os"),
                Platform("fabric_engine", "extreme", "fabric_engine", auditor="fabric-engine",
                         auditor_id="fabric", auditor_aliases=("voss",)),
                Platform("fortios", "fortinet", "fortios", helper="fortinet"),
            )
        ''')
        self.source = "src/netops/probe.py"

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")

    def errors(self, text):
        self.write(self.source, text)
        return gate.check(self.root)

    def review(self, text, **overrides):
        self.write(self.source, text)
        found = gate.scan(self.root, gate.manifest(self.root))
        self.assertEqual(len(found), 1)
        key, lines = next(iter(found.items()))
        row = dict(key._asdict(), line=lines[0], count=len(lines), status="trvalá", reason="Existing test rule")
        row.update(overrides)
        del row["path"]
        self.write(gate.LIST, gate.render({self.source: [row]}))
        return row

    def test_passive_tables_messages_and_registry_forwarding(self):
        self.assertEqual(self.errors('''
            """Show system status for FortiOS."""
            SUPPORTED = ("fortios", "exos")
            SUPPORT_TABLE = {"voss": ("Fabric Engine", True), "exos": ("Switch Engine", True)}
            def run(platform):
                parser.add_argument("--os", help="Show version on Extreme")
                if not available:
                    raise ValueError("show version failed for FortiOS")
                return registry.layer(Family.EXTREME, "read.steps").run(platform)
            def lookup():
                return plugin_host.plugin_call("logs.read", "fortinet", {})
            def fortios_check(access):
                return registry.layer(Family.FORTINET, "plan.privileges").check(access)
        '''), [])

    def test_decisions_in_each_source_root_and_plugin_exclusion(self):
        self.write(gate.PLUGINS / "xt/read/family_rules.py", 'command = "show version"')
        self.assertEqual(gate.check(self.root), [])
        paths = [base / "nested/rules.py" for base in (*gate.SOURCES, Path("src/netops"))]
        for path in paths:
            self.write(path, '''
                class Session:
                    def read(self, os):
                        if os == "fortios":
                            return denied
            ''')
        errors = gate.check(self.root)
        for path in paths:
            self.assertTrue(any(f"{path}:3: Session.read vendor condition [ft]" in e for e in errors), errors)

    def test_manifest_aliases_and_indirect_tests(self):
        for value in ("other_os", "switch_os", "fabric-engine", "fabric", "voss", "xt", "extreme"):
            with self.subTest(value=value):
                errors = self.errors(f'''
                    OS = "{value}"
                    def check(device):
                        alias = OS
                        return [item for item in device if item.platform == alias]
                ''')
                self.assertTrue(any("comparison [xt]" in e for e in errors), errors)

    def test_selectors(self):
        for code, rule in (
            ('state = active if os == "exos" else pending', "condition"),
            ('if platform in {"exos", "voss"}: fail()', "condition"),
            ('if device.family is Family.FORTINET: reject()', "condition"),
            ('match os:\n    case "voss": allow()', "match"),
            ('match family:\n    case Family.EXTREME: return_value = disabled', "match"),
            ('ALLOW = frozenset({"other_os"})', "collection"),
            ('actions = {"fortios": "show full-configuration"}', "mapping"),
            ('steps = dict(exos=probe)', "mapping"),
            ('steps.update(exos=probe)', "mapping"),
            ('parsers["exos"] = parse', "mapping"),
            ('state = {"exos": ("armed", "verified")}.get(os)', "mapping"),
            ('SUPPORT = {"exos": "show version"}', "mapping"),
            ('authorize("fortios", operation)', "selector"),
            ('def f(os):\n    if os == "voss": raise ValueError("unsupported")', "condition"),
        ):
            with self.subTest(code=code):
                self.assertTrue(any(f"vendor {rule}" in e for e in self.errors(code)))

    def test_decisions_outside_if_and_assignments(self):
        for source, rule, before, after in (
            ('RULE = {"ports": "fortios_port"}', "mapping", "port", "interface"),
            ('RULE = dict(ports="fortios_port")', "mapping", "fortios_port", "fortios_name"),
            ('def f(): return ("exos", *others)', "collection", "others", "more"),
            ('for os in ["exos", *others]: run(os)', "collection", "others", "more"),
            ('send(("voss", "fortios"))', "collection", "voss", "exos"),
            ('probe = PROBES["exos"]', "lookup", "exos", "voss"),
            ('p.fortinet = platform in profiles', "flag", " in ", " not in "),
            ('exos_failed = platform in profiles and rc == 1', "flag", "1", "2"),
            ('return_value = p.exos or valid(p)', "boolean", "or", "and"),
            ('flag = not (on_fortios and valid)', "boolean", "not ", ""),
            ('run(on_fortios and target is None)', "boolean", "None", "other"),
        ):
            with self.subTest(source=source):
                self.assertTrue(any(f"vendor {rule}" in e for e in self.errors(source)))
                self.write(self.source, source)
                original = gate.scan(self.root, gate.manifest(self.root))
                self.write(self.source, source.replace(before, after))
                current = gate.scan(self.root, gate.manifest(self.root))
                self.assertTrue(any(k.rule == rule for k in original.keys() - current.keys()))

    def test_independent_text_in_collections(self):
        for value in ('{"a": "show version", "b": "message"}', '("show version", "message")',
                      '["show version", "message"]', '{"show version", "message"}'):
            with self.subTest(value=value):
                code = "REASONS = " + value
                self.review(code)
                self.assertEqual(self.errors(code.replace("message", "another message")), [])
                self.assertTrue(self.errors(code.replace("version", "interfaces")))

    def test_neutral_names_are_scoped_and_implementations_are_bound(self):
        self.assertEqual(self.errors('def tags(rows): return rows'), [])
        self.source = "src/netops/ip_interfaces.py"
        self.review('def tags(rows): return rows')
        self.assertTrue(self.errors('def tags(rows): return []'))
        self.write(self.source, "")
        self.source = "src/netops/platforms.py"
        self.review('VERSION_RECORD = re.compile("record")')
        self.assertTrue(self.errors('VERSION_RECORD = re.compile("changed")'))
        self.write(self.source, "")
        self.source = "src/netops/embedded_credentials.py"
        self.review('class SnmpSections:\n    def line(self): return 1')
        self.assertTrue(self.errors('class SnmpSections:\n    def line(self): return 2'))

    def test_partial_count_is_not_an_extinct_record(self):
        code = 'run("show version")\n'
        self.review(code * 2)
        self.write(self.source, code)
        delta = self.root / "delta"
        self.assertEqual(gate.export_removed(self.root, delta), 0)
        self.assertEqual(delta.read_bytes(), b"")
        self.assertIn("expected 2 occurrences", gate.check(self.root)[0])

    def test_commands_and_parsers_do_not_need_a_vendor_name(self):
        for body in (
            'return "show interfaces"',
            'return "sh" + "ow interfaces"',
            'return f"show {item}"',
            'return "diagnose switch-controller switch-info stp {port}"',
            'return re.search(r"(?m)^Current privilege level is 15[ \\t]*$", item)',
            'return re.search(r"(?mi)^Current view is root", item)',
            'return re.compile(r"configure[ \\t]+account[ \\t]+\\S+")',
            'return re.match(r"^Device ID: (.*)$", item)',
            'return "trans-bridge" in item',
            'return re.compile(r"accprofile|cli-[a-z-]+|[a-z]+grp|wifi")',
            'return re.match(r"^FortiOS +(.+)$", item)',
        ):
            with self.subTest(body=body):
                errors = self.errors('def process(item):\n    ' + body)
                self.assertTrue(any("probe.py:2: process vendor" in e for e in errors), errors)

    def test_imports_and_new_family_modules(self):
        self.write("components/netops-helper/src/other/family_new.py", "")
        self.write("components/netops-admin/src/other/reader.py", "from netops_core import plugins")
        errors = self.errors("import netops_core.plugins.xt as reader")
        for location in ("family_new.py:1: <module> vendor family-file", "reader.py:1: <module> vendor plugin-import",
                         "probe.py:1: <module> vendor plugin-import"):
            self.assertTrue(any(location in e for e in errors), errors)

    def test_equal_length_replacement_and_stale_exception(self):
        code = 'def f(os):\n    return 1 if os == "exos" else 0'
        self.review(code)
        self.assertEqual(self.errors(code.replace("return", "# comment\n    return")), [])
        for other in (code.replace("exos", "voss"), code.replace("1", "2"), code.replace("f(", "g(")):
            with self.subTest(other=other):
                self.assertEqual(len(code), len(other))
                errors = self.errors(other)
                self.assertTrue(any("new or changed" in e for e in errors), errors)
                self.assertTrue(any("stale exception" in e for e in errors), errors)
        self.assertIn("probe.py:2: f vendor condition [xt]: stale exception", self.errors("")[0])

    def test_alias_change_within_one_family(self):
        code = 'key = "exos"\nalias = key\nallowed = os == alias'
        self.review(code)
        self.assertTrue(self.errors(code.replace("exos", "voss")))

    def test_renaming_a_decision_table_is_not_a_line_move(self):
        self.review('PARSERS = {"voss": parse}')
        self.assertTrue(self.errors('ACTIONS = {"voss": parse}'))

    def test_occurrence_counts(self):
        code = 'run("show version")\n'
        row = self.review(code * 2)
        self.assertEqual(row["count"], 2)
        self.assertEqual(self.errors(code * 2), [])
        self.assertIn("expected 2 occurrences, found 1", self.errors(code)[0])
        self.assertIn("expected 2 occurrences, found 3", self.errors(code * 3)[0])

    def test_temporary_report_and_final_mode(self):
        self.review('allowed = os == "exos"', status="dočasná", step="A01")
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(gate.main(["--root", str(self.root), "--docasne"]), 0)
            self.assertEqual(gate.main(["--root", str(self.root), "--konec"]), 1)
        self.assertIn(self.source, output.getvalue())
        self.assertIn("step A01", output.getvalue())
        self.write(self.source, "")
        self.write(gate.LIST, "{}")
        self.assertEqual(gate.check(self.root, final=True), [])

    def test_group_validation_and_missing_list(self):
        (self.root / gate.LIST).unlink()
        self.assertIn("missing vendor exception list", gate.check(self.root)[0])
        for invalid in ("[]", '{"a":[],"a":[]}', '{"z":[],"a":[]}', '{"a":{}}', '{"a":[{}]}'):
            self.write(gate.LIST, invalid)
            with self.assertRaises(ValueError):
                gate.check(self.root)

    def test_new_rule_includes_reusable_fingerprint(self):
        code = 'allowed = os == "exos"'
        item = json.loads(self.errors(code)[0].split("new or changed vendor logic: ")[1])
        self.assertEqual(dict(item, reason="Existing test rule", status="trvalá"), self.review(code))

    def test_transfer_disappeared_rules_and_keep_empty_groups(self):
        row = self.review('allowed = os == "exos"', status="dočasná", step="A01")
        delta = self.root / "delta"
        args = ["--root", str(self.root)]
        before = (self.root / gate.LIST).read_text()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(gate.main(args + ["--odecet", str(delta)]), 0)
            self.assertEqual(delta.read_text(), "")
            self.write(self.source, "")
            self.assertEqual(gate.main(args + ["--odecet", str(delta)]), 0)
            entry = dict(row, path=self.source)
            self.assertEqual(json.loads(delta.read_text()), entry)
            self.write(delta, json.dumps(dict(entry, reason="Other")))
            self.assertEqual(gate.main(args + ["--uplatni", str(delta)]), 1)
            self.assertEqual((self.root / gate.LIST).read_text(), before)
            for extra in (entry, dict(entry, path="missing.py")):
                self.write(delta, json.dumps(entry) + "\n" + json.dumps(extra))
                self.assertEqual(gate.main(args + ["--uplatni", str(delta)]), 1)
                self.assertEqual((self.root / gate.LIST).read_text(), before)
            self.write(delta, json.dumps(entry))
            self.assertEqual(gate.main(args + ["--uplatni", str(delta)]), 0)
            self.assertEqual(gate.main(args + ["--uplatni", str(delta)]), 1)
        self.assertEqual((self.root / gate.LIST).read_text(), before.replace("    " + gate.compact(row) + "\n", ""))
        self.assertEqual(gate.check(self.root), [])
        self.assertIn("empty vendor exception group", gate.check(self.root, final=True)[0])

    def test_no_silent_fallback_for_incomplete_inputs(self):
        row = self.review('allowed = os == "exos"')
        for rows in ([row, row], [dict(row, reason="")], [dict(row, status="dočasná")], [dict(row, count=0)]):
            self.write(gate.LIST, json.dumps({self.source: rows}))
            with self.assertRaises(ValueError):
                gate.check(self.root)
        self.write(gate.LIST, "{}")
        self.write(gate.CORE / "platforms.py", "records = ()")
        with self.assertRaisesRegex(ValueError, "incomplete platform manifest"):
            gate.check(self.root)


if __name__ == "__main__":
    unittest.main()
