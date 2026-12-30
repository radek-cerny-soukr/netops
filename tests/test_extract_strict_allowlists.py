"""Verify the checked-in strict disclosure tables without a Git tag or bundle."""

import ast
import importlib.util
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "extract_strict_allowlists.py"
_SPEC = importlib.util.spec_from_file_location("extract_strict_allowlists", _SCRIPT)
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
fingerprint = _MODULE.fingerprint
ROOT = _SCRIPT.parents[1]


# Produced by extract_strict_allowlists.py --fingerprint from the released source and Forti policies.
FROZEN_FINGERPRINT = "22f1992cd54a77c000412d966a81c9981bbff522bd208a1cf1ed3396746d4575"
UNSPLIT_FINGERPRINT = "1b3aa73b79c671ceadfdea753d7f96b7f8d4739a85dcb292979306578c5c11e2"


def read_table(name):
    source = _MODULE.table_paths()[f"{name}.py"].read_text(encoding="utf-8")
    return ast.literal_eval(ast.parse(source).body[0].value)


class StrictAllowlistTablesTest(unittest.TestCase):
    def test_generated_tables_match_frozen_fingerprint(self):
        files = {name: path.read_bytes() for name, path in _MODULE.table_paths().items()}
        self.assertEqual(fingerprint(files), FROZEN_FINGERPRINT)

    def test_eos_split_preserves_the_released_data(self):
        paths = _MODULE.table_paths()
        self.assertEqual(paths["eos_statements.py"], ROOT / _MODULE.EOS_TABLE)
        files = {name: path.read_bytes() for name, path in paths.items()}
        shared = read_table("indented")
        self.assertNotIn("eos_local_statements", shared)
        local = read_table("eos_statements")
        self.assertEqual(list(local), ["eos_local_statements"])
        split = {"indented": shared, "eos_statements": local}
        for name, data in _MODULE.generated_files(split).items():
            self.assertEqual(files[name], data)
        del files["eos_statements.py"]
        files["indented.py"] = (_MODULE.GENERATED + "\nTABLES = " +
                                _MODULE.python_data({**shared, **local}) + "\n").encode()
        self.assertEqual(fingerprint(files), UNSPLIT_FINGERPRINT)

    def test_eos_output_is_unique_even_from_an_empty_checkout(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            target = root / _MODULE.EOS_TABLE
            self.assertEqual(_MODULE.output_paths(root)[target.name], target)
            target.parent.mkdir(parents=True)
            shutil.copy(ROOT / _MODULE.EOS_TABLE, target)
            other = root / _MODULE.TABLES / target.name
            other.parent.mkdir(parents=True)
            shutil.copy(target, other)
            with self.assertRaisesRegex(ValueError, "duplicate strict table eos_statements"):
                _MODULE.table_paths(root)
            target.unlink()
            with self.assertRaisesRegex(ValueError, "expected eos_statements"):
                _MODULE.table_paths(root)

    def test_single_generated_cisco_table(self):
        relative = _MODULE.CORE / "plugins/cs/disclosure/disclosure_strict/tables/cisco_ios.py"
        table = _MODULE.table_paths()["cisco_ios.py"]
        self.assertEqual(table, ROOT / relative)
        self.assertTrue(table.read_bytes().startswith(_MODULE.GENERATED.encode("ascii")))
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            target = root / relative
            self.assertEqual(_MODULE.output_paths(root)["cisco_ios.py"], target)
            target.parent.mkdir(parents=True)
            shutil.copy(table, target)
            self.assertEqual(_MODULE.table_paths(root), {"cisco_ios.py": target})
            old = root / _MODULE.TABLES / table.name
            old.parent.mkdir(parents=True)
            shutil.copy(table, old)
            with self.assertRaisesRegex(ValueError, "duplicate strict table cisco_ios"):
                _MODULE.table_paths(root)
            target.unlink()
            with self.assertRaisesRegex(ValueError, "expected cisco_ios"):
                _MODULE.table_paths(root)

    def test_the_tables_are_lf_files_and_a_changed_value_changes_the_fingerprint(self):
        files = {name: path.read_bytes() for name, path in _MODULE.table_paths().items()}
        self.assertTrue(files)
        self.assertEqual([name for name, content in files.items() if b"\r" in content], [])
        crlf = dict(files, **{"ruckus.py": files["ruckus.py"].replace(b"\n", b"\r\n")})
        self.assertNotEqual(fingerprint(crlf), fingerprint(files))
        changed = dict(files, **{"junos.py": files["junos.py"].replace(b"deactivate", b"deactivatE", 1)})
        self.assertNotEqual(files["junos.py"], changed["junos.py"])
        self.assertNotEqual(fingerprint(changed), fingerprint(files))

    def test_a_checkout_with_line_ending_conversion_keeps_the_bytes(self):
        git = shutil.which("git")
        self.assertIsNotNone(git, "git is required to check the conversion of a checkout")
        files = {name: path.read_bytes() for name, path in _MODULE.table_paths().items()}
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw)

            def run(*arguments):
                subprocess.run([git, "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                                "-c", "commit.gpgsign=false", *arguments], check=True, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            run("init", "-q")
            run("config", "core.autocrlf", "true")
            run("config", "core.eol", "crlf")
            shutil.copy(ROOT / ".gitattributes", work / ".gitattributes")
            paths = {name: work / path.relative_to(ROOT) for name, path in _MODULE.table_paths().items()}
            for name, path in paths.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(files[name])
            run("add", "-A")
            run("commit", "-q", "-m", "tables")
            for path in paths.values():
                path.unlink()
            run("checkout", "--", ".")
            restored = {name: path.read_bytes() for name, path in paths.items()}
        self.assertEqual(fingerprint(restored), FROZEN_FINGERPRINT)

    def test_split_tables_and_policy_follow_plugin_without_changing_digest(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            core = root / "components/netops-core/src/netops_core"
            tables = core / "disclosure_strict/tables"
            plugin = core / "plugins/example/disclosure"
            for name, path in _MODULE.table_paths().items():
                directory = plugin / "tables" if name == "forti.py" else tables
                if name == "cisco_ios.py":
                    directory = root / _MODULE.CISCO_TABLE.parent
                if name == "eos_statements.py":
                    directory = root / _MODULE.EOS_TABLE.parent
                directory.mkdir(parents=True, exist_ok=True)
                shutil.copy(path, directory / name)
            paths = _MODULE.table_paths(root)
            self.assertEqual(paths["forti.py"], plugin / "tables/forti.py")
            self.assertEqual(fingerprint({k: p.read_bytes() for k, p in paths.items()}), FROZEN_FINGERPRINT)
            policy = "config-fortios-7.6.8.json"
            shutil.copy(_MODULE.policy_path(policy), plugin / policy)
            policy_reader = runpy.run_path(str(ROOT / _MODULE.FORTI / "_generate_forti.py"))["forti_policy"]
            self.assertEqual(policy_reader("fortios", "7.6.8", lambda name: _MODULE.policy_path(name, root)),
                             read_table("forti")["fortios"]["policies"]["7.6.8"])
            shutil.copy(paths["forti.py"], tables / "forti.py")
            with self.assertRaisesRegex(ValueError, "forti.py"):
                _MODULE.table_paths(root)

    def test_section_and_statement_tables(self):
        ruckus = read_table("ruckus")
        self.assertEqual(len(ruckus["sections"]), 17)
        self.assertEqual(ruckus["protocol_setting"], "Protocol Mode")
        self.assertEqual(len(read_table("fabric_engine")["public_verbs"]), 110)
        self.assertEqual(len(read_table("eos_statements")["eos_local_statements"]), 7)
        self.assertEqual(read_table("junos")["statement_verbs"], ("deactivate", "set"))

    def test_fortios_uses_the_current_policy_corrections(self):
        policies = read_table("forti")["fortios"]["policies"]
        self.assertEqual(set(policies), {"7.6.8", "8.0.2"})
        lldp = ("switch-controller lldp-profile",)
        activation = (("user fortitoken",), "activation-code")
        for version, policy in policies.items():
            with self.subTest(version=version):
                self.assertIn((lldp, "802.1-tlvs"), policy["fields"])
                self.assertIn((lldp, "802.3-tlvs"), policy["fields"])
                self.assertNotIn((lldp, "802"), policy["fields"])
                self.assertNotIn(activation, policy["fields"])
                self.assertIn(activation, policy["secret_fields"])


if __name__ == "__main__":
    unittest.main()
