"""Verify the checked-in strict disclosure tables without a Git tag or bundle."""

import ast
import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "extract_strict_allowlists.py"
_SPEC = importlib.util.spec_from_file_location("extract_strict_allowlists", _SCRIPT)
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
TABLES, fingerprint = _MODULE.TABLES, _MODULE.fingerprint
ROOT = _SCRIPT.parents[1]


# Produced by extract_strict_allowlists.py --fingerprint from the released source and Forti policies.
FROZEN_FINGERPRINT = "a6c2427879bb548a9569617a6611ab8b1cfaebaf3c8d74ec04b502713571953d"


def read_table(name):
    source = (TABLES / f"{name}.py").read_text(encoding="utf-8")
    return ast.literal_eval(ast.parse(source).body[0].value)


class StrictAllowlistTablesTest(unittest.TestCase):
    def test_generated_tables_match_frozen_fingerprint(self):
        files = {path.name: path.read_bytes() for path in TABLES.glob("*.py")}
        self.assertEqual(fingerprint(files), FROZEN_FINGERPRINT)

    def test_the_tables_are_lf_files_and_a_changed_value_changes_the_fingerprint(self):
        files = {path.name: path.read_bytes() for path in TABLES.glob("*.py")}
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
        files = {path.name: path.read_bytes() for path in TABLES.glob("*.py")}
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
            relative = TABLES.relative_to(ROOT)
            (work / relative).mkdir(parents=True)
            for name, content in files.items():
                (work / relative / name).write_bytes(content)
            run("add", "-A")
            run("commit", "-q", "-m", "tables")
            for name in files:
                (work / relative / name).unlink()
            run("checkout", "--", ".")
            restored = {path.name: path.read_bytes() for path in (work / relative).glob("*.py")}
        self.assertEqual(fingerprint(restored), FROZEN_FINGERPRINT)

    def test_section_and_statement_tables(self):
        ruckus = read_table("ruckus")
        self.assertEqual(len(ruckus["sections"]), 17)
        self.assertEqual(ruckus["protocol_setting"], "Protocol Mode")
        self.assertEqual(len(read_table("fabric_engine")["public_verbs"]), 109)
        self.assertEqual(len(read_table("indented")["eos_local_statements"]), 7)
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
