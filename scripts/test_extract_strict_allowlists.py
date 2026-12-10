"""Verify the checked-in strict disclosure tables without a Git tag or bundle."""

import ast
import unittest

from extract_strict_allowlists import TABLES, fingerprint


# Produced by extract_strict_allowlists.py --fingerprint from the released source and Forti policies.
FROZEN_FINGERPRINT = "a6c2427879bb548a9569617a6611ab8b1cfaebaf3c8d74ec04b502713571953d"


def read_table(name):
    source = (TABLES / f"{name}.py").read_text(encoding="utf-8")
    return ast.literal_eval(ast.parse(source).body[0].value)


class StrictAllowlistTablesTest(unittest.TestCase):
    def test_generated_tables_match_frozen_fingerprint(self):
        files = {path.name: path.read_bytes() for path in TABLES.glob("*.py")}
        self.assertEqual(fingerprint(files), FROZEN_FINGERPRINT)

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
