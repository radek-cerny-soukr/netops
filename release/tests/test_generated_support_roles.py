"""Exercise the generated role tables independently of the other source checks."""
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("source_gate", ROOT / "release/check_source.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class GeneratedSupportRoles(unittest.TestCase):
    """The source gate checks the README roles against the evidence and the role registries of the code."""
    REGISTRY_FILES = ("components/netops-admin/src/netops_admin/mcp_server.py",
                      "components/netops-admin/src/netops_admin/profiles.py")
    # The Helper probe also reads shared redaction rules from the product.
    LINKED_SOURCES = ("src", "components/netops-core/src", "components/netops-helper/src",
                      "components/netops-auditor/src")

    def tree(self, change):
        """A tree whose README and support guide are regenerated from changed evidence, so only the roles differ."""
        import shutil
        spec = importlib.util.spec_from_file_location("support_matrix_roles", ROOT / "release/support_matrix.py")
        matrix = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(matrix)
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for name in ("README.md", "docs/verified-support.md") + self.REGISTRY_FILES:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, root / name)
        for source in self.LINKED_SOURCES:
            link = root / source
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(ROOT / source, target_is_directory=True)
        data = json.loads((ROOT / "release/support-evidence.json").read_text(encoding="utf-8"))
        change({row["platform"]: row for row in data["devices"]["rows"]}, data)
        (root / "release").mkdir()
        (root / "release/support-evidence.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        for name, text in matrix.render_documents(root, data).items():
            (root / name).write_text(text, encoding="utf-8")
        return root

    def test_current_tree_has_no_role_findings(self):
        self.assertEqual(gate.generated_support_errors(ROOT), [])

    def test_omitted_role_that_the_code_registers_and_evidence_records_is_refused(self):
        def omit(rows, data):
            rows["Arista EOS"]["roles"].remove("Admin")
            rows["Cisco NX-OS"]["roles"].remove("Auditor")
        errors = gate.generated_support_errors(self.tree(omit))
        self.assertIn("Arista EOS: Admin is missing despite live evidence", errors)
        self.assertIn("Arista EOS: the product registers Admin (eos) but the overview omits it", errors)
        self.assertIn("Cisco NX-OS: the product registers Auditor (cisco-nxos) but the overview omits it", errors)
        self.assertFalse(any("platform summary differs" in error for error in errors))

    def test_role_without_evidence_or_registration_is_refused(self):
        def invent(rows, data):
            # FortiSwitch shows Auditor; remove its evidence and registry mapping to exercise both findings.
            rows["FortiSwitch"]["registry"]["Auditor"] = []
            data["evidence"] = [row for row in data["evidence"] if row["function"].get("profile") != "fortiswitch"]
        errors = gate.generated_support_errors(self.tree(invent))
        self.assertIn("FortiSwitch: Auditor has no live or replay evidence on the listed builds", errors)
        self.assertIn("FortiSwitch: Auditor is shown but the code registers no Auditor platform for it", errors)

    def test_registered_platform_without_an_overview_row_is_refused(self):
        def unmap(rows, data):
            rows["Extreme Fabric Engine (VOSS)"]["registry"]["Admin"] = []
        errors = gate.generated_support_errors(self.tree(unmap))
        self.assertIn("the code registers Admin platform fabric_engine, but no overview row names it", errors)
        self.assertIn("Extreme Fabric Engine (VOSS): Admin is shown but the code registers no Admin platform for it", errors)
        self.assertIn("Extreme Fabric Engine (VOSS): Admin evidence fabric_engine.admin.preflight exercises fabric_engine, "
                      "which the row does not map", errors)

    def test_changed_build_is_refused_even_when_both_documents_are_regenerated(self):
        """Changing only the shown EOS build, or the build and the catalogue, cannot pass with evidence on the old build."""
        def shown(rows, data):
            rows["Arista EOS"]["firmware"][0]["version"] = "4.37.0F"
        def recorded(rows, data):
            rows["Arista EOS"]["firmware"][0].update(version="4.37.0F", builds={"ceoslab": ["4.37.0F"]})
            data["platforms"]["ceoslab"]["builds"].append("4.37.0F")
        errors = gate.generated_support_errors(self.tree(shown))
        self.assertIn("Arista EOS: tested firmware cEOSLab 4.37.0F shows 4.37.0F, but the recorded ceoslab build is 4.36.1F",
                      errors)
        self.assertFalse(any("platform summary differs" in error or "role table differs" in error for error in errors))
        errors = gate.generated_support_errors(self.tree(recorded))
        for role in ("Helper", "Auditor", "Admin"):
            self.assertIn(f"Arista EOS: {role} has no live or replay evidence on the listed builds", errors)
        self.assertFalse(any("platform summary differs" in error or "role table differs" in error for error in errors))
        # The regenerated cells themselves state that nothing verifies the new build.
        readme = (self.tree(recorded) / "README.md").read_text(encoding="utf-8")
        self.assertRegex(readme, r"\| Arista EOS \| not verified live[⁰-⁹¹²³]+ \| not verified live[⁰-⁹¹²³]+ \| "
                                 r"not verified live[⁰-⁹¹²³]+ \| cEOSLab 4.37.0F \|")
        self.assertIn("Arista EOS Helper: no recorded evidence on cEOSLab 4.37.0F.", readme)

    def test_added_build_requires_live_or_replay_evidence_on_that_platform(self):
        version = "4.37.0F"

        def add_build(rows, data):
            rows["Arista EOS"]["firmware"].append({
                "label": "cEOSLab", "version": version, "builds": {"ceoslab": [version]},
            })
            data["platforms"]["ceoslab"]["builds"].append(version)

        def add_evidence(rows, data, kind, build):
            add_build(rows, data)
            record = next(record for record in data["evidence"]
                          if record.get("build", {}).get("ceoslab") and record["function"].get("table"))
            data["evidence"].append(dict(record, id="eos.helper.extra-build", kind=[kind],
                                         build={"ceoslab": [build]}))

        finding = f"Arista EOS: tested firmware cEOSLab {version} has no live or replay evidence for ceoslab build {version}"
        scenarios = (
            ("no evidence", add_build, [finding]),
            ("unit evidence only", lambda rows, data: add_evidence(rows, data, "unit", version), [finding]),
            ("live evidence without an exact build", lambda rows, data: add_evidence(rows, data, "live", None), [finding]),
            ("replay for one role", lambda rows, data: add_evidence(rows, data, "replay", version), []),
        )
        for scenario, change, expected in scenarios:
            with self.subTest(scenario=scenario):
                root = self.tree(change)
                self.assertIn(f"cEOSLab {version}", (root / "README.md").read_text(encoding="utf-8"))
                self.assertEqual(gate.generated_support_errors(root), expected)

    def test_omitted_row_is_refused_even_when_another_row_maps_its_registry_key(self):
        """FortiSwitch shares the Admin key fortios with FortiOS; dropping its whole row is still a finding."""
        def drop(rows, data):
            data["devices"]["rows"].remove(rows["FortiSwitch"])
        root = self.tree(drop)
        errors = gate.generated_support_errors(root)
        self.assertIn("platform fortiswitch-108e of the platform catalogue has no row and no reason in devices.unlisted", errors)
        self.assertIn("platform fortiswitch-224e-poe of the platform catalogue has no row and no reason in devices.unlisted",
                      errors)
        self.assertNotIn("| FortiSwitch |", (root / "README.md").read_text(encoding="utf-8"))

    def test_hand_edited_role_cell_is_refused(self):
        """Marking the IOS / IOS XE Auditor as live in the README alone differs from the evidence and the guide."""
        def replay_only(rows, data):
            for record in data["evidence"]:
                if record["function"].get("profile") == "cisco_xe" and "iol-l2-xe" in (record.get("build") or {}):
                    record["kind"] = ["replay"]

        root = self.tree(replay_only)
        self.assertEqual(gate.generated_support_errors(root), [])
        readme = (root / "README.md").read_text(encoding="utf-8")
        row = next(line for line in readme.splitlines() if line.startswith("| Cisco IOS / IOS XE |"))
        cell = row.split(" | ")[2]
        self.assertTrue(cell.startswith("not verified live"), row)
        columns = row.split(" | ")
        columns[2] = "✓"
        (root / "README.md").write_text(readme.replace(row, " | ".join(columns)), encoding="utf-8")
        errors = gate.generated_support_errors(root)
        self.assertTrue(any("platform summary differs" in error for error in errors), errors)
        self.assertIn("README.md and docs/verified-support.md: the role tables are not identical", errors)


if __name__ == "__main__":
    unittest.main()
