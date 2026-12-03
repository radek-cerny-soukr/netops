import contextlib
import copy
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "release"))
import support_matrix as sm  # noqa: E402


def categories(findings):
    return sorted({category for category, _ in findings})


ACCEPTED_RELEASE = "1.0.15"


class SupportMatrixTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = sm.load_evidence()
        cls.text = sm.DEFAULT_EVIDENCE.read_text(encoding="utf-8")

    def tree(self, data=None):
        """A temporary tree with the documents of this repository and the generated parts applied."""
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        for name in (sm.README, sm.VERIFIED, "src/netops/__init__.py"):
            (directory / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, directory / name)
        # The fixtures of these tests (client versions, host rows) belong to the last release with a recorded
        # acceptance; the tree declares that release, whatever version the source tree prepares.
        (directory / "src/netops/__init__.py").write_text(f'__version__ = "{ACCEPTED_RELEASE}"\n', encoding="utf-8")
        for name, text in sm.render_documents(directory, data or self.data).items():
            (directory / name).write_text(text, encoding="utf-8")
        return directory

    def check_tree(self, data=None):
        root = self.tree(data)
        readme = root / sm.README
        text = readme.read_text(encoding="utf-8")
        tested = sm.section(text, "Tested MCP clients")[0]
        acceptance = ("#### Tested MCP clients\n\n"
                      "**NetOps 1.0.15:** Codex CLI 0.172.0 and Claude Code 2.1.333 passed.\n"
                      "Codex CLI 0.172.0 and Claude Code 2.1.332 passed for NetOps 1.0.14.\n\n")
        readme.write_text(text.replace(tested, acceptance, 1), encoding="utf-8")
        for name in ("netops-helper", "netops-core", "netops-auditor", "netops-admin"):
            (root / "components").mkdir(exist_ok=True)
            (root / "components" / name).symlink_to(ROOT / "components" / name)
        for item in (ROOT / "src/netops").iterdir():
            target = root / "src/netops" / item.name
            if not target.exists():
                target.symlink_to(item)
        return root

    def cli(self, root, data=None, enforce=False):
        args = ["--check", "--root", str(root)]
        if data is not None:
            evidence = root / "evidence.json"
            evidence.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            args.extend(["--evidence", str(evidence)])
        if enforce:
            args.append("--enforce")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = sm.main(args)
        return rc, output.getvalue()

    def assert_cli_finding(self, root, message, data=None):
        for enforce in (False, True):
            with self.subTest(enforce=enforce):
                rc, output = self.cli(root, data, enforce)
                self.assertIn(message, output)
                self.assertEqual(rc, int(enforce))

    def copies(self, root, data=None):
        findings = sm.Findings()
        sm.check_copies(root, data or self.data, findings)
        return findings

    def test_evidence_overview_is_complete_and_has_no_lab_identifiers(self):
        findings = sm.Findings()
        sm.check_evidence(self.data, findings, self.text)
        sm.check_legend(self.data, findings)
        self.assertEqual(findings, [])
        columns = len(self.data["matrix"]["columns"])
        for row in self.data["matrix"]["rows"]:
            self.assertEqual(len(row["cells"]), columns, row["key"])
            for cell in row["cells"]:
                self.assertTrue(cell["kind"], (row["key"], cell["text"]))
        self.assertEqual({kind for row in self.data["evidence"] for kind in row["kind"]}, {"live", "replay", "unit"})

    def test_matrix_note_evidence_must_reference_a_known_row(self):
        data = copy.deepcopy(self.data)
        data["matrix"]["notes"].append({"text": "A read qualification", "evidence": ["missing.row"]})
        findings = sm.Findings()
        sm.check_evidence(data, findings)
        self.assertEqual(findings, [("evidence", f"matrix note {len(data['matrix']['notes'])}: "
                                                "unknown evidence row missing.row")])

    def test_every_cell_table_tool_and_query_is_registered_in_the_code(self):
        findings = sm.Findings()
        sm.check_registry(ROOT, self.data, findings)
        self.assertEqual(findings, [])

    def test_admin_profiles_awaiting_verification_match_the_registry(self):
        findings = sm.Findings()
        sm.check_admin(ROOT, self.data, findings)
        self.assertEqual(findings, [])
        profiles = sm.admin_profiles(ROOT)
        self.assertIs(profiles[("exos", "poe-cycle")]["measured"], True)
        self.assertIs(profiles[("fortios", "system admin")]["measured"], True)
        self.assertIs(profiles[("fortiadc", "log setting global_remote")]["measured"], False)
        self.assertIs(profiles[("nxos", "l2-guard")]["measured"], False)
        for table in ("wlan-tuning", "snmpv2-agent", "aaa-server"):
            self.assertIs(profiles[("ruckus", table)]["measured"], False)

    def test_lettered_legend_covers_every_lettered_marker(self):
        self.assertEqual(sm.lettered_range(sm.used_letters(self.data)), "ᵃ–ᵈ")
        self.assertIn("lettered notes ᵃ–ᵈ add later dated results", sm.render_verified_intro(self.data))
        defined = {m for note in self.data["matrix"]["notes"] for m in note.get("defines", ())}
        self.assertTrue(set("ᵃᵇᶜᵈ") <= defined)

    def test_generated_documents_pass_the_check_and_keep_the_copies_equal(self):
        root = ROOT
        self.assertEqual(self.copies(root), [])
        readme, verified = (sm.matrix_block((root / name).read_text(encoding="utf-8"), self.data)[0]
                            for name in (sm.README, sm.VERIFIED))
        self.assertEqual(readme, verified)
        self.assertEqual(readme, sm.render_matrix(self.data))
        self.assertIn("Nexus 9000v (N9K-C9300v), NX-OS 9.3(12)", readme)
        self.assertNotIn("Nexus 9300v", readme)
        rendered = sm.render_documents(root, self.data)
        self.assertEqual(rendered[sm.README], (root / sm.README).read_text(encoding="utf-8"), "generation is idempotent")
        self.assertEqual(rendered[sm.VERIFIED], (root / sm.VERIFIED).read_text(encoding="utf-8"), "generation is idempotent")

    def test_generation_changes_only_the_generated_parts(self):
        root = self.tree()
        original = (ROOT / sm.README).read_text(encoding="utf-8")
        generated = (root / sm.README).read_text(encoding="utf-8")
        start = original.index("## Supported devices and firmware")
        self.assertEqual(generated[:start], original[:start])
        verified = (root / sm.VERIFIED).read_text(encoding="utf-8")
        self.assertIn("### Host and client qualification by release", verified)
        self.assertLess(verified.index("### Host and client qualification by release"),
                        verified.index("## Admin profiles awaiting live verification"))

    def test_host_and_client_tables_mark_history_with_dates(self):
        hosts = sm.render_hosts(self.data, ACCEPTED_RELEASE)
        rows = [line for line in hosts.splitlines() if line.startswith("| current") or line.startswith("| historical")]
        self.assertTrue(rows)
        for line in rows:
            cells = [cell.strip() for cell in line.split("|")[1:-1]]
            self.assertRegex(cells[2], r"^20[0-9]{2}-[0-9]{2}-[0-9]{2}")
            self.assertEqual(cells[0] == "current release", cells[1] == ACCEPTED_RELEASE, line)
        self.assertIn("| current release | 1.0.15 | 2026-12-01 | Claude Code | 2.1.333 |", hosts)
        self.assertIn("| historical | 1.0.13 | 2026-11-24 | Codex CLI | 0.172.0 |", hosts)
        self.assertIn("| historical | 1.0.7 | 2026-11-10 (changelog date) | Debian 13 | amd64 | rootless |", hosts)
        for row in self.data["hosts"]["rows"]:
            self.assertIn(row["docker"], sm.HOST_DOCKER)

    def test_current_qualification_follows_recorded_evidence(self):
        root = self.check_tree()
        (root / "src/netops/__init__.py").write_text('__version__ = "1.0.16"\n', encoding="utf-8")
        for name in (sm.README, sm.VERIFIED):
            shutil.copyfile(ROOT / name, root / name)
        self.assertEqual(sm.qualification_release(root, self.data), ACCEPTED_RELEASE)
        self.assertIn("| historical | 1.0.15 | 2026-12-01 | Claude Code |",
                      (root / sm.VERIFIED).read_text(encoding="utf-8"))
        rc, output = self.cli(root, enforce=True)
        self.assertEqual(rc, 0, output)
        self.assertIn("0 finding(s)", output)
        data = copy.deepcopy(self.data)
        data["hosts"]["rows"].append(dict(data["hosts"]["rows"][0], release="1.0.16"))
        self.assertEqual(sm.qualification_release(root, data), "1.0.16")
        self.assertIn(("hosts", "the overview needs one version of Claude Code for 1.0.16"), self.copies(root, data))

    def test_qualification_rejects_a_gap_in_evidence(self):
        root = self.check_tree()
        (root / "src/netops/__init__.py").write_text('__version__ = "1.0.17"\n', encoding="utf-8")
        self.assertEqual(sm.qualification_release(root, self.data), "1.0.17")
        rc, output = self.cli(root, enforce=True)
        self.assertEqual(rc, 1, output)
        self.assertIn("the overview has no host qualification for 1.0.17", output)
        for client in ("Codex CLI", "Claude Code"):
            self.assertIn(f"the overview needs one version of {client} for 1.0.17", output)

    def test_helper_qualification_is_generated_and_checked(self):
        root = self.tree()
        verified = root / sm.VERIFIED
        heading = self.data["helper_qualification"]["heading"]
        generated, span = sm.section(verified.read_text(encoding="utf-8"), heading)
        self.assertEqual(generated.rstrip("\n"), sm.render_helper_qualification(self.data))
        text = verified.read_text(encoding="utf-8")
        verified.write_text(text[:span[0]] + text[span[1]:], encoding="utf-8")
        self.assertIn(("copy", f"{sm.VERIFIED}: Helper qualification differs from the evidence overview"),
                      self.copies(root))

    def test_documentation_drift_is_reported(self):
        root = self.tree()
        readme = root / sm.README
        text = readme.read_text(encoding="utf-8")
        readme.write_text(text.replace("Nexus 9000v (N9K-C9300v), NX-OS", "Nexus 9300v, NX-OS", 1), encoding="utf-8")
        findings = self.copies(root)
        self.assertIn("naming", categories(findings))
        self.assertTrue(any("two matrix copies differ" in message for _, message in findings))
        verified = root / sm.VERIFIED
        text = verified.read_text(encoding="utf-8")
        verified.write_text(text.replace("lettered notes ᵃ–ᵈ", "lettered notes ᵃ–ᶜ", 1), encoding="utf-8")
        legend = [message for category, message in self.copies(root) if category == "legend"]
        self.assertTrue(any("not covered: ᵈ" in message for message in legend), legend)
        block = sm.matrix_block(verified.read_text(encoding="utf-8"), self.data)
        without_note = block[0].replace("\n\nᵈ Common Junos", "\n\nCommon Junos", 1)
        verified.write_text(sm._splice(verified.read_text(encoding="utf-8"), block[1], without_note + "\n\n"), encoding="utf-8")
        self.assertTrue(any("lettered marker ᵈ has no note" in message for _, message in self.copies(root)))

    def test_missing_host_table_and_old_client_versions_are_reported(self):
        root = self.tree()
        verified = root / sm.VERIFIED
        found = sm.section(verified.read_text(encoding="utf-8"), self.data["hosts"]["heading"])
        verified.write_text(sm._splice(verified.read_text(encoding="utf-8"), found[1], ""), encoding="utf-8")
        readme = root / sm.README
        clients = sm.section(readme.read_text(encoding="utf-8"), "Tested MCP clients")
        readme.write_text(sm._splice(readme.read_text(encoding="utf-8"), clients[1],
                                     "#### Tested MCP clients\n\nCodex CLI 0.171.0 and Claude Code 2.1.330.\n\n"), encoding="utf-8")
        messages = [message for category, message in self.copies(root) if category == "hosts"]
        self.assertTrue(any("not found" in message for message in messages), messages)
        self.assertTrue(any("Codex CLI 0.172.0" in message for message in messages), messages)
        self.assertTrue(any("Claude Code 2.1.333" in message for message in messages), messages)

    def test_cell_evidence_rules(self):
        data = copy.deepcopy(self.data)
        cells = {row["key"]: row["cells"] for row in data["matrix"]["rows"]}
        cells["cisco_ios"][0]["kind"] = ["unit"]                 # ✓ without live evidence
        cells["cisco_ios"][1].pop("kind")                        # cell without a kind
        cells["cisco_ios"][8].update(text="docs", kind=["live"]) # docs with live evidence
        cells["linux"][1]["evidence"] = ["linux.interface"]      # – with evidence
        data["evidence"][0]["date"] = "2026-11-09/2026-11-08"
        data["evidence"][1]["kind"] = ["guess"]
        data["evidence"][2]["release"] = "1.0.14"
        data["evidence"].append(dict(data["evidence"][3], id="unused.row"))
        findings = sm.Findings()
        sm.check_evidence(data, findings)
        text = "\n".join(message for _, message in findings)
        for expected in ("✓ needs live evidence", "no evidence kind", "docs needs unit evidence only",
                         "kind none with evidence rows", "date must be", "kind must be", "needs its commit",
                         "unused.row: not referenced"):
            self.assertIn(expected, text)

    def test_lab_identifiers_in_the_overview_are_reported(self):
        findings = sm.Findings()
        machine = "V" + "M" + "220"  # assembled, so that this file itself passes the source gate
        sm.check_evidence(self.data, findings, self.text.replace('"limits": null', f'"limits": "{machine}"', 1))
        self.assertTrue(any("lab identifier (vm number)" in message for _, message in findings), findings)

    def test_operational_qualifications_reference_and_render_evidence(self):
        data = copy.deepcopy(self.data)
        row = next(item for item in data["evidence"] if item["id"] == "fortinet.interface")
        row = dict(row, id="example.capture", function={"tool": "history_capture", "profile": "fortinet"},
                   release="1.0.14", date="2026-11-27", commit="123abcd", limits="One scoped interface snapshot")
        data["evidence"].append(row)
        data["matrix"].setdefault("qualifications", []).append(row["id"])
        findings = sm.Findings()
        sm.check_evidence(data, findings)
        self.assertEqual(findings, [])
        self.assertIn("| FortiGate 80F 8.0.2 build0251 | `history_capture` | `123abcd` | 2026-11-27 | live |",
                      sm.render_matrix(data))

        data["matrix"]["qualifications"] += [row["id"], "unknown.capture"]
        sm.check_evidence(data, findings)
        self.assertIn(("evidence", "operational qualification: duplicate reference to example.capture"), findings)
        self.assertIn(("evidence", "operational qualification: unknown evidence row unknown.capture"), findings)

    def test_registry_disagreement_is_reported(self):
        data = copy.deepcopy(self.data)
        rows = {row["key"]: row for row in data["matrix"]["rows"]}
        linux_vlan = rows["linux"]["cells"][1]
        linux_vlan.update(text="✓", kind=["live"], evidence=["linux.interface"])
        junos_mac = rows["juniper_junos_els"]["cells"][3]
        junos_mac.update(text="–", kind=["none"])
        junos_mac.pop("evidence")
        data["evidence"][0]["function"] = dict(data["evidence"][0]["function"], queries=["no_such_query"])
        findings = sm.Findings()
        sm.check_registry(ROOT, data, findings)
        text = "\n".join(message for _, message in findings)
        self.assertIn("cell linux/VLAN: linux does not register vlan", text)
        self.assertIn("cell juniper_junos_els/MAC: marked as not provided, but juniper_junos_els registers mac_entry", text)
        self.assertIn("query no_such_query is not in the extreme_exos catalogue", text)

    def test_swapped_live_evidence_is_rejected(self):
        root = self.check_tree()
        data = copy.deepcopy(self.data)
        rows = {row["key"]: row["cells"] for row in data["matrix"]["rows"]}
        linux, nxos = rows["linux"][3], rows["cisco_nxos"][0]
        linux["evidence"], nxos["evidence"] = nxos["evidence"], linux["evidence"]
        for enforce in (False, True):
            rc, output = self.cli(root, data, enforce)
            self.assertIn("cell linux/MAC: evidence row cisco_nxos.interface does not match the cell function", output)
            self.assertIn("cell cisco_nxos/Interfaces: evidence row linux.mac_entry does not match the cell platform/build scope", output)
            self.assertEqual(rc, int(enforce))

    def test_same_function_with_a_different_known_build_is_rejected(self):
        data = copy.deepcopy(self.data)
        row = next(row for row in data["evidence"] if row["id"] == "extreme_exos.port_vlan.physical-acceptance")
        row["build"]["x435"] = ["33.7.1.6"]
        self.assert_cli_finding(self.check_tree(), "cell extreme_exos/Port VLAN: referenced evidence does not cover exactly the cell platform/build scope", data)

    def test_missing_nxos_trunk_catalogue_query_is_rejected(self):
        root = self.check_tree()
        helper = root / "components/netops-helper"
        helper.unlink()
        shutil.copytree(ROOT / "components/netops-helper/src", helper / "src")
        catalog = helper / "src/netops_helper/query_catalog/cisco.py"
        lines = catalog.read_text(encoding="utf-8").splitlines(keepends=True)
        query = next(line for line in lines if '"interfaces_trunk": Query("show interface trunk",' in line)
        lines.remove(query)
        catalog.write_text("".join(lines), encoding="utf-8")
        registry = sm.helper_registry(root)
        self.assertNotIn("interfaces_trunk", registry["queries"]["cisco_nxos"])
        self.assertIn("port_vlan", registry["tables"]["cisco_nxos"])
        self.assert_cli_finding(root, "cell cisco_nxos/Port VLAN: table port_vlan binds query interfaces_trunk missing from the cisco_nxos catalogue")

    def test_missing_cell_kind_reports_a_finding_in_both_modes(self):
        data = copy.deepcopy(self.data)
        exos = next(row for row in data["matrix"]["rows"] if row["key"] == "extreme_exos")
        del exos["cells"][0]["kind"]
        self.assert_cli_finding(self.check_tree(), "MISMATCH evidence: cell extreme_exos/Interfaces: no evidence kind", data)

    def test_matrix_keeps_measurements_on_the_documented_variants(self):
        rows = {row["id"]: row for row in self.data["evidence"]}
        matrix = {row["key"]: row for row in self.data["matrix"]["rows"]}
        self.assertEqual(rows["cisco_ios.port_vlan"]["platforms"], ["iosvl2"])
        self.assertEqual(rows["cisco_ios.port_vlan"]["kind"], ["replay"])
        self.assertEqual(rows["cisco_xe.mac_entry"]["platforms"], ["iol-l2-xe"])
        self.assertEqual(rows["cisco_xe.stp_port"]["platforms"], ["iol-l2-xe"])
        self.assertEqual(rows["fortinet.bgp_peer"]["platforms"], ["fortigate-80f"])
        self.assertEqual(rows["fortinet.bgp_peer.60f-empty"]["limits"], "empty BGP table")
        self.assertEqual(rows["linux.mac_entry"]["platforms"], ["ubuntu"])
        self.assertIn("rc 127", rows["linux.mac_entry.debian-proxmox-replay"]["limits"])
        self.assertEqual(rows["linux.locate_endpoint.dynamic-fdb-unit"]["kind"], ["unit"])
        self.assertIsNone(rows["fortiswitch.mac_entry"]["build"]["fortiswitch-224e-poe"][0])
        self.assertEqual(rows["extreme_exos.port_vlan.physical-acceptance"]["commit"], "ad4ff3c")
        self.assertEqual(rows["extreme_exos.port_vlan"]["build"]["x435"], ["33.7.1.6"])
        self.assertIn("Not verified live", matrix["juniper_junos"]["verified_on"])
        self.assertNotIn("live", {kind for cell in matrix["juniper_junos"]["cells"] for kind in cell["kind"]})
        block = sm.render_matrix(self.data)
        self.assertIn("live access and trunk on IOSvL2⁸", block)
        self.assertIn("live whole-table on IOL-L2 XE; scoped replay", block)
        self.assertIn("80F: three iBGP peers; 60F: empty table", block)

    def test_swapped_readme_client_versions_are_rejected(self):
        root = self.check_tree()
        rc, output = self.cli(root, enforce=True)
        self.assertEqual(rc, 0, output)
        self.assertIn("0 finding(s)", output)
        readme = root / sm.README
        text = readme.read_text(encoding="utf-8").replace("Codex CLI 0.172.0 and Claude Code 2.1.333",
                                                         "Codex CLI 2.1.333 and Claude Code 0.172.0")
        readme.write_text(text, encoding="utf-8")
        for enforce in (False, True):
            rc, output = self.cli(root, enforce=enforce)
            self.assertIn("does not name Codex CLI 0.172.0", output)
            self.assertIn("does not name Claude Code 2.1.333", output)
            self.assertEqual(rc, int(enforce))

    def test_removing_current_hosts_is_rejected_after_regenerating(self):
        data = copy.deepcopy(self.data)
        data["hosts"]["rows"] = [row for row in data["hosts"]["rows"] if row["release"] != ACCEPTED_RELEASE]
        self.assert_cli_finding(self.check_tree(data), f"the overview has no host qualification for {ACCEPTED_RELEASE}", data)

    def test_admin_list_disagreement_is_reported(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        shutil.copytree(ROOT / "components/netops-admin/src/netops_admin/profiles",
                        directory / "components/netops-admin/src/netops_admin/profiles")
        (directory / "docs").mkdir()
        original = (ROOT / sm.VERIFIED).read_text(encoding="utf-8")
        junos, (start, end) = sm.paragraph_starting(original, "- Juniper Junos:")
        self.assertIn("`poe`", junos)
        text = original[:start] + junos.replace("`poe`", "`no-such-table`", 1) + original[end:]
        (directory / sm.VERIFIED).write_text(text, encoding="utf-8")
        profile = directory / "components/netops-admin/src/netops_admin/profiles/junos-security-zone.json"
        data = json.loads(profile.read_text(encoding="utf-8"))
        data["measured"] = True
        data["measured_evidence"] = {"platform": "vSRX", "build": "26.2R1.7"}
        profile.write_text(json.dumps(data), encoding="utf-8")
        findings = sm.Findings()
        sm.check_admin(directory, self.data, findings)
        text = "\n".join(message for _, message in findings)
        self.assertIn("profile junos-poe has measured false, but", text)
        self.assertIn("lists junos no-such-table, but the profile is not registered", text)
        self.assertIn("lists junos security-zone, but the profile is not measured false", text)
        self.assertIn("junos-security-zone: measured_evidence needs a nonempty list of records with platform, version, date and operations", text)

    def test_command_line_report_and_enforce_modes(self):
        root = self.check_tree()
        readme = root / sm.README
        readme.write_text(readme.read_text(encoding="utf-8").replace("cEOSLab 4.36.1F |", "cEOS 4.36.1F |", 1), encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(sm.main(["--check", "--root", str(root)]), 0)
            self.assertEqual(sm.main(["--check", "--enforce", "--root", str(root)]), 1)
        self.assertIn("MISMATCH copy: README.md: device table differs", output.getvalue())
        self.assertIn("mode report", output.getvalue())
        self.assertIn("mode enforce", output.getvalue())
        broken = root / "broken.json"
        broken.write_text("{", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(sm.main(["--check", "--evidence", str(broken), "--root", str(root)]), 2)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(sm.main(["--generate", "matrix", "--root", str(root)]), 0)
        self.assertEqual(output.getvalue(), sm.render_matrix(self.data) + "\n")
        target = root / "generated"
        self.assertEqual(sm.main(["--generate", "docs", "--root", str(root), "--output", str(target)]), 0)
        self.assertEqual((target / sm.VERIFIED).read_text(encoding="utf-8"), (root / sm.VERIFIED).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
