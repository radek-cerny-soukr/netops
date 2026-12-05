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


ACCEPTED_RELEASE = "1.0.16"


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

    def test_generated_documents_match_each_published_section(self):
        self.assertEqual(self.copies(ROOT), [])
        readme = (ROOT / sm.README).read_text(encoding="utf-8")
        verified = (ROOT / sm.VERIFIED).read_text(encoding="utf-8")
        matrix = sm.matrix_block(verified, self.data)[0]
        self.assertIsNone(sm.matrix_block(readme, self.data))
        self.assertEqual(matrix, sm.render_matrix(self.data))
        self.assertIn("Nexus 9000v (N9K-C9300v), NX-OS 9.3(12)", matrix)
        self.assertNotIn("Nexus 9300v", matrix)
        self.assertEqual(sm.section(readme, sm.SUMMARY_HEADING)[0].rstrip("\n"),
                         sm.render_readme_summary(self.data, ACCEPTED_RELEASE))
        self.assertEqual(sm.render_documents(ROOT, self.data), {sm.README: readme, sm.VERIFIED: verified})

    def test_generation_changes_only_the_generated_parts(self):
        root = self.tree()
        path = root / sm.README
        text = path.read_text(encoding="utf-8")
        _, (start, end) = sm.section(text, sm.SUMMARY_HEADING)
        path.write_text(text[:start] + f"## {sm.SUMMARY_HEADING}\n\nOld content.\n\n" + text[end:],
                        encoding="utf-8")
        generated = sm.render_documents(root, self.data)
        self.assertEqual(generated[sm.README], text)
        verified = generated[sm.VERIFIED]
        self.assertLess(verified.index("### Host and client qualification by release"),
                        verified.index("## Admin profiles awaiting live verification"))

    def test_host_and_client_tables_mark_history_with_dates(self):
        hosts = sm.render_hosts(self.data, ACCEPTED_RELEASE, ACCEPTED_RELEASE)
        rows = [line for line in hosts.splitlines() if line.startswith("| current") or line.startswith("| historical")]
        self.assertTrue(rows)
        for line in rows:
            cells = [cell.strip() for cell in line.split("|")[1:-1]]
            self.assertRegex(cells[2], r"^20[0-9]{2}-[0-9]{2}-[0-9]{2}")
            self.assertEqual(cells[0] == "current release", cells[1] == ACCEPTED_RELEASE, line)
        self.assertIn("| current release | 1.0.16 | 2026-12-03 | Claude Code | 2.1.336 |", hosts)
        self.assertIn("| historical | 1.0.15 | 2026-12-01 | Claude Code | 2.1.333 |", hosts)
        self.assertIn("| historical | 1.0.13 | 2026-11-24 | Codex CLI | 0.172.0 |", hosts)
        self.assertIn("| historical | 1.0.7 | 2026-11-10 (changelog date) | Debian 13 | amd64 | rootless |", hosts)
        for row in self.data["hosts"]["rows"]:
            self.assertIn(row["docker"], sm.HOST_DOCKER)

    def test_current_qualification_follows_recorded_evidence(self):
        root = self.check_tree()
        (root / "src/netops/__init__.py").write_text('__version__ = "1.0.17"\n', encoding="utf-8")
        for name in (sm.README, sm.VERIFIED):
            shutil.copyfile(ROOT / name, root / name)
        self.assertEqual(sm.qualification_release(root, self.data), ACCEPTED_RELEASE)
        hosts = sm.render_hosts(self.data, "1.0.17", ACCEPTED_RELEASE)
        self.assertNotIn("| current release |", hosts)
        self.assertEqual(hosts.count("| previous release | 1.0.16 |"), 5)
        self.assertIn("| previous release | 1.0.16 | 2026-12-03 | Claude Code |", hosts)
        rc, output = self.cli(root, enforce=True)
        self.assertEqual(rc, 0, output)
        self.assertIn("0 finding(s)", output)
        data = copy.deepcopy(self.data)
        data["hosts"]["rows"].append(dict(data["hosts"]["rows"][0], release="1.0.17"))
        self.assertEqual(sm.qualification_release(root, data), "1.0.17")
        self.assertIn(("hosts", "the overview needs one version of Claude Code for 1.0.17"), self.copies(root, data))

    def test_qualification_rejects_a_gap_in_evidence(self):
        root = self.check_tree()
        (root / "src/netops/__init__.py").write_text('__version__ = "1.0.18"\n', encoding="utf-8")
        self.assertEqual(sm.qualification_release(root, self.data), "1.0.18")
        rc, output = self.cli(root, enforce=True)
        self.assertEqual(rc, 1, output)
        self.assertIn("the overview has no host qualification for 1.0.18", output)
        for client in ("Codex CLI", "Claude Code"):
            self.assertIn(f"the overview needs one version of {client} for 1.0.18", output)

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
        verified = root / sm.VERIFIED
        text = verified.read_text(encoding="utf-8")
        verified.write_text(text.replace("Nexus 9000v (N9K-C9300v), NX-OS", "Nexus 9300v, NX-OS", 1),
                            encoding="utf-8")
        findings = self.copies(root)
        self.assertIn("naming", categories(findings))
        self.assertTrue(any("matrix differs from the evidence overview" in message for _, message in findings))
        with readme.open("a", encoding="utf-8") as handle:
            handle.write("\n" + sm.render_matrix(self.data) + "\n")
        self.assertIn(("copy", f"{sm.README}: the full matrix belongs only in {sm.VERIFIED}"), self.copies(root))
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
        text = readme.read_text(encoding="utf-8")
        readme.write_text(text.replace("Codex CLI 0.173.0 and Claude Code 2.1.336",
                                       "Codex CLI 0.172.0 and Claude Code 2.1.333"), encoding="utf-8")
        findings = self.copies(root)
        self.assertTrue(any(category == "hosts" and "not found" in message for category, message in findings))
        self.assertTrue(any("platform summary differs" in message for _, message in findings))

    def test_device_roles_follow_evidence(self):
        data = copy.deepcopy(self.data)
        rows = {row["platform"]: row for row in data["devices"]["rows"]}
        rows["FortiADC"]["roles"].remove("Admin")
        rows["FortiSwitch"]["roles"].append("Auditor")
        findings = sm.Findings()
        sm.check_device_roles(ROOT, data, findings)
        self.assertEqual(findings, [
            ("devices", "FortiSwitch: Auditor has no live or replay evidence on the listed builds"),
            ("devices", "FortiSwitch: Auditor is shown but the code registers no Auditor platform for it"),
            ("devices", "FortiADC: Admin is missing despite live evidence"),
            ("devices", "FortiADC: the product registers Admin (fortiadc) but the overview omits it"),
        ])

    def test_current_device_roles_agree_with_evidence_and_code(self):
        findings = sm.Findings()
        sm.check_device_roles(ROOT, self.data, findings)
        self.assertEqual(findings, [])
        registered = sm.role_platforms(ROOT)
        self.assertIn("ruckus", registered["Admin"])
        self.assertIn("ruckus", registered["Auditor"])
        self.assertIn("linux", registered["Auditor"])
        rows = {row["platform"]: set(row["roles"]) for row in self.data["devices"]["rows"]}
        for platform in ("ExtremeXOS", "Cisco IOS / IOS XE", "Cisco NX-OS", "Arista EOS", "Juniper Junos",
                         "Ruckus Unleashed"):
            self.assertEqual(rows[platform], {"Helper", "Auditor", "Admin"}, platform)
        self.assertEqual(rows["Ruckus ZoneFlex standalone"], {"Helper", "Auditor", "Admin"})
        # Linux Admin is registered in the code and has live evidence on Ubuntu 26.04.1 and Debian 13.7.
        self.assertEqual(rows["Linux"], {"Helper", "Auditor", "Admin"})

    def test_device_roles_follow_the_code_registries(self):
        data = copy.deepcopy(self.data)
        rows = {row["platform"]: row for row in data["devices"]["rows"]}
        rows["Arista EOS"]["registry"]["Admin"].append("zoneflex")
        rows["FortiSwitch"]["role_notes"] = {"Auditor": "planned"}
        rows["FortiSwitch"]["registry"]["Helper"] = ["fortios"]
        findings = sm.Findings()
        sm.check_device_roles(ROOT, data, findings)
        self.assertEqual(findings, [
            ("devices", "FortiSwitch: scope note for Auditor, which the row does not show"),
            ("devices", "FortiSwitch: registry of Helper is not checked against the code"),
            ("devices", "Arista EOS: Admin platform zoneflex is not registered in the code"),
        ])
        # A registry the code cannot provide is a finding, not a pass.
        broken = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, broken)
        for name in ("components/netops-helper/src/netops_helper/proxy.py",
                     "components/netops-auditor/src/netops_auditor/mcp_server.py",
                     "components/netops-auditor/src/netops_auditor/platforms.py",
                     "components/netops-admin/src/netops_admin/mcp_server.py"):
            (broken / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, broken / name)
        (broken / "components/netops-admin/src/netops_admin/profiles.py").write_text("PLATFORMS = {}\n", encoding="utf-8")
        findings = sm.Findings()
        sm.check_device_roles(broken, self.data, findings)
        self.assertIn("devices", categories(findings))
        self.assertTrue(any("role registry unreadable" in message for _, message in findings))

    def test_readme_summary_shows_every_role_column(self):
        summary = sm.render_readme_summary(self.data, ACCEPTED_RELEASE)
        self.assertIn("| Platform | Helper | Auditor | Admin | Tested firmware |", summary)
        self.assertIn("| Linux | ✓ (live on Ubuntu 24.04.5; replay on Debian 13.7, Proxmox VE on Debian 13.7; no recorded "
                      "evidence on Ubuntu 26.04.1, Proxmox VE on Debian 13.8) | ✓ (live on Ubuntu 24.04.5, Ubuntu 26.04.1, "
                      "Debian 13.7, Proxmox VE on Debian 13.8; no recorded evidence on Proxmox VE on Debian 13.7) |", summary)
        self.assertIn("| Ruckus Unleashed | ✓ | ✓ | ✓ | R610 200.15.6.212.27 |", summary)
        self.assertIn("| Ruckus ZoneFlex standalone | ✓ | ✓ |", summary)
        self.assertIn("| Arista EOS | ✓ | ✓ (replay on cEOSLab 4.36.1F) | ✓ | cEOSLab 4.36.1F |", summary)
        fortiswitch = next(line for line in summary.splitlines() if line.startswith("| FortiSwitch |"))
        self.assertTrue(fortiswitch.startswith("| FortiSwitch | ✓ | – | ✓ (through FortiOS:"))
        self.assertIn("live port bounce on 108E and 224E-POE, live PoE cycle on 224E-POE only", fortiswitch)
        self.assertIn("The 108E refused PoE cycle.", fortiswitch)
        self.assertIn("live without a recorded build on 108E series 7.4.9 build0946, 224E-POE 8.0.1 build0069", fortiswitch)
        self.assertIn(sm.ROLE_LEGEND, summary)
        self.assertNotIn("Roles with recorded evidence", summary)

    def test_role_cells_name_the_evidence_of_each_grouped_image(self):
        """A grouped row names, per listed image, which kind of evidence the role has (IOS / IOS XE Auditor)."""
        found = sm.role_evidence(self.data)
        rows = {row["platform"]: row for row in self.data["devices"]["rows"]}
        ios = rows["Cisco IOS / IOS XE"]
        self.assertEqual(sm.role_cell(ios, "Auditor", found),
                         "✓ (replay on IOSv 15.9(3)M12; no recorded evidence on IOSvL2 15.2(20200924:215240), "
                         "IOL XE 17.18.2, IOL-L2 XE 17.18.2)")
        self.assertEqual(sm.role_cell(ios, "Admin", found), "✓")
        self.assertEqual(sm.role_cell(rows["FortiOS"], "Auditor", found),
                         "✓ (live on FortiGate 60F 7.6.8 build3744; no recorded evidence on FortiGate 80F 8.0.2 build0251)")
        self.assertEqual(sm.role_cell(rows["Ruckus Unleashed"], "Auditor", found), "✓")
        self.assertEqual(sm.role_cell(rows["FortiSwitch"], "Auditor", found), "–")
        # Replay evidence alone never yields a bare ✓, which the legend reserves for live evidence on every build.
        for row in self.data["devices"]["rows"]:
            for role in row["roles"]:
                statuses = {sm.item_evidence(item, role, found)[0] for item in row["firmware"]}
                self.assertEqual(sm.role_cell(row, role, found) == "✓", statuses == {"live"} and not (row.get("role_notes") or {}).get(role),
                                 (row["platform"], role))

    def test_support_guide_carries_the_readme_role_table(self):
        root = self.tree()
        readme = (root / sm.README).read_text(encoding="utf-8")
        verified = (root / sm.VERIFIED).read_text(encoding="utf-8")
        table = sm.render_role_table(self.data)
        self.assertIn(table, readme)
        self.assertIn(table, sm.section(verified, sm.ROLE_HEADING)[0])
        self.assertIn("| Cisco IOS / IOS XE | Auditor | IOL-L2 XE 17.18.2 | none | 0 | – | – |", verified)
        self.assertEqual(self.copies(root), [])
        # An edited cell in one copy only is a finding, and so is a missing guide section.
        edited = verified.replace("✓ (replay on cEOSLab 4.36.1F)", "✓", 1)
        (root / sm.VERIFIED).write_text(edited, encoding="utf-8")
        messages = [message for _, message in self.copies(root)]
        self.assertTrue(any("role table differs from the evidence overview" in message for message in messages), messages)
        self.assertIn(f"{sm.README} and {sm.VERIFIED}: the role tables are not identical", messages)
        found = sm.section(edited, sm.ROLE_HEADING)
        (root / sm.VERIFIED).write_text(sm._splice(edited, found[1], ""), encoding="utf-8")
        self.assertIn(("copy", f"{sm.VERIFIED}: section '{sm.ROLE_HEADING}' not found"), self.copies(root))

    def test_tested_firmware_is_bound_to_the_recorded_builds(self):
        data = copy.deepcopy(self.data)
        rows = {row["platform"]: row for row in data["devices"]["rows"]}
        rows["Arista EOS"]["firmware"][0]["version"] = "4.37.0F"
        rows["Juniper Junos"]["firmware"][0]["builds"] = {"vjunos-switch": ["26.3R1.1"]}
        rows["Juniper Junos"]["firmware"][0]["version"] = "26.3R1.1"
        rows["Cisco NX-OS"]["firmware"][0]["builds"] = {"nexus-9000v": ["10.4(5)"]}
        rows["Cisco NX-OS"]["firmware"][0]["version"] = "10.4(5)"
        data["platforms"]["nexus-9000v"]["builds"].append("10.4(5)")
        findings = sm.Findings()
        sm.check_device_roles(ROOT, data, findings)
        self.assertEqual(findings, [
            ("devices", "Cisco NX-OS: tested firmware Nexus 9000v (N9K-C9300v) 10.4(5) has no live or replay evidence "
                        "for nexus-9000v build 10.4(5)"),
            ("devices", "Cisco NX-OS: Helper has no live or replay evidence on the listed builds"),
            ("devices", "Cisco NX-OS: Auditor has no live or replay evidence on the listed builds"),
            ("devices", "Cisco NX-OS: Admin has no live or replay evidence on the listed builds"),
            ("devices", "Arista EOS: tested firmware cEOSLab 4.37.0F shows 4.37.0F, but the recorded ceoslab build is 4.36.1F"),
            ("devices", "Arista EOS: tested firmware cEOSLab 4.37.0F shows 4.37.0F, "
                        "but the recorded ceoslab build is 4.36.1F-48405728.4361F"),
            ("devices", "Juniper Junos: tested firmware vJunos-switch 26.3R1.1 names build 26.3R1.1 of vjunos-switch, "
                        "which the platform catalogue does not record"),
            ("devices", "Juniper Junos: Helper has no live or replay evidence on the listed builds"),
            ("devices", "Juniper Junos: Auditor has no live or replay evidence on the listed builds"),
            ("devices", "Juniper Junos: Admin has no live or replay evidence on the listed builds"),
        ])

    def test_every_catalogued_platform_has_a_row_or_a_reason(self):
        data = copy.deepcopy(self.data)
        data["devices"]["rows"] = [row for row in data["devices"]["rows"] if row["platform"] != "FortiSwitch"]
        data["devices"]["unlisted"].pop("fortiap-231k")
        data["devices"]["unlisted"]["ubuntu"] = "listed twice"
        findings = sm.Findings()
        sm.check_device_roles(ROOT, data, findings)
        self.assertEqual(findings, [
            ("devices", "platform fortiswitch-224e-poe of the platform catalogue has no row and no reason in devices.unlisted"),
            ("devices", "platform fortiswitch-108e of the platform catalogue has no row and no reason in devices.unlisted"),
            ("devices", "platform fortiap-231k of the platform catalogue has no row and no reason in devices.unlisted"),
            ("devices", "platform ubuntu is listed in a row and in devices.unlisted"),
        ])

    def test_role_evidence_must_exercise_a_platform_key_of_its_row(self):
        data = copy.deepcopy(self.data)
        rows = {row["platform"]: row for row in data["devices"]["rows"]}
        rows["Ruckus Unleashed"]["registry"]["Admin"] = ["eos"]
        evidence = {row["id"]: row for row in data["evidence"]}
        evidence["cisco_nxos.auditor.capture-replay"]["function"]["profile"] = "nxos_unknown"
        findings = sm.Findings()
        sm.check_device_roles(ROOT, data, findings)
        self.assertEqual(findings, [
            ("devices", "evidence cisco_nxos.auditor.capture-replay: Auditor platform nxos_unknown is not registered in the code"),
            ("devices", "Ruckus Unleashed: Admin evidence ruckus_unleashed.admin.dhcp-relay exercises ruckus, "
                        "which the row does not map"),
            ("devices", "Ruckus Unleashed: Admin evidence ruckus_unleashed.admin.wlan exercises ruckus, which the row does not map"),
            ("devices", "the code registers Admin platform ruckus, but no overview row names it"),
        ])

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
        text = readme.read_text(encoding="utf-8").replace("Codex CLI 0.173.0 and Claude Code 2.1.336",
                                                         "Codex CLI 2.1.336 and Claude Code 0.173.0")
        readme.write_text(text, encoding="utf-8")
        for enforce in (False, True):
            rc, output = self.cli(root, enforce=enforce)
            self.assertIn("MISMATCH copy: README.md: platform summary differs", output)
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
        self.assertIn("MISMATCH copy: README.md: platform summary differs", output.getvalue())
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
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(sm.main(["--generate", "summary", "--root", str(root)]), 0)
        self.assertEqual(output.getvalue(), sm.render_readme_summary(self.data, ACCEPTED_RELEASE) + "\n")
        target = root / "generated"
        self.assertEqual(sm.main(["--generate", "docs", "--root", str(root), "--output", str(target)]), 0)
        self.assertEqual((target / sm.VERIFIED).read_text(encoding="utf-8"), (root / sm.VERIFIED).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
