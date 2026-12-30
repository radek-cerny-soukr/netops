import contextlib
import copy
import io
import json
import runpy
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
from release import support_matrix as sm  # noqa: E402


def categories(findings):
    return sorted({category for category, _ in findings})


FORTINET_REPORT_COMMIT = "8c3bd3b660e825d29f992ac3512c308f7318719c"
ACCEPTED_RELEASE = "1.0.22"
COMPONENTS = ("netops-helper", "netops-core", "netops-auditor", "netops-admin")


def setUpModule():
    """Share real registry probes across evidence and documentation changes only."""
    probe = sm._probe
    results = {}

    def shared_probe(root, role, source, python=None):
        root = Path(root)
        # check_tree links the checkout's components. Tests that change a catalogue
        # or a profile replace a link with their own copy and need a fresh probe.
        if root != ROOT and any((root / "components" / name).resolve() != ROOT / "components" / name
                                for name in COMPONENTS):
            return probe(root, role, source, python)
        # Under src/netops these fixtures vary only the release version. If a test
        # changes other probe inputs there, bypass the cache or extend this key.
        key = (role, source, python, sm.current_release(root))
        if key not in results:
            results[key] = probe(root, role, source, python)
        return copy.deepcopy(results[key])

    unittest.addModuleCleanup(setattr, sm, "_probe", probe)
    sm._probe = shared_probe


class SupportMatrixTest(unittest.TestCase):
    def generated_support(self):
        from release import support_records

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            support_records.generate(support_records.load(), output, receipts=support_records.HERE)
            data = sm.load_evidence(output / "support-evidence.json")
            return data, sm.render_role_section(data), (output / "support-details.md").read_text(encoding="utf-8")

    def test_extreme_matrix_keys(self):
        data, _, details = self.generated_support()
        for os, models in (("exos", ("4220", "5320")), ("fabric_engine", ("4220", "5320", "vm"))):
            for model in models:
                key = f"{os}.{model}"
                self.assertIn(key, data["platforms"])
                self.assertIn(f"| {key} ", details)
                self.assertTrue(any(key in row["build"] and key in row["platforms"] for row in data["evidence"]))

    def test_extreme_matrix_last_live_release(self):
        _, roles, details = self.generated_support()
        for model in ("4220-12P-4X", "5320-48T-8XE"):
            build = model + " 33.7.1.6-patch1-32"
            rows = [line for line in roles.splitlines() if f"| {build} | live |" in line]
            self.assertEqual(len(rows), 3)
            for line in rows:
                self.assertTrue(line.endswith("| previously verified with 1.0.18 |"), line)
            self.assertIn(build + " was previously verified with 1.0.18", details)

    def test_extreme_matrix_other_build_statuses(self):
        data, roles, _ = self.generated_support()
        fixture = Path(__file__).parent / "fixtures/extreme-build-status.tsv"
        expected = [line.split("\t") for line in fixture.read_text(encoding="utf-8").splitlines()
                    if not line.startswith("#")]
        keys = {(row["platform"], sm.firmware_name(item)): ",".join(sorted(item["builds"]))
                for row in data["devices"]["rows"] if row["platform"].startswith("Extreme ")
                for item in row["firmware"]}
        actual = []
        table = roles.split(f"### {sm.ROLE_EVIDENCE_HEADING}", 1)[1]
        for line in table.splitlines():
            if line.startswith("| Extreme "):
                platform, role, build, _, _, _, _, status = line[2:-2].split(" | ")
                actual.append([platform, role, build, keys[platform, build], status])
        self.maxDiff = None
        self.assertCountEqual(actual, expected)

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
        for name in COMPONENTS:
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
        self.assertIs(profiles[("ruckus", "wlan-tuning")]["measured"], True)
        for table in ("snmpv2-agent", "aaa-server"):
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
        self.assertIn("| current release | 1.0.22 | 2026-12-13 | Claude Code | 2.1.346 |", hosts)
        self.assertIn("| historical | 1.0.21 | 2026-12-11 | Claude Code | 2.1.341 |", hosts)
        self.assertIn("| historical | 1.0.19 | 2026-12-10 | Claude Code | 2.1.337 |", hosts)
        self.assertIn("| historical | 1.0.17 | 2026-12-05 | Claude Code | 2.1.337 |", hosts)
        self.assertIn("| historical | 1.0.16 | 2026-12-03 | Claude Code | 2.1.336 |", hosts)
        self.assertIn("| historical | 1.0.15 | 2026-12-01 | Claude Code | 2.1.333 |", hosts)
        self.assertIn("| historical | 1.0.13 | 2026-11-24 | Codex CLI | 0.172.0 |", hosts)
        self.assertIn("| historical | 1.0.7 | 2026-11-10 (changelog date) | Debian 13 | amd64 | rootless |", hosts)
        for row in self.data["hosts"]["rows"]:
            self.assertIn(row["docker"], sm.HOST_DOCKER)

    def test_current_qualification_follows_recorded_evidence(self):
        root = self.check_tree()
        (root / "src/netops/__init__.py").write_text('__version__ = "1.0.23"\n', encoding="utf-8")
        for name in (sm.README, sm.VERIFIED):
            shutil.copyfile(ROOT / name, root / name)
        self.assertEqual(sm.qualification_release(root, self.data), ACCEPTED_RELEASE)
        hosts = sm.render_hosts(self.data, "1.0.23", ACCEPTED_RELEASE)
        self.assertNotIn("| current release |", hosts)
        self.assertEqual(hosts.count("| last verified release | 1.0.22 |"), 5)
        self.assertIn("| last verified release | 1.0.22 | 2026-12-13 | Claude Code |", hosts)
        rc, output = self.cli(root, enforce=True)
        self.assertEqual(rc, 0, output)
        self.assertIn("0 finding(s)", output)
        data = copy.deepcopy(self.data)
        data["hosts"]["rows"].append(dict(data["hosts"]["rows"][0], release="1.0.23"))
        self.assertEqual(sm.qualification_release(root, data), "1.0.23")
        self.assertIn(("hosts", "the overview needs one version of Claude Code for 1.0.23"), self.copies(root, data))

    def test_history_without_a_row_for_the_release_in_between_keeps_its_exact_dates(self):
        root = self.check_tree()
        # Skip one release after the latest acceptance to exercise a gap in history.
        series, patch = ACCEPTED_RELEASE.rsplit(".", 1)
        version = f"{series}.{int(patch) + 2}"
        (root / "src/netops/__init__.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
        for name in (sm.README, sm.VERIFIED):
            shutil.copyfile(ROOT / name, root / name)
        self.assertEqual(sm.qualification_release(root, self.data), ACCEPTED_RELEASE)
        hosts = sm.render_hosts(self.data, version, ACCEPTED_RELEASE)
        self.assertNotIn("| current release |", hosts)
        # The release in between has no evidence, so the newest qualified one is not called "previous".
        self.assertNotIn("| previous release |", hosts)
        self.assertIn(f"| last verified release | {ACCEPTED_RELEASE} | 2026-12-13 | Claude Code |", hosts)
        self.assertEqual({name: text.encode("utf-8") for name, text in sm.render_documents(root, self.data).items()},
                         {sm.README: (ROOT / sm.README).read_bytes(), sm.VERIFIED: (ROOT / sm.VERIFIED).read_bytes()})
        self.assertEqual(self.copies(root), [])
        rc, output = self.cli(root, enforce=True)
        self.assertEqual(rc, 0, output)
        data = copy.deepcopy(self.data)
        for group in ("hosts", "clients"):
            data[group]["rows"] = [row for row in data[group]["rows"] if row["release"] != ACCEPTED_RELEASE]
        self.assertEqual(sm.qualification_release(root, data), "1.0.21")
        (root / "src/netops/__init__.py").write_text('__version__ = "1.0.0"\n', encoding="utf-8")
        self.assertEqual(sm.qualification_release(root, self.data), "1.0.0")

    def test_qualification_rejects_missing_evidence(self):
        root = self.check_tree()
        version = sm.current_release(root)
        data = copy.deepcopy(self.data)
        data["hosts"]["rows"] = []
        data["clients"]["rows"] = []
        self.assertEqual(sm.qualification_release(root, data), version)
        rc, output = self.cli(root, data, enforce=True)
        self.assertEqual(rc, 1, output)
        self.assertIn(f"the overview has no host qualification for {version}", output)
        for client in ("Codex CLI", "Claude Code"):
            self.assertIn(f"the overview needs one version of {client} for {version}", output)

    def admin_registry_tree(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        admin = root / "components/netops-admin/src/netops_admin/profiles.py"
        plugin = root / "components/netops-core/src/netops_core/plugins/cs/plan/areq.py"
        for path in (admin, plugin):
            path.parent.mkdir(parents=True)
        admin.write_text('''_cs = plugin_host.cisco_layer("plan.areq")
PLATFORM_NAMES = {"local": display(), **_cs.profiles__PLATFORM_NAMES, **_cs.profiles__NXOS_NAME}
''', encoding="utf-8")
        plugin.write_text('''raise AssertionError("must not import the plugin")
profiles__PLATFORM_NAMES = {"ios": "IOS", "iosxe": "XE"}
profiles__NXOS_NAME = {"nxos": "NX"}
''', encoding="utf-8")
        self.enterContext(patch.object(sm, "auditor_registry", return_value={}))
        return root, admin, plugin

    def test_admin_platforms_and_aliases_read_both_cisco_dicts_from_checked_tree(self):
        root, _, plugin = self.admin_registry_tree()
        expected = {"local", "ios", "iosxe", "nxos"}
        self.assertEqual(sm.role_platforms(root)["Admin"], expected)
        self.assertEqual(sm.role_aliases(root)["Admin"], {name: name for name in expected})
        plugin.write_text(plugin.read_text(encoding="utf-8").replace('"nxos"', '"custom"'), encoding="utf-8")
        self.assertEqual(sm.role_platforms(root)["Admin"], {"local", "ios", "iosxe", "custom"})

    def test_admin_platforms_require_cisco_source(self):
        root, _, plugin = self.admin_registry_tree()
        plugin.unlink()
        with self.assertRaisesRegex(FileNotFoundError, "areq.py"):
            sm.role_platforms(root)

    def test_admin_platforms_reject_unknown_sources_and_dynamic_keys(self):
        root, admin, plugin = self.admin_registry_tree()
        for path, old, new in (
            (admin, "plan.areq", "other"),
            (admin, "_cs =", "other ="),
            (admin, ", **_cs.profiles__NXOS_NAME", ""),
            (admin, "_cs.profiles__NXOS_NAME", "_cs.profiles__PLATFORM_NAMES"),
            (admin, "_cs.profiles__NXOS_NAME", "other.profiles__NXOS_NAME"),
            (admin, "_cs.profiles__NXOS_NAME", "_cs.unknown"),
            (admin, "_cs.profiles__NXOS_NAME", "mapping()"),
            (admin, '"local"', "key"),
            (plugin, "profiles__PLATFORM_NAMES", "other"),
            (plugin, "profiles__NXOS_NAME", "other"),
            (plugin, '{"nxos": "NX"}', "mapping()"),
            (plugin, '"ios"', "key"),
            (plugin, '"nxos": "NX"', "**other"),
        ):
            original = path.read_text(encoding="utf-8")
            path.write_text(original.replace(old, new), encoding="utf-8")
            with self.subTest(path=path.name, old=old, new=new):
                with self.assertRaisesRegex(sm.EvidenceError, path.name):
                    sm.role_platforms(root)
            path.write_text(original, encoding="utf-8")

    def test_auditor_registry_is_read_from_the_derived_catalogs(self):
        registered = sm.role_platforms(ROOT)
        self.assertEqual(registered["Auditor"], {
            "arista-eos", "cisco-ios", "cisco-nxos", "exos", "fabric-engine", "fortiadc", "fortios", "fortiswitch",
            "juniper-junos", "linux", "ruckus"})
        aliases = sm.role_aliases(ROOT)["Auditor"]
        self.assertEqual({name: aliases[name] for name in ("cisco-ios", "cisco_xe", "ruckus_zoneflex", "juniper_junos_els",
                                                           "voss", "arista_eos")},
                         {"cisco-ios": "cisco-ios", "cisco_xe": "cisco-ios", "ruckus_zoneflex": "ruckus",
                          "juniper_junos_els": "juniper-junos", "voss": "fabric-engine", "arista_eos": "arista-eos"})
        self.assertEqual(set(sm.role_platforms(ROOT)), {"Auditor", "Admin"})
        self.assertEqual(set(sm.role_aliases(ROOT)), {"Auditor", "Admin"})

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
        readme.write_text(text.replace("Codex CLI 0.177.4 and Claude Code 2.1.346",
                                       "Codex CLI 0.173.0 and Claude Code 2.1.336"), encoding="utf-8")
        findings = self.copies(root)
        self.assertTrue(any(category == "hosts" and "not found" in message for category, message in findings))
        self.assertTrue(any("platform summary differs" in message for _, message in findings))

    def test_device_roles_follow_evidence(self):
        data = copy.deepcopy(self.data)
        rows = {row["platform"]: row for row in data["devices"]["rows"]}
        rows["FortiADC"]["roles"].remove("Admin")
        # FortiSwitch shows Auditor; without its evidence and its registry mapping both are reported.
        rows["FortiSwitch"]["registry"]["Auditor"] = []
        data["evidence"] = [row for row in data["evidence"] if row["function"].get("profile") != "fortiswitch"]
        findings = sm.Findings()
        sm.check_device_roles(ROOT, data, findings)
        self.assertEqual(findings, [
            ("devices", "FortiSwitch: Auditor has no live or replay evidence on the listed builds"),
            ("devices", "FortiSwitch: Auditor is shown but the code registers no Auditor platform for it"),
            ("devices", "FortiADC: Admin is missing despite live evidence"),
            ("devices", "FortiADC: scope note for Admin, which the row does not show"),
            ("devices", "FortiADC: the product registers Admin (fortiadc) but the overview omits it"),
            ("devices", "the code registers Auditor platform fortiswitch, but no overview row names it"),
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
        for platform in ("Extreme Switch Engine (EXOS)", "Cisco IOS / IOS XE", "Cisco NX-OS", "Arista EOS", "Juniper Junos",
                         "Ruckus Unleashed"):
            self.assertEqual(rows[platform], {"Helper", "Auditor", "Admin"}, platform)
        self.assertEqual(rows["Ruckus ZoneFlex standalone"], {"Helper", "Auditor", "Admin"})
        # FortiSwitch Auditor has live evidence on the current builds and a gap on the historical build.
        self.assertEqual(rows["FortiSwitch"], {"Helper", "Auditor", "Admin"})
        self.assertIn("fortiswitch", registered["Auditor"])
        fortiswitch = next(row for row in self.data["devices"]["rows"] if row["platform"] == "FortiSwitch")
        self.assertNotIn("Auditor", fortiswitch.get("awaiting_live", {}))
        cell, note = sm.role_cell(fortiswitch, "Auditor", sm.role_evidence(self.data))
        self.assertEqual(cell, "✓")
        self.assertIn("all six port-role rules of the 108E are evaluated", note)
        self.assertEqual(rows["Linux"], {"Helper", "Auditor", "Admin"})

    def test_device_roles_follow_the_code_registries(self):
        data = copy.deepcopy(self.data)
        rows = {row["platform"]: row for row in data["devices"]["rows"]}
        rows["Arista EOS"]["registry"]["Admin"].append("zoneflex")
        rows["FortiSwitch"]["role_notes"] = {"Gateway": "planned"}
        rows["FortiSwitch"]["registry"]["Helper"] = ["fortios"]
        findings = sm.Findings()
        sm.check_device_roles(ROOT, data, findings)
        self.assertEqual(findings, [
            ("devices", "FortiSwitch: scope note for Gateway, which the row does not show"),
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

        # A later platform probe failure must not discard the tools we already read.
        data["evidence"].append({"id": "misclassified", "function": {"tool": "switch_read", "admin_profile": {}}})
        findings = sm.Findings()
        sm.check_device_roles(broken, data, findings, helper=sm.helper_registry(ROOT))
        self.assertTrue(any("role registry unreadable" in message for _, message in findings))
        self.assertIn(("devices", "evidence misclassified: counted for Admin, but the code registers "
                       "switch_read for Helper"), findings)

    def test_the_linux_admin_registry_and_the_measurements_name_the_same_operations(self):
        source = json.loads((ROOT / "release/support-records.json").read_text(encoding="utf-8"))
        declared = runpy.run_path(str(ROOT / "components/netops-core/src/netops_core/plugins/lx/identity/tested_builds.py"))
        services = {"systemd-timesyncd": "@timesyncd", "chrony": "@chrony"}
        measured = {}
        for m in source["measurements"]:
            if (m["role"], m["device"]["os"]) != ("Admin", "linux"):
                continue
            # every system was measured on a virtual machine; an NTP record also names the time service
            machine, _, service = m["limits"].partition(", ")
            self.assertEqual((machine, m["result"]), ("Virtual machine", "limited"), m["id"])
            self.assertIn(m["release"], ("1.0.27", "1.0.29"), m["id"])
            self.assertEqual(bool(service), m["function"] == "ntp-server", m["id"])
            operation = f"{m['function']}:{m['operation']}{services[service] if service else ''}"
            measured.setdefault((m["device"]["version"], m["device"]["model"], operation, m["release"]), []).append(m["kind"])
        self.assertEqual({key[:3] for key in measured}, {(build, manager, operation) for (build, manager), operations
                                         in declared["ADMIN"].items() for operation in operations})
        self.assertEqual(set(map(tuple, measured.values())), {("write", "readback", "return")})

    def test_readme_summary_shows_every_role_column(self):
        summary = sm.render_readme_summary(self.data, ACCEPTED_RELEASE)
        self.assertIn("| Platform | Helper | Auditor | Admin | Tested firmware |", summary)
        self.assertIn("| Ruckus Unleashed | ✓ | ✓ | ✓ | R610 200.15.6.212.27 |", summary)
        self.assertIn("| Ruckus ZoneFlex standalone | ✓ | ✓ |", summary)
        lines = {line.split(" | ")[0][2:]: line for line in summary.splitlines() if line.startswith("| ")}
        self.assertEqual(lines["Arista EOS"], "| Arista EOS | ✓ | ✓ | ✓ | cEOSLab 4.36.1F |")
        self.assertRegex(lines["FortiSwitch"], r"^\| FortiSwitch \| ✓ \| ✓[⁰-⁹¹²³]+ \| ✓[⁰-⁹¹²³]+ \|")
        self.assertIn("| FortiOS | ✓ | ✓ | ✓ | FortiGate 60F 7.6.9 build3752, FortiGate 80F 8.0.3 build0253 |",
                      summary)
        self.assertIn("| Linux | ✓ | ✓ | ✓ | Ubuntu 24.04.5, Ubuntu 26.04.1, Ubuntu 22.04.5, Debian 13.7, "
                      "Debian 13.8, Debian 12.15, Fedora 45, Fedora 44, Raspberry Pi OS 13.7, Proxmox VE 9.3.1 |",
                      summary)
        self.assertEqual([name for name, line in lines.items() if sm.ROLE_NOT_LIVE in line], ["FortiADC"])
        self.assertTrue(lines["FortiADC"].startswith(f"| FortiADC | ✓ | ✓ | {sm.ROLE_NOT_LIVE}"), lines["FortiADC"])
        notes = [line for line in summary.splitlines() if line[:1] in "¹²³⁴⁵⁶⁷⁸⁹"]
        fortiswitch = next(note for note in notes if " FortiSwitch Admin: " in note)
        self.assertIn("FortiLink port bounce on 108E 7.4.9 build0946 and 224E-POE 8.0.2 build0107.", fortiswitch)
        self.assertTrue(fortiswitch.endswith("PoE cycle was measured on the 224E-POE only."), fortiswitch)
        auditor = next(note for note in notes if " FortiSwitch Auditor: " in note)
        self.assertTrue(auditor.endswith("(2026-12-21: two pass, four report findings)."), auditor)
        self.assertIn(sm.ROLE_LEGEND, summary)
        self.assertIn("Historical evidence on FortiGate 60F 7.6.8 build3744, FortiGate 80F 8.0.2 build0251, "
                      "224E-POE 8.0.1 build0069, X440-G2 33.7.1.6 and Proxmox VE (version not recorded) on "
                      "Debian 13.7 is listed in "
                      "[Role evidence by build]"
                      "(docs/verified-support.md#role-evidence-by-build).", summary)
        self.assertNotIn("Roles with recorded evidence", summary)

    def test_fortiadc_new_build_shows_only_the_roles_with_recorded_live_evidence(self):
        row = next(row for row in self.data["devices"]["rows"] if row["platform"] == "FortiADC")
        build = "7.6.8 build0711"
        item = next(item for item in row["firmware"] if item["version"] == build)
        self.assertNotIn("awaiting_live", item)
        found = sm.role_evidence(self.data)
        for role, records in (("Helper", ["fortiadc.helper.identity-interfaces.0711",
                                          "fortiadc.helper.certificate-inventory.0711"]),
                              ("Auditor", ["fortiadc.auditor.ssh-collection.0711"])):
            status, evidence = sm.item_evidence(item, role, found)
            self.assertEqual((status, [record["id"] for record in evidence]), ("live", records))
            self.assertEqual({record["release"] for record in evidence}, {"1.0.24"})
            self.assertEqual(sm.role_cell(row, role, found), ("✓", ""))
        # Admin ran with 1.0.25 and 1.0.26, whose evidence is a scoped measurement outside this table.
        self.assertEqual(sm.item_evidence(item, "Admin", found), (None, []))
        cell, note = sm.role_cell(row, "Admin", found)
        self.assertEqual(cell, sm.ROLE_NOT_LIVE)
        self.assertIn("All eleven Admin profiles have a live write, independent readback and undo on "
                      "FortiADC-KVM 7.6.8 build0711 (2026-12-21 and 2026-12-22): three with 1.0.25 and eight with "
                      "1.0.26 development builds.", note)
        # The generated negative clause covers historical records only, as an exception to the legend.
        self.assertIn("As an exception to the legend, “not verified live” and “none” for FortiADC Admin on build0711 "
                      "mean only that no historical role record through NetOps 1.0.24 is available.", note)
        self.assertTrue(note.endswith(". The rest of this note covers only historical role records through NetOps "
                                      "1.0.24; no recorded evidence on FortiADC-KVM 7.6.8 build0711"), note)
        self.assertEqual(note.count("no recorded evidence on"), 1)
        # The live measurements that the note names exist, with their public receipts.
        source = json.loads((ROOT / "release/support-records.json").read_text(encoding="utf-8"))
        measured = [m for m in source["measurements"] if m["role"] == "Admin" and m["device"]["os"] == "fortiadc"]
        kinds = {}
        for m in measured:
            kinds.setdefault((m["function"], m["operation"]), []).append(m["kind"])
            self.assertEqual((m["device"]["version"], m["device"]["build"], m["origin"], m["result"]),
                             ("7.6.8", "0711", "device", "success"))
            self.assertTrue((ROOT / "release" / m["link"]).is_file(), m["link"])
        self.assertEqual(set(map(tuple, kinds.values())), {("write", "readback", "return")})
        # Every Admin profile declared as tested on this build has its own live write, readback and return.
        declared = runpy.run_path(str(ROOT / "components/netops-core/src/netops_core/plugins/ft/identity/tested_builds.py"))
        self.assertEqual({table for table, _ in kinds}, {
            function.removeprefix("admin_profile:") for (platform, function), builds in declared["FUNCTIONS"].items()
            if platform == "fortiadc" and build in builds})
        # The HA mode and the VDOM were read from both devices. A device with VDOMs disabled is recorded as
        # root, the VDOM that the product reports for it. A managed switch carries the scope of its controller.
        fortinet = [m for m in source["measurements"] if m["device"]["os"] in ("fortiadc", "fortios", "fortiswitch")]
        # The archived Helper reports below do not establish HA or image identity.
        fortinet = [m for m in fortinet if m["commit"] != FORTINET_REPORT_COMMIT]
        # The 324G capture (a replay, no live run) was read through the primary of an HA pair.
        replayed = [m for m in fortinet if m["origin"] == "archive"]
        self.assertEqual([(m["device"]["model"], m["kind"], m["release"], m["scope"]["ha"]) for m in replayed],
                         [("FortiSwitch-324G", "archive", "1.0.28", "primary")])
        fortinet = [m for m in fortinet if m not in replayed]
        for m in fortinet:
            self.assertEqual((m["scope"]["vdom"], m["scope"]["ha"]), ("root", "standalone"), m["id"])
        # A measurement belongs to the release that contains the measured code. The 1.0.26 commits carry the FortiADC
        # corrections, so 1.0.25 must not claim the pool or the certificate rule.
        commits = {"2f4ac409902c78bd6ce1213bc750a1b569306131": ("1.0.25", 11),
                   "022b8e78c5e12df9fd93651ff5376a087b30817f": ("1.0.25", 9),
                   "0676752e7fe454e46f667858c7a5a6d38d1edda7": ("1.0.27", 25),
                   "63edb3b73b5abd87ebeaba5e62d204580b390e53": ("1.0.26", 30),
                   "80701f2ff0b2e757cbe146f5336f135acfe0871d": ("1.0.26", 1),
                   "736c108163b713de9bd3826fc42080047296acc8": ("1.0.30", 6)}
        counts = {}
        for m in fortinet:
            counts[m["commit"], m["release"]] = counts.get((m["commit"], m["release"]), 0) + 1
        self.assertEqual(counts, {(commit, release): count for commit, (release, count) in commits.items()})
        released = {(m["function"], m["operation"]) for m in fortinet if m["release"] == "1.0.25"}
        self.assertNotIn(("load-balance pool", "update"), released)
        self.assertNotIn("fortiadc.tls.certificate-expiry", {function for function, _ in released})
        self.assertEqual({table for table, _ in kinds if (table, "create") in released or (table, "update") in released},
                         {"load-balance real-server", "system dns", "system health-check"})
        for release in ("1.0.25", "1.0.26"):
            gaps = sm.live_role_gaps(self.data, release)
            for role in sm.ROLES:
                self.assertIn(("FortiADC", role, "fortiadc-kvm", build), gaps)

    def test_archived_fortinet_reports_preserve_scope_without_claiming_image_support(self):
        from release import support_records as records

        source = records.load()
        rows = [m for m in source["measurements"] if m["commit"] == FORTINET_REPORT_COMMIT]
        self.assertCountEqual(
            [(m["device"]["build"], m["operation"], m["scope"]["permissions"], m["cause"]) for m in rows],
            [("3752", "dhcp_range_usage", "read-only", None),
             ("0253", "dhcp_range_usage", "admin", None),
             ("0253", "dhcp_range_usage", "insufficient", "account"),
             ("0253", "dhcp_reservations", "read-only", None),
             ("0107", "switch_port", "read-only", None),
             ("0107", "switch_port", "read-only", "environment"),
             ("0711", "session_list", "admin", None),
             ("0711", "persistence_list", "admin", None)])
        states, additions = records.evaluate(rows, [])
        self.assertEqual(set(states.values()), {records.UNKNOWN})
        self.assertFalse(additions)
        verified = (ROOT / sm.VERIFIED).read_text(encoding="utf-8")
        for m in rows:
            self.assertEqual((m["role"], m["origin"], m["kind"], m["digest"]),
                             ("Helper", "archive", "archive", None))
            self.assertEqual((m["scope"]["vdom"], m["scope"]["ha"]), ("root", None))
            self.assertIn(f"Live verification of NetOps {m['release']} on {m['date']}:", verified)
            self.assertIn(f"(../release/{m['link']})", verified)
            if m["operation"] == "switch_port":
                self.assertEqual(m["controller"]["model"], "FortiGate-60F")
                self.assertEqual(m["scope"]["access"], "managed")
            if m["device"]["build"] == "0253":
                self.assertIsNone(m["device"]["model"])

    def test_role_cells_name_the_builds_without_live_evidence(self):
        """A grouped row names which builds have replay evidence and which have no evidence."""
        data = small_overview()
        row = data["devices"]["rows"][0]
        data["evidence"][2].update(kind=["replay"], build=row["firmware"][0]["builds"])
        self.assertEqual(sm.role_cell(row, "Auditor", sm.role_evidence(data)),
                         ("not verified live", "replay only on X435/X440-G2 33.7.1.6-patch1-11; "
                          "no recorded evidence on X440-G2 33.7.1.6"))
        found = sm.role_evidence(self.data)
        rows = {row["platform"]: row for row in self.data["devices"]["rows"]}
        ios = rows["Cisco IOS / IOS XE"]
        self.assertEqual(sm.role_cell(ios, "Auditor", found), ("✓", ""))
        self.assertEqual(sm.role_cell(ios, "Admin", found),
                         ("✓", "IOSvL2 verified empty VLAN preview, apply, independent readback and undo plus "
                          "recovery of an interrupted create"))
        self.assertEqual(sm.role_cell(rows["FortiOS"], "Auditor", found), ("✓", ""))
        self.assertEqual(sm.role_cell(rows["Ruckus Unleashed"], "Auditor", found), ("✓", ""))
        self.assertEqual(sm.role_cell(rows["FortiSwitch"], "Auditor", found),
                         ("✓", "324G 8.0.2 build0107 (replay only). With a complete uplink list all six "
                          "port-role rules of the 108E are evaluated (2026-12-21: two pass, four report findings)"))
        # ✓ exactly when every current build has live evidence of the role.
        for row in self.data["devices"]["rows"]:
            for role in row["roles"]:
                statuses = {sm.item_evidence(item, role, found)[0] for item in row["firmware"]
                            if not item.get("historical")}
                self.assertEqual(sm.role_cell(row, role, found)[0] == "✓", statuses == {"live"}, (row["platform"], role))

    def test_support_guide_carries_the_readme_role_table(self):
        root = self.tree()
        readme = (root / sm.README).read_text(encoding="utf-8")
        verified = (root / sm.VERIFIED).read_text(encoding="utf-8")
        table = sm.render_role_table(self.data)
        self.assertIn(table, readme)
        self.assertIn(table, sm.section(verified, sm.ROLE_HEADING)[0])
        self.assertIn("| Cisco IOS / IOS XE | Auditor | IOL-L2 XE 17.18.2 | live | 2 | 2026-12-07 to 2026-12-09 | 1.0.18, "
                      "1.0.19 | current |", verified)
        self.assertIn("Proxmox VE (version not recorded) on Debian 13.7 is listed in "
                      "[Role evidence by build](#role-evidence-by-build).", verified)
        self.assertEqual(self.copies(root), [])
        # An edited cell in one copy only is a finding, and so is a missing guide section.
        data = {**self.data, **small_overview()}
        root = self.tree(data)
        verified = (root / sm.VERIFIED).read_text(encoding="utf-8")
        cell = next(line for line in sm.section(verified, sm.ROLE_HEADING)[0].splitlines()
                    if line.startswith("| ExtremeXOS |")).split(" | ")[2]
        self.assertTrue(cell.startswith("not verified live"), cell)
        edited = verified.replace(f"| ExtremeXOS | ✓ | {cell} |", "| ExtremeXOS | ✓ | ✓ |", 1)
        self.assertNotEqual(edited, verified)
        (root / sm.VERIFIED).write_text(edited, encoding="utf-8")
        messages = [message for _, message in self.copies(root, data)]
        self.assertTrue(any("role table differs from the evidence overview" in message for message in messages), messages)
        self.assertIn(f"{sm.README} and {sm.VERIFIED}: the role tables are not identical", messages)
        found = sm.section(edited, sm.ROLE_HEADING)
        (root / sm.VERIFIED).write_text(sm._splice(edited, found[1], ""), encoding="utf-8")
        self.assertIn(("copy", f"{sm.VERIFIED}: section '{sm.ROLE_HEADING}' not found"), self.copies(root, data))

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
            ("devices", "live role scope 1.0.19: nexus-9000v 9.3(12) is not a listed tested firmware build"),
            ("devices", "live role scope 1.0.19: vjunos-switch 26.2R1.7 is not a listed tested firmware build"),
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
            ("devices", "the code registers Auditor platform fortiswitch, but no overview row names it"),
            ("devices", "live role exception fortiswitch-224e-poe 8.0.1 build0069 is not a listed tested firmware build"),
            ("devices", "live role scope 1.0.19: fortiswitch-108e 7.4.9 build0946 is not a listed tested firmware build"),
            ("devices", "live role scope 1.0.19: fortiswitch-224e-poe 8.0.2 build0107 is not a listed tested firmware "
                        "build"),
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
            ("devices", "Ruckus Unleashed: Admin evidence ruckus_unleashed.admin.wlan-live-1018 exercises ruckus, "
                        "which the row does not map"),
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

        alias = "exos-" + "4220"
        findings = sm.Findings()
        sm.check_evidence(self.data, findings, self.text.replace('"limits": null', f'"limits": "{alias}"', 1))
        self.assertEqual(len(findings), 1)
        self.assertIn("lab identifier (device alias)", findings[0][1])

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

    def test_composed_proxy_and_native_profiles_are_registered(self):
        tools = sm.tool_names_by_role(ROOT)
        for role in sm.ROLES:
            self.assertTrue(tools[role], role)
        helper = tools["Helper"]
        profiles = sm.admin_profiles(ROOT)
        self.assertIn("switch_read", helper)
        self.assertIn("fortios_diagnostics", helper)
        self.assertIn(("fortios", "port-bounce"), profiles)
        self.assertFalse(profiles["fortiadc", "system dns"]["measured"])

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
        self.assertIn("query no_such_query is not in the exos catalogue", text)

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
        row = next(row for row in data["evidence"] if row["id"] == "exos.port_vlan.physical-acceptance")
        row["build"]["x435"] = ["33.7.1.6"]
        self.assert_cli_finding(self.check_tree(), "cell exos/Port VLAN: referenced evidence does not cover exactly the cell platform/build scope", data)

    def test_missing_nxos_trunk_catalogue_query_is_rejected(self):
        root = self.check_tree()
        core = root / "components/netops-core"
        core.unlink()
        shutil.copytree(ROOT / "components/netops-core/src", core / "src")
        catalog = core / "src/netops_core/plugins/cs/read/query_catalog/cisco.py"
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
        exos = next(row for row in data["matrix"]["rows"] if row["key"] == "exos")
        del exos["cells"][0]["kind"]
        self.assert_cli_finding(self.check_tree(), "MISMATCH evidence: cell exos/Interfaces: no evidence kind", data)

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
        self.assertEqual(rows["exos.port_vlan.physical-acceptance"]["commit"], "ad4ff3c")
        self.assertEqual(rows["exos.port_vlan"]["build"]["x435"], ["33.7.1.6"])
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
        text = readme.read_text(encoding="utf-8").replace("Codex CLI 0.177.4 and Claude Code 2.1.346",
                                                         "Codex CLI 2.1.346 and Claude Code 0.177.4")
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
        directory = self.check_tree()
        core = directory / "components/netops-core"
        core.unlink()
        shutil.copytree(ROOT / "components/netops-core/src", core / "src")
        original = (ROOT / sm.VERIFIED).read_text(encoding="utf-8")
        junos, (start, end) = sm.paragraph_starting(original, "- Juniper Junos:")
        self.assertIn("`poe`", junos)
        text = original[:start] + junos.replace("`poe`", "`no-such-table`", 1) + original[end:]
        (directory / sm.VERIFIED).write_text(text, encoding="utf-8")
        profile = core / "src/netops_core/plugins/ju/plan/profiles/junos-security-zone.json"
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


def small_overview():
    """A small overview: one row with three listed builds of two platforms and the evidence kinds that matter."""
    def record(rid, function, build, kind, release="1.0.17"):
        return {"id": rid, "platforms": sorted(build), "build": build, "function": function, "kind": kind,
                "date": "2026-12-01", "release": release, "commit": "abcdef1", "limits": "test"}
    return {
        "platforms": {"x440-g2": {"name": "X440G2", "builds": ["33.7.1.6-patch1-11", "33.7.1.6"]},
                      "x435": {"name": "X435", "builds": ["33.7.1.6-patch1-11"]}},
        "devices": {"rows": [{
            "platform": "ExtremeXOS", "platforms": ["x435", "x440-g2"], "roles": ["Helper", "Auditor", "Admin"],
            "firmware": [{"label": "X435/X440-G2", "version": "33.7.1.6-patch1-11",
                          "builds": {"x435": ["33.7.1.6-patch1-11"], "x440-g2": ["33.7.1.6-patch1-11"]}},
                         {"label": "X440-G2", "version": "33.7.1.6", "builds": {"x440-g2": ["33.7.1.6"]}}]}],
                    "unlisted": {}},
        "evidence": [
            record("exos.read.patch", {"tool": "switch_read", "profile": "exos"},
                   {"x435": ["33.7.1.6-patch1-11"], "x440-g2": ["33.7.1.6-patch1-11"]}, ["live"]),
            record("exos.read.old", {"tool": "switch_read", "profile": "exos"}, {"x440-g2": ["33.7.1.6"]}, ["live"]),
            # Live Auditor evidence without a build: it never stands for a listed build.
            record("exos.auditor.null", {"profile": "exos"}, {"x435": [None], "x440-g2": [None]}, ["live"]),
            # Replay and unit Admin evidence on every build: never ✓.
            record("exos.admin.replay", {"admin_profile": ["exos", "vlan"]},
                   {"x435": ["33.7.1.6-patch1-11"], "x440-g2": ["33.7.1.6-patch1-11", "33.7.1.6"]}, ["replay"]),
            record("exos.admin.unit", {"admin_profile": ["exos", "vlan"]},
                   {"x435": ["33.7.1.6-patch1-11"], "x440-g2": ["33.7.1.6-patch1-11", "33.7.1.6"]}, ["unit"]),
        ],
    }


class LiveRoleTest(unittest.TestCase):
    """The role table and the live role release check over a small overview, through the generator itself."""

    def cells(self, data):
        rows, notes = sm.role_cells(data)
        return dict(zip(sm.ROLES, rows[0][1])), notes

    def test_live_on_every_build_gives_a_bare_check_mark(self):
        cells, notes = self.cells(small_overview())
        self.assertEqual(cells["Helper"], "✓")
        self.assertEqual(cells["Auditor"], "not verified live¹")
        self.assertEqual(cells["Admin"], "not verified live²")
        self.assertEqual(notes, [
            "ExtremeXOS Auditor: live without a recorded build on X435/X440-G2 33.7.1.6-patch1-11, X440-G2 33.7.1.6.",
            "ExtremeXOS Admin: replay only on X435/X440-G2 33.7.1.6-patch1-11, X440-G2 33.7.1.6.",
        ])

    def test_historical_firmware_keeps_its_evidence_outside_the_summary(self):
        data = small_overview()
        current, historical = data["devices"]["rows"][0]["firmware"]
        historical["historical"] = True
        data["evidence"][3].update(kind=["live"], build=current["builds"])

        table = sm.render_role_table(data)
        summary = next(line for line in table.splitlines() if line.startswith("| ExtremeXOS |"))
        self.assertTrue(summary.endswith("| ✓ | X435/X440-G2 33.7.1.6-patch1-11 |"), summary)
        guide = sm.render_role_section(data)
        self.assertIn("Historical evidence on X440-G2 33.7.1.6 is listed in "
                      "[Role evidence by build](#role-evidence-by-build).", guide)
        self.assertIn("| ExtremeXOS | Helper | X440-G2 33.7.1.6 | live | 1 | 2026-12-01 | 1.0.17 | historical |",
                      guide)

    def test_historical_live_evidence_cannot_cover_a_missing_current_build(self):
        data = small_overview()
        current, historical = data["devices"]["rows"][0]["firmware"]
        historical["historical"] = True
        data["evidence"][0].update(build={"x435": current["builds"]["x435"]}, release="1.0.18")
        data["evidence"][1]["release"] = "1.0.18"

        cells, notes = self.cells(data)
        self.assertEqual(cells["Helper"], "not verified live¹")
        self.assertEqual(notes[0], "ExtremeXOS Helper: no recorded evidence on X435/X440-G2 33.7.1.6-patch1-11.")
        self.assertEqual([gap for gap in sm.live_role_gaps(data, "1.0.18") if gap[1] == "Helper"],
                         [("ExtremeXOS", "Helper", "x440-g2", "33.7.1.6-patch1-11")])
        current["historical"] = True
        self.assertEqual(self.cells(data)[0]["Helper"], "not verified live¹")
        self.assertIn(("ExtremeXOS", "Helper", "x440-g2", "33.7.1.6-patch1-11"), sm.live_role_gaps(data, "1.0.18"))

    def test_null_build_does_not_promote_any_build(self):
        data = small_overview()
        found = sm.role_evidence(data)
        for item in data["devices"]["rows"][0]["firmware"]:
            self.assertEqual(sm.item_evidence(item, "Auditor", found)[0], "live-unrecorded")
        # Live evidence on one exact build lifts only that build; the other build keeps its null-build status.
        data["evidence"].append({**data["evidence"][2], "id": "exos.auditor.old", "platforms": ["x440-g2"],
                                 "build": {"x440-g2": ["33.7.1.6"]}})
        cells, notes = self.cells(data)
        self.assertEqual(cells["Auditor"], "not verified live¹")
        self.assertEqual(notes[0], "ExtremeXOS Auditor: live without a recorded build on X435/X440-G2 33.7.1.6-patch1-11.")

    def test_replay_and_unit_never_give_a_check_mark(self):
        data = small_overview()
        found = sm.role_evidence(data)
        row = data["devices"]["rows"][0]
        self.assertEqual(sm.role_cell(row, "Admin", found)[0], "not verified live")
        data["evidence"][3]["kind"] = ["live", "replay"]
        self.assertEqual(sm.role_cell(row, "Admin", sm.role_evidence(data))[0], "✓")
        # Live on one platform of a listed build does not stand for the other platform (X440-G2 for X435).
        data["evidence"][3]["build"] = {"x440-g2": ["33.7.1.6-patch1-11", "33.7.1.6"]}
        self.assertEqual(sm.role_cell(row, "Admin", sm.role_evidence(data))[0], "not verified live")

    def test_function_maps_to_its_role(self):
        role = sm.evidence_role
        self.assertEqual(role({"id": "a.read", "function": {"tool": "switch_read"}}), "Helper")
        self.assertEqual(role({"id": "a.table", "function": {"profile": "x", "table": "interface"}}), "Helper")
        self.assertEqual(role({"id": "a.query", "function": {"profile": "x", "queries": ["q"]}}), "Helper")
        self.assertEqual(role({"id": "a.auditor.collect", "function": {"profile": "exos"}}), "Auditor")
        self.assertEqual(role({"id": "a.report", "function": {"tool": "audit_collect", "profile": "exos"}}), "Auditor")
        self.assertEqual(role({"id": "a.report", "function": {"tool": "schema_report"}}), "Auditor")
        self.assertEqual(role({"id": "a.admin.vlan", "function": {"admin_profile": ["exos", "vlan"]}}), "Admin")
        self.assertEqual(role({"id": "a.doctor", "function": {"tool": "admin_doctor", "profile": "exos"}}), "Admin")
        self.assertEqual(role({"id": "a.admin.reboot", "function": {"profile": "junos"}}), "Admin")
        self.assertEqual(role({"id": "a.config_backup.admin-live", "function": {"tool": "config_backup"}}), "Helper")
        self.assertIsNone(role({"id": "a.cli.ping", "function": {"profile": "fortiadc"}}))

    def test_release_check_requires_live_evidence_of_that_release(self):
        data = small_overview()
        gaps = sm.live_role_gaps(data, "1.0.18")
        # The exception covers only x440-g2 33.7.1.6; the patch build of both platforms is still required.
        self.assertEqual(gaps, [(("ExtremeXOS", role, platform, "33.7.1.6-patch1-11"))
                                for role in sm.ROLES for platform in ("x435", "x440-g2")])
        self.assertIn(("x440-g2", "33.7.1.6"), sm.LIVE_ROLE_EXCEPTIONS)
        self.assertNotIn(("x440-g2", "33.7.1.6-patch1-11"), sm.LIVE_ROLE_EXCEPTIONS)
        self.assertNotIn(("x435", "33.7.1.6-patch1-11"), sm.LIVE_ROLE_EXCEPTIONS)
        # Older live evidence does not satisfy the check, but it does with the release.
        self.assertEqual([gap for gap in sm.live_role_gaps(data, "1.0.17") if gap[1] == "Helper"], [])
        patch = {"x435": ["33.7.1.6-patch1-11"], "x440-g2": ["33.7.1.6-patch1-11"]}
        new = [{"id": f"exos.{name}.1018", "platforms": sorted(patch), "build": patch, "function": function,
                "kind": ["live"], "date": "2026-12-06", "release": "1.0.18", "commit": "abcdef2", "limits": "test"}
               for name, function in (("read", {"tool": "switch_read"}), ("auditor", {"profile": "exos"}),
                                      ("admin", {"admin_profile": ["exos", "vlan"]}))]
        self.assertEqual(sm.live_role_gaps({**data, "evidence": data["evidence"] + new}, "1.0.18"), [])
        # A null build or replay from the release does not count.
        weak = [{**new[0], "build": {"x435": [None], "x440-g2": [None]}}, {**new[1], "kind": ["replay"]}] + new[2:]
        self.assertEqual([gap[1] for gap in sm.live_role_gaps({**data, "evidence": data["evidence"] + weak}, "1.0.18")],
                         ["Helper", "Helper", "Auditor", "Auditor"])
        # The exception is the exact platform/build pair: the same build string of another platform is required.
        data["devices"]["rows"][0]["firmware"][1]["builds"] = {"x435": ["33.7.1.6"]}
        gaps = sm.live_role_gaps(data, "1.0.18")
        self.assertEqual(len(gaps), 9)
        self.assertIn(("ExtremeXOS", "Helper", "x435", "33.7.1.6"), gaps)

    def test_exception_covers_only_its_exact_build_string(self):
        # An item that lists the excepted build beside a patch build: the patch build is still required.
        data = small_overview()
        item = data["devices"]["rows"][0]["firmware"][1]
        self.assertEqual(item["builds"], {"x440-g2": ["33.7.1.6"]})
        item["builds"] = {"x440-g2": ["33.7.1.6", "33.7.1.6-patch1-11"]}
        found = [gap for gap in sm.live_role_gaps(data, "1.0.18") if gap[2] == "x440-g2"]
        self.assertEqual({gap[3] for gap in found}, {"33.7.1.6-patch1-11"})
        # Live evidence of the excepted string alone is no evidence of the patch build.
        base = {"x440-g2": ["33.7.1.6"]}
        new = [{"id": f"exos.{name}.1018", "platforms": ["x440-g2"], "build": base, "function": function,
                "kind": ["live"], "date": "2026-12-06", "release": "1.0.18", "commit": "abcdef2", "limits": "test"}
               for name, function in (("read", {"tool": "switch_read"}), ("auditor", {"profile": "exos"}),
                                      ("admin", {"admin_profile": ["exos", "vlan"]}))]
        gaps = sm.live_role_gaps({**data, "evidence": data["evidence"] + new}, "1.0.18")
        self.assertEqual({gap[3] for gap in gaps if gap[2] == "x440-g2"}, {"33.7.1.6-patch1-11"})

    def test_check_reports_an_exception_that_shares_an_item_with_another_build(self):
        full = sm.load_evidence()
        rows = full["devices"]["rows"]
        item = next(item for row in rows for item in row["firmware"]
                    if ("x440-g2", "33.7.1.6") in sm.build_pairs(item["builds"]))
        self.assertEqual(item["builds"], {"x440-g2": ["33.7.1.6"]})
        root = Path(__file__).resolve().parents[2]
        clean = [m for c, m in sm.run_check(root, sm.DEFAULT_EVIDENCE)[1] if "beside the excepted build" in m]
        self.assertEqual(clean, [])
        item["builds"] = {"x440-g2": ["33.7.1.6", "33.7.1.6-48405728", "33.7.1.6-patch1-11"]}
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        evidence = directory / "evidence.json"
        evidence.write_text(json.dumps(full), encoding="utf-8")
        messages = [m for c, m in sm.run_check(root, str(evidence))[1] if c == "devices"]
        self.assertTrue(any("'33.7.1.6-patch1-11' beside the excepted build" in m for m in messages), messages)
        self.assertTrue(any("can only be marked historical with exact live role release exceptions" in m
                            for m in messages), messages)

    def test_known_tool_decides_the_role_over_the_record_id(self):
        role = sm.evidence_role
        self.assertEqual(role({"id": "exos.auditor.read", "function": {"tool": "switch_read"}}), "Helper")
        self.assertEqual(role({"id": "exos.admin.read", "function": {"tool": "switch_read"}}), "Helper")
        self.assertEqual(role({"id": "exos.auditor.x", "function": {"tool": "admin_doctor"}}), "Admin")
        self.assertEqual(role({"id": "exos.admin.x", "function": {"tool": "audit_collect"}}), "Auditor")
        self.assertEqual(sm.id_role_conflict({"id": "exos.auditor.read", "function": {"tool": "switch_read"}}), "Auditor")
        self.assertIsNone(sm.id_role_conflict({"id": "exos.auditor.collect", "function": {"profile": "exos"}}))
        self.assertIsNone(sm.id_role_conflict({"id": "exos.auditor.report", "function": {"tool": "audit_collect"}}))

    def test_check_reports_an_id_that_contradicts_the_tool(self):
        full = sm.load_evidence()
        record = next(r for r in full["evidence"] if (r.get("function") or {}).get("tool") == "switch_read")
        record["id"] = "exos.auditor.read-conflict"
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        evidence = directory / "evidence.json"
        evidence.write_text(json.dumps(full), encoding="utf-8")
        root = Path(__file__).resolve().parents[2]
        messages = [m for c, m in sm.run_check(root, str(evidence))[1] if "read-conflict" in m and "id names" in m]
        self.assertEqual(len(messages), 1)

    def test_release_check_command_line(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        # The small rows and evidence in an otherwise complete overview file.
        data = {**sm.load_evidence(), **{key: value for key, value in small_overview().items()}}
        evidence = directory / "evidence.json"
        evidence.write_text(json.dumps(data), encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(sm.main(["--check-live-roles", "--release", "1.0.18", "--evidence", str(evidence)]), 1)
        self.assertIn("MISSING live 1.0.18: ExtremeXOS / Auditor / x435 33.7.1.6-patch1-11", output.getvalue())
        self.assertIn("live roles 1.0.18: FAIL, 6 missing", output.getvalue())
        patch = {"x435": ["33.7.1.6-patch1-11"], "x440-g2": ["33.7.1.6-patch1-11"]}
        data["evidence"] += [{"id": f"exos.{name}.1018", "platforms": sorted(patch), "build": patch, "function": function,
                              "kind": ["live"], "date": "2026-12-06", "release": "1.0.18", "commit": "abcdef2",
                              "limits": "test"}
                             for name, function in (("read", {"tool": "switch_read"}), ("auditor", {"profile": "exos"}),
                                                    ("admin", {"admin_profile": ["exos", "vlan"]}))]
        evidence.write_text(json.dumps(data), encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(sm.main(["--check-live-roles", "--release", "1.0.18", "--evidence", str(evidence)]), 0)
        self.assertIn("live roles 1.0.18: PASS, 0 missing", output.getvalue())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            sm.main(["--check-live-roles", "--evidence", str(evidence)])

    def test_awaiting_live_marks_the_note_and_keeps_the_release_check(self):
        data = small_overview()
        data["devices"]["rows"][0]["awaiting_live"] = {"Admin": "1.0.18"}
        cells, notes = self.cells(data)
        self.assertEqual(cells["Admin"], "not verified live²")
        self.assertEqual(notes[1], "ExtremeXOS Admin: replay only on X435/X440-G2 33.7.1.6-patch1-11, X440-G2 33.7.1.6; "
                                   "awaiting the live matrix of NetOps 1.0.18.")
        # The marker documents the pending live matrix; the release check still requires its live evidence.
        self.assertIn(("ExtremeXOS", "Admin", "x435", "33.7.1.6-patch1-11"), sm.live_role_gaps(data, "1.0.18"))
        # Live on every build: ✓ without the marker note.
        data["evidence"][3]["kind"] = ["live"]
        self.assertEqual(self.cells(data)[0]["Admin"], "✓")
        for marker in ({"Gateway": "1.0.18"}, {"Admin": "next"}, ["Admin"]):
            data["devices"]["rows"][0]["awaiting_live"] = marker
            findings = sm.Findings()
            sm.check_device_roles(ROOT, data, findings)
            self.assertTrue(any("awaiting_live" in message for _, message in findings), marker)

    def test_historical_note_needs_a_marked_build(self):
        data = small_overview()
        self.assertEqual(sm.render_historical_firmware(data, "x.md"), "")
        full = sm.load_evidence()
        historical = {pair for row in full["devices"]["rows"] for item in row["firmware"]
                      if item.get("historical") for pair in sm.build_pairs(item["builds"])}
        self.assertEqual(historical, {*sm.LIVE_ROLE_EXCEPTIONS, ("proxmox-ve", "13.7")})

    def test_proxmox_evidence_names_the_proxmox_version(self):
        # The whole build string decides: 13.7 is the Debian version of a host whose Proxmox VE version is not recorded.
        self.assertEqual(sm.UNRECORDED_VERSION_BUILDS, ("proxmox-ve 13.7",))
        self.assertTrue(sm.is_excepted("proxmox-ve", "13.7"))
        for platform, build in (("debian", "13.7"), ("proxmox-ve", "13.7.1"), ("proxmox-ve", "9.3.1")):
            self.assertFalse(sm.is_excepted(platform, build), (platform, build))
        full = sm.load_evidence()
        live = {row["id"]: row["build"]["proxmox-ve"] for row in full["evidence"]
                if "proxmox-ve" in row["build"] and "live" in row["kind"]}
        self.assertEqual(live, dict.fromkeys(("linux.helper.links-routes-1.0.18-proxmox-ve",
                                              "linux.auditor.live-reading-1.0.18-proxmox-ve",
                                              "linux.admin.ip-address-1.0.18-proxmox"), ["9.3.1"]))
        # the host of the 1.0.17 reading is only described: its Proxmox VE version was not recorded
        older = next(row for row in full["evidence"] if row["id"] == "linux.auditor.live-reading")
        self.assertNotIn("proxmox-ve", older["platforms"])
        self.assertIn("Proxmox VE host (its version was not recorded)", older["limits"])
        item = next(item for row in full["devices"]["rows"] for item in row["firmware"]
                    if item["builds"] == {"proxmox-ve": ["9.3.1"]})
        item["historical"] = True
        self.assertFalse(sm.is_historical_firmware(item))

    def test_builds_awaiting_the_live_matrix(self):
        # A build installed in the lab for the 1.0.18 live role matrix is listed with awaiting_live before any evidence
        # of it exists. The fixture is a small synthetic overview, independent of the production evidence file.
        data = small_overview()
        data["platforms"]["x440-g2"]["builds"].append("33.7.2")
        row = data["devices"]["rows"][0]
        row["firmware"].append({"label": "X440-G2", "version": "33.7.2", "builds": {"x440-g2": ["33.7.2"]},
                                "awaiting_live": "1.0.18"})
        awaited = row["firmware"][-1]

        def firmware_findings():
            evidenced = set()
            for evidence in data["evidence"]:
                if {"live", "replay"}.intersection(evidence.get("kind") or ()):
                    evidenced.update(sm.build_pairs(evidence.get("build")))
            findings = sm.Findings()
            sm.check_firmware(row, data, evidenced, findings)
            return findings

        # The missing evidence of the marked build is no finding.
        self.assertEqual(firmware_findings(), [])
        # The release check still requires it for every shown role, and only it besides the builds with evidence.
        gaps = {(role, platform, build) for _, role, platform, build in sm.live_role_gaps(data, "1.0.18")}
        for role in ("Helper", "Auditor", "Admin"):
            self.assertIn((role, "x440-g2", "33.7.2"), gaps)
        # Live evidence of the build recorded for that release closes its gap for the role.
        data["evidence"].append({"id": "exos.read.new", "platforms": ["x440-g2"], "build": {"x440-g2": ["33.7.2"]},
                                 "function": {"tool": "switch_read", "profile": "exos"}, "kind": ["live"],
                                 "date": "2026-12-06", "release": "1.0.18", "commit": "abcdef2", "limits": "test"})
        gaps = {(role, platform, build) for _, role, platform, build in sm.live_role_gaps(data, "1.0.18")}
        self.assertNotIn(("Helper", "x440-g2", "33.7.2"), gaps)
        self.assertIn(("Auditor", "x440-g2", "33.7.2"), gaps)
        data["evidence"].pop()
        # A live record without a build predates the awaited build and does not stand for it.
        found = sm.role_evidence(data)
        self.assertEqual(sm.item_evidence(awaited, "Auditor", found)[0], None)
        self.assertEqual(sm.item_evidence(row["firmware"][0], "Auditor", found)[0], "live-unrecorded")
        table = sm.render_role_table(data)
        self.assertIn("ExtremeXOS Helper: no recorded evidence on X440-G2 33.7.2.", table)
        self.assertIn("live without a recorded build on X435/X440-G2 33.7.1.6-patch1-11, X440-G2 33.7.1.6; "
                      "no recorded evidence on X440-G2 33.7.2.", table)
        # Without the mark the missing evidence is a finding; a mark must name a release.
        awaited.pop("awaiting_live")
        self.assertEqual(firmware_findings(), [
            ("devices", "ExtremeXOS: tested firmware X440-G2 33.7.2 has no live or replay evidence "
                        "for x440-g2 build 33.7.2")])
        awaited["awaiting_live"] = "next"
        self.assertEqual(firmware_findings(), [
            ("devices", "ExtremeXOS: tested firmware X440-G2 33.7.2 has awaiting_live 'next', not a release 1.0.N")])


class LiveRoleScopeTest(unittest.TestCase):
    """The live role check of a release with a live_role_scope: its own evidence inside, the baseline elsewhere."""

    @staticmethod
    def records(build, release, kind=("live",)):
        return [{"id": f"exos.{name}.{release}", "platforms": sorted(build), "build": build, "function": function,
                 "kind": list(kind), "date": "2026-12-09", "release": release, "commit": "abcdef3", "limits": "test"}
                for name, function in (("read", {"tool": "switch_read"}), ("auditor", {"profile": "exos"}),
                                       ("admin", {"admin_profile": ["exos", "vlan"]}))]

    def scoped(self):
        """small_overview with a third build (EXOS-VM) and a 1.0.19 scope naming only the X435 patch build."""
        data = small_overview()
        data["platforms"]["exos-vm"] = {"name": "EXOS-VM", "builds": ["33.6.1.14"]}
        row = data["devices"]["rows"][0]
        row["platforms"].append("exos-vm")
        row["firmware"].append({"label": "EXOS-VM", "version": "33.6.1.14", "builds": {"exos-vm": ["33.6.1.14"]}})
        data["live_role_scope"] = {"1.0.19": {"baseline_release": "1.0.18", "changed": "test roles",
                                              "builds": {"x435": ["33.7.1.6-patch1-11"]}}}
        patch = {"x435": ["33.7.1.6-patch1-11"], "x440-g2": ["33.7.1.6-patch1-11"]}
        data["evidence"] += self.records(patch, "1.0.18") + self.records({"exos-vm": ["33.6.1.14"]}, "1.0.18")
        return data

    def test_inside_the_scope_the_release_itself_is_required(self):
        data = self.scoped()
        gaps = sm.live_role_gaps(data, "1.0.19")
        self.assertEqual(gaps, [("ExtremeXOS", role, "x435", "33.7.1.6-patch1-11") for role in sm.ROLES])
        data["evidence"] += self.records({"x435": ["33.7.1.6-patch1-11"]}, "1.0.19")
        self.assertEqual(sm.live_role_gaps(data, "1.0.19"), [])
        # Replay of the release does not count inside the scope.
        data = self.scoped()
        data["evidence"] += self.records({"x435": ["33.7.1.6-patch1-11"]}, "1.0.19", kind=("replay",))
        self.assertEqual(len(sm.live_role_gaps(data, "1.0.19")), 3)

    def test_outside_the_scope_baseline_or_later_live_evidence_suffices(self):
        data = self.scoped()
        data["evidence"] += self.records({"x435": ["33.7.1.6-patch1-11"]}, "1.0.19")
        self.assertEqual(sm.live_role_gaps(data, "1.0.19"), [])
        # A later release than the baseline also counts outside the scope.
        data["evidence"] = [record for record in data["evidence"]
                            if not (record["release"] == "1.0.18" and "exos-vm" in record["build"])]
        data["evidence"] += self.records({"exos-vm": ["33.6.1.14"]}, "1.0.19")
        self.assertEqual(sm.live_role_gaps(data, "1.0.19"), [])

    def test_outside_the_scope_without_baseline_evidence_is_missing(self):
        data = self.scoped()
        data["evidence"] += self.records({"x435": ["33.7.1.6-patch1-11"]}, "1.0.19")
        # Only evidence older than the baseline (1.0.17) on EXOS-VM; a null build or replay never counts.
        data["evidence"] = [record for record in data["evidence"]
                            if not (record["release"] == "1.0.18" and "exos-vm" in record["build"])]
        data["evidence"] += self.records({"exos-vm": ["33.6.1.14"]}, "1.0.17")
        data["evidence"] += self.records({"exos-vm": ["33.6.1.14"]}, "1.0.18", kind=("replay",))
        self.assertEqual(sm.live_role_gaps(data, "1.0.19"),
                         [("ExtremeXOS", role, "exos-vm", "33.6.1.14") for role in sm.ROLES])

    def test_release_without_a_scope_requires_every_build(self):
        data = self.scoped()
        data["evidence"] += self.records({"x435": ["33.7.1.6-patch1-11"]}, "1.0.19")
        # Release 1.0.18 has no scope, so every listed build needs live evidence of 1.0.18 (it has it here)...
        self.assertEqual(sm.live_role_gaps(data, "1.0.18"), [])
        # ...and 1.0.20 without a scope needs its own evidence everywhere, as before the scope existed.
        gaps = sm.live_role_gaps(data, "1.0.20")
        self.assertEqual({(gap[2], gap[3]) for gap in gaps},
                         {("x435", "33.7.1.6-patch1-11"), ("x440-g2", "33.7.1.6-patch1-11"), ("exos-vm", "33.6.1.14")})
        self.assertEqual(len(gaps), 9)
        # Without any scope the 1.0.19 check is the same as before: every build.
        data.pop("live_role_scope")
        self.assertEqual(len(sm.live_role_gaps(data, "1.0.19")), 6)

    def test_exceptions_stay_exempt_inside_and_outside_the_scope(self):
        data = self.scoped()
        # The excepted x440-g2 33.7.1.6 has only 1.0.17 evidence and is never required, even when the scope names it.
        data["live_role_scope"]["1.0.19"]["builds"]["x440-g2"] = ["33.7.1.6"]
        data["evidence"] += self.records({"x435": ["33.7.1.6-patch1-11"]}, "1.0.19")
        self.assertEqual(sm.live_role_gaps(data, "1.0.19"), [])
        self.assertIn(("x440-g2", "33.7.1.6"), sm.LIVE_ROLE_EXCEPTIONS)
        self.assertEqual(len(sm.LIVE_ROLE_EXCEPTIONS), 4)
        self.assertNotIn("proxmox-ve", {platform for platform, _ in sm.LIVE_ROLE_EXCEPTIONS})

    def test_command_line_reports_inside_and_outside(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        data = {**sm.load_evidence(), **self.scoped()}
        data["evidence"] = [record for record in data["evidence"]
                            if not (record["release"] == "1.0.18" and "exos-vm" in record["build"])]
        evidence = directory / "evidence.json"
        evidence.write_text(json.dumps(data), encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(sm.main(["--check-live-roles", "--release", "1.0.19", "--evidence", str(evidence)]), 1)
        text = output.getvalue()
        self.assertIn("MISSING live 1.0.19: ExtremeXOS / Admin / x435 33.7.1.6-patch1-11", text)
        self.assertIn("MISSING live 1.0.18 or later (outside the 1.0.19 scope): ExtremeXOS / Helper / exos-vm 33.6.1.14",
                      text)
        self.assertIn("SCOPE 1.0.19: live evidence of 1.0.19 required on 1 platform build(s); elsewhere live evidence "
                      "of 1.0.18 or later; missing 3 inside, 3 outside", text)
        self.assertIn("live roles 1.0.19: FAIL, 6 missing", text)

    def test_check_reports_a_scope_build_that_is_not_listed(self):
        data = self.scoped()
        findings = sm.Findings()
        sm.check_device_roles(ROOT, data, findings)
        self.assertEqual([m for _, m in findings if "live role scope" in m], [])
        data["live_role_scope"]["1.0.19"]["builds"]["x435"] = ["33.7.9"]
        data["live_role_scope"]["1.0.19"]["baseline_release"] = "1.0.19"
        findings = sm.Findings()
        sm.check_device_roles(ROOT, data, findings)
        messages = [m for _, m in findings if "live role scope" in m]
        self.assertIn("live role scope 1.0.19: x435 33.7.9 is not a listed tested firmware build", messages)
        self.assertTrue(any("earlier baseline_release" in m for m in messages), messages)

    def test_generated_sentence_names_the_scope_builds(self):
        data = self.scoped()
        sentence = sm.render_live_scope(data)
        # The scope names only X435 of the X435/X440-G2 item: the sentence names X435 alone, not the item label.
        self.assertEqual(sentence, "For NetOps 1.0.19, the roles whose behaviour changed in 1.0.19 (test roles) were "
                                   "tested live again on these builds: ExtremeXOS (X435 33.7.1.6-patch1-11). "
                                   "On the other current builds the newest live evidence is from NetOps 1.0.18.")
        self.assertNotIn("X440", sentence)
        self.assertTrue(sm.render_role_table(data).endswith(sm.ROLE_LEGEND + "\n\n" + sentence))
        # A scope naming every platform of the item names the item itself; an unrelated item stays out.
        data["live_role_scope"]["1.0.19"]["builds"]["x440-g2"] = ["33.7.1.6-patch1-11"]
        self.assertIn("these builds: ExtremeXOS (X435/X440-G2 33.7.1.6-patch1-11). ", sm.render_live_scope(data))
        self.assertNotIn("EXOS-VM", sm.render_live_scope(data))
        self.assertEqual(sm.render_live_scope(small_overview()), "")
        self.assertTrue(sm.render_role_table(small_overview()).endswith(sm.ROLE_LEGEND))
        self.assertIn("not necessarily with the current NetOps release", sm.ROLE_LEGEND)


class ReleaseScopeEvidenceTest(unittest.TestCase):
    """The 1.0.19 scope of the evidence overview of this tree."""

    INSIDE = {("ceoslab", "4.36.1F"), ("nexus-9000v", "9.3(12)"), ("iosv", "15.9(3)M12"),
              ("iosvl2", "15.2(20200924:215240)"), ("iol-xe", "17.18.2"), ("iol-l2-xe", "17.18.2"),
              ("exos-vm", "33.6.1.14"), ("x435", "33.7.1.6-patch1-11"), ("x440-g2", "33.7.1.6-patch1-11"),
              ("vjunos-switch", "26.2R1.7"), ("fortigate-60f", "7.6.9 build3752"), ("fortigate-80f", "8.0.3 build0253"),
              ("fortiswitch-108e", "7.4.9 build0946"), ("fortiswitch-224e-poe", "8.0.2 build0107")}

    def test_scope_of_1_0_19_names_the_changed_builds(self):
        data = sm.load_evidence()
        scope = sm.live_role_scope(data, "1.0.19")
        self.assertEqual(scope["baseline_release"], "1.0.18")
        self.assertEqual(sm.build_pairs(scope["builds"]), self.INSIDE)
        self.assertIsNone(sm.live_role_scope(data, "1.0.18"))

    def test_scope_sentence_limits_pseudonyms_to_builds_whose_logs_carry_the_name(self):
        # The 1.0.19 Helper records of Switch Engine (EXOS-VM, X435/X440-G2), IOSvL2 and cEOSLab exercised no
        # failed-login name (masked by the switch, an empty user field, not in the read log): the generated sentence
        # must not claim live pseudonyms there.
        sentence = sm.render_live_scope(sm.load_evidence())
        self.assertIn("failed-login pseudonyms, the latter only where the log read carries the failed-login user "
                      "name (not on Switch Engine, IOSvL2 and cEOSLab)", sentence)

    def test_only_scope_builds_can_miss_1_0_19_evidence(self):
        data = sm.load_evidence()
        # The historical matrix predates the build added in 1.0.25.
        adc = next(row for row in data["devices"]["rows"] if row["platform"] == "FortiADC")
        adc["firmware"] = [item for item in adc["firmware"] if item["version"] != "7.6.8 build0711"]
        # It also predates six Linux systems, whose only role evidence is of 1.0.27.
        later = {("ubuntu", "22.04.5"), ("debian", "13.8"), ("debian", "12.15"), ("fedora", "45"), ("fedora", "44"),
                 ("raspberry-pi-os", "13.7")}
        linux = next(row for row in data["devices"]["rows"] if row["platform"] == "Linux")
        kept = [item for item in linux["firmware"] if not sm.build_pairs(item["builds"]) & later]
        self.assertEqual(len(linux["firmware"]) - len(kept), len(later))
        linux["firmware"] = kept
        gaps = sm.live_role_gaps(data, "1.0.19")
        self.assertTrue({(platform, build) for _, _, platform, build in gaps} <= self.INSIDE, gaps)
        # Outside the scope the 1.0.18 matrix covers every role; dropping it there gives MISSING.
        outside = [record for record in data["evidence"]
                   if not ("fortiadc-kvm" in (record.get("build") or {}) and record.get("release") == "1.0.18")]
        gaps = sm.live_role_gaps({**data, "evidence": outside}, "1.0.19")
        self.assertEqual({gap[1:] for gap in gaps if gap[2] == "fortiadc-kvm"},
                         {(role, "fortiadc-kvm", "7.6.7 build0676") for role in sm.ROLES})
        # The 1.0.18 check (no scope) still passes on the published evidence.
        self.assertEqual(sm.live_role_gaps(data, "1.0.18"), [])


if __name__ == "__main__":
    unittest.main()
