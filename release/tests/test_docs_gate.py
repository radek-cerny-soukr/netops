import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "release"))
import docs_gate  # noqa: E402
import enrollment_diff  # noqa: E402

FIXTURES = HERE / "fixtures" / "docs-gate"
TOOL = ROOT / "release" / "docs_gate.py"
GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
# SOURCE_DATE_EPOCH of the 1.0.13 release candidate (2026-11-24 13:18:16 UTC); its CHANGELOG says 2026-11-23.
CANDIDATE_1013 = 1795526296


def fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def diff(old, new):
    return enrollment_diff.compare(*(enrollment_diff.load_snapshot(FIXTURES / ("enrollment-%s.json" % v))
                                     for v in (old, new)))


class Statements(unittest.TestCase):
    """Re-enrollment statements of the released documents."""

    def kinds(self, name, version, previous):
        return docs_gate.state(docs_gate.statements(fixture(name), version, previous))

    def test_1013_readme_and_quickstart_require_but_tagged_notes_are_silent(self):
        self.assertEqual(self.kinds("1.0.13-README.md", "1.0.13", "1.0.12"), "required")
        self.assertEqual(self.kinds("1.0.13-quickstart.md", "1.0.13", "1.0.12"), "required")
        self.assertEqual(self.kinds("1.0.13-notes-1.0.13.md", "1.0.13", "1.0.12"), "silent")

    def test_post_release_update_of_pr17_gives_the_instruction(self):
        for name in ("pr17-README.md", "pr17-quickstart.md", "pr17-notes-1.0.13.md"):
            self.assertEqual(self.kinds(name, "1.0.13", "1.0.12"), "required", name)

    def test_1012_documents_agree(self):
        for name in ("1.0.12-README.md", "1.0.12-quickstart.md", "1.0.12-notes-1.0.12.md"):
            self.assertEqual(self.kinds(name, "1.0.12", "1.0.11"), "required", name)

    def test_1011_waiver_with_condition_is_not_a_requirement(self):
        # "Enrollments made with 1.0.10 stay valid: a device needs `admin enroll` again only when ..."
        for name in ("1.0.11-README.md", "1.0.11-notes-1.0.11.md", "1.0.11-quickstart.md"):
            self.assertEqual(self.kinds(name, "1.0.11", "1.0.10"), "not-required", name)

    def test_paragraphs_about_older_upgrades_are_ignored(self):
        # The 1.0.12 README keeps "What's new in 1.0.10" with "Upgrade only from 1.0.9 ... Re-enroll ...".
        text = fixture("1.0.12-README.md")
        self.assertIn("Upgrade only from 1.0.9", text)
        lines = {item["line"] for item in docs_gate.statements(text, "1.0.12", "1.0.11")}
        self.assertEqual(len(lines), 1)
        old = text.splitlines()[min(lines) - 1]
        self.assertIn("For the upgrade from 1.0.11 to 1.0.12, re-enroll every Admin device", old)

    def test_stale_source_version_is_reported(self):
        text = fixture("1.0.13-quickstart.md").replace("from 1.0.12 to 1.0.13", "from 1.0.11 to 1.0.13")
        found = docs_gate.statements(text, "1.0.13", "1.0.12")
        self.assertEqual([item["stale_from"] for item in found], [["1.0.11"]])

    def test_code_blocks_are_not_statements(self):
        text = fixture("1.0.13-notes-1.0.13.md") + "\n```sh\n# For the upgrade from 1.0.12 to 1.0.13, re-enroll\n```\n"
        self.assertEqual(docs_gate.state(docs_gate.statements(text, "1.0.13", "1.0.12")), "silent")

    def test_contradiction_in_one_document(self):
        text = fixture("1.0.13-quickstart.md") + "\nEnrollments made with 1.0.12 stay valid after the upgrade to 1.0.13.\n"
        self.assertEqual(docs_gate.state(docs_gate.statements(text, "1.0.13", "1.0.12")), "contradictory")


class Repository(unittest.TestCase):
    """docs_gate on a Git repository whose tags and commits carry the released documents.

    The Admin sources are the real enrollment code and three real profiles; at v1.0.12 one profile differs, so
    the upgrade 1.0.12 -> 1.0.13 needs re-enrollment as in the real release. Tag v1.0.12 carries notes 1.0.12
    before the editorial redaction (a stand-in sentence), v1.0.13 the redacted notes as on main 208c8b13."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name, "repo")
        self.repo.mkdir()
        self.git("init", "-q")
        profiles = sorted((ROOT / enrollment_diff.PROFILES).glob("*.json"))[:3]
        self.profiles_1013 = {"%s/%s" % (enrollment_diff.PROFILES, p.name): p.read_bytes() for p in profiles}
        self.profiles_1012 = dict(self.profiles_1013)
        changed = sorted(self.profiles_1012)[1]
        self.profiles_1012[changed] = self.profiles_1012[changed] + b"\n"
        admin = {path: (ROOT / path).read_bytes() for path in (enrollment_diff.ENROLLMENT, enrollment_diff.CONFIG)}
        changelog = fixture("208c8b13-CHANGELOG.md")
        start = changelog.index("## 1.0.13 - ")
        end = changelog.index("\n\nFor the release notes", start)
        self.pr17_changelog = (changelog[:start] + fixture("pr17-CHANGELOG-1.0.13.md").rstrip("\n") + changelog[end:])
        self.tagged_notes_1012 = fixture("1.0.12-notes-1.0.12.md").replace(
            "Platforms named in this section", "Lab names in this section")
        self.assertNotEqual(self.tagged_notes_1012, fixture("1.0.12-notes-1.0.12.md"))
        self.commit(dict(admin, **self.profiles_1012, **{
            "README.md": fixture("1.0.12-README.md"), "docs/quickstart-1.0.md": fixture("1.0.12-quickstart.md"),
            "release/notes-1.0.12.md": self.tagged_notes_1012, "pyproject.toml": self.pyproject("1.0.12"),
            "CHANGELOG.md": "# NetOps changelog\n\n" + changelog[changelog.index("## 1.0.12 - "):]}),
            "2026-11-22T08:44:23Z", tag="v1.0.12")
        self.commit(dict(self.profiles_1013, **{
            "README.md": fixture("1.0.13-README.md"), "docs/quickstart-1.0.md": fixture("1.0.13-quickstart.md"),
            "release/notes-1.0.13.md": fixture("1.0.13-notes-1.0.13.md"), "pyproject.toml": self.pyproject("1.0.13"),
            "release/notes-1.0.12.md": fixture("1.0.12-notes-1.0.12.md"), "CHANGELOG.md": changelog}),
            "2026-11-24T18:13:44Z", tag="v1.0.13")
        self.enrollment = Path(temporary.name, "upgrade-1.0.13.json")
        self.write_report("v1.0.13")

    @staticmethod
    def pyproject(version):
        return '[project]\nname = "netops"\nversion = "%s"\n' % version

    def git(self, *args, date=None):
        env = dict(GIT_ENV, GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date) if date else GIT_ENV
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True, env=env)

    def commit(self, files, date="2026-11-25T00:00:00Z", tag=None):
        for name, content in files.items():
            path = self.repo / name
            if content is None:
                path.unlink()
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c", date=date)
        if tag:
            self.git("tag", "-a", tag, "-m", tag, date=date)

    def write_report(self, ref=None):
        """enrollment_diff --output for v1.0.12 -> ref (default: the working tree)."""
        args = [sys.executable, "-B", str(ROOT / "release" / "enrollment_diff.py"), "--root", str(self.repo),
                "--from-ref", "v1.0.12", "--output", str(self.enrollment)] + (["--to-ref", ref] if ref else [])
        proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def run_gate(self, *extra, enrollment=True):
        args = [sys.executable, "-B", str(TOOL), "--root", str(self.repo)]
        if enrollment:
            args += ["--enrollment", str(self.enrollment)]
        proc = subprocess.run(args + list(extra), capture_output=True, text=True, timeout=120)
        return proc.returncode, proc.stdout

    def pr17(self, **override):
        files = {"README.md": fixture("pr17-README.md"), "docs/quickstart-1.0.md": fixture("pr17-quickstart.md"),
                 "release/notes-1.0.13.md": fixture("pr17-notes-1.0.13.md"), "CHANGELOG.md": self.pr17_changelog}
        files.update(override)
        self.commit(files)

    def transfer_tree(self):
        # Same Admin sources on both sides. A transfer still requires fresh enrollment.
        self.commit({"pyproject.toml": self.pyproject("1.0.22"), "release/notes-1.0.22.md": "Bridge release\n",
                     "CHANGELOG.md": "## 1.0.22 - 2026-12-12\n"}, tag="v1.0.22")
        self.commit({"pyproject.toml": self.pyproject("1.0.23"), "release/notes-1.0.12.md": None,
                     "release/notes-1.0.13.md": None, **dict.fromkeys(
                         ("README.md", "docs/quickstart-1.0.md", "release/notes-1.0.23.md"),
                         "After import into 1.0.23, run `admin enroll` again.\n")})

    def test_transfer_requires_new_enrollment_in_every_document(self):
        self.transfer_tree()
        for path in ("README.md", "docs/quickstart-1.0.md", "release/notes-1.0.23.md"):
            for sentence in ("Transfer complete.", "No new enrollment is required.", "Do not re-enroll."):
                with self.subTest(path=path, sentence=sentence):
                    target = self.repo / path
                    original = target.read_text()
                    target.write_text(sentence)
                    rc, out = self.run_gate("--enforce", enrollment=False)
                    target.write_text(original)
                    self.assertEqual(rc, 1, out)
                    self.assertIn("FAIL upgrade-instruction " + path, out)

    def test_transfer_ignores_retired_tags_but_protects_bridge_notes(self):
        self.transfer_tree()
        for old_tags in (True, False):
            if not old_tags:
                self.git("tag", "-d", "v1.0.12", "v1.0.13")
            rc, out = self.run_gate("--enforce", enrollment=False)
            self.assertEqual(rc, 0, out)
            self.assertIn("PASS notes-immutable 1 tagged", out)
        path = self.repo / "release/notes-1.0.22.md"
        path.write_text("changed\n")
        for missing in (False, True):
            if missing:
                path.unlink()
            rc, out = self.run_gate("--enforce", enrollment=False)
            self.assertEqual(rc, 1, out)
            self.assertIn("FAIL notes-immutable release/notes-1.0.22.md", out)

    def test_clone_without_tags_explains_how_to_fetch_them(self):
        self.transfer_tree()
        self.git("tag", "-d", "v1.0.12", "v1.0.13", "v1.0.22")
        rc, out = self.run_gate("--enforce", enrollment=False)
        self.assertEqual(rc, 2, out)
        self.assertIn("git fetch --tags", out)
        self.assertIn("v1.0.22", out)

    def test_transfer_cannot_fall_back_to_an_older_tag_or_report(self):
        self.transfer_tree()
        for args in (("--previous", "1.0.13"), ("--enrollment", str(self.enrollment))):
            rc, out = self.run_gate("--enforce", *args, enrollment=False)
            self.assertEqual(rc, 2, out)
        self.git("tag", "-d", "v1.0.22")
        for tags in (True, False):
            if not tags:
                self.git("tag", "-d", "v1.0.12", "v1.0.13")
            rc, out = self.run_gate("--enforce", enrollment=False)
            self.assertEqual(rc, 2, out)
            self.assertIn("1.0.22", out)

    def test_released_1013_fails_on_the_notes_without_re_enroll(self):
        rc, out = self.run_gate("--ref", "v1.0.13")
        self.assertEqual(rc, 0, out)  # report mode before the freeze
        self.assertIn("docs_gate: FAIL upgrade-instruction release/notes-1.0.13.md is silent about re-enrollment", out)
        self.assertIn("docs_gate: PASS enrollment-report", out)
        self.assertIn("docs_gate=FAIL version=1.0.13 previous=1.0.12", out)
        self.assertIn("mode=report", out)
        rc, out = self.run_gate("--ref", "v1.0.13", "--enforce")
        self.assertEqual(rc, 1, out)

    def test_pr17_passes(self):
        self.pr17()
        self.write_report()
        for enrollment in (True, False):
            with self.subTest(enrollment=enrollment):
                rc, out = self.run_gate("--enforce", enrollment=enrollment)
                self.assertEqual(rc, 0, out)
                self.assertIn("docs_gate: PASS upgrade-instruction 1.0.12 -> 1.0.13: re-enroll required", out)
                self.assertIn("release/notes-1.0.13.md = v1.0.13 (tag) plus dated post-release sections", out)
                self.assertIn("release/notes-1.0.12.md differs from v1.0.12 by the recorded edit", out)
                self.assertIn("docs_gate: PASS changelog-released 2 released CHANGELOG sections", out)
                self.assertIn("docs_gate=PASS", out)

    def test_pr17_changelog_with_the_released_section_restored_from_main_fails(self):
        self.pr17()
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 0, out)
        # PR #17 only changes the 1.0.13 section, so restoring this fixture replaces only that section.
        (self.repo / "CHANGELOG.md").write_text(fixture("208c8b13-CHANGELOG.md"), encoding="utf-8")
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("PASS upgrade-instruction", out)
        self.assertIn("FAIL changelog-released the CHANGELOG section of the released version 1.0.13 differs", out)

    def test_tree_without_admin_sources_is_an_error(self):
        self.pr17(**{enrollment_diff.ENROLLMENT: None})
        rc, out = self.run_gate()
        self.assertEqual(rc, 2, out)
        self.assertIn("docs_gate=ERROR", out)

    def test_unchanged_binding_contradicts_the_instruction(self):
        # Review O4 finding 2: profiles of v1.0.12 restored under the texts of PR #17.
        self.pr17(**self.profiles_1012)
        self.write_report()
        report = json.loads(self.enrollment.read_text())
        result = dict(report, re_enroll_state="no")
        rows = docs_gate.check_upgrade(docs_gate.Tree(self.repo), "1.0.13", "1.0.12", result)
        self.assertIn(("FAIL", "upgrade-instruction", "README.md requires re-enrollment, but enrollment_diff "
                       "1.0.12 -> 1.0.13 finds the binding unchanged"), rows)
        self.pr17(**self.silent_documents())
        (status, _, detail), = docs_gate.check_upgrade(docs_gate.Tree(self.repo), "1.0.13", "1.0.12", result)
        self.assertEqual(status, "PASS")
        self.assertIn("re-enroll not required", detail)

    @staticmethod
    def silent_documents():
        return {"README.md": "NetOps 1.0.13\n", "docs/quickstart-1.0.md": "Start 1.0.13.\n",
                "release/notes-1.0.13.md": fixture("1.0.13-notes-1.0.13.md")}

    def test_an_unknown_effect_confirms_no_instruction(self):
        # This tree has no plugin sources, so the enrollments with their own binding cannot be compared.
        for documents in ({}, self.silent_documents()):
            self.pr17(**dict(self.profiles_1012, **documents))
            self.write_report()
            report = json.loads(self.enrollment.read_text())
            self.assertEqual((report["re_enroll"], report["re_enroll_state"]), (False, "unknown"))
            for enrollment in (True, False):
                with self.subTest(silent=bool(documents), enrollment=enrollment):
                    rc, out = self.run_gate("--enforce", enrollment=enrollment)
                    self.assertEqual(rc, 1, out)
                    self.assertIn("docs_gate: FAIL upgrade-instruction 1.0.12 -> 1.0.13: the effect on the enrollment "
                                  "is unknown (", out)
                    self.assertIn("renew the binding snapshot (--write-snapshot) and the report (--output)", out)
                    self.assertNotIn("binding unchanged", out)
                    self.assertNotIn("not required", out)
                    self.assertNotIn("PASS upgrade-instruction", out)

    def test_a_report_that_calls_an_unknown_effect_unchanged_fails(self):
        self.pr17(**self.profiles_1012)
        self.write_report()
        report = json.loads(self.enrollment.read_text())
        self.enrollment.write_text(json.dumps(dict(report, re_enroll_state="no")))
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL enrollment-report", out)
        self.assertIn("it says re-enroll=no, the recomputation re-enroll=unknown", out)

    def test_stale_enrollment_result_of_the_same_versions_fails(self):
        # Review O4 finding 2, reproduction: the old result of the same version pair passed with --enforce.
        self.pr17(**self.profiles_1012)
        old = json.loads(self.enrollment.read_text())
        self.assertTrue(old["re_enroll"])
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL enrollment-report the enrollment_diff result for 1.0.12 -> 1.0.13 was computed from other "
                      "binding inputs: the to fingerprint", out)
        self.assertIn("it says re-enroll=yes, the recomputation re-enroll=unknown", out)
        self.assertIn("FAIL upgrade-instruction 1.0.12 -> 1.0.13: the effect on the enrollment is unknown", out)

    def test_result_without_fingerprints_fails(self):
        self.pr17()
        report = json.loads(self.enrollment.read_text())
        for side in ("from", "to"):
            del report[side]["binding"]
        self.enrollment.write_text(json.dumps(report))
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("the from fingerprint (missing)", out)

    def test_enrollment_result_for_other_versions_is_refused(self):
        self.enrollment.write_text(json.dumps(diff("1.0.11", "1.0.12")))
        rc, out = self.run_gate()
        self.assertEqual(rc, 2, out)
        self.assertIn("compares 1.0.11 -> 1.0.12, not 1.0.12 -> 1.0.13", out)

    def test_a_report_that_contradicts_itself_is_refused(self):
        self.pr17()
        self.write_report()
        report = json.loads(self.enrollment.read_text())
        self.assertEqual((report["re_enroll"], report["re_enroll_state"]), (True, "yes"))
        for flag, state in ((False, "yes"), (True, "no"), (True, "unknown"), (True, None), (False, "maybe")):
            with self.subTest(flag=flag, state=state):
                self.enrollment.write_text(json.dumps(dict(report, re_enroll=flag, re_enroll_state=state)))
                rc, out = self.run_gate("--enforce")
                self.assertEqual(rc, 2, out)
                self.assertIn("contradicts itself: re_enroll=%s, re_enroll_state=%s" % (
                    json.dumps(flag), json.dumps(state)), out)
        # An older result has no state. Its flag must still equal the recomputed one.
        del report["re_enroll_state"]
        for flag, expected in ((True, 0), (False, 1)):
            self.enrollment.write_text(json.dumps(dict(report, re_enroll=flag)))
            rc, out = self.run_gate("--enforce")
            self.assertEqual(rc, expected, out)

    def test_the_flag_of_a_report_must_equal_the_recomputation(self):
        computed = enrollment_diff.compare(*(enrollment_diff.snapshot(docs_gate.Tree(self.repo, ref))
                                             for ref in ("v1.0.12", "v1.0.13")))
        self.assertEqual([row[0] for row in docs_gate.check_report(computed, computed)], ["PASS"])
        (status, check, _), = docs_gate.check_report(dict(computed, re_enroll=False), computed)
        self.assertEqual((status, check), ("FAIL", "enrollment-report"))

    def test_change_of_tagged_notes_fails(self):
        notes = fixture("1.0.13-notes-1.0.13.md").replace("1.0.13", "1.0.13 (corrected)", 1)
        self.pr17(**{"release/notes-1.0.13.md": notes})
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL notes-immutable release/notes-1.0.13.md differs from tag v1.0.13: tagged text changed at line", out)

    def test_change_of_redacted_notes_fails(self):
        notes = fixture("1.0.12-notes-1.0.12.md").replace("adds 158 profile files", "adds 159 profile files")
        self.pr17(**{"release/notes-1.0.12.md": notes})
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL notes-immutable release/notes-1.0.12.md differs from tag v1.0.12: the content is not the "
                      "recorded redacted base", out)

    def test_deleted_released_notes_fail(self):
        # Review O4 finding 3: deleting release/notes-1.0.12.md passed.
        self.pr17(**{"release/notes-1.0.12.md": None})
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL notes-immutable release/notes-1.0.12.md of the released version 1.0.12 is missing", out)

    def test_restored_tagged_notes_before_the_redaction_fail(self):
        # Review O4 finding 3: restoring the tagged file from before the editorial redaction passed.
        self.pr17(**{"release/notes-1.0.12.md": self.tagged_notes_1012})
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("release/notes-1.0.12.md differs from tag v1.0.12: it restores the tagged text of v1.0.12", out)

    def test_redacted_notes_with_a_dated_post_release_section_pass(self):
        notes = fixture("1.0.12-notes-1.0.12.md") + "\n## Post-release update (2026-11-25)\n\nAn update.\n"
        self.pr17(**{"release/notes-1.0.12.md": notes})
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 0, out)
        self.assertIn("release/notes-1.0.12.md = v1.0.12 (recorded base) plus dated post-release sections", out)

    def test_change_inside_the_tagged_text_of_extended_notes_fails(self):
        notes = fixture("pr17-notes-1.0.13.md").replace("until then this section asserts no acceptance result",
                                                         "this section asserts the acceptance result")
        self.pr17(**{"release/notes-1.0.13.md": notes})
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("release/notes-1.0.13.md differs from tag v1.0.13: tagged text changed", out)

    def test_appended_text_must_be_a_dated_post_release_section(self):
        tagged = fixture("1.0.13-notes-1.0.13.md")
        update = fixture("pr17-notes-1.0.13.md")[len(tagged):]
        for appended, reason in (
                (update.replace("## Post-release update (2026-11-24)", "## Update"), "does not start with"),
                (update.replace("(2026-11-24)", "(2026-11-23)"), "before the release"),
                (update.replace("(2026-11-24)", "(2026-02-30)"), "invalid post-release date"),
                (update + "\n## Acceptance\n\nRewritten.\n", "another top-level heading"),
                (update.lstrip("\n"), "not appended after a blank line")):
            with self.subTest(reason=reason):
                self.assertIn(reason, docs_gate.appended_sections(appended, docs_gate.date(2026, 11, 24)) or "")
        twice = update + update.replace("(2026-11-24)", "(2026-11-30)")
        self.assertIsNone(docs_gate.appended_sections(twice, docs_gate.date(2026, 11, 24)))

    def test_stale_upgrade_pair_fails(self):
        quickstart = fixture("pr17-quickstart.md").replace("from 1.0.12 to 1.0.13", "from 1.0.11 to 1.0.13")
        self.pr17(**{"docs/quickstart-1.0.md": quickstart})
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("names the upgrade from 1.0.11, but 1.0.13 follows 1.0.12", out)

    def test_candidate_date_of_the_changelog(self):
        rc, out = self.run_gate("--ref", "v1.0.13", "--source-date-epoch", str(CANDIDATE_1013))
        self.assertIn("FAIL changelog-date CHANGELOG.md dates 1.0.13 2026-11-23, but the candidate SOURCE_DATE_EPOCH "
                      "1795526296 is 2026-11-24 (UTC)", out)
        changelog = self.pr17_changelog
        candidate = changelog.replace("## 1.0.13 - 2026-11-23", "## 1.0.14 - 2026-11-24\n\nCandidate.\n\n## 1.0.13 - 2026-11-23", 1)
        self.commit({"CHANGELOG.md": candidate, "pyproject.toml": self.pyproject("1.0.14")})
        tree = docs_gate.Tree(self.repo)
        self.assertEqual(docs_gate.check_changelog(tree, "1.0.14", CANDIDATE_1013),
                         [("PASS", "changelog-date", "CHANGELOG.md 1.0.14 = candidate date 2026-11-24 (UTC)")])
        self.assertIn("needs exactly one heading '## 1.0.15 - YYYY-MM-DD', found 0",
                      docs_gate.check_changelog(tree, "1.0.15", CANDIDATE_1013)[0][2])
        self.assertEqual(docs_gate.check_released_changelog(tree, self.repo, docs_gate.release_tags(self.repo))[0][0],
                         "PASS")

    def test_changed_date_of_a_released_changelog_section_fails(self):
        # Review O4 finding 3: a changed date in the closed 1.0.12 section passed while the checked section was right.
        changelog = self.pr17_changelog
        self.assertIn("## 1.0.12 - 2026-11-21", changelog)
        self.pr17(**{"CHANGELOG.md": changelog.replace("## 1.0.12 - 2026-11-21", "## 1.0.12 - 2026-11-22")})
        rc, out = self.run_gate("--enforce", "--source-date-epoch", str(CANDIDATE_1013 - 86400))
        self.assertEqual(rc, 1, out)
        self.assertIn("PASS changelog-date CHANGELOG.md 1.0.13 = candidate date 2026-11-23 (UTC)", out)
        self.assertIn("FAIL changelog-released the CHANGELOG section of the released version 1.0.12 differs from the "
                      "approved base (RELEASED_CHANGELOG)", out)

    def test_removed_or_rewritten_released_changelog_section_fails(self):
        changelog = self.pr17_changelog
        removed = changelog[:changelog.index("## 1.0.12 – Lab")] + changelog[changelog.index("## Earlier versions"):]
        rewritten = changelog.replace("The date marks the integration of these changes.", "Released 2026-11-24.")
        for text, version in ((removed, "1.0.12"), (rewritten, "1.0.13")):
            with self.subTest(version=version):
                self.pr17(**{"CHANGELOG.md": text})
                rc, out = self.run_gate("--enforce")
                self.assertEqual(rc, 1, out)
                self.assertIn("released version %s differs" % version, out)
        gone = changelog[:changelog.index("## 1.0.12 - ")] + changelog[changelog.index("## Earlier versions"):]
        self.pr17(**{"CHANGELOG.md": gone})
        rc, out = self.run_gate("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("the CHANGELOG section of the released version 1.0.12 is missing", out)

    def test_approved_changelog_bases(self):
        text = "\n".join((ROOT / path).read_text() for path in docs_gate.CHANGELOG_FILES)
        link = re.search(r"Import maps every accepted platform alias .*?\[Transfer from ([\d.]+) to ([\d.]+)\]\(([^)]+)\)", text)
        self.assertIsNotNone(link)
        previous, version, destination = link.groups()
        notes = f"release/notes-{version}.md"
        self.assertEqual(destination, notes + "#upgrade")
        self.assertIn("## Upgrade", (ROOT / notes).read_text().splitlines())
        self.assertEqual(sorted(docs_gate.RELEASED_CHANGELOG, key=docs_gate.version_key),
                         ["1.0.%d" % n for n in range(0, 14)] + [version])
        self.pr17()
        sections = docs_gate.changelog_sections(docs_gate.Tree(self.repo))
        for legacy in ("1.0.12", "1.0.13"):
            self.assertEqual(sections[legacy], docs_gate.RELEASED_CHANGELOG[legacy][0], legacy)

        # Restoring only the old destination must reproduce the published section byte for byte.
        original = f"docs/transfer.md#transfer-from-{previous.replace('.', '')}-to-{version.replace('.', '')}"
        tagged = text.replace(link[0], link[0].replace(destination, original))
        tag = "v" + version
        self.commit({"CHANGELOG.md": tagged}, tag=tag)
        tree = docs_gate.Tree(self.repo)
        self.assertEqual(docs_gate.changelog_sections(tree)[version],
                         "89ed89552b39347ae111d72306a6a8d2f419f4903326449c5b9a01ea11bceba7")
        for content, verdict in ((text, "PASS"), (tagged, "FAIL"), (text.replace(link[0], "Edited " + link[0]), "FAIL")):
            (self.repo / "CHANGELOG.md").write_text(content)
            rows = docs_gate.check_released_changelog(tree, self.repo, {version: tag})
            self.assertEqual(rows[0][0], verdict, rows)

    def test_missing_previous_tag_is_an_error(self):
        self.git("tag", "-d", "v1.0.12")
        rc, out = self.run_gate()
        self.assertEqual(rc, 2, out)
        self.assertIn("no release tag for the previous version", out)

    def test_legacy_notes_are_accepted_only_with_the_recorded_content(self):
        self.assertEqual(sorted(docs_gate.LEGACY_NOTES, key=docs_gate.version_key),
                         ["1.0.%d" % n for n in range(5, 13)])
        notes = fixture("1.0.12-notes-1.0.12.md") + "edited\n"
        self.pr17(**{"release/notes-1.0.12.md": notes})
        _, out = self.run_gate()
        self.assertIn("FAIL notes-immutable release/notes-1.0.12.md", out)


if __name__ == "__main__":
    unittest.main()
