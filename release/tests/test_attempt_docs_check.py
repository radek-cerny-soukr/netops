import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unicodedata import normalize

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "release"))
import attempt_docs_check  # noqa: E402
from git_tree import Tree  # noqa: E402

FIXTURES = HERE / "fixtures" / "docs-gate"
TOOL = ROOT / "release" / "attempt_docs_check.py"
GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
# Files changed by the documentation pull request after 1.0.13 (git diff --name-only 208c8b13...30d65bfd).
PR17_CHANGED = ["CHANGELOG.md", "README.md", "docs/quickstart-1.0.md", "docs/testing-1.0.md",
                "docs/verified-support.md", "env.example", "release/notes-1.0.13.md"]


class Classification(unittest.TestCase):
    def test_pr17_changes_are_all_public_text(self):
        self.assertEqual([p for p in PR17_CHANGED if attempt_docs_check.is_text(p)], PR17_CHANGED)

    def test_code_tests_and_records_are_not_public_text(self):
        for path in ("release/docs_gate.py", "release/tests/fixtures/docs-gate/PROVENANCE.md", "tests/README.md",
                     "components/netops-helper/tests/fixtures/x.md", "ref/plan.md", "evidence/x/RESULT.md",
                     "RESULT.md", "TASK.md", "compose.yaml"):
            self.assertFalse(attempt_docs_check.is_text(path), path)
        for path in ("SECURITY.md", "release/README.md", "components/netops-admin/README.md",
                     "components/netops-auditor/docs/tools.md"):
            self.assertTrue(attempt_docs_check.is_text(path), path)


class Attempt(unittest.TestCase):
    """An attempt that appends the post-release update of pull request #17 to the 1.0.13 release notes."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        self.write("CHANGELOG.md", (FIXTURES / "208c8b13-CHANGELOG.md").read_text(encoding="utf-8"))
        self.write("release/notes-1.0.13.md", (FIXTURES / "1.0.13-notes-1.0.13.md").read_text(encoding="utf-8"))
        self.write("src/app.py", "".join("line %d\n" % n for n in range(1, 41)))
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.git("tag", "base")
        self.write("release/notes-1.0.13.md", (FIXTURES / "pr17-notes-1.0.13.md").read_text(encoding="utf-8"))
        self.write("evidence/a/acceptance.log", "".join("result %d\n" % n for n in range(1, 11)))
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "docs")

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True, env=GIT_ENV)

    def write(self, path, text):
        file = self.repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")

    def run_check(self, result, *extra):
        self.write("RESULT.md", result)
        proc = subprocess.run([sys.executable, "-B", str(TOOL), "--result", str(self.repo / "RESULT.md"),
                               "--root", str(self.repo), "--base", "base", *extra],
                              capture_output=True, text=True, timeout=60)
        return proc.returncode, proc.stdout

    def test_supported_change_passes(self):
        rc, out = self.run_check("# RESULT\n\nPRAVDIVOST: release/notes-1.0.13.md client results -> "
                                 "evidence/a/acceptance.log:3-4, src/app.py:12\n", "--enforce")
        self.assertEqual(rc, 0, out)
        self.assertIn("attempt_docs_check: PASS release/notes-1.0.13.md: checked against evidence/a/acceptance.log:3-4, "
                      "src/app.py:12", out)

    def test_missing_record_fails(self):
        rc, out = self.run_check("# RESULT\n\nTESTY: PASS\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("FAIL release/notes-1.0.13.md changed, but RESULT.md has no 'PRAVDIVOST: release/notes-1.0.13.md", out)
        self.assertIn("attempt_docs_check=FAIL mode=report", out)
        rc, _ = self.run_check("# RESULT\n", "--enforce")
        self.assertEqual(rc, 1)

    def test_unusable_references_fail(self):
        for reference, reason in (("release/notes-1.0.13.md:5", "is a changed text file"), ("src/app.py:41", "outside the 40 lines"),
                                  ("src/missing.py:1", "does not exist"), ("src/app.py:9-3", "outside"),
                                  ("", "none given")):
            with self.subTest(reference=reference):
                rc, out = self.run_check("PRAVDIVOST: release/notes-1.0.13.md checked -> %s\n" % reference, "--enforce")
                self.assertEqual(rc, 1, out)
                self.assertIn(reason, out)

    def test_reference_must_follow_the_arrow(self):
        rc, out = self.run_check("PRAVDIVOST: release/notes-1.0.13.md src/app.py:3 is cited before the arrow\n", "--enforce")
        self.assertEqual(rc, 1, out)

    def test_uncommitted_text_change_counts(self):
        changelog = self.repo / "CHANGELOG.md"
        changelog.write_text(changelog.read_text(encoding="utf-8") + "\nCorrected.\n", encoding="utf-8")
        rc, out = self.run_check("PRAVDIVOST: release/notes-1.0.13.md -> src/app.py:1\n", "--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("CHANGELOG.md changed", out)

    def test_own_result_and_public_texts_are_not_evidence(self):
        # Review O4 finding 5: 'PRAVDIVOST: -> RESULT.md:1 docs/quickstart-1.0.md' passed for an edited quickstart.
        self.write("docs/quickstart-1.0.md", "Install.\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "quickstart")
        record = "PRAVDIVOST: release/notes-1.0.13.md client results -> src/app.py:3\n"
        rc, out = self.run_check(record + "PRAVDIVOST: -> RESULT.md:1 docs/quickstart-1.0.md\n", "--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL docs/quickstart-1.0.md changed, but RESULT.md has no 'PRAVDIVOST: docs/quickstart-1.0.md", out)
        for reference, reason in (("RESULT.md:1", "is a RESULT.md or TASK.md"), ("./RESULT.md:2", "is a RESULT.md"),
                                  ("SECURITY.md:2", "is a public text"), ("CHANGELOG.md:3", "is a public text"),
                                  ("evidence/RESULT.md:1", "is a RESULT.md"), ("../app.py:1", "does not exist")):
            with self.subTest(reference=reference):
                rc, out = self.run_check(record + "PRAVDIVOST: docs/quickstart-1.0.md install -> %s\n" % reference,
                                         "--enforce")
                self.assertEqual(rc, 1, out)
                self.assertIn("docs/quickstart-1.0.md: no usable reference after '->' (%s" % reference, out)
                self.assertIn(reason, out)
        self.assertEqual(attempt_docs_check.not_evidence("evidence/record.txt", [], self.repo, self.repo / "evidence" / "record.txt"),
                         "the checked RESULT.md")
        rc, out = self.run_check(record + "PRAVDIVOST: docs/quickstart-1.0.md install -> src/app.py:5\n", "--enforce")
        self.assertEqual(rc, 0, out)

    def test_path_must_be_the_first_word(self):
        rc, out = self.run_check("PRAVDIVOST: checked release/notes-1.0.13.md -> src/app.py:3\n", "--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("has no 'PRAVDIVOST: release/notes-1.0.13.md", out)

    def test_untracked_public_text_counts(self):
        # Review O4 finding 5: a new untracked Markdown file in docs/ ended as "no public text changed".
        self.write("docs/new-guide.md", "New guide.\n")
        rc, out = self.run_check("PRAVDIVOST: release/notes-1.0.13.md -> src/app.py:1\n", "--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL docs/new-guide.md changed, but RESULT.md has no", out)
        rc, out = self.run_check("PRAVDIVOST: release/notes-1.0.13.md -> src/app.py:1\n"
                                 "PRAVDIVOST: docs/new-guide.md -> evidence/a/acceptance.log:1\n", "--enforce")
        self.assertEqual(rc, 0, out)

    def test_unicode_public_markdown_counts_in_all_git_states(self):
        self.git("tag", "pr17")
        path = "docs/revíze.md"
        self.write("docs/revize.md", "Review.\n")
        args = ("--base", "pr17", "--enforce")
        rc, out = self.run_check("# RESULT\n", *args)
        self.assertEqual(rc, 1, out)
        self.assertIn("docs/revize.md changed", out)
        (self.repo / "docs/revize.md").rename(self.repo / path)
        for state in ("untracked", "staged", "committed"):
            with self.subTest(state=state):
                scope = (*args, "--head", "HEAD") if state == "committed" else args
                rc, out = self.run_check("# RESULT\n", *scope)
                self.assertEqual(rc, 1, out)
                self.assertIn("%s changed" % path, out)
                rc, out = self.run_check("PRAVDIVOST: %s -> src/app.py:1\n" % normalize("NFD", path), *scope)
                self.assertEqual(rc, 0, out)
            if state == "untracked":
                self.git("add", "--", path)
            elif state == "staged":
                self.git("commit", "-q", "-m", "Unicode document")

    def test_change_without_public_text_passes(self):
        rows = attempt_docs_check.check("", ["src/app.py", "release/tests/fixtures/docs-gate/PROVENANCE.md"],
                                        Tree(self.repo))
        self.assertEqual(rows, [("PASS", "no public text changed")])

    def test_explicit_change_list_and_bad_input(self):
        self.write("RESULT.md", "PRAVDIVOST: env.example -> src/app.py:2\n")
        args = [sys.executable, "-B", str(TOOL), "--result", str(self.repo / "RESULT.md"), "--root", str(self.repo)]
        proc = subprocess.run(args + ["--changed", "env.example", "--enforce"], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        proc = subprocess.run(args + ["--base", "no-such-ref"], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 2, proc.stdout)
        proc = subprocess.run([sys.executable, "-B", str(TOOL), "--result", str(self.repo / "missing.md"),
                               "--changed", "README.md"], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 2, proc.stdout)


if __name__ == "__main__":
    unittest.main()
