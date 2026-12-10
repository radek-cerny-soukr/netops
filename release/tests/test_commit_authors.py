import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "release"))
import commit_authors  # noqa: E402

TOOL = ROOT / "release" / "commit_authors.py"
# Identities of the public history from the 1.0.13 release commit to main 208c8b13 and pull request #17.
MAINTAINER = ("Radek Černý", "325383355+radek-cerny-soukr@users.noreply.github.com")
AUTOMATION = ("radek-hermes", "311136425+radek-hermes@users.noreply.github.com")
AUTOMATION_OLD = ("radek-hermes", "radek-hermes@users.noreply.github.com")  # historical automation identity after v1.0.13
GITHUB = ("GitHub", "noreply@github.com")


class History(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        self.git(None, None, "init", "-q")
        self.commit("Release netops 1.0.13", MAINTAINER, MAINTAINER)
        self.git(MAINTAINER, MAINTAINER, "tag", "-a", "v1.0.13", "-m", "NetOps 1.0.13")
        self.commit("docs: align the support matrix and its notes with the 1.0.13 code and evidence", AUTOMATION_OLD, AUTOMATION_OLD)
        self.commit("Merge pull request #16", MAINTAINER, GITHUB)
        self.git(None, None, "branch", "main")
        self.commit("docs: post-release corrections for 1.0.13", AUTOMATION, AUTOMATION)

    def git(self, author, committer, *args):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_AUTHOR_NAME=(author or AUTOMATION)[0], GIT_AUTHOR_EMAIL=(author or AUTOMATION)[1],
                   GIT_COMMITTER_NAME=(committer or AUTOMATION)[0], GIT_COMMITTER_EMAIL=(committer or AUTOMATION)[1])
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True, env=env, text=True)

    def commit(self, subject, author, committer):
        self.git(author, committer, "commit", "-q", "--allow-empty", "-m", subject)

    def run_tool(self, *args):
        proc = subprocess.run([sys.executable, "-B", str(TOOL), "--root", str(self.repo), *args],
                              capture_output=True, text=True, timeout=60)
        return proc.returncode, proc.stdout

    def test_main_after_1013_names_the_foreign_address(self):
        rc, out = self.run_tool("--to", "main")
        self.assertEqual(rc, 0, out)  # report mode
        self.assertIn("author radek-hermes <radek-hermes@users.noreply.github.com> is not an allowed identity: "
                      "docs: align the support matrix", out)
        self.assertIn("committer radek-hermes <radek-hermes@users.noreply.github.com>", out)
        self.assertIn("commit_authors=FAIL range=v1.0.13..main commits=2 mode=report", out)
        rc, out = self.run_tool("--to", "main", "--enforce")
        self.assertEqual(rc, 1, out)

    def test_only_the_full_historical_commit_accepts_the_old_automation_address(self):
        sha = "85a0fb3897a3ca22dba7b5affe6f016f7e14bf09"
        record = {"sha": sha, "author": AUTOMATION_OLD, "committer": AUTOMATION_OLD,
                  "subject": "docs: align the support matrix and its notes with the 1.0.13 code and evidence"}
        self.assertEqual(commit_authors.check([record]), [])
        self.assertEqual(len(commit_authors.check([dict(record, sha=sha[:8])])), 2)
        self.assertEqual(len(commit_authors.check([dict(record, sha=sha[:-1] + "0")])), 2)
        other = ("Unknown", "unknown@example.invalid")
        self.assertEqual(len(commit_authors.check([dict(record, author=other, committer=other)])), 2)

    def test_pull_request_commits_pass(self):
        rc, out = self.run_tool("--since", "main", "--enforce")
        self.assertEqual(rc, 0, out)
        self.assertIn("commit_authors=PASS range=main..HEAD commits=1", out)

    def test_github_may_commit_but_not_author(self):
        self.commit("edited on github.com", GITHUB, GITHUB)
        found = commit_authors.commits(self.repo, "main", "HEAD")
        rows = commit_authors.check(found)
        self.assertEqual(len(rows), 1)
        self.assertIn("author GitHub <noreply@github.com>", rows[0][1])

    def test_allow_adds_an_address_for_one_run(self):
        rc, out = self.run_tool("--to", "main", "--enforce", "--allow", AUTOMATION_OLD[1].upper())
        self.assertEqual(rc, 0, out)

    def test_without_a_release_tag(self):
        self.git(None, None, "tag", "-d", "v1.0.13")
        rc, out = self.run_tool()
        self.assertEqual(rc, 2, out)
        self.assertIn("no release tag vX.Y.Z is reachable", out)
        rc, out = self.run_tool("--since", "no-such-ref")
        self.assertEqual(rc, 2, out)

    def test_candidate_tag_does_not_shorten_the_default_range(self):
        # An RC tag on main moved the default base past the historical automation commit.
        self.git(None, None, "tag", "v1.0.14-rc1", "main")
        self.git(None, None, "tag", "v1.0.14rc2", "main")
        self.git(None, None, "tag", "vnext", "main")
        rc, out = self.run_tool("--enforce")
        self.assertEqual(rc, 1, out)
        self.assertIn("commit_authors=FAIL range=v1.0.13..HEAD commits=3", out)
        self.assertEqual(commit_authors.last_tag(self.repo, "HEAD"), "v1.0.13")

    def test_newest_release_tag_by_version(self):
        self.git(None, None, "tag", "v1.0.9", "v1.0.13^{commit}")
        self.assertEqual(commit_authors.last_tag(self.repo, "HEAD"), "v1.0.13")

    def test_given_base_must_be_an_ancestor_of_the_target(self):
        self.git(None, None, "checkout", "-q", "-b", "side", "v1.0.13")
        self.commit("side", AUTOMATION, AUTOMATION)
        self.git(None, None, "checkout", "-q", "-")
        rc, out = self.run_tool("--since", "side", "--to", "main", "--enforce")
        self.assertEqual(rc, 2, out)
        self.assertIn("--since side is not an ancestor of main", out)


if __name__ == "__main__":
    unittest.main()
