"""Checks of the release signing workflow before it signs: draft, manifest, runs and the files of the candidate run.

The tests run release_signing.py as the workflow does, on JSON shaped like the GitHub REST answers it saves and on
directories shaped like the downloaded draft assets and artifacts.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "release_signing.py")
V = "1.0.22"
TAG = "v" + V
COMMIT = "c" * 40
REPOSITORY = "radek-cerny-soukr/netops"
RUN_ID = "20261211"
SUMS = "netops-%s-SHA256SUMS" % V
BUNDLE = SUMS + ".sigstore.json"
MANIFEST = "netops-%s-manifest.json" % V
CANDIDATE_FILES = ("compose.yaml", "env.example", MANIFEST, "netops-%s-linux-amd64.cdx.json" % V,
                   "netops-%s-vulnerability-assessments.json" % V)
ACTIONS = {"amd64": ("acceptance-actions-amd64-blackbox.json", "acceptance-actions-amd64-token-output.json"),
           "arm64": ("acceptance-actions-arm64-blackbox.json", "acceptance-actions-arm64-token-output.json")}
LAB_REPORTS = ("acceptance-blind-install-debian-amd64.json", "acceptance-engine-amd64-admin.json",
               "netops-%s-acceptance-manifest.json" % V)


def run(*args):
    proc = subprocess.run([sys.executable, "-B", TOOL, *args], capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout, proc.stderr


def release(tag=TAG, draft=True, assets=("compose.yaml", SUMS)):
    return {"id": 1, "tag_name": tag, "draft": draft, "assets": [{"id": n, "name": name} for n, name in enumerate(assets)]}


def manifest(version=V, commit=COMMIT, repository=REPOSITORY, run_id=RUN_ID):
    return {"schema": "netops-release-candidate/1", "product": "netops", "version": version, "release_type": "major",
            "source": {"repository": repository, "commit": commit},
            "build": {"workflow_run_id": run_id, "workflow_run_attempt": "1"}}


def candidate_run(**changes):
    value = {"id": int(RUN_ID), "path": ".github/workflows/candidate.yml", "head_sha": COMMIT, "status": "completed",
             "conclusion": "success", "repository": {"full_name": REPOSITORY}}
    value.update(changes)
    return value


def ci_run(**changes):
    value = {"id": 7, "path": ".github/workflows/ci.yml", "head_sha": COMMIT, "event": "push", "status": "completed",
             "conclusion": "success"}
    value.update(changes)
    return value


class Case(unittest.TestCase):
    def setUp(self):
        self.work = self.enterContext(tempfile.TemporaryDirectory(prefix="release-signing-"))

    def path(self, *parts):
        return os.path.join(self.work, *parts)

    def write(self, path, value):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as stream:
            if isinstance(value, str):
                stream.write(value)
            else:
                json.dump(value, stream)
        return path

    def assertFails(self, result, *lines):
        rc, out, err = result
        self.assertEqual(rc, 1, err)
        self.assertEqual(out, "")
        for line in lines:
            self.assertIn("FAIL " + line + "\n", err)


class Draft(Case):
    def draft(self, releases, tag=TAG):
        return run("draft", "--releases", self.write(self.path("releases.json"), releases), "--tag", tag)

    def test_one_draft_of_the_tag_without_a_bundle_passes(self):
        rc, out, err = self.draft([release(tag="v1.0.21", draft=False), release()])
        self.assertEqual((rc, out), (0, ""), err)
        self.assertIn("release_signing_draft=PASS", err)

    def test_a_published_release_of_the_tag_is_never_signed_again(self):
        self.assertFails(self.draft([release(draft=False), release()]),
                         "v1.0.22 is already published; a published release is never signed again")
        self.assertFails(self.draft([release(draft=False)]), "v1.0.22 is already published; a published release is never signed again",
                         "expected exactly one draft release of v1.0.22, found 0")

    def test_no_or_two_drafts_of_the_tag_fail(self):
        self.assertFails(self.draft([release(tag="v1.0.21")]), "expected exactly one draft release of v1.0.22, found 0")
        self.assertFails(self.draft([release(), release()]), "expected exactly one draft release of v1.0.22, found 2")

    def test_a_draft_that_already_holds_the_bundle_fails(self):
        self.assertFails(self.draft([release(assets=("compose.yaml", SUMS, BUNDLE))]),
                         "the draft release of v1.0.22 already holds %s; remove it to sign again" % BUNDLE)

    def test_an_empty_draft_or_another_ref_fails(self):
        self.assertFails(self.draft([release(assets=())]), "the draft release of v1.0.22 has no assets")
        self.assertFails(self.draft([release(tag="main")], tag="main"), "main is not a release tag v1.0.N")
        self.assertFails(self.draft({"message": "Not Found"}), "the release list is not a JSON list of releases")


class Manifest(Case):
    def check(self, value, version=V, commit=COMMIT):
        if value is not None:
            self.write(self.path("assets", MANIFEST), value)
        else:
            os.makedirs(self.path("assets"), exist_ok=True)
        return run("manifest", "--assets", self.path("assets"), "--version", version, "--commit", commit, "--repository", REPOSITORY)

    def test_release_type_output(self):
        for value in ("minor", "major"):
            with self.subTest(value=value):
                rc, out, err = self.check(dict(manifest(), release_type=value))
                self.assertEqual((rc, out), (0, f"run_id={RUN_ID}\nrelease_type={value}\n"), err)

    def test_release_type_required(self):
        missing = manifest()
        del missing["release_type"]
        for data in (missing, dict(manifest(), release_type="major\nrelease_type=minor")):
            with self.subTest(data=data):
                self.assertFails(self.check(data), MANIFEST + " has no valid release_type")

    def test_another_version_commit_repository_or_no_run_fails(self):
        self.assertFails(self.check(manifest(version="1.0.21")), "%s names another version than the tag v1.0.22" % MANIFEST)
        self.assertFails(self.check(manifest(commit="d" * 40)), "%s is for another commit than the tag" % MANIFEST)
        self.assertFails(self.check(manifest(repository="someone/netops")), "%s is for another repository" % MANIFEST)
        for run_id in (None, 20261211, "", "0", "12 3"):
            with self.subTest(run_id=run_id):
                self.assertFails(self.check(manifest(run_id=run_id)), "%s has no candidate run (build.workflow_run_id)" % MANIFEST)

    def test_a_missing_or_malformed_manifest_fails(self):
        self.assertFails(self.check(None), "%s is missing or not JSON" % MANIFEST)
        self.assertFails(self.check("not json"), "%s is missing or not JSON" % MANIFEST)
        self.assertFails(self.check([]), "%s is not a JSON object" % MANIFEST)
        self.assertFails(self.check(manifest(), commit="short"), "version, commit or repository malformed")


class Runs(Case):
    def check(self, candidate, ci):
        return run("runs", "--run", self.write(self.path("run.json"), candidate), "--ci-runs",
                   self.write(self.path("ci.json"), ci), "--run-id", RUN_ID, "--commit", COMMIT, "--repository", REPOSITORY)

    def test_successful_candidate_run_and_ci_push_pass(self):
        rc, out, err = self.check(candidate_run(), {"total_count": 2, "workflow_runs": [ci_run(conclusion="failure"), ci_run()]})
        self.assertEqual((rc, out), (0, ""), err)

    def test_the_candidate_run_must_be_the_successful_run_of_the_commit(self):
        cases = (({"conclusion": "failure"}, "run %s of .github/workflows/candidate.yml did not complete successfully" % RUN_ID),
                 ({"status": "in_progress", "conclusion": None}, "run %s of .github/workflows/candidate.yml did not complete successfully" % RUN_ID),
                 ({"head_sha": "d" * 40}, "run %s built another commit than the tag" % RUN_ID),
                 ({"path": ".github/workflows/ci.yml"}, "run %s is not a run of .github/workflows/candidate.yml" % RUN_ID),
                 ({"id": 1}, "the candidate run is not run %s of %s" % (RUN_ID, REPOSITORY)),
                 ({"repository": {"full_name": "someone/netops"}}, "the candidate run is not run %s of %s" % (RUN_ID, REPOSITORY)))
        for changes, line in cases:
            with self.subTest(changes=changes):
                self.assertFails(self.check(candidate_run(**changes), {"workflow_runs": [ci_run()]}), line)

    def test_ci_must_have_passed_on_a_push_of_the_commit(self):
        line = ".github/workflows/ci.yml has no successful push run on the commit of the tag"
        for changes in ({"conclusion": "failure"}, {"event": "pull_request"}, {"head_sha": "d" * 40},
                        {"path": ".github/workflows/candidate.yml"}, {"status": "in_progress", "conclusion": None}):
            with self.subTest(changes=changes):
                self.assertFails(self.check(candidate_run(), {"workflow_runs": [ci_run(**changes)]}), line)
        self.assertFails(self.check(candidate_run(), {"workflow_runs": []}), line)
        self.assertFails(self.check(candidate_run(), {"message": "Not Found"}), "the ci.yml run list has no workflow_runs")


class Match(Case):
    def setUp(self):
        super().setUp()
        for name in CANDIDATE_FILES:
            self.write(self.path("candidate", "release", name), "candidate " + name)
        self.write(self.path("candidate", "release", SUMS), "the checksum list of the candidate files only\n")
        for arch, names in ACTIONS.items():
            for name in names:
                self.write(self.path("actions-" + arch, name), "report " + name)
        for name in CANDIDATE_FILES + ACTIONS["amd64"] + ACTIONS["arm64"]:
            self.write(self.path("assets", name), ("candidate " if name in CANDIDATE_FILES else "report ") + name)
        for name in LAB_REPORTS:
            self.write(self.path("assets", name), "lab " + name)
        self.write(self.path("assets", SUMS), "the signed checksum list of every asset\n")

    def check(self):
        return run("match", "--assets", self.path("assets"), "--version", V, "--candidate", self.path("candidate", "release"),
                   "--actions", self.path("actions-amd64"), "--actions", self.path("actions-arm64"))

    def test_the_draft_holds_the_files_of_the_candidate_run(self):
        rc, out, err = self.check()
        self.assertEqual((rc, out), (0, ""), err)
        self.assertIn("release_signing_match=PASS", err)

    def test_a_changed_or_missing_candidate_file_fails(self):
        self.write(self.path("assets", "env.example"), "NETOPS_IMAGE=ghcr.io/someone/else@sha256:" + "0" * 64)
        os.remove(self.path("assets", "compose.yaml"))
        self.assertFails(self.check(), "env.example in the draft release differs from the file of the candidate run",
                         "compose.yaml of the candidate run is missing in the draft release")

    def test_a_changed_missing_or_foreign_actions_report_fails(self):
        self.write(self.path("assets", ACTIONS["arm64"][0]), "edited")
        os.remove(self.path("assets", ACTIONS["amd64"][1]))
        self.write(self.path("assets", "acceptance-actions-amd64-extra.json"), "not from the run")
        self.assertFails(self.check(), "%s in the draft release differs from the file of the candidate run" % ACTIONS["arm64"][0],
                         "%s of the candidate run is missing in the draft release" % ACTIONS["amd64"][1],
                         "acceptance-actions-amd64-extra.json in the draft release was not produced by the candidate run")

    def test_artifacts_without_reports_or_manifest_fail(self):
        for arch, names in ACTIONS.items():
            for name in names:
                os.remove(self.path("actions-" + arch, name))
        os.remove(self.path("candidate", "release", MANIFEST))
        self.write(self.path("actions-amd64", "notes.txt"), "x")
        self.assertFails(self.check(), "the acceptance artifacts hold no acceptance-actions report",
                         "the candidate artifact has no %s" % MANIFEST,
                         "notes.txt of an acceptance artifact is not an acceptance-actions report")

    def test_a_link_or_directory_in_the_draft_fails(self):
        os.remove(self.path("assets", "compose.yaml"))
        os.symlink(self.path("candidate", "release", "compose.yaml"), self.path("assets", "compose.yaml"))
        os.mkdir(self.path("assets", "nested"))
        self.assertFails(self.check(), "compose.yaml in assets is not a regular file", "nested in assets is not a regular file",
                         "compose.yaml of the candidate run is missing in the draft release")

    def test_the_candidate_checksum_list_is_not_compared(self):
        # the signed list of the draft covers the acceptance as well and replaces the list of the candidate files
        rc, out, err = self.check()
        self.assertEqual(rc, 0, err)
        self.assertNotIn(SUMS, err)


if __name__ == "__main__":
    unittest.main()
