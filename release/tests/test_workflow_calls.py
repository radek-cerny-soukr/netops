import glob
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def invocations():
    found = []
    for workflow in sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.yml"))):
        with open(workflow, encoding="utf-8") as stream:
            text = stream.read().replace("\\\n", " ")
        for line in text.splitlines():
            # a manual CI run calls the scripts of the workflow revision from "$CI_TOOLS"
            match = re.search(r'python3? -B (?:"\$CI_TOOLS"/|"\$GITHUB_WORKSPACE/)?(release/[\w/]+\.py)"?(.*)', line)
            if match:
                found.append((os.path.basename(workflow), match.group(1), re.findall(r"(?<![\w-])(--[a-z][a-z0-9-]*)", match.group(2))))
    return found


def workflow_text(workflow):
    with open(os.path.join(ROOT, ".github", "workflows", workflow), encoding="utf-8") as stream:
        return stream.read()


def workflow_jobs(workflow):
    return dict(re.findall(r"(?m)^  ([a-z][a-z0-9_-]*):\n((?:    .*\n|\n)*)", workflow_text(workflow).split("\njobs:\n", 1)[1]))


def tooling_run_block():
    return workflow_run_block("ci.yml", "Run the tests of this tooling directory")


def workflow_run_block(workflow, name):
    text = workflow_text(workflow)
    step = text.index("      - name: " + name + "\n")
    lines = text[step:].splitlines()
    start = lines.index("        run: |") + 1
    body = []
    for line in lines[start:]:
        if line and not line.startswith("          "):
            break
        body.append(line[10:] if line else "")
    if not body or not any(line.strip() for line in body):
        raise ValueError("tooling run block is empty")
    return "\n".join(body) + "\n"


class CandidateRuntime(unittest.TestCase):
    """Run the two real steps in separate shells without Docker, SSH or a registry."""

    def prepare_runtime(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.start = workflow_run_block("candidate.yml", "Start NetOps from the release files as the quickstart describes")
        self.accept = workflow_run_block("candidate.yml", "Black-box, red-team, fail-closed, syslog and device acceptance")
        (self.root / "release").symlink_to(Path(ROOT, "release"), target_is_directory=True)
        self.release = self.root / "candidate/release"
        self.release.mkdir(parents=True)
        self.env_file = self.root / "github-env"
        self.env_file.touch()
        self.arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
        self.other = "arm64" if self.arch == "amd64" else "amd64"
        self.cid = "b" * 64
        self.image = "registry.example.org/netops"
        self.commit = "a" * 40
        self.digests = {}
        for arch in (self.arch, self.other):
            config = "sha256:" + hashlib.sha256(arch.encode()).hexdigest()
            self.digests[arch] = self.registry("manifest", config={"digest": config})
        entries = [{"digest": value, "platform": {"os": "linux", "architecture": arch}}
                   for arch, value in self.digests.items()]
        self.index = self.registry("index", manifests=entries)
        self.container = dict(id=self.cid, status="running", service="netops", project="netops",
                              image=self.image + "@" + self.index, descriptor=entries[0])
        platforms = {key: {"platform": "linux/" + key, "digest": value} for key, value in self.digests.items()}
        self.candidate = dict(schema="netops-release-candidate/1", product="netops", source={"commit": self.commit},
                              image={"name": self.image, "index_digest": self.index, "platforms": platforms},
                              build={"workflow_run_id": "123", "workflow_run_attempt": "1"})
        self.env = dict(os.environ, ARCH=self.arch, IMAGE=self.image, INDEX_DIGEST=self.index, GITHUB_SHA=self.commit,
                        GITHUB_WORKSPACE=str(self.root), RUNNER_TEMP=str(self.root), GITHUB_ENV=str(self.env_file),
                        GITHUB_JOB="runtime", GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2", VERSION="fixture",
                        CID=self.cid, PATH=str(self.root) + os.pathsep + os.environ["PATH"])
        self.env.pop("NETOPS_ACTIONS_PLATFORM_DIGEST", None)
        example = f"NETOPS_IMAGE={self.image}@{self.index}\n".encode()
        (self.release / "env.example").write_bytes(example)
        (self.release / "compose.yaml").touch()
        (self.release / "netops-fixture-SHA256SUMS").write_text(hashlib.sha256(example).hexdigest() + "  env.example\n")
        docker = self.root / "docker"
        docker.write_text(r"""#!/bin/bash
set -eu
case "$*" in
    "compose up -d") echo up; touch "$RUNNER_TEMP/started" ;;
    "compose ps -q netops") test -f "$RUNNER_TEMP/started"; echo "$CID" ;;
    "compose run --rm -T netops token show") printf '%064d\n' 0 ;;
    "compose "*) echo fixture ;;
    "buildx imagetools inspect --raw $IMAGE@"*) cat "$RUNNER_TEMP/${5#*@}" ;;
    "container inspect --format "*) test "$5" = "$CID"; cat "$RUNNER_TEMP/container" ;;
    *) exit 98 ;;
esac
""")
        docker.chmod(0o700)

    def registry(self, kind, **fields):
        raw = json.dumps(dict(schemaVersion=2, mediaType=f"application/vnd.oci.image.{kind}.v1+json", **fields)).encode()
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        (self.root / digest).write_bytes(raw)
        return digest

    def start_instance(self, prefix=""):
        (self.root / "container").write_text(json.dumps(self.container))
        (self.release / "netops-fixture-manifest.json").write_text(json.dumps(self.candidate))
        return subprocess.run(["bash", "-c", prefix + self.start], cwd=self.root, env=self.env,
                              capture_output=True, text=True, timeout=30)

    def test_bad_runtime_stops_before_export_or_first_report(self):
        for fault, message in (("empty", ""), ("multiple", ""), ("index", "candidate index mismatch"),
                               ("digest", "registry content digest mismatch"), ("arch", "native Linux architecture mismatch"),
                               ("descriptor", "running image manifest mismatch"), ("malformed", "")):
            with self.subTest(fault=fault):
                self.prepare_runtime()
                prefix = ""
                if fault == "empty":
                    self.env["CID"] = ""
                elif fault == "multiple":
                    self.env["CID"] += "\n" + self.cid
                elif fault == "index":
                    self.candidate["image"]["index_digest"] = self.digests[self.arch]
                elif fault == "digest":
                    (self.root / self.digests[self.arch]).write_bytes(b"changed")
                elif fault == "arch":
                    self.env["ARCH"] = self.other
                elif fault == "descriptor":
                    self.container["descriptor"]["platform"]["architecture"] = self.other
                elif fault == "malformed":
                    prefix = "python3() { echo invalid; }\n"
                result = self.start_instance(prefix)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertTrue((self.root / "started").exists())
                if message:
                    self.assertIn(message, result.stderr)
                self.assertEqual(self.env_file.read_bytes(), b"")
                self.assertFalse((self.root / "reports").exists())

    def test_all_six_reports_receive_the_verified_native_digest_at_creation(self):
        self.prepare_runtime()
        result = self.start_instance()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        digest = self.digests[self.arch]
        self.assertEqual(self.env_file.read_text(), f"NETOPS_ACTIONS_PLATFORM_DIGEST={digest}\n")
        # Only GITHUB_ENV survives into the next step. Keep the actual report writers and CLI arguments.
        self.env.update(line.split("=", 1) for line in self.env_file.read_text().splitlines())
        (self.root / "writer.py").write_text("""import importlib, subprocess, sys
from pathlib import Path
from unittest.mock import Mock
sys.argv.pop(0)
sys.path.insert(0, str(Path(sys.argv[0]).resolve().parent))
import blackbox, device_read, redteam, syslog_delivery
blackbox.run = device_read.execute = Mock(return_value=blackbox.Result())
redteam.Ctx.token = Mock(return_value="")
for name in ("check_container_config", "check_processes", "check_setuid", "check_token_leaks",
             "check_role_isolation", "check_redaction_and_escapes", "check_rotation_and_idempotence",
             "check_startup_stop"):
    setattr(redteam, name, Mock(return_value=""))
syslog_delivery.pki = Mock()
subprocess.run = Mock(return_value=subprocess.CompletedProcess([], 1, "", ""))
sys.exit(importlib.import_module(Path(sys.argv[0]).stem).main())
""")
        fixture = """
sudo() { return 0; }
systemctl() { return 0; }
python3() {
    if [[ "$2" == release/report_gate.py ]]; then return 0; fi
    command python3 -B writer.py "${@:2}"
}
"""
        result = subprocess.run(["bash", "-c", fixture + self.accept], cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=30)
        # Both separate Compose projects fail at init, and even their failure reports must carry the context.
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        expected = dict(architecture=self.arch, platform_digest=digest, candidate_image=self.index,
                        candidate_commit=self.commit, workflow_run_id="123", workflow_run_attempt="2", job="runtime")
        for name in ("token-output", "blackbox", "redteam", "device", "failclosed", "syslog"):
            with self.subTest(name=name):
                if name != "token-output":
                    rc = int(name in ("failclosed", "syslog"))
                    self.assertIn(f"[{name}] exit={rc}\n", result.stdout, result.stderr)
                path = self.root / "reports" / f"acceptance-actions-{self.arch}-{name}.json"
                report = json.loads(path.read_text())
                self.assertEqual({key: report.get(key) for key in expected}, expected)


class WorkflowCalls(unittest.TestCase):
    def test_ci_and_candidate_use_only_the_existing_sha_pinned_actions(self):
        allowed = {"checkout", "setup-python", "upload-artifact", "download-artifact"}
        # actions/attest records build provenance only in the candidate index job and the release signing workflow
        for workflow, extra in (("ci.yml", set()), ("candidate.yml", {"attest"}), ("release.yml", {"attest"})):
            with open(os.path.join(ROOT, ".github", "workflows", workflow), encoding="utf-8") as stream:
                text = stream.read()
            self.assertNotRegex(text, r"(?m)^\s*pull_request_target\b")
            for action in re.findall(r"(?m)^\s*uses:\s*([^\s]+)", text):
                match = re.fullmatch(r"actions/([a-z-]+)@[0-9a-f]{40}", action)
                with self.subTest(workflow=workflow, action=action):
                    self.assertIsNotNone(match)
                    self.assertIn(match[1], allowed | extra)
        # one pin per action across the workflows, as for the other actions of the repository
        pins = {}
        for workflow in ("ci.yml", "candidate.yml", "release.yml", "codeql.yml", "cve-daily.yml"):
            for name, sha, comment in re.findall(r"(?m)^\s*uses:\s*(actions/[a-z-]+)@([0-9a-f]{40}) # (v\S+)$", workflow_text(workflow)):
                pins.setdefault(name, set()).add((sha, comment))
        for name, found in pins.items():
            with self.subTest(action=name):
                self.assertEqual(len(found), 1, found)
        self.assertEqual(pins["actions/attest"], {("1e69f48acb82d1966a394da916b4c1698aa569d6", "v4.2.2")})

    def test_setup_python_version(self):
        for workflow, count in (("ci.yml", 3), ("candidate.yml", 2), ("release.yml", 1)):
            with self.subTest(workflow=workflow):
                versions = re.findall(r"(?m)^          python-version: (\S+)$", workflow_text(workflow))
                self.assertEqual(versions, ["3.15.3"] * count)

    def test_candidate_jobs_and_their_needs(self):
        jobs = workflow_jobs("candidate.yml")
        self.assertEqual(list(jobs), ["gates", "build", "unit-arm64", "index", "runtime"])
        needs = {job: re.findall(r"(?m)^    needs: (.+)$", body) for job, body in jobs.items()}
        # the gates run beside the build, which does not wait for them; unit-arm64 runs beside index and runtime
        self.assertEqual(needs, {"gates": [], "build": [], "unit-arm64": ["build"], "index": ["build"], "runtime": ["index"]})
        runners = {job: re.findall(r"(?m)^    runs-on: (.+)$", body) for job, body in jobs.items()}
        self.assertEqual(runners, {"gates": ["ubuntu-24.04"], "build": ["${{ matrix.runner }}"],
                                   "unit-arm64": ["ubuntu-24.04-arm"], "index": ["ubuntu-24.04"],
                                   "runtime": ["${{ matrix.runner }}"]})
        self.assertIn("            runner: ubuntu-24.04\n", jobs["build"])
        self.assertIn("            runner: ubuntu-24.04-arm\n", jobs["build"])
        gates = jobs["gates"]
        self.assertIn("run: python3 -B release/check_source.py --release\n", gates)
        self.assertIn('run: python3 -B release/placeholder_gate.py --version "$VERSION" --candidate\n', gates)
        self.assertEqual(len(re.findall(r"(?m)^        run: ", gates)), 3)
        text = workflow_text("candidate.yml")
        self.assertIn("\n  RELEASE_TYPE: minor\n", text.split("\njobs:\n", 1)[0])
        self.assertIn('--release-type "$RELEASE_TYPE"', jobs["index"])
        # the build pushes by digest and keeps its selftest, SBOM and scan, without the unit suite
        self.assertIn("--provenance=false --sbom=false --pull", text)
        self.assertIn("push-by-digest=true", jobs["build"])
        self.assertIn('"$ref" selftest', jobs["build"])
        self.assertIn("syft scan", jobs["build"])
        self.assertIn("release/scan_gate.py", jobs["build"])
        self.assertNotIn("unittest", jobs["build"])
        self.assertNotIn("/opt/netops/tests", jobs["build"])
        self.assertNotIn("out/unit-", jobs["build"])
        for removed in ("engine", "admin-report", "admin-shard", "\n  tooling:", "run_engine_container", "engine_regression"):
            with self.subTest(removed=removed):
                self.assertNotIn(removed, text)
        # the version and the candidate branch stay where the release check reads them
        self.assertRegex(text, r"(?m)^  VERSION: [0-9]+\.[0-9]+\.[0-9]+$")
        self.assertRegex(text, r"(?m)^on:\n  push:\n    branches:\n      - release/[0-9]+\.[0-9]+\.[0-9]+-candidate\n")

    def test_candidate_permissions_stay_minimal(self):
        text = workflow_text("candidate.yml")
        self.assertIn("\npermissions:\n  contents: read\n\n", text)
        jobs = workflow_jobs("candidate.yml")
        writers = {job for job, body in jobs.items() if re.search(r"(?m)^ +[a-z-]+: write$", body)}
        self.assertEqual(writers, {"build", "index"})
        grants = {job: re.findall(r"(?m)^      ([a-z-]+): (read|write)$", jobs[job].split("    permissions:\n", 1)[1].split("\n    steps:", 1)[0])
                  for job in ("build", "index")}
        self.assertEqual(grants["build"], [("contents", "read"), ("packages", "write")])
        # the index job alone also signs the build provenance of the image index with the OIDC identity of the run
        self.assertEqual(grants["index"], [("contents", "read"), ("packages", "write"), ("id-token", "write"),
                                           ("attestations", "write")])
        self.assertNotIn("id-token", text.replace(jobs["index"], ""))
        self.assertIn("    permissions:\n      contents: read\n", jobs["unit-arm64"])
        # the pushed arm64 image is pulled from the public package without a login, like in the runtime job
        self.assertNotIn("packages:", jobs["unit-arm64"])
        self.assertNotIn("docker login", jobs["unit-arm64"])
        self.assertNotIn("secrets.", jobs["unit-arm64"])

    def test_ci_jobs_and_their_needs(self):
        jobs = workflow_jobs("ci.yml")
        self.assertEqual(list(jobs), ["tooling", "unit", "transfer", "report"])
        self.assertEqual({job: re.findall(r"(?m)^    needs: (.+)$", body) for job, body in jobs.items()},
                         {"tooling": [], "unit": [], "transfer": ["tooling"], "report": ["[tooling, unit, transfer]"]})
        text = workflow_text("ci.yml")
        # no engine role runs in ci.yml; only the verbose log of test_engine_completion.py is read (execution_ids.py)
        self.assertNotIn("engine", text.replace("test_engine_completion", "").replace('--engine "$release/', ""))
        self.assertNotIn("ENGINE_ROLES", text)
        # read by the release check: every branch and tag push, and a report job only for a manual run
        self.assertIn('  push:\n    branches:\n      - "**"\n', text)
        self.assertIn("    if: ${{ always() && github.event_name == 'workflow_dispatch' }}\n", jobs["report"])

    def test_index_downloads_only_the_two_image_artifacts_and_no_logs(self):
        # A pattern such as image-* would also fetch the test logs of every attempt into the same paths.
        jobs = workflow_jobs("candidate.yml")
        index = jobs["index"]
        self.assertNotIn("pattern:", index)
        self.assertNotIn("merge-multiple", index)
        self.assertEqual(re.findall(r"download-artifact@\S+ # \S+\n        with:\n          name: (\S+)\n", index),
                         ["image-amd64", "image-arm64"])
        self.assertEqual(index.count("actions/download-artifact@"), 2)
        build = jobs["build"]
        artifact = build.split("          name: image-${{ matrix.arch }}\n", 1)[1]
        paths = re.search(r"(?m)^          path: \|\n((?: {12}[^\n]+\n)+)", artifact)[1]
        self.assertEqual(paths.splitlines(), [
            "            out/digest-${{ matrix.arch }}.txt",
            "            out/sbom-${{ matrix.arch }}.cdx.json",
            "            out/grype-${{ matrix.arch }}.json",
            "            out/gate-${{ matrix.arch }}.json",
        ])
        self.assertNotIn("docker save", build)
        for workflow in ("ci.yml", "candidate.yml"):
            text = workflow_text(workflow)
            self.assertNotIn("image-test-logs", text)
            self.assertNotRegex(text, r"(?m)^\s+name: image-test|pattern: image-")
            for name in re.findall(r"(?m)^          name: (test-logs-.+)$", text):
                self.assertNotIn("image-${{ matrix.arch }}", name)

    def test_candidate_acceptance_joins_both_checks_and_reports_each_failure(self):
        step = workflow_run_block("candidate.yml", "Black-box, red-team, fail-closed, syslog and device acceptance")
        # The isolated checks wait for the device check. The device check waits for both to have started.
        fixture = r'''
wait_for() {
  for ((attempt=0; attempt<250; attempt++)); do
    if [ -f "$1" ]; then return 0; fi
    sleep 0.02
  done
  return 99
}
python3() {
  case "$2" in
    */failclosed.py) touch failclosed; wait_for device || return; touch failclosed-done; return "$FAILCLOSED_RC" ;;
    */syslog_delivery.py) touch syslog; wait_for device || return; touch syslog-done; return "$SYSLOG_RC" ;;
    */blackbox.py) touch blackbox ;;
    */redteam.py) test -f blackbox && touch redteam ;;
    */device_read.py) test -f redteam && wait_for failclosed && wait_for syslog && touch device ;;
    */report_gate.py) test -f failclosed-done && test -f syslog-done && test -f device ;;
    *) return 98 ;;
  esac
}
systemctl() { return 0; }
sudo() { return 0; }
'''
        def run_step(text, failclosed, syslog):
            with tempfile.TemporaryDirectory() as work:
                env = dict(os.environ, ARCH="amd64", IMAGE="netops", INDEX_DIGEST="test", GITHUB_SHA="test",
                           RUNNER_TEMP=work, FAILCLOSED_RC=str(failclosed), SYSLOG_RC=str(syslog))
                return subprocess.run(["bash", "-c", fixture + text], cwd=work, env=env,
                                      capture_output=True, text=True, timeout=20)

        # Each background check alone must fail the step: (0,42) and (23,0) as well as both failing.
        for failclosed, syslog in ((0, 0), (23, 42), (0, 42), (23, 0)):
            with self.subTest(failclosed=failclosed, syslog=syslog):
                run = run_step(step, failclosed, syslog)
                self.assertEqual(run.returncode, int(bool(failclosed or syslog)), run.stdout + run.stderr)
                for name, code in {"blackbox": 0, "redteam": 0, "device": 0, "failclosed": failclosed,
                                   "syslog": syslog, "report-gate": 0}.items():
                    self.assertIn(f"[{name}] exit={code}\n", run.stdout)
        # The pairs tell the right condition from the wrong one: a step that fails only when both checks
        # fail passes (0,0) and (23,42) as the real one does, but not (0,42) and (23,0).
        waits = 'wait "$failclosed_pid" || rc=1\nwait "$syslog_pid" || rc=1\n'
        self.assertEqual(step.count(waits), 1)
        both = step.replace(waits, 'first=0; wait "$failclosed_pid" || first=$?\nsecond=0; wait "$syslog_pid" || second=$?\n'
                                   'if [ "$first" -ne 0 ] && [ "$second" -ne 0 ]; then rc=1; fi\n')
        for failclosed, syslog, expected in ((0, 0, 0), (23, 42, 1), (0, 42, 0), (23, 0, 0)):
            with self.subTest(wrong_condition=(failclosed, syslog)):
                run = run_step(both, failclosed, syslog)
                self.assertEqual(run.returncode, expected, run.stdout + run.stderr)

    def test_artifact_names_survive_a_rerun_of_a_failed_job(self):
        # Artifact names are unique within a run, across its attempts. Logs and other uploads that can run
        # after a failure carry the attempt; the names other jobs and tools read stay fixed and are replaced.
        fixed = {"image-${{ matrix.arch }}", "release-candidate", "acceptance-actions-${{ matrix.arch }}"}
        found = {}
        for workflow in ("ci.yml", "candidate.yml"):
            text = workflow_text(workflow)
            for step in re.split(r"(?m)^      - (?=name: )", text)[1:]:
                if "uses: actions/upload-artifact@" not in step:
                    continue
                name = re.search(r"(?m)^          name: (.+)$", step)[1]
                condition = re.search(r"(?m)^        if: (.+)$", step)
                found[(workflow, name)] = condition[1] if condition else None
                with self.subTest(workflow=workflow, name=name):
                    if name in fixed:
                        self.assertEqual(workflow, "candidate.yml")
                        if condition and "always()" in condition[1]:
                            self.assertIn("          overwrite: true\n", step)
                    else:
                        self.assertIn("${{ github.run_attempt }}", name)
                        self.assertNotIn("overwrite:", step)
        self.assertEqual({name for _, name in found} & fixed, fixed)
        self.assertEqual({name for workflow, name in found if workflow == "candidate.yml"} - fixed,
                         {"test-logs-image-${{ github.run_attempt }}-${{ matrix.arch }}",
                          "candidate-unit-logs-${{ github.run_attempt }}-arm64-${{ matrix.shard }}",
                          "process-profile-sealed-${{ github.run_attempt }}-${{ matrix.arch }}"})
        self.assertEqual({name for workflow, name in found if workflow == "ci.yml"},
                         {"ci-tooling-logs-${{ github.run_attempt }}-${{ matrix.item }}",
                          "ci-unit-logs-${{ github.run_attempt }}-${{ matrix.shard }}",
                          "ci-transfer-logs-${{ github.run_attempt }}",
                          "ci-result-${{ github.run_attempt }}-transfer",
                          "ci-ran-${{ github.run_attempt }}-tooling-${{ matrix.item }}",
                          "ci-ran-${{ github.run_attempt }}-unit-${{ matrix.shard }}",
                          "ci-ran-${{ github.run_attempt }}-transfer",
                          "ci-result-${{ github.run_attempt }}-tooling-${{ matrix.item }}",
                          "ci-result-${{ github.run_attempt }}-unit-${{ matrix.shard }}"})

    def test_ci_tooling_is_a_matrix_of_the_four_test_directories(self):
        body = workflow_jobs("ci.yml")["tooling"]
        rows = re.findall(r"(?m)^          - test_dir: (\S+)\n            item: ([a-z0-9-]+)$", body)
        self.assertEqual(rows, [("tests", "root"), ("release/tests", "release"),
                                ("release/acceptance/tests", "acceptance"), ("release/sign/tests", "sign-1"),
                                ("release/sign/tests", "sign-2")])
        # ci-tooling: the two signing legs run one part each; no other leg has a part
        self.assertEqual(re.findall(r"(?m)^            item: (\S+)\n            part: (\S+)$", body),
                         [("sign-1", "1/2"), ("sign-2", "2/2")])
        self.assertEqual(body.count("            part: "), 2)
        self.assertIn("    strategy:\n      fail-fast: false\n", body)
        self.assertIn("          TEST_DIRECTORY: ${{ matrix.test_dir }}\n", body)
        self.assertIn("          NETOPS_SIGN_TEST_PART: ${{ matrix.part }}\n", body)
        self.assertIn("          name: ci-tooling-logs-${{ github.run_attempt }}-${{ matrix.item }}\n", body)
        # the report expects one result per tooling item
        report = workflow_jobs("ci.yml")["report"]
        self.assertIn("          TOOLING_ITEMS: %s\n" % " ".join(item for _, item in rows), report)

    def test_the_signing_legs_together_run_every_signing_test_once(self):
        # the test IDs each leg loads, by unittest discovery of the real signing test modules (no test runs)
        script = ("import os, sys, unittest\n"
                  "suite = unittest.defaultTestLoader.discover(sys.argv[1], pattern=sys.argv[2], top_level_dir=sys.argv[1])\n"
                  "def ids(suite):\n"
                  "    for test in suite:\n"
                  "        yield from ids(test) if isinstance(test, unittest.TestSuite) else [test.id()]\n"
                  "print('\\n'.join(ids(suite)))\n")
        directory = os.path.join(ROOT, "release", "sign", "tests")
        modules = sorted(os.path.basename(path) for path in glob.glob(os.path.join(directory, "test_*.py")))
        self.assertEqual(modules, ["test_sign_interrupt.py", "test_sign_token_output.py", "test_sign_tool.py"])
        parts = re.findall(r"(?m)^            part: (\S+)$", workflow_jobs("ci.yml")["tooling"])
        for module in modules:
            with self.subTest(module=module):
                def load(part):
                    environment = dict(os.environ, NETOPS_SIGN_TEST_PART=part)
                    result = subprocess.run([sys.executable, "-B", "-c", script, directory, module], env=environment,
                                            capture_output=True, text=True, timeout=120)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    found = result.stdout.split()
                    self.assertFalse([name for name in found if "_FailedTest" in name or "ModuleImportFailure" in name], found)
                    return found
                whole = load("")
                selected = [load(part) for part in parts]
                self.assertGreater(len(whole), 2)
                for found in selected:
                    self.assertGreater(len(found), 0)
                self.assertCountEqual([name for found in selected for name in found], whole)
                self.assertEqual(len(set(whole)), len(whole))
        # a part that is not K/N with 1 <= K <= N loads no test (the leg fails)
        for invalid in ("0/2", "3/2", "1", "x/2"):
            with self.subTest(part=invalid):
                result = subprocess.run([sys.executable, "-B", "-c", script, directory, "test_sign_tool.py"],
                                        env=dict(os.environ, NETOPS_SIGN_TEST_PART=invalid),
                                        capture_output=True, text=True, timeout=120)
                self.assertFalse("SignTool.test_" in result.stdout, "the part %s loaded signing tests" % invalid)

    def test_ci_checks_source_boundaries_and_generated_files_once(self):
        body = workflow_jobs("ci.yml")["tooling"]
        self.assertIn("        if: ${{ matrix.item == 'root' }}\n"
                      "        run: python -B release/check_source.py\n", body)
        self.assertIn("        if: ${{ matrix.item == 'root' && (github.event_name != 'workflow_dispatch' || "
                      "hashFiles('release/check_generated.py') != '') }}\n"
                      "        run: |\n"
                      "          python3 -B release/check_generated.py\n"
                      "          git diff --exit-code HEAD --\n", body)
        for script in ("check_source", "check_generated"):
            self.assertEqual(body.count(f"-B release/{script}.py"), 1)

    def test_both_platforms_build_the_test_stage_on_the_product(self):
        for workflow, job in (("ci.yml", "unit"), ("candidate.yml", "unit-arm64")):
            with self.subTest(workflow=workflow):
                body = workflow_jobs(workflow)[job]
                self.assertIn('docker build --target test --build-context "runtime=docker-image://$PRODUCT"', body)

    def test_ci_checks_admin_golden_metadata_once_in_root_tooling(self):
        jobs = workflow_jobs("ci.yml")
        command = "        run: python -B scripts/golden_meta.py --check\n"
        self.assertEqual(workflow_text("ci.yml").count(command), 1)
        self.assertIn(
            "      - name: Check Admin golden fixture metadata\n"
            "        if: ${{ matrix.item == 'root' && (github.event_name != 'workflow_dispatch' || "
            "hashFiles('scripts/golden_meta.py') != '') }}\n" + command,
            jobs["tooling"],
        )

    def test_the_engine_container_keeps_its_memory_and_tmpfs_limits(self):
        # the engine regression now runs outside GitHub Actions; the shared container runner keeps its limits
        with tempfile.TemporaryDirectory() as directory:
            docker = os.path.join(directory, "docker")
            with open(docker, "w", encoding="utf-8") as stream:
                stream.write("#!/bin/bash\nprintf '%s\\n' \"$@\"\n")
            os.chmod(docker, 0o700)
            def runner_command(role, *spelling):
                result = subprocess.run(
                    ["bash", os.path.join(ROOT, "release/run_engine_container.sh"), "image",
                     *(spelling or ("--role", role))],
                    env=dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"]),
                    capture_output=True, text=True, check=True,
                )
                return result.stdout.splitlines()

            command = runner_command("admin-1")
            self.assertEqual(command[command.index("--memory") + 1], "2g")
            self.assertEqual(command[command.index("--cpus") + 1], "2")
            self.assertEqual([command[index + 1] for index, token in enumerate(command) if token == "--tmpfs"],
                             ["/tmp:rw,nosuid,nodev,exec,size=512m,mode=1777",
                              "/pytmp:rw,nosuid,nodev,exec,size=2g,mode=1777"])
            self.assertEqual(command[-3:], ["image", "--role", "admin-1"])
            self.assertEqual(command[command.index("--user") + 1], "51000:51000")
            self.assertNotIn("--user", runner_command("core"))
            # the attached spelling selects the same account of the role as the separate one
            for role in ("core", "helper", "auditor", "admin", "admin-3"):
                with self.subTest(role=role):
                    separate, attached = runner_command(role), runner_command(role, "--role=" + role)
                    self.assertEqual(separate[:-2], attached[:-1])
                    self.assertEqual(attached[-1], "--role=" + role)
                    self.assertEqual("--user" in attached, role != "core")
                    if role != "core":
                        self.assertEqual(attached[attached.index("--user") + 1], "51000:51000")

    def test_every_ci_and_candidate_job_calls_the_shared_runner_description(self):
        for workflow in ("ci.yml", "candidate.yml"):
            with open(os.path.join(ROOT, ".github", "workflows", workflow), encoding="utf-8") as stream:
                text = stream.read()
            jobs = dict(re.findall(r"(?m)^  ([a-z][a-z0-9_-]*):[^\n]*\n((?:    .*\n|\n)*)",
                                   text.split("\njobs:\n", 1)[1]))
            self.assertTrue(jobs, workflow)
            for job, body in jobs.items():
                with self.subTest(workflow=workflow, job=job):
                    script = '"$CI_TOOLS"/release/describe_runner.sh' if "      CI_TOOLS:" in body else "release/describe_runner.sh"
                    calls = re.findall(r"(?m)^      - name: Describe the runner\n        shell: bash\n        run: (.+)$", body)
                    self.assertEqual(calls, ["bash " + script])
                    self.assertLess(body.index("uses: actions/checkout@"), body.index("name: Describe the runner"))
                    if "'ci-tools'" in body.split("      CI_TOOLS:", 1)[-1].split("\n", 1)[0]:
                        self.assertLess(body.index("path: ci-tools"), body.index("name: Describe the runner"))

    def test_shared_runner_description_writes_the_same_summary_to_log_and_job(self):
        with tempfile.TemporaryDirectory() as directory:
            summary = os.path.join(directory, "summary")
            result = subprocess.run(["bash", os.path.join(ROOT, "release", "describe_runner.sh")],
                                    env=dict(os.environ, RUNNER_TEMP=directory, GITHUB_STEP_SUMMARY=summary),
                                    capture_output=True, text=True, check=True)
            with open(summary, encoding="utf-8") as stream:
                self.assertEqual(stream.read(), result.stdout)
            self.assertRegex(result.stdout, r"^Runner: .+ \| CPU: .+ \| nproc: [0-9]+")

    def test_workflows_call_release_scripts(self):
        self.assertGreater(len(invocations()), 5)

    def test_calls_through_the_ci_tools_directory_are_checked(self):
        calls = [(script, flags) for workflow, script, flags in invocations() if workflow == "ci.yml"]
        self.assertIn(("release/unit_shards.py", ["--tests", "--shards", "--check", "--ignore-stale-weights"]), calls)
        self.assertIn(("release/unit_shards.py", ["--tests", "--shards", "--shard"]), calls)
        self.assertIn(("release/unit_shards.py", ["--tests", "--shards", "--shard", "--part"]), calls)
        self.assertIn(("release/unit_shards.py", ["--tests", "--list"]), calls)
        for workflow in ("ci.yml", "candidate.yml"):
            self.assertIn((workflow, "release/unit_completion.py",
                           ["--units", "--logs", "--image", "--source", "--isolated", "--shard", "--shards"]), invocations())
        self.assertIn(("candidate.yml", "release/acceptance/actions_context.py",
                       ["--manifest", "--container", "--arch", "--image", "--index", "--commit"]), invocations())

    def test_every_flag_is_accepted_by_the_script(self):
        helps = {}
        for workflow, script, flags in invocations():
            if script not in helps:
                subcommand = ["reconcile"] if script == "release/unit_completion.py" else []
                proc = subprocess.run([sys.executable, "-B", os.path.join(ROOT, script), *subcommand, "--help"],
                                      capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, "%s --help failed: %s" % (script, proc.stderr))
                helps[script] = proc.stdout
            for flag in flags:
                self.assertRegex(helps[script], r"(?<![\w-])%s(?![\w-])" % re.escape(flag), "%s passes %s to %s, which does not accept it" % (workflow, flag, script))

    def check_ci_tooling_pipeline(self, test_directory, failing):
        names = ("test_a.py", "test_b.py", "test_c.py")
        with tempfile.TemporaryDirectory(prefix="ci-tooling-pipeline-") as directory:
            # a file of another directory of the matrix must not run in this leg
            for suite_directory in (test_directory, "release/other/tests"):
                suite = os.path.join(directory, suite_directory)
                os.makedirs(suite)
                for name in names:
                    code = int(failing) if (suite_directory, name) == (test_directory, "test_a.py") else 0
                    fixture = ("from pathlib import Path\n"
                               "import sys\n"
                               "print(\"fixture stdout %s\")\n"
                               "print(\"fixture stderr %s\", file=sys.stderr)\n"
                               "Path(__file__).with_suffix(\".done\").write_text(\"complete\")\n"
                               "print('Ran 2 tests in 0.001s', file=sys.stderr)\n"
                               "raise SystemExit(%d)\n" % (name, name, code))
                    with open(os.path.join(suite, name), "w", encoding="utf-8") as stream:
                        stream.write(fixture)
            environment = dict(os.environ, TEST_DIRECTORY=test_directory)
            if failing == 255:
                tools = os.path.join(directory, "bin")
                os.mkdir(tools)
                nproc = os.path.join(tools, "nproc")
                with open(nproc, "w", encoding="utf-8") as stream:
                    stream.write("#!/bin/sh\nprintf '1\\n'\n")
                os.chmod(nproc, 0o700)
                environment["PATH"] = tools + os.pathsep + environment.get("PATH", os.defpath)
            result = subprocess.run(["bash", "-c", tooling_run_block()], cwd=directory, env=environment,
                                    capture_output=True, text=True, timeout=60)
            diagnostic = result.stdout + result.stderr
            self.assertEqual(result.returncode != 0, bool(failing), diagnostic)
            lines = result.stdout.splitlines()
            for name in names:
                path = test_directory + "/" + name
                code = int(failing) if name == "test_a.py" else 0
                with self.subTest(test=path):
                    with open(os.path.join(directory, test_directory, name.replace(".py", ".done")), encoding="utf-8") as stream:
                        self.assertEqual(stream.read(), "complete")
                    log = os.path.join(directory, "test-logs", "tooling", path.replace("/", "_") + ".log")
                    with open(log, encoding="utf-8") as stream:
                        self.assertEqual(stream.read().splitlines(), ["fixture stdout " + name, "fixture stderr " + name,
                                                                    "Ran 2 tests in 0.001s"])
                    self.assertTrue(any(line.startswith("[%s] exit=%d tests=2 seconds=" % (path, code)) for line in lines), diagnostic)
                    self.assertIn("[%s] fixture stdout %s" % (path, name), lines, diagnostic)
                    self.assertIn("[%s] fixture stderr %s" % (path, name), lines, diagnostic)
            self.assertEqual([name for name in os.listdir(os.path.join(directory, "release/other/tests")) if name.endswith(".done")], [])
            self.assertNotIn("release/other/tests", result.stdout)

    def test_ci_tooling_runs_every_file_of_its_directory_in_parallel_with_a_log_per_file(self):
        for test_directory in ("release/tests", "release/acceptance/tests", "release/sign/tests"):
            with self.subTest(directory=test_directory):
                self.check_ci_tooling_pipeline(test_directory, failing=False)
        block = tooling_run_block()
        self.assertIn('xargs -0 -n1 -P "$(nproc)"', block)
        self.assertEqual(block.count('"$TEST_DIRECTORY"/test_*.py'), 2)

    def test_ci_tooling_failure_propagates_after_other_files_finish(self):
        for test_directory in ("release/tests", "release/sign/tests"):
            for code in (1, 255):
                with self.subTest(directory=test_directory, code=code):
                    self.check_ci_tooling_pipeline(test_directory, failing=code)

    def test_ci_tooling_rejects_missing_zero_or_duplicate_counts(self):
        for directory, output in (("tests", ""), ("release/tests", ""),
                                  ("release/tests", "Ran 0 tests in 0.001s"),
                                  ("release/tests", "Ran 1 test in 0.001s\nRan 2 tests in 0.001s")):
            with self.subTest(directory=directory, output=output), tempfile.TemporaryDirectory() as work:
                suite = Path(work, directory)
                suite.mkdir(parents=True)
                (suite / "test_empty.py").write_text(f"print({output!r})\n", encoding="utf-8")
                result = subprocess.run(["bash", "-c", tooling_run_block()], cwd=work,
                                        env=dict(os.environ, TEST_DIRECTORY=directory),
                                        capture_output=True, text=True, timeout=60)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Ran 0 tests" if directory == "tests" else "::error::", result.stdout)

    def check_root_tooling(self, failing):
        with tempfile.TemporaryDirectory(prefix="ci-tooling-root-") as directory:
            os.makedirs(os.path.join(directory, "tests"))
            with open(os.path.join(directory, "tests", "test_root.py"), "w", encoding="utf-8") as stream:
                stream.write("import unittest\n\nclass Root(unittest.TestCase):\n"
                             "    def test_root(self):\n        self.assertFalse(%r)\n" % bool(failing))
            with open(os.path.join(directory, "tests", "test_export.py"), "w", encoding="utf-8") as stream:
                stream.write("import unittest\n\nclass Export(unittest.TestCase):\n"
                             "    def test_export(self):\n        pass\n")
            result = subprocess.run(["bash", "-c", tooling_run_block()], cwd=directory,
                                    env=dict(os.environ, TEST_DIRECTORY="tests"), capture_output=True, text=True, timeout=60)
            diagnostic = result.stdout + result.stderr
            self.assertEqual(result.returncode != 0, failing, diagnostic)
            with open(os.path.join(directory, "test-logs", "root.log"), encoding="utf-8") as stream:
                log = stream.read()
            self.assertIn("test_root (test_root.Root.test_root)", log)
            self.assertIn("FAILED" if failing else "OK", log)
            self.assertFalse(os.path.exists(os.path.join(directory, "test-logs", "tooling", "tests_test_root.py.log")))
            # the transfer modules alone (release/execution_ids.py --root), only after a passing discovery
            transfer = os.path.join(directory, "test-logs", "transfer-root.log")
            self.assertEqual(os.path.exists(transfer), not failing)
            if not failing:
                with open(transfer, encoding="utf-8") as stream:
                    log = stream.read()
                self.assertIn("test_export (test_export.Export.test_export) ... ok", log)
                self.assertNotIn("test_root", log)
                self.assertIn("Ran 1 test in ", log)

    def test_ci_tooling_runs_the_repository_tests_with_unittest_discovery(self):
        for failing in (False, True):
            with self.subTest(failing=failing):
                self.check_root_tooling(failing)

    def test_ci_tooling_runs_only_the_pytest_completion_tests_verbosely(self):
        with tempfile.TemporaryDirectory(prefix="ci-tooling-verbose-") as directory:
            suite = Path(directory, "release", "tests")
            suite.mkdir(parents=True)
            for name in ("test_engine_completion.py", "test_other.py"):
                (suite / name).write_text("import sys\nprint('arguments', sys.argv[1:])\n"
                                          "print('Ran 1 test in 0.001s')\n", encoding="utf-8")
            result = subprocess.run(["bash", "-c", tooling_run_block()], cwd=directory,
                                    env=dict(os.environ, TEST_DIRECTORY="release/tests"),
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            logs = Path(directory, "test-logs", "tooling")
            self.assertIn("arguments ['-v']", (logs / "release_tests_test_engine_completion.py.log").read_text(encoding="utf-8"))
            self.assertIn("arguments []", (logs / "release_tests_test_other.py.log").read_text(encoding="utf-8"))

    def test_ci_checks_the_executed_ids_with_the_logs_of_this_run(self):
        jobs = workflow_jobs("ci.yml")
        tooling, transfer = jobs["tooling"], jobs["transfer"]
        steps = {step.split("\n", 1)[0]: step for step in re.split(r"(?m)^      - name: ", transfer)[1:]}
        condition = ("        if: ${{ github.event_name != 'workflow_dispatch' || "
                     "hashFiles('release/transfer-tests.json') != '' }}\n")
        order = ["Mark that this job ran in this attempt", "Keep the mark of this attempt for the report",
                 "Check out source", "Identify the tested commit", "Check out the CI tools of this workflow revision",
                 "Describe the runner", "Set up Python 3.15.3", "Build the native product image for the transfer tests",
                 "Run the transfer tests in the installed product as root", self.RESTORE_STEP,
                 "Keep complete transfer test logs",
                 "Download the tooling logs of every attempt",
                 "Check the executed transfer and real pytest test IDs", "Record that this job passed on the tested commit",
                 "Keep the result of this job for the report"]
        self.assertEqual(list(steps), order)
        order = order[2:]
        for name in order[5:7] + order[9:11]:
            with self.subTest(step=name):
                self.assertTrue(steps[name].startswith(name + "\n" + condition), steps[name])
        # the steps shared with the unit job are the same text
        unit = {step.split("\n", 1)[0]: step for step in re.split(r"(?m)^      - name: ", jobs["unit"])[1:]}
        for name in order[:5] + order[11:12]:
            # (a comment before the next step belongs to the text of the previous one)
            self.assertEqual(re.sub(r"\n\n(?:      #.*\n)*$", "", steps[name] + "\n"), re.sub(r"\n\n(?:      #.*\n)*$", "", unit[name] + "\n"))
        # the transfer tests run alone in the product image of the tested commit, not beside the unit tests
        self.assertNotIn("transfer", jobs["unit"])
        self.assertIn('--iidfile "$RUNNER_TEMP/netops-ci-transfer.iid" .\n', steps[order[5]])
        run = workflow_run_block("ci.yml", "Run the transfer tests in the installed product as root")
        self.assertIn('ref="$(cat "$RUNNER_TEMP/netops-ci-transfer.iid")"\n', run)
        self.assertIn("docker run --rm --network none --read-only", run)
        self.assertIn("-B -m unittest -v test_export test_import test_export_import_e2e test_transfer_import", run)
        self.assertIn("> test-logs/transfer.log 2>&1 < /dev/null || status=$?\n", run)
        # the tooling logs of the same attempt, written by the root and release legs (upload: the content of test-logs/)
        self.assertIn("          name: ci-tooling-logs-${{ github.run_attempt }}-${{ matrix.item }}\n"
                      "          path: |\n            test-logs/\n", tooling)
        # Re-run failed jobs keeps passed tooling legs: the logs of every attempt, the check picks the tested commit
        # one pattern for every leg: the root and the release logs are at least two artifacts, each extracted into
        # tooling-logs/<artifact name> (a single match would land straight in the path, see download_tooling_logs)
        self.assertIn("          pattern: ci-tooling-logs-*\n          path: tooling-logs\n",
                      steps["Download the tooling logs of every attempt"])
        block = workflow_run_block("ci.yml", "Check the executed transfer and real pytest test IDs")
        self.assertIn('python3 -B "$CI_TOOLS"/release/execution_ids.py --root "$root/transfer-root.log" '
                      '--engine "$release/tooling/release_tests_test_engine_completion.py.log" '
                      '--installed-product-root test-logs/transfer.log\n', re.sub(r"\\\n *", "", block))
        self.assertIn("tee test-logs/transfer-root.log\n", tooling_run_block())
        # the RealPytest tests need pytest in the release leg
        self.assertIn("      - name: Install locked product and test dependencies for the real pytest runs\n"
                      "        if: ${{ matrix.item == 'release' }}\n"
                      "        run: 'python3 -m pip install --only-binary=:all: --require-hashes -r requirements.lock "
                      "-r requirements-test.lock'\n", tooling)
        self.assertLess(tooling.index("name: Name the tested commit and run attempt in the tooling logs"),
                        tooling.index("name: Run the tests of this tooling directory"))

    def test_ci_transfer_step_keeps_the_log_and_fails_with_the_transfer_tests(self):
        for code in (0, 1):
            with self.subTest(code=code), tempfile.TemporaryDirectory(prefix="ci-transfer-") as directory:
                tools = Path(directory, "bin")
                tools.mkdir()
                Path(directory, "runner-temp").mkdir()
                Path(directory, "runner-temp", "netops-ci-transfer.iid").write_text("sha256:" + "b" * 64 + "\n", encoding="utf-8")
                docker = tools / "docker"
                docker.write_text("#!/bin/bash\nprintf '%s\\n' \"$*\" > calls\necho 'Ran 1 test in 0.1s' >&2\nexit \"$CODE\"\n",
                                  encoding="utf-8")
                docker.chmod(0o700)
                result = subprocess.run(
                    ["bash", "-c", workflow_run_block("ci.yml", "Run the transfer tests in the installed product as root")],
                    cwd=directory, capture_output=True, text=True, timeout=60,
                    env=dict(os.environ, CODE=str(code), RUNNER_TEMP=str(Path(directory, "runner-temp")),
                             PATH=str(tools) + os.pathsep + os.environ.get("PATH", os.defpath)))
                self.assertEqual(result.returncode == 0, code == 0, result.stdout + result.stderr)
                self.assertEqual(Path(directory, "test-logs", "transfer.log").read_text(encoding="utf-8"), "Ran 1 test in 0.1s\n")
                calls = Path(directory, "calls").read_text(encoding="utf-8")
                self.assertIn("--user 0:0", calls)
                self.assertIn(" sha256:%s -B -m unittest -v test_export " % ("b" * 64), calls)
                self.assertIn("transfer: exit=%d" % code, result.stdout)

    RESTORE_STEP = "Run the backup restore test in the installed product as root"

    def test_ci_transfer_job_runs_the_backup_restore_test_and_refuses_a_skip(self):
        # the acceptance tooling leg skips the test (no installed product, no root); the transfer job runs it in its image
        transfer = workflow_jobs("ci.yml")["transfer"]
        step = transfer[transfer.index("      - name: " + self.RESTORE_STEP + "\n"):].split("\n      - name: ", 2)[0]
        self.assertNotIn("continue-on-error", step)
        condition = re.search(r"\n        if: \$\{\{ (.+) \}\}\n", step).group(1)
        files = ("release/transfer-tests.json", "release/acceptance/tests/test_transfer_restore.py")
        for name in files:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, name)), name)
        # a manual run of an older tree without the image build or without the test skips the step
        for event, present, runs in (("push", files, True), ("pull_request", files, True), ("push", (), True),
                                     ("workflow_dispatch", files, True), ("workflow_dispatch", files[:1], False),
                                     ("workflow_dispatch", files[1:], False)):
            with self.subTest(event=event, present=present):
                expression = condition.replace("&&", " and ").replace("||", " or ").replace("github.event_name", repr(event))
                for name in files:
                    expression = expression.replace("hashFiles('%s')" % name, repr("h" if name in present else ""))
                self.assertRegex(expression, r"^[0-9a-z_' ()=!]+$")
                self.assertEqual(eval(expression, {"__builtins__": {}}), runs, condition)
        # the same privileges and temporary directories as the transfer tests
        blocks = [workflow_run_block("ci.yml", name)
                  for name in ("Run the transfer tests in the installed product as root", self.RESTORE_STEP)]
        options = [re.findall(r"--(?:network|read-only|security-opt|cap-drop|user|cap-add|tmpfs)(?: [^-\s]\S*)?", block)
                   for block in blocks]
        self.assertEqual(options[0], options[1])
        test = "test_operator_restores_archive (__main__.TransferRestore.test_operator_restores_archive) ... "
        cases = {  # docker exit code, test output -> step passes
            "ok": (0, test + "ok\n\nRan 1 test in 1.0s\n\nOK\n", True),
            "skipped": (0, test + "skipped 'requires the installed transfer container'\n\n"
                           "Ran 1 test in 0.0s\n\nOK (skipped=1)\n", False),
            "failed": (1, test + "FAIL\n\nRan 1 test in 1.0s\n\nFAILED (failures=1)\n", False),
            "failed after an OK line": (1, "OK\n", False),
            "no result": (0, "", False),
        }
        for case, (code, output, passes) in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="ci-restore-") as directory:
                tools = Path(directory, "bin")
                tools.mkdir()
                Path(directory, "runner-temp").mkdir()
                Path(directory, "runner-temp", "netops-ci-transfer.iid").write_text("sha256:" + "d" * 64 + "\n", encoding="utf-8")
                docker = tools / "docker"
                docker.write_text("#!/bin/bash\nprintf '%s\\n' \"$*\" > calls\nprintf '%s' \"$OUTPUT\" >&2\nexit \"$CODE\"\n",
                                  encoding="utf-8")
                docker.chmod(0o700)
                result = subprocess.run(
                    ["bash", "-c", blocks[1]], cwd=directory, capture_output=True, text=True, timeout=60,
                    env=dict(os.environ, CODE=str(code), OUTPUT=output, RUNNER_TEMP=str(Path(directory, "runner-temp")),
                             PATH=str(tools) + os.pathsep + os.environ.get("PATH", os.defpath)))
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)
                # the log is kept with the transfer logs
                self.assertEqual(Path(directory, "test-logs", "transfer-restore.log").read_text(encoding="utf-8"), output)
                self.assertTrue(Path(directory, "calls").read_text(encoding="utf-8").endswith(
                    " --entrypoint python sha256:%s -B /repo/acceptance/tests/test_transfer_restore.py -v\n" % ("d" * 64)))

    TESTED = "1" * 40
    SOURCES = ["release/transfer-tests.json", "release/tests/test_engine_completion.py", "tests/test_export.py",
               "tests/test_import.py", "tests/test_export_import_e2e.py", "tests/test_transfer_import.py"]

    # the tooling log artifacts of the other legs, uploaded in every attempt as well (if: always())
    OTHER_LEGS = ("acceptance", "sign-1", "sign-2")

    @staticmethod
    def download_tooling_logs(root, logs):
        """Lay out the artifacts as the download steps of the transfer job do: the pattern and path of each
        actions/download-artifact step of the job in ci.yml, the rule of the action (src/download-artifact.ts): a pattern
        that matches one artifact is extracted straight into the path, several each into path/<artifact name>; a later
        download overwrites a file of the same name. Returns {artifact name: directory relative to root}."""
        steps = [step for step in re.split(r"(?m)^      - name: ", workflow_jobs("ci.yml")["transfer"])[1:]
                 if "uses: actions/download-artifact@" in step and "pattern: ci-tooling-logs-" in step]
        places = {}
        for step in steps:
            pattern = re.search(r"(?m)^          pattern: (\S+)$", step)[1]
            path = re.search(r"(?m)^          path: (\S+)$", step)[1]
            matched = sorted(name for name in logs if re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), name))
            for name in matched:
                places[name] = path if len(matched) == 1 else path + "/" + name
                directory = root / places[name]
                directory.mkdir(parents=True, exist_ok=True)
                if logs[name] is not None:
                    (directory / "tested-commit").write_text(logs[name] + "\n", encoding="utf-8")
                # the logs that release/execution_ids.py reads, each naming its artifact
                (directory / "transfer-root.log").write_text(name + "\n", encoding="utf-8")
                (directory / "tooling").mkdir(exist_ok=True)
                (directory / "tooling" / "release_tests_test_engine_completion.py.log").write_text(name + "\n", encoding="utf-8")
        return places

    def run_execution_check(self, event, logs=None, attempt="1", check_rc=0, differ=()):
        """logs maps a downloaded tooling log artifact to its tested-commit (None: no file); default: root and release of
        attempt 1. differ names the sources that differ between the tested tree and the CI tools."""
        if logs is None:
            logs = {"ci-tooling-logs-1-root": self.TESTED + " 1", "ci-tooling-logs-1-release": self.TESTED + " 1"}
        # as in CI: the other legs uploaded their logs of the attempts in which they ran too
        attempts = {name.split("-")[3] for name in logs}
        logs = dict({"ci-tooling-logs-%s-%s" % (number, leg): self.TESTED + " " + number
                     for number in attempts for leg in self.OTHER_LEGS}, **logs)
        with tempfile.TemporaryDirectory(prefix="ci-execution-ids-") as directory:
            root = Path(directory)
            tools = root / "ci-tools" if event == "workflow_dispatch" else root
            for base in {root, tools}:
                for name in self.SOURCES:
                    path = base / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(name + ("other" if base == tools and name in differ else "same"), encoding="utf-8")
            # (prints the artifact each log passed to it comes from)
            (tools / "release" / "execution_ids.py").write_text(
                "import sys\nprint('checked', ' '.join(sys.argv[1:]))\n"
                "print('read', open(sys.argv[2]).read().strip(), open(sys.argv[4]).read().strip())\n"
                "sys.exit(%d)\n" % check_rc, encoding="utf-8")
            places = self.download_tooling_logs(root, logs)
            result = subprocess.run(
                ["bash", "-c", workflow_run_block("ci.yml", "Check the executed transfer and real pytest test IDs")],
                cwd=root, capture_output=True, text=True, timeout=60,
                env=dict(os.environ, TESTED_SHA=self.TESTED, GITHUB_RUN_ATTEMPT=attempt, GITHUB_EVENT_NAME=event,
                         CI_TOOLS="ci-tools" if event == "workflow_dispatch" else "."))
            output = result.stdout + result.stderr
            if result.returncode == 0:
                # the logs passed to the check are those of the artifacts it chose, downloaded as in CI
                chosen = re.search(r"(?m)^read (\S+) (\S+)$", output)
                self.assertIsNotNone(chosen, output)
                self.assertIn("checked --root %s/transfer-root.log --engine %s/tooling/release_tests_test_engine_completion.py.log "
                              "--installed-product-root test-logs/transfer.log" % (places[chosen[1]], places[chosen[2]]), output)
            return result.returncode, output

    def checked(self, root, release):
        return "read ci-tooling-logs-%s ci-tooling-logs-%s\n" % (root, release)

    def test_ci_execution_check_needs_the_logs_of_the_tested_commit_and_attempt(self):
        for event in ("push", "workflow_dispatch"):
            with self.subTest(event=event):
                code, output = self.run_execution_check(event)
                self.assertEqual(code, 0, output)
                self.assertIn(self.checked("1-root", "1-release"), output)
                self.assertNotEqual(self.run_execution_check(event, check_rc=1)[0], 0)
                valid = {"ci-tooling-logs-1-root": self.TESTED + " 1", "ci-tooling-logs-1-release": self.TESTED + " 1"}
                for name, recorded in (("ci-tooling-logs-1-root", "2" * 40 + " 1"),
                                       ("ci-tooling-logs-1-release", self.TESTED + " 2"),
                                       ("ci-tooling-logs-1-root", ""), ("ci-tooling-logs-1-release", None)):
                    with self.subTest(name=name, recorded=recorded):
                        code, output = self.run_execution_check(event, dict(valid, **{name: recorded}))
                        self.assertNotEqual(code, 0, output)
                        self.assertNotIn("checked", output)
                # no log artifact of a leg at all, or only one of a later attempt
                for logs in ({"ci-tooling-logs-1-root": self.TESTED + " 1"},
                             {"ci-tooling-logs-1-root": self.TESTED + " 1", "ci-tooling-logs-2-release": self.TESTED + " 2"}):
                    with self.subTest(logs=logs):
                        code, output = self.run_execution_check(event, logs)
                        self.assertNotEqual(code, 0, output)
                        self.assertNotIn("checked", output)

    def test_ci_execution_check_reads_the_single_artifact_of_each_leg(self):
        # zkusebni-rc-1.0.25-2: one root and one release artifact in attempt 1, each downloaded by a pattern of its own leg;
        # download-artifact extracted each straight into tooling-logs, so no tooling-logs/ci-tooling-logs-1-<leg> existed
        # and the release download overwrote the tested-commit of the root one
        for event in ("push", "workflow_dispatch"):
            with self.subTest(event=event):
                code, output = self.run_execution_check(event)
                self.assertEqual(code, 0, output)
                self.assertNotIn("no tooling logs", output)
                self.assertIn(self.checked("1-root", "1-release"), output)

    def test_ci_execution_check_after_a_rerun_of_the_failed_transfer_job(self):
        # Re-run failed jobs: tooling passed in attempt 1 and is not run again, transfer runs in attempt 2
        for event in ("push", "workflow_dispatch"):
            with self.subTest(event=event):
                code, output = self.run_execution_check(event, attempt="2")
                self.assertEqual(code, 0, output)
                self.assertIn(self.checked("1-root", "1-release"), output)
                # a leg that ran again (attempt 2) gives its newer logs; the other one keeps attempt 1
                code, output = self.run_execution_check(event, {
                    "ci-tooling-logs-1-root": self.TESTED + " 1", "ci-tooling-logs-2-root": self.TESTED + " 2",
                    "ci-tooling-logs-1-release": self.TESTED + " 1"}, attempt="3")
                self.assertEqual(code, 0, output)
                self.assertIn(self.checked("2-root", "1-release"), output)
                # the logs of an earlier attempt still have to name the tested commit and their own attempt
                for recorded in ("2" * 40 + " 1", self.TESTED + " 2"):
                    with self.subTest(recorded=recorded):
                        code, output = self.run_execution_check(event, {
                            "ci-tooling-logs-1-root": recorded, "ci-tooling-logs-1-release": self.TESTED + " 1"}, attempt="2")
                        self.assertNotEqual(code, 0, output)
                        self.assertNotIn("checked", output)
                # a manual run whose ref moved: the newest logs of the tested commit, not those of another commit
                code, output = self.run_execution_check(event, {
                    "ci-tooling-logs-1-root": self.TESTED + " 1", "ci-tooling-logs-2-root": "2" * 40 + " 2",
                    "ci-tooling-logs-1-release": self.TESTED + " 1"}, attempt="2")
                self.assertEqual(code, 0, output)
                self.assertIn(self.checked("1-root", "1-release"), output)

    def test_a_manual_execution_check_needs_every_source_as_in_the_tested_tree(self):
        self.assertEqual(self.run_execution_check("workflow_dispatch")[0], 0)
        # one subTest per compared file: only that one differs, the check must not run
        for name in self.SOURCES:
            with self.subTest(differs=name):
                code, output = self.run_execution_check("workflow_dispatch", differ=(name,))
                self.assertNotEqual(code, 0, output)
                self.assertNotIn("checked", output)
                self.assertIn(name, output)
        # push and pull_request test the tree of this workflow revision itself
        self.assertEqual(self.run_execution_check("push", differ=tuple(self.SOURCES))[0], 0)

    def test_the_signing_legs_run_an_older_module_without_the_part_harness_once(self):
        # a manual run of a tree before the part harness: its modules ignore NETOPS_SIGN_TEST_PART
        parts = re.findall(r"(?m)^            part: (\S+)$", workflow_jobs("ci.yml")["tooling"])
        self.assertEqual(parts, ["1/2", "2/2"])
        for harness in (False, True):
            with self.subTest(harness=harness), tempfile.TemporaryDirectory(prefix="ci-sign-parts-") as directory:
                suite = Path(directory, "release", "sign", "tests")
                suite.mkdir(parents=True)
                modules = ("test_sign_tool.py", "test_sign_token_output.py")
                for module in modules:
                    # (the older module records the variable without naming it in one piece)
                    (suite / module).write_text(
                        "import os, sys\n"
                        + ("PART = 'NETOPS_SIGN_TEST_PART'\n" if harness else "")
                        + "with open(os.environ['RUNS'], 'a', encoding='utf-8') as stream:\n"
                        "    stream.write('%s %s\\n' % (os.path.basename(sys.argv[0]), os.environ.get('NETOPS_SIGN_' 'TEST_PART', '-')))\n"
                        "print('Ran 3 tests in 0.001s')\n", encoding="utf-8")
                runs = Path(directory, "runs")
                for part in parts:
                    result = subprocess.run(["bash", "-c", tooling_run_block()], cwd=directory, capture_output=True, text=True,
                                            timeout=60, env=dict(os.environ, TEST_DIRECTORY="release/sign/tests",
                                                                 NETOPS_SIGN_TEST_PART=part, RUNS=str(runs)))
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual("compatibility mode" in result.stdout, not harness)
                ran = sorted(runs.read_text(encoding="utf-8").splitlines())
                if harness:
                    self.assertEqual(ran, sorted("%s %s" % (module, part) for module in modules for part in parts))
                    self.assertFalse(Path(directory, "test-logs", "tooling", "compatibility-mode.log").exists())
                else:
                    # each module once, whole, in the first leg; the second leg only records the mode
                    self.assertEqual(ran, sorted("%s -" % module for module in modules))
                    self.assertIn("compatibility mode", Path(directory, "test-logs", "tooling",
                                                             "compatibility-mode.log").read_text(encoding="utf-8"))

    FT_REPLAY_STEP = "Run the Fortinet replay worker test with the tested product"

    def test_unit_shard_1_runs_the_fortinet_replay_worker_test_with_the_tested_product(self):
        # the tooling leg skips WorkerTest (no product dependencies); shard 1 runs it in the image it built
        unit = workflow_jobs("ci.yml")["unit"]
        steps = re.findall(r"(?m)^      - name: (.+)$", unit)
        self.assertEqual(steps.count(self.FT_REPLAY_STEP), 1)
        self.assertEqual(workflow_text("ci.yml").count("      - name: " + self.FT_REPLAY_STEP + "\n"), 1)
        self.assertLess(steps.index("Build the native product image from locked dependencies"), steps.index(self.FT_REPLAY_STEP))
        self.assertLess(steps.index(self.FT_REPLAY_STEP), steps.index("Run the installed product unit tests"))
        step = unit[unit.index("      - name: " + self.FT_REPLAY_STEP + "\n"):].split("\n      - name: ", 2)[0]
        condition = re.search(r"\n        if: \$\{\{ (.+) \}\}\n", step).group(1)
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "release", "tests", "test_ft_replay.py")))
        # a manual run of an older tree without the replay test skips the step instead of failing shard 1
        for event, shard, present, runs in (("push", 1, True, True), ("pull_request", 1, True, True),
                                            ("push", 2, True, False), ("workflow_dispatch", 1, True, True),
                                            ("workflow_dispatch", 1, False, False), ("workflow_dispatch", 2, True, False)):
            with self.subTest(event=event, shard=shard, present=present):
                expression = (condition.replace("&&", " and ").replace("||", " or ")
                              .replace("matrix.shard", str(shard)).replace("github.event_name", repr(event))
                              .replace("hashFiles('release/tests/test_ft_replay.py')", repr("h" if present else "")))
                self.assertRegex(expression, r"^[0-9a-z_' ()=!]+$")
                self.assertEqual(eval(expression, {"__builtins__": {}}), runs, condition)
        self.assertNotIn("continue-on-error", step)
        sys.path.insert(0, os.path.join(ROOT, "release"))
        try:
            import ft_replay
        finally:
            sys.path.remove(os.path.join(ROOT, "release"))
        cases = {  # docker exit code, test output -> step passes
            "ok": (0, "test_a (WorkerTest.test_a) ... ok\n\nRan 19 tests in 1.0s\n\nOK\n", True),
            "skipped": (0, "test_a (WorkerTest.test_a) ... skipped 'product dependencies are not installed'\n\n"
                           "Ran 19 tests in 1.0s\n\nOK (skipped=5)\nOK\n", False),
            "failed": (1, "Ran 19 tests in 1.0s\n\nFAILED (failures=1)\n", False),
            "failed and skipped": (1, "Ran 19 tests in 1.0s\n\nFAILED (failures=1, skipped=5)\n", False),
            "no result": (0, "Traceback (most recent call last):\n", False),
        }
        for case, (code, output, passes) in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="ci-ft-replay-") as directory:
                tools = Path(directory, "bin")
                tools.mkdir()
                Path(directory, "runner-temp").mkdir()
                Path(directory, "runner-temp", "netops-ci-unit.iid").write_text("sha256:" + "c" * 64 + "\n", encoding="utf-8")
                docker = tools / "docker"
                docker.write_text("#!/bin/bash\nprintf '%s\\n' \"$@\" > calls\nprintf '%s' \"$OUTPUT\" >&2\nexit \"$CODE\"\n",
                                  encoding="utf-8")
                docker.chmod(0o700)
                result = subprocess.run(
                    ["bash", "-c", workflow_run_block("ci.yml", self.FT_REPLAY_STEP)],
                    cwd=directory, capture_output=True, text=True, timeout=60,
                    env=dict(os.environ, CODE=str(code), OUTPUT=output, RUNNER_TEMP=str(Path(directory, "runner-temp")),
                             PATH=str(tools) + os.pathsep + os.environ.get("PATH", os.defpath)))
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)
                self.assertEqual(Path(directory, "test-logs", "ft-replay-worker.log").read_text(encoding="utf-8"), output)
                calls = Path(directory, "calls").read_text(encoding="utf-8").splitlines()
                self.assertEqual(calls[:2], ["run", "--rm"])
                for option in ("--network none", "--read-only", "--cap-drop ALL", "--user 51000:51000",
                               "--security-opt no-new-privileges", "-v %s:/repo:ro" % os.path.realpath(directory), "--workdir /repo"):
                    self.assertIn(option, " ".join(calls))
                # /tmp allows exec: the worker runs a scripted ssh client from a temporary directory
                self.assertIn("/tmp:rw,nosuid,nodev,exec,size=256m", calls)
                # the product of the tested tree: every source root of the replay tool on PYTHONPATH
                self.assertIn("PYTHONPATH=" + ":".join("/repo/" + root for root in ft_replay.SOURCE_ROOTS), calls)
                self.assertEqual(calls[-6:], ["--entrypoint", "python", "sha256:" + "c" * 64, "-B",
                                              "release/tests/test_ft_replay.py", "-v"])

    def test_ci_report_checks_a_result_artifact_of_every_matrix_item(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as stream:
            text = stream.read()
        with open(os.path.join(ROOT, ".github", "workflows", "candidate.yml"), encoding="utf-8") as stream:
            candidate = stream.read()
        jobs = dict(re.findall(r"(?m)^  ([a-z][a-z0-9_-]*):\n((?:    .*\n|\n)*)", text.split("\njobs:\n", 1)[1]))
        steps = lambda body: re.split(r"(?m)^      - (?=name: )", body)[1:]
        upload = re.search(r"uses: (actions/upload-artifact@[0-9a-f]{40} # v[0-9.]+)\n", text).group(1)
        download = re.search(r"uses: (actions/download-artifact@[0-9a-f]{40} # v[0-9.]+)\n", candidate).group(1)
        MANUAL = "${{ success() && github.event_name == 'workflow_dispatch' }}"
        # each job and matrix item uploads its own result, only when it passed, as its last two steps
        for job, name in (("tooling", "ci-result-${{ github.run_attempt }}-tooling-${{ matrix.item }}"),
                          ("unit", "ci-result-${{ github.run_attempt }}-unit-${{ matrix.shard }}"),
                          ("transfer", "ci-result-${{ github.run_attempt }}-transfer")):
            with self.subTest(job=job):
                body = jobs[job]
                self.assertNotIn("    outputs:\n", body)
                record, keep = steps(body)[-2:]
                # the mark that the item ran in this attempt, uploaded first (also when the job fails or times out)
                mark, keep_mark = steps(body)[:2]
                self.assertEqual(mark, "name: Mark that this job ran in this attempt\n"
                                       "        if: ${{ github.event_name == 'workflow_dispatch' }}\n        run: |\n"
                                       "          mkdir -p \"$RUNNER_TEMP/ci-ran\"\n"
                                       "          printf '%s\\n' \"$GITHUB_RUN_ATTEMPT\" > \"$RUNNER_TEMP/ci-ran/attempt\"\n\n")
                self.assertEqual(keep_mark, "name: Keep the mark of this attempt for the report\n"
                                 "        if: ${{ github.event_name == 'workflow_dispatch' }}\n        uses: " + upload + "\n"
                                 "        with:\n          name: " + name.replace("ci-result-", "ci-ran-") + "\n"
                                 "          path: ${{ runner.temp }}/ci-ran/attempt\n"
                                 "          if-no-files-found: error\n          retention-days: 30\n\n")
                self.assertEqual(record, "name: Record that this job passed on the tested commit\n"
                                         "        if: " + MANUAL + "\n        run: |\n          set -euo pipefail\n"
                                         "          mkdir -p ci-result\n"
                                         "          printf '%s %s\\n' \"$TESTED_SHA\" \"$GITHUB_RUN_ATTEMPT\" > ci-result/sha\n\n")
                self.assertEqual(keep.rstrip("\n"), "name: Keep the result of this job for the report\n"
                                 "        if: " + MANUAL + "\n        uses: " + upload + "\n        with:\n"
                                 "          name: " + name + "\n          path: ci-result/sha\n"
                                 "          if-no-files-found: error\n          retention-days: 30")
        self.assertEqual(text.count("ci-result/sha"), 6)
        report = jobs["report"]
        checkout, describe, collect, collect_marks, record = steps(report)
        self.assertIn("ref: ${{ github.sha }}", checkout)
        self.assertTrue(describe.startswith("name: Describe the runner\n"))
        self.assertEqual(collect, "name: Collect the results of every job and matrix item\n"
                                  "        continue-on-error: true\n        uses: " + download + "\n        with:\n"
                                  "          pattern: ci-result-*\n          path: ci-results\n\n")
        self.assertEqual(collect_marks, "name: Collect the attempts in which every job and matrix item ran\n"
                                        "        continue-on-error: true\n        uses: " + download + "\n        with:\n"
                                        "          pattern: ci-ran-*\n          path: ci-results\n\n")
        self.assertTrue(record.startswith("name: Record the result as the check run CI on the tested commit\n"))
        # the report reads neither the aggregated job results nor shared matrix outputs
        self.assertIsNone(re.search(r"\$\{\{[^}]*\bneeds\.", text), "ci.yml reads needs.<job> in an expression")
        self.assertNotRegex(text, r"(?m)^    outputs:")
        # the expected list: every item of the tooling matrix and UNIT_SHARDS unit shards, no engine role
        items = re.findall(r"(?m)^            item: ([a-z0-9-]+)$", jobs["tooling"])
        self.assertIn("          TOOLING_ITEMS: %s\n" % " ".join(items), record)
        self.assertIn('expected=()\n', record)
        self.assertIn('for item in $TOOLING_ITEMS; do expected+=("tooling-$item"); done\n', record)
        self.assertIn('for shard in $(seq 1 "$UNIT_SHARDS"); do expected+=("unit-$shard"); done\n', record)
        self.assertIn('expected+=("transfer")\n', record)
        self.assertNotIn("ENGINE_ROLES", text)
        self.assertEqual(record.count("conclusion=success"), 1)
        # only the result of the newest attempt in which the item ran counts, and the stored attempt must match
        self.assertIn("          ATTEMPT: ${{ github.run_attempt }}\n", record)
        self.assertIn('file="ci-results/ci-result-${ran:-none}-$item/sha"', record)
        self.assertIn('[ "${attempt:-}" = "$ran" ] || tested=""', record)
        self.assertEqual(text.count("ci-result-*"), 1)
        # no step writing or uploading a result runs for push or pull_request
        self.assertEqual(text.count(MANUAL), 6)
        self.assertEqual(len(re.findall(r"(?m)^        if: \$\{\{ success\(\) \}\}$", text)), 0)


def workflow_steps(workflow, job):
    """{step name: step text} of a job, in order."""
    body = workflow_jobs(workflow)[job].split("    steps:\n", 1)[1]
    return {re.match(r"name: (.+)\n", step)[1]: step for step in re.split(r"(?m)^      - (?=name: )", body)[1:]}


class ReleaseSigningWorkflow(unittest.TestCase):
    IDENTITY = "https://github.com/$GITHUB_REPOSITORY/.github/workflows/release.yml@$GITHUB_REF"
    ISSUER = "https://token.actions.githubusercontent.com"

    def test_runs_only_on_release_tags_and_a_manual_run_without_secrets(self):
        text = workflow_text("release.yml")
        self.assertIn('\non:\n  push:\n    tags:\n      - "v1.0.*"\n  workflow_dispatch:\n\npermissions:\n  contents: read\n\n', text)
        self.assertNotRegex(text, r"(?m)^\s*(pull_request|pull_request_target|schedule|branches):")
        self.assertNotIn("secrets.", text)
        self.assertNotIn("environment:", text)
        self.assertIn("  group: release-${{ github.ref }}\n  cancel-in-progress: false\n", text)
        jobs = workflow_jobs("release.yml")
        self.assertEqual(list(jobs), ["sign"])
        grants = re.findall(r"(?m)^      ([a-z-]+): (read|write)$", jobs["sign"].split("    permissions:\n", 1)[1].split("\n    steps:", 1)[0])
        self.assertEqual(grants, [("actions", "read"), ("attestations", "write"), ("contents", "write"), ("id-token", "write")])
        steps = workflow_steps("release.yml", "sign")
        self.assertIn("          persist-credentials: false\n", steps["Check out source"])
        self.assertIn("timeout-minutes: 15", jobs["sign"])

    def test_signs_only_after_every_check_and_never_replaces_a_bundle(self):
        steps = list(workflow_steps("release.yml", "sign"))
        order = ["Identify the release tag", "Collect the draft release of the tag", "Check the release manifest against the tag",
                 "Check the candidate run and CI of the commit", "Collect the candidate files of the candidate run",
                 "Collect the amd64 acceptance reports of the candidate run", "Collect the arm64 acceptance reports of the candidate run",
                 "Check the draft against the candidate run", "Install verified cosign", "Run the signing gates on the draft assets",
                 "Sign the checksum list with the identity of this workflow", "Attest the build provenance of the release assets",
                 "Keep the signed checksum list and its bundle", "Upload the bundle to the draft release"]
        self.assertEqual([name for name in steps if name in order], order)
        text = workflow_steps("release.yml", "sign")
        # no step may continue after a failure: every check stops the job
        self.assertNotIn("continue-on-error", workflow_text("release.yml"))
        self.assertNotRegex(workflow_text("release.yml"), r"(?m)^        if: ")
        draft = text["Collect the draft release of the tag"]
        self.assertLess(draft.index("release_signing.py draft"), draft.index("gh release download"))
        manifest = text["Check the release manifest against the tag"]
        self.assertIn("        id: manifest\n", manifest)
        self.assertIn("""test "$(grep -Ec '^release_type=(minor|major)$' "$RUNNER_TEMP/signing/manifest.out")" -eq 1""", manifest)
        self.assertIn('cat "$RUNNER_TEMP/signing/manifest.out" >> "$GITHUB_OUTPUT"', manifest)
        gates = text["Run the signing gates on the draft assets"]
        self.assertIn('          RELEASE_TYPE: ${{ steps.manifest.outputs.release_type }}\n', gates)
        self.assertIn('[[ "$RELEASE_TYPE" =~ ^(minor|major)$ ]]', gates)
        self.assertIn('python3 -B release/report_gate.py --acceptance --release-type "$RELEASE_TYPE" "$RUNNER_TEMP/signing/assets"', gates)
        self.assertRegex(gates.replace("\\\n", " "), r"pwsh -NoProfile -NonInteractive -File release/sign/netops-release-sign\.ps1 "
                         r"-CandidateDir \"\$RUNNER_TEMP/signing/assets\" +-SourceDir \"\$GITHUB_WORKSPACE\" -Cosign \S+ -ReleaseType \"\$RELEASE_TYPE\" -CheckOnly\n")
        for name in ("Collect the candidate files of the candidate run", "Collect the amd64 acceptance reports of the candidate run",
                     "Collect the arm64 acceptance reports of the candidate run"):
            with self.subTest(step=name):
                self.assertIn("          run-id: ${{ steps.manifest.outputs.run_id }}\n", text[name])
                self.assertIn("          repository: ${{ github.repository }}\n", text[name])
        self.assertIn("          name: release-candidate\n", text["Collect the candidate files of the candidate run"])
        sign = text["Sign the checksum list with the identity of this workflow"]
        self.assertIn('"$RUNNER_TEMP/tools/cosign" sign-blob --yes --bundle "$sums.sigstore.json" "$sums"', sign)
        self.assertIn('--certificate-identity "%s"' % self.IDENTITY, sign)
        self.assertIn('--certificate-oidc-issuer "$OIDC_ISSUER" "$sums"', sign)
        self.assertIn("  OIDC_ISSUER: %s\n" % self.ISSUER, workflow_text("release.yml"))
        self.assertNotIn("--key", sign)
        self.assertNotIn("fulcio-auth-flow", sign)
        attest = text["Attest the build provenance of the release assets"]
        self.assertIn("subject-checksums: ${{ runner.temp }}/signing/signed/netops-${{ steps.tag.outputs.version }}-SHA256SUMS\n", attest)
        upload = text["Upload the bundle to the draft release"]
        self.assertIn('gh release upload "$TAG" --repo "$GITHUB_REPOSITORY" "$RUNNER_TEMP/signing/signed/netops-$VERSION-SHA256SUMS.sigstore.json"', upload)
        self.assertNotIn("--clobber", workflow_text("release.yml"))
        self.assertIn("          name: release-signature-${{ github.run_attempt }}\n", text["Keep the signed checksum list and its bundle"])

    def test_cosign_is_the_verified_release_of_the_quickstart(self):
        text = workflow_text("release.yml")
        version = re.search(r"(?m)^  COSIGN_VERSION: ([0-9.]+)$", text)[1]
        self.assertRegex(text, r"(?m)^  COSIGN_SHA256: [0-9a-f]{64}$")
        with open(os.path.join(ROOT, "docs", "quickstart-1.0.md"), encoding="utf-8") as stream:
            self.assertIn("COSIGN_VERSION=%s &&" % version, stream.read())
        install = workflow_steps("release.yml", "sign")["Install verified cosign"]
        self.assertIn('https://github.com/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign-linux-amd64', install)
        self.assertIn('echo "$COSIGN_SHA256  $RUNNER_TEMP/tools/cosign" | sha256sum -c -', install)
        self.assertLess(install.index("sha256sum -c"), install.index("chmod 0755"))
        self.assertIn("    runs-on: ubuntu-24.04\n", workflow_jobs("release.yml")["sign"])

    def test_documented_identity_is_the_identity_the_workflow_verifies(self):
        sys.path.insert(0, os.path.join(ROOT, "release"))
        import release_addendum
        repository = "radek-cerny-soukr/netops"
        expected = self.IDENTITY.replace("$GITHUB_REPOSITORY", repository).replace("$GITHUB_REF", "refs/tags/v%s")
        self.assertEqual(release_addendum.WORKFLOW_IDENTITY, expected)
        self.assertEqual(release_addendum.WORKFLOW_ISSUER, self.ISSUER)
        with open(os.path.join(ROOT, "docs", "quickstart-1.0.md"), encoding="utf-8") as stream:
            quickstart = stream.read()
        commands = re.findall(r"--certificate-identity (\S+) \\\n  --certificate-oidc-issuer (\S+) netops-([0-9.]+)-SHA256SUMS", quickstart)
        # Step 5 (download and handed-over files); the upgrade is an export and import and verifies nothing itself.
        self.assertEqual(len(commands), 2)
        for identity, issuer, version in commands:
            self.assertEqual((identity, issuer), (expected % version, self.ISSUER))
        with open(os.path.join(ROOT, "release", "TESTING-KIT.md"), encoding="utf-8") as stream:
            self.assertIn("--certificate-identity %s \\\n  --certificate-oidc-issuer %s netops-<VERSION>-SHA256SUMS"
                          % (expected % "<VERSION>", self.ISSUER), stream.read())
        # the candidate attests the image index that env.example pins; the documented check names that workflow
        self.assertIn("--signer-workflow %s/.github/workflows/candidate.yml" % repository, quickstart)
        self.assertIn("--signer-workflow %s/.github/workflows/release.yml --source-ref refs/tags/v" % repository, quickstart)

    def test_candidate_attests_the_image_index(self):
        index = workflow_steps("candidate.yml", "index")
        names = list(index)
        step = index["Attest the build provenance of the image index"]
        self.assertEqual(names.index("Attest the build provenance of the image index"),
                         names.index("Create the multi-architecture index and the candidate manifest") + 1)
        self.assertIn("          subject-name: ${{ env.IMAGE }}\n", step)
        self.assertIn("          subject-digest: ${{ steps.manifest.outputs.index_digest }}\n", step)
        self.assertIn("          push-to-registry: false\n", step)
        others = [job for job, body in workflow_jobs("candidate.yml").items() if "actions/attest@" in body]
        self.assertEqual(others, ["index"])

    def run_tag_step(self, ref, version="1.0.22", tamper_sha=False):
        block = workflow_run_block("release.yml", "Identify the release tag")
        with tempfile.TemporaryDirectory() as work:
            os.makedirs(os.path.join(work, ".github", "workflows"))
            with open(os.path.join(work, ".github", "workflows", "candidate.yml"), "w", encoding="utf-8") as stream:
                stream.write("env:\n  VERSION: %s\n" % version)
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", work]
            subprocess.run(git[:1] + ["init", "-q", work], check=True)
            subprocess.run(git + ["add", "."], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
            sha = subprocess.run(git + ["rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
            output = os.path.join(work, "output")
            env = dict(os.environ, GITHUB_REF=ref, GITHUB_SHA="0" * 40 if tamper_sha else sha, GITHUB_OUTPUT=output)
            run = subprocess.run(["bash", "-e", "-c", block], cwd=work, env=env, capture_output=True, text=True, timeout=30)
            written = Path(output).read_text(encoding="utf-8") if os.path.exists(output) else ""
            return run, written

    def test_tag_step_accepts_only_the_release_tag_of_the_built_version(self):
        run, written = self.run_tag_step("refs/tags/v1.0.22")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(written, "version=1.0.22\ntag=v1.0.22\n")
        for ref, kwargs in (("refs/heads/release/1.0.22-candidate", {}), ("refs/heads/main", {}), ("refs/tags/v1.0.22-rc1", {}),
                            ("refs/tags/v1.0.022", {}), ("refs/tags/v1.1.0", {}), ("refs/tags/v1.0.23", {}),
                            ("refs/tags/v1.0.22", {"tamper_sha": True}), ("refs/tags/v1.0.2", {"version": "1.0.22"})):
            with self.subTest(ref=ref, **kwargs):
                run, written = self.run_tag_step(ref, **kwargs)
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(written, "")


if __name__ == "__main__":
    unittest.main()
