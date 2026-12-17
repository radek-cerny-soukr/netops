import glob
import os
from pathlib import Path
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
            match = re.search(r"python3? -B (?:\"\$CI_TOOLS\"/)?(release/[\w/]+\.py)(.*)", line)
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
        self.assertEqual(list(jobs), ["tooling", "unit", "report"])
        self.assertEqual({job: re.findall(r"(?m)^    needs: (.+)$", body) for job, body in jobs.items()},
                         {"tooling": [], "unit": [], "report": ["[tooling, unit]"]})
        text = workflow_text("ci.yml")
        self.assertNotIn("engine", text)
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
                          "ci-result-${{ github.run_attempt }}-tooling-${{ matrix.item }}",
                          "ci-result-${{ github.run_attempt }}-unit-${{ matrix.shard }}"})

    def test_ci_tooling_is_a_matrix_of_the_four_test_directories(self):
        body = workflow_jobs("ci.yml")["tooling"]
        rows = re.findall(r"(?m)^          - test_dir: (\S+)\n            item: ([a-z]+)$", body)
        self.assertEqual(rows, [("tests", "root"), ("release/tests", "release"),
                                ("release/acceptance/tests", "acceptance"), ("release/sign/tests", "sign")])
        self.assertIn("    strategy:\n      fail-fast: false\n", body)
        self.assertIn("          TEST_DIRECTORY: ${{ matrix.test_dir }}\n", body)
        self.assertIn("          name: ci-tooling-logs-${{ github.run_attempt }}-${{ matrix.item }}\n", body)
        # the report expects one result per tooling item
        report = workflow_jobs("ci.yml")["report"]
        self.assertIn("          TOOLING_ITEMS: %s\n" % " ".join(item for _, item in rows), report)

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

    def test_every_flag_is_accepted_by_the_script(self):
        helps = {}
        for workflow, script, flags in invocations():
            if script not in helps:
                proc = subprocess.run([sys.executable, "-B", os.path.join(ROOT, script), "--help"], capture_output=True, text=True, timeout=60)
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
                        self.assertEqual(stream.read().splitlines(), ["fixture stdout " + name, "fixture stderr " + name])
                    self.assertTrue(any(line.startswith("[%s] exit=%d seconds=" % (path, code)) for line in lines), diagnostic)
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

    def check_root_tooling(self, failing):
        with tempfile.TemporaryDirectory(prefix="ci-tooling-root-") as directory:
            os.makedirs(os.path.join(directory, "tests"))
            with open(os.path.join(directory, "tests", "test_root.py"), "w", encoding="utf-8") as stream:
                stream.write("import unittest\n\nclass Root(unittest.TestCase):\n"
                             "    def test_root(self):\n        self.assertFalse(%r)\n" % bool(failing))
            result = subprocess.run(["bash", "-c", tooling_run_block()], cwd=directory,
                                    env=dict(os.environ, TEST_DIRECTORY="tests"), capture_output=True, text=True, timeout=60)
            diagnostic = result.stdout + result.stderr
            self.assertEqual(result.returncode != 0, failing, diagnostic)
            with open(os.path.join(directory, "test-logs", "root.log"), encoding="utf-8") as stream:
                log = stream.read()
            self.assertIn("test_root (test_root.Root.test_root)", log)
            self.assertIn("FAILED" if failing else "OK", log)
            self.assertFalse(os.path.exists(os.path.join(directory, "test-logs", "tooling", "tests_test_root.py.log")))

    def test_ci_tooling_runs_the_repository_tests_with_unittest_discovery(self):
        for failing in (False, True):
            with self.subTest(failing=failing):
                self.check_root_tooling(failing)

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
                          ("unit", "ci-result-${{ github.run_attempt }}-unit-${{ matrix.shard }}")):
            with self.subTest(job=job):
                body = jobs[job]
                self.assertNotIn("    outputs:\n", body)
                record, keep = steps(body)[-2:]
                self.assertEqual(record, "name: Record that this job passed on the tested commit\n"
                                         "        if: " + MANUAL + "\n        run: |\n          set -euo pipefail\n"
                                         "          mkdir -p ci-result\n"
                                         "          printf '%s %s\\n' \"$TESTED_SHA\" \"$GITHUB_RUN_ATTEMPT\" > ci-result/sha\n\n")
                self.assertEqual(keep.rstrip("\n"), "name: Keep the result of this job for the report\n"
                                 "        if: " + MANUAL + "\n        uses: " + upload + "\n        with:\n"
                                 "          name: " + name + "\n          path: ci-result/sha\n"
                                 "          if-no-files-found: error\n          retention-days: 30")
        self.assertEqual(text.count("ci-result/sha"), 4)
        report = jobs["report"]
        checkout, describe, collect, record = steps(report)
        self.assertIn("ref: ${{ github.sha }}", checkout)
        self.assertTrue(describe.startswith("name: Describe the runner\n"))
        self.assertEqual(collect, "name: Collect the results of every job and matrix item\n"
                                  "        continue-on-error: true\n        uses: " + download + "\n        with:\n"
                                  "          pattern: ci-result-${{ github.run_attempt }}-*\n          path: ci-results\n\n")
        self.assertTrue(record.startswith("name: Record the result as the check run CI on the tested commit\n"))
        # the report reads neither the aggregated job results nor shared matrix outputs
        self.assertIsNone(re.search(r"\$\{\{[^}]*\bneeds\.", text), "ci.yml reads needs.<job> in an expression")
        self.assertNotRegex(text, r"(?m)^    outputs:")
        # the expected list: every item of the tooling matrix and UNIT_SHARDS unit shards, no engine role
        items = re.findall(r"(?m)^            item: ([a-z]+)$", jobs["tooling"])
        self.assertIn("          TOOLING_ITEMS: %s\n" % " ".join(items), record)
        self.assertIn('expected=()\n', record)
        self.assertIn('for item in $TOOLING_ITEMS; do expected+=("tooling-$item"); done\n', record)
        self.assertIn('for shard in $(seq 1 "$UNIT_SHARDS"); do expected+=("unit-$shard"); done\n', record)
        self.assertNotIn("ENGINE_ROLES", text)
        self.assertEqual(record.count("conclusion=success"), 1)
        # only the artifacts of the current attempt count, and the stored attempt must match
        self.assertIn("          ATTEMPT: ${{ github.run_attempt }}\n", record)
        self.assertIn('file="ci-results/ci-result-$ATTEMPT-$item/sha"', record)
        self.assertIn('[ "${attempt:-}" = "$ATTEMPT" ] || tested=""', record)
        self.assertNotIn("ci-result-*", text)
        # no step writing or uploading a result runs for push or pull_request
        self.assertEqual(text.count(MANUAL), 4)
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
        gates = text["Run the signing gates on the draft assets"]
        self.assertIn('python3 -B release/report_gate.py --acceptance "$RUNNER_TEMP/signing/assets"', gates)
        self.assertRegex(gates.replace("\\\n", " "), r"pwsh -NoProfile -NonInteractive -File release/sign/netops-release-sign\.ps1 "
                         r"-CandidateDir \"\$RUNNER_TEMP/signing/assets\" +-SourceDir \"\$GITHUB_WORKSPACE\" -Cosign \S+ -CheckOnly\n")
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
