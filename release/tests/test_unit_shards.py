import ast
import importlib.util
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
spec = importlib.util.spec_from_file_location("unit_shards", ROOT / "release" / "unit_shards.py")
shards = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shards)

UNIT_DOCKER = ("docker run -i --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m --memory 2g --cap-drop ALL "
               "-e NETOPS_TEST_PART -e NETOPS_TEST_PARTS "
               "--security-opt no-new-privileges --user 51000:51000 --workdir /opt/netops/tests --entrypoint python \"$ref\" "
               '-B - run "$1" > "test-logs/unit/$1.log" 2>&1 < "$CI_TOOLS"/release/unit_completion.py')

CANDIDATE = WORKFLOW.with_name("candidate.yml")
DOCKERFILE = ROOT / "Dockerfile"
TEST_IMAGE_STEP = "Build the unit test image on top of the tested product image"
TEST_IMAGE_BUILD = ('docker build --target test --build-context "runtime=docker-image://$PRODUCT" '
                    '--iidfile "$RUNNER_TEMP/netops-ci-test.iid" .')
# The tested product image of each unit job: the image ci.yml built from the tested commit, the arm64 digest the
# candidate build pushed.
TEST_IMAGE_PRODUCT = {"ci": "netops-ci-product:${{ env.TESTED_SHA }}",
                      "candidate": "${{ env.IMAGE }}@${{ needs.build.outputs.digest_arm64 }}"}
# Jobs that run the installed product unit tests in shards: ci.yml unit (amd64, image built from the
# tested commit) and candidate.yml unit-arm64 (the pushed arm64 image of the candidate).
UNIT_JOBS = {"ci": "unit", "candidate": "unit-arm64"}

# GitHub Actions Jobs API, runs created 2026-11-02 to 2026-12-03 UTC. Values are
# max(completed_at - started_at) in seconds for successful jobs that the 1.0.18
# redesign did not change. Candidate jobs combine architectures where they share
# one timeout. Timeout = ceil(seconds / 36) minutes.
JOB_MAX_SECONDS = {
    "candidate": {"index": 45, "runtime": 443},
    "ci": {"report": 5},
}

# A factor of 2.0 over the nominal estimate covers the observed 1.6x runner spread
# with a reserve. Other estimated jobs retain the 1.5 factor.
UNIT_TIMEOUT_FACTOR = 2.0
ARM64_UNIT_RATIO = 1874 / 1994

# Preserve the currently deployed pair until the two workflow matrices are updated together.
# The 1.0.19 values were 304 s for automatic amd64 and 1091 s for a manual amd64
# run of shard 1 with the whole corpus.
DEPLOYED_UNIT_SHARD_SECONDS = {"ci": 304, "candidate": 304 * ARM64_UNIT_RATIO}
DEPLOYED_MANUAL_SHARD_1_SECONDS = 1091

# Median automatic job durations in 1.0.19 candidate 2 (CI 48439345791 and
# release candidate 48439345936). The arm64 factor applies only to the manual
# estimates, for which the candidate has no new timing.
UNIT_SHARD_SECONDS = {"ci": 461, "candidate": 369}
# Rounded up from the updated step estimates plus the historical 55 s job overhead.
MANUAL_SHARD_1_SECONDS = 2580


def job_estimate_seconds():
    # Gates and build without unit tests; the tooling legs have their own budget (TOOLING_LEG_SECONDS).
    # transfer (release/execution_ids.py): 55 s job overhead as the unit job, the transfer modules alone (822 s on a 4 CPU
    # runner; GitHub runners took 0.365 of the 4 CPU time for the signing tests, so 300 s), 15 s for the downloads and the check and
    # 15 s for the backup restore test (7.5 to 15.0 s for the whole step in three runs on two shared CPUs).
    return {"candidate": {"gates": 90, "build": 240}, "ci": {"transfer": 385}}


# diff C: unit shard 1 runs release/tests/test_ft_replay.py (WorkerTest) in the product image it built, before its unit
# tests. 38 s for the whole step on a 4 CPU runner (Ran 19, two runs, 38 and 39 s), counted in full with 2 s for the start.
# Shard 1 = 55 s job overhead + the --check estimate of its test step + this step; it must stay below UNIT_LIMIT_SHARE
# of its automatic limit.
FT_REPLAY_WORKER_SECONDS = 40
UNIT_JOB_OVERHEAD_SECONDS = 55
UNIT_LIMIT_SHARE = 0.6

# ci-tooling: longest successful job of each tooling leg in seconds (GitHub Actions Jobs API, the three CI runs of
# 2026-12-17 on the 1.0.24 tree). The former sign leg took up to 436 s (424 s for test_sign_tool.py); sign-1 and
# sign-2 run one half of its tests each (NETOPS_SIGN_TEST_PART). The longer half took 630 of 1162 s on a 4 CPU
# runner, so each half is estimated at 424 x 630 / 1162 = 230 s plus 12 s of job overhead.
# The release leg installs the product and test locks for the RealPytest tests (42 s on a 4 CPU runner) and the root leg
# runs the transfer modules alone once more (16 s on a 4 CPU runner, at most 6 s on GitHub); both counted in full.
# Every leg must stay below TOOLING_LIMIT_SHARE of the unchanged limit of the tooling job.
TOOLING_LEG_SECONDS = {"root": 243, "release": 266, "acceptance": 173, "sign-1": 242, "sign-2": 242}
TOOLING_TIMEOUT_MINUTES = 8
TOOLING_LIMIT_SHARE = 0.6


def estimated_timeout(seconds, factor=1.5):
    return max(5, math.ceil(factor * seconds / 60))


def unit_timeouts(count, automatic, manual_shard_1):
    matrices = {}
    for workflow in UNIT_JOBS:
        ratio = ARM64_UNIT_RATIO if workflow == "candidate" else 1.0
        limit = estimated_timeout(automatic[workflow], UNIT_TIMEOUT_FACTOR)
        # Only shard 1 needs a separate manual limit for trees with the whole corpus in one shard.
        legacy_limit = estimated_timeout(manual_shard_1 * ratio, UNIT_TIMEOUT_FACTOR)
        matrices[workflow] = {
            shard: (limit, legacy_limit if shard == 1 else limit)
            for shard in range(1, count + 1)
        }
    return matrices


def unit_timeout_rows(body):
    return re.findall(r"(?m)^          - shard: (\d+)\n"
                      r"            timeout: (\d+)(?: #.*)?$"
                      r"(?:\n            legacy_timeout: (\d+)(?: #.*)?$)?", body)


def workflow_unit_timeouts():
    # the limits deployed in the workflows: {workflow: {shard: (automatic, manual)}}
    limits = {}
    for workflow, job in UNIT_JOBS.items():
        body = job_bodies(WORKFLOW.with_name(workflow + ".yml").read_text(encoding="utf-8"))[job]
        limits[workflow] = {int(shard): (int(normal), int(legacy or normal))
                            for shard, normal, legacy in unit_timeout_rows(body)}
    return limits


def workflow_text():
    return WORKFLOW.read_text(encoding="utf-8")


def run_block(step_name, text=None):
    text = workflow_text() if text is None else text
    step = text.index("      - name: " + step_name + "\n")
    lines = text[step:].splitlines()
    start = lines.index("        run: |") + 1
    body = []
    for line in lines[start:]:
        if line and not line.startswith("          "):
            break
        body.append(line[10:] if line else "")
    if not any(line.strip() for line in body):
        raise ValueError("run block of %r is empty" % step_name)
    return "\n".join(body) + "\n"


def job_bodies(text=None):
    text = workflow_text() if text is None else text
    return dict(re.findall(r"(?m)^  ([a-z][a-z0-9_-]*):\n((?:    .*\n|\n)*)", text.split("\njobs:\n", 1)[1]))


def configured_shards(text=None):
    text = workflow_text() if text is None else text
    count = re.search(r'(?m)^  UNIT_SHARDS: "([0-9]+)"$', text)
    matrix = re.search(r"(?m)^        shard: \[([0-9, ]+)\]$", text)
    if not count or not matrix:
        raise ValueError("ci.yml must define UNIT_SHARDS and the unit shard matrix")
    return int(count.group(1)), [int(value) for value in matrix.group(1).split(",")]


class Split(unittest.TestCase):
    def fixture(self, names, packages=()):
        directory = tempfile.TemporaryDirectory(prefix="unit-shards-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for name in names:
            (root / name).write_text("", encoding="utf-8")
        for package in packages:
            (root / package).mkdir()
            (root / package / "__init__.py").write_text("", encoding="utf-8")
        return root

    def test_lists_top_level_test_modules_like_unittest_discovery(self):
        root = self.fixture(["test_b.py", "test_a.py", "helper.py", "testing_c.py", "test_d.txt"])
        (root / "fixtures").mkdir()
        (root / "fixtures" / "test_ignored.py").write_text("", encoding="utf-8")
        self.assertEqual(shards.modules(root), ["test_a", "test_b", "testing_c"])

    def test_test_packages_and_empty_directories_are_refused(self):
        with self.assertRaisesRegex(shards.ShardError, "packages"):
            shards.modules(self.fixture(["test_a.py"], packages=["nested"]))
        with self.assertRaisesRegex(shards.ShardError, "no test modules"):
            shards.modules(self.fixture(["helper.py"]))

    def test_every_split_is_a_deterministic_partition(self):
        names = ["test_%02d" % index for index in range(23)]
        weights = {name: float((index * 7) % 11 + 1) for index, name in enumerate(names)}
        for count in range(1, len(names) + 1):
            with self.subTest(shards=count):
                plan, loads = shards.assign(names, count, weights)
                self.assertEqual(plan, shards.assign(list(reversed(names)), count, dict(weights))[0])
                flat = [name for members in plan for name in members]
                self.assertEqual(sorted(flat), names)
                self.assertTrue(all(plan))
                for members, load in zip(plan, loads):
                    self.assertEqual(members, sorted(members, key=lambda name: (-weights[name], name)))
                    self.assertGreaterEqual(load, weights[members[0]])
                    self.assertLessEqual(load, sum(weights[name] for name in members))
                errors, _, _ = shards.check(names, count, weights, serial=())
                self.assertEqual(errors, [])

    def test_longest_units_are_balanced_first(self):
        weights = {"a": 8.0, "b": 5.0, "c": 4.0, "d": 3.0}
        plan, loads = shards.assign(["a", "b", "c", "d"], 2, weights, parallel=1)
        self.assertEqual(plan, [["a", "d"], ["b", "c"]])
        self.assertEqual(loads, [11.0, 9.0])
        plan, loads = shards.assign(["d", "c", "b", "a"], 1, weights, parallel=2)
        self.assertEqual(plan, [["a", "b", "c", "d"]])
        self.assertEqual(loads, [11.0])

    def test_one_long_unit_does_not_take_the_other_slots_of_its_shard(self):
        weights = {"long": 100.0, **{"short%d" % index: 10.0 for index in range(8)}}
        plan, loads = shards.assign(sorted(weights), 2, weights, parallel=4)
        self.assertEqual(plan[0][0], "long")
        self.assertEqual(loads, [100.0, 20.0])
        self.assertEqual(len(plan[0]), 4)

    def test_unknown_modules_get_the_default_weight(self):
        plan, loads = shards.assign(["test_new", "test_old"], 2, {"test_old": 1.0})
        self.assertEqual(plan, [["test_new"], ["test_old"]])
        self.assertEqual(loads, [shards.DEFAULT_WEIGHT, 1.0])

    def test_stale_weights_and_impossible_splits_are_refused(self):
        errors, _, _ = shards.check(["test_a", "test_b"], 2, {"test_a": 1.0, "test_gone": 2.0}, serial=())
        self.assertEqual(errors, ["weights name missing test modules: test_gone"])
        for count in (0, 3):
            with self.subTest(shards=count), self.assertRaises(shards.ShardError):
                shards.assign(["test_a", "test_b"], count, {})
        with self.assertRaises(shards.ShardError):
            shards.assign(["test_a"], 1, {}, parallel=0)

    def test_stale_weights_of_another_tree_can_be_ignored_but_coverage_is_still_proven(self):
        errors, plan, _ = shards.check(["test_a", "test_new"], 2, {"test_a": 1.0, "test_gone": 2.0}, ignore_stale=True)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(name for members in plan for name in members), ["test_a", "test_new"])
        broken = lambda names, count, weights=None, **options: ([["test_a"], []], [1.0, 0.0])
        original = shards.assign
        shards.assign = broken
        try:
            errors, _, _ = shards.check(["test_a", "test_b"], 2, {}, ignore_stale=True)
        finally:
            shards.assign = original
        self.assertEqual(errors, ["shard 2 is empty", "modules in no shard: test_b"])


class SerialModules(unittest.TestCase):
    """Time-sensitive modules stay in their shard but run alone after its parallel part."""

    WEIGHTS = {"a": 8.0, "b": 5.0, "c": 4.0, "d": 3.0, "e": 2.0}

    def test_serial_modules_keep_the_split_and_go_last(self):
        names = sorted(self.WEIGHTS)
        plain, _ = shards.assign(names, 2, self.WEIGHTS, parallel=2, serial=())
        plan, loads = shards.assign(names, 2, self.WEIGHTS, parallel=2, serial=("b", "e"))
        self.assertEqual([sorted(members) for members in plan], [sorted(members) for members in plain])
        for members in plan:
            running, alone = shards.parts(members, ("b", "e"))
            self.assertEqual(members, running + alone)
            self.assertEqual(running, sorted(running, key=lambda name: (-self.WEIGHTS[name], name)))
            self.assertEqual(alone, sorted(alone, key=lambda name: (-self.WEIGHTS[name], name)))
        # slots: shard 1 [a | c], shard 2 [b | d, e]; b and e run alone after d in shard 2
        self.assertEqual(plan, [["a", "c"], ["d", "b", "e"]])
        self.assertEqual(loads, [8.0, 3.0 + 5.0 + 2.0])

    def test_check_proves_every_serial_module_is_in_one_serial_part(self):
        names = sorted(self.WEIGHTS)
        errors, plan, _ = shards.check(names, 2, self.WEIGHTS, serial=("c",))
        self.assertEqual(errors, [])
        self.assertEqual(sum(shards.parts(members, ("c",))[1] == ["c"] for members in plan), 1)
        errors, _, _ = shards.check(names, 2, self.WEIGHTS, serial=("c", "c"))
        self.assertEqual(errors, ["serial modules listed more than once: c"])
        errors, _, _ = shards.check(names, 2, self.WEIGHTS, serial=("c", "gone"))
        self.assertEqual(errors, ["serial modules name missing test modules: gone"])
        errors, _, _ = shards.check(names, 2, self.WEIGHTS, serial=("c", "gone"), ignore_stale=True)
        self.assertEqual(errors, [])
        # a split that put the serial module into no shard or into two is refused
        for broken_plan, expected in (([["a", "b"], ["d", "e"]], "serial part of 0 shards"),
                                      ([["a", "c"], ["c", "b", "d", "e"]], "serial part of 2 shards")):
            original = shards.assign
            shards.assign = lambda *args, **kwargs: (broken_plan, [1.0, 1.0])
            try:
                errors, _, _ = shards.check(names, 2, self.WEIGHTS, serial=("c",))
            finally:
                shards.assign = original
            with self.subTest(plan=broken_plan):
                self.assertTrue(any(expected in error for error in errors), errors)

    def test_the_repository_lists_the_time_sensitive_modules_once(self):
        self.assertEqual(len(shards.SERIAL_MODULES), len(set(shards.SERIAL_MODULES)))
        self.assertTrue(set(shards.SERIAL_MODULES) <= set(shards.modules()))
        self.assertTrue(set(shards.SERIAL_MODULES) <= set(shards.WEIGHTS))

    def test_the_admin_text_limits_run_in_parallel_because_their_hard_stop_is_cpu_time(self):
        # The module was serial for a 10 s wall-clock budget; its hard stop is now CPU time of the worker process
        # (ITIMER_PROF), which competing test containers do not consume. A wall-clock budget again needs the module
        # back in SERIAL_MODULES.
        source = (ROOT / "tests" / "v1" / "test_admin_text_limits.py").read_text(encoding="utf-8")
        self.assertIn("signal.setitimer(signal.ITIMER_PROF,120)", source)
        for wall_clock in ("ITIMER_REAL", "perf_counter", "time.time(", "monotonic"):
            self.assertNotIn(wall_clock, source)
        self.assertNotIn("test_admin_text_limits", shards.SERIAL_MODULES)


class SplitModules(unittest.TestCase):
    """Branch CI runs the parts of a split module like separate modules; together they are the module once."""

    def test_units_replace_a_split_module_by_its_parts(self):
        names, weights = shards.units(["test_a", "test_big", "test_c"], {"test_big": 30.0, "test_gone": 1.0},
                                      {"test_big": (4, 40.0, 3.0)})
        self.assertEqual(names, ["test_a"] + ["test_big@%dof4" % part for part in range(4)] + ["test_c"])
        overhead = shards.SPLIT_OVERHEAD
        # the parts share their 40 s; part 0 also runs the tests that are not split (3 s)
        self.assertEqual([weights["test_big@%dof4" % part] for part in range(4)],
                         [10.0 + overhead + 3.0] + [10.0 + overhead] * 3)
        # weights of modules that do not exist stay, so --check still names them
        self.assertNotIn("test_big", weights)
        self.assertEqual(weights["test_gone"], 1.0)
        self.assertEqual(shards.units(["test_a"], {}, {"test_big": (4, 40.0, 3.0)}), (["test_a"], {}))

    def test_unit_names_are_parsed_strictly(self):
        self.assertEqual(shards.split_unit("test_a"), ("test_a", None, None))
        self.assertEqual(shards.split_unit("test_a@3of32"), ("test_a", 3, 32))
        for wrong in ("test_a@32of32", "test_a@-1of4", "test_a@xof4", "test_a@1of", "test_a@1", "test_a@of4"):
            with self.subTest(unit=wrong), self.assertRaises(shards.ShardError):
                shards.split_unit(wrong)

    def test_check_proves_that_the_parts_cover_a_module_exactly_once(self):
        whole = ["test_a", "test_b@0of2", "test_b@1of2"]
        self.assertEqual(shards.check(whole, 2, {}, serial=())[0], [])
        for broken in (["test_a", "test_b@0of2"], ["test_a", "test_b@0of2", "test_b@1of3", "test_b@2of3"],
                       ["test_a", "test_b", "test_b@0of2", "test_b@1of2"], ["test_a", "test_b@0of2", "test_b@1of2", "test_b@1of2"]):
            with self.subTest(units=broken):
                errors, _, _ = shards.check(broken, 2, {}, serial=())
                self.assertIn("parts of test_b do not cover it exactly once", errors)
        errors, _, _ = shards.check(whole, 2, {}, serial=("test_b",), ignore_stale=True)
        self.assertIn("serial module test_b is split", errors)

    def test_every_ci_event_splits_only_a_tree_that_declares_the_parts(self):
        with tempfile.TemporaryDirectory(prefix="unit-split-") as directory:
            tree = Path(directory)
            floor, windows = shards.REDACTION_FLOOR, shards.REDACTION_WINDOWS
            (tree / (floor + ".py")).write_text('PART = "NETOPS_REDACTION_FUZZ_PART"\n', encoding="utf-8")
            (tree / (windows + ".py")).write_text(shards.SPLIT_MARKER + "\n", encoding="utf-8")
            names = [floor, windows, "test_other"]
            self.assertEqual(shards.splittable(tree, names, event="push"), {windows: shards.SPLIT_MODULES[windows]})
            self.assertEqual(shards.splittable(tree, names, event="pull_request"), {windows: shards.SPLIT_MODULES[windows]})
            self.assertEqual(shards.splittable(tree, names, event="workflow_dispatch"), {windows: shards.SPLIT_MODULES[windows]})
            self.assertEqual(shards.splittable(tree, ["test_other"], event="push"), {})

    def test_the_split_modules_of_this_tree_declare_their_parts(self):
        tests = ROOT / "tests" / "v1"
        self.assertEqual(set(shards.splittable(tests, shards.modules(), event="push")), set(shards.SPLIT_MODULES))
        self.assertFalse(set(shards.SPLIT_MODULES) & set(shards.SERIAL_MODULES))
        for module in shards.SPLIT_MODULES:
            with self.subTest(module=module):
                source = (tests / (module + ".py")).read_text(encoding="utf-8")
                self.assertIn('PARTS = "%s"' % shards.PARTS_ENV, source.splitlines())
                self.assertIn("def load_tests(", source)


class RepositoryShards(unittest.TestCase):
    def run_tool(self, *args, event=None):
        environment = os.environ.copy()
        if event is None:
            environment.pop("GITHUB_EVENT_NAME", None)
        else:
            environment["GITHUB_EVENT_NAME"] = event
        return subprocess.run([sys.executable, "-B", str(ROOT / "release" / "unit_shards.py"), *args],
                              env=environment, capture_output=True, text=True, timeout=60)

    def test_weights_name_exactly_the_test_modules(self):
        self.assertEqual(sorted(shards.WEIGHTS), shards.modules())
        self.assertTrue(all(weight > 0 for weight in shards.WEIGHTS.values()))

    def test_installed_suite_uses_unittest_discovery(self):
        for path in sorted((ROOT / "tests" / "v1").glob("test_*.py")):
            with self.subTest(module=path.name):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in tree.body:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.assertFalse(node.name.startswith("test_"),
                                         "unittest does not discover module-level tests")
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        self.assertNotIn("pytest", {entry.name.split(".")[0] for entry in node.names})
                    if isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotEqual(node.module.split(".")[0], "pytest")

    def test_default_check_uses_the_ci_shard_count_and_estimates_partitioned_redaction(self):
        count, _ = configured_shards()
        default = self.run_tool("--check")
        explicit = self.run_tool("--shards", str(count), "--check")
        self.assertEqual((default.returncode, explicit.returncode), (0, 0), default.stderr + explicit.stderr)
        self.assertEqual(default.stdout, explicit.stdout)
        for module, (parts, _, _) in shards.SPLIT_MODULES.items():
            self.assertIn("CI: %s split into %d parts" % (module, parts), default.stdout)
        estimates = [int(value) for value in re.findall(r"estimated (\d+) s", default.stdout)]
        self.assertEqual(len(estimates), count)
        # A serial module can land on the busiest shard. Compare each shard with
        # its own parallel schedule so ordinary slot imbalance is counted once.
        names, weights = shards.units(shards.modules(), shards.WEIGHTS, shards.SPLIT_MODULES)
        plan, parallel = shards.assign(names, count, weights, serial=())
        # Without serial modules the many small units fill the slots: the shards differ by a few seconds.
        self.assertLessEqual(max(parallel) - min(parallel),
                             max((weights[name] for name in shards.SERIAL_MODULES), default=5.0))
        for estimate, load, members in zip(estimates, parallel, plan, strict=True):
            serial_seconds = sum(weights[name] for name in members if name in shards.SERIAL_MODULES)
            self.assertLessEqual(round(load), estimate)
            self.assertLessEqual(estimate - round(load), math.ceil(serial_seconds))

    def test_ci_modes_keep_redaction_within_the_deployed_workflow_timeouts(self):
        count, _ = configured_shards()
        timeouts = workflow_unit_timeouts()
        for event in ("push", "pull_request", "workflow_dispatch"):
            manual = event == "workflow_dispatch"
            with self.subTest(event=event):
                args = ("--tests", "tests/v1", "--shards", str(count))
                check_args = ("--ignore-stale-weights",) if manual else ()
                report = self.run_tool(*args, "--check", *check_args, event=event)
                self.assertEqual(report.returncode, 0, report.stdout + report.stderr)
                # a manual run splits a tree that declares the parts like branch CI does
                self.assertIn("CI: %s split into" % shards.REDACTION_FLOOR, report.stdout)
                estimates = [int(value) for value in re.findall(r"estimated (\d+) s", report.stdout)]
                self.assertEqual(len(estimates), count)
                for workflow, limits in timeouts.items():
                    for shard, estimate in enumerate(estimates, 1):
                        with self.subTest(workflow=workflow, shard=shard):
                            automatic_limit, manual_limit = limits[shard]
                            self.assertLess(estimate + 55, (manual_limit if manual else automatic_limit) * 60)
                            if manual and shard != 1:
                                self.assertEqual(manual_limit, automatic_limit)
                if manual:
                    self.assertEqual(report.stdout, self.run_tool(*args, "--check", *check_args, event="push").stdout)

    def test_unit_shard_1_with_the_fortinet_replay_step_is_estimated_below_60_percent_of_its_limit(self):
        text = workflow_text()
        self.assertEqual(text.count("      - name: Run the Fortinet replay worker test with the tested product\n"), 1)
        count, _ = configured_shards()
        report = self.run_tool("--tests", "tests/v1", "--shards", str(count), "--check", event="push")
        self.assertEqual(report.returncode, 0, report.stdout + report.stderr)
        estimates = [int(value) for value in re.findall(r"estimated (\d+) s", report.stdout)]
        self.assertEqual(len(estimates), count)
        automatic_limit = workflow_unit_timeouts()["ci"][1][0]
        shard_1 = UNIT_JOB_OVERHEAD_SECONDS + estimates[0] + FT_REPLAY_WORKER_SECONDS
        self.assertLessEqual(shard_1, UNIT_LIMIT_SHARE * automatic_limit * 60)

    def test_every_manual_shard_after_the_first_is_estimated_below_60_percent_of_its_manual_limit(self):
        # A manual run (workflow_dispatch, limit legacy_timeout) of a tree that declares the parts spreads the corpus
        # over every shard like branch CI. Shards 2..N keep the CI rule of shard 1 and the tooling legs: job overhead
        # plus the --check estimate of the test step stays below UNIT_LIMIT_SHARE of the limit (the arm64 ratio of the
        # candidate is not applied, so the check holds for both workflows without it).
        count, _ = configured_shards()
        report = self.run_tool("--tests", "tests/v1", "--shards", str(count), "--check", "--ignore-stale-weights",
                               event="workflow_dispatch")
        self.assertEqual(report.returncode, 0, report.stdout + report.stderr)
        self.assertIn("CI: %s split into" % shards.REDACTION_FLOOR, report.stdout)
        estimates = [int(value) for value in re.findall(r"estimated (\d+) s", report.stdout)]
        self.assertEqual(len(estimates), count)
        for workflow, limits in workflow_unit_timeouts().items():
            self.assertEqual(sorted(limits), list(range(1, count + 1)))
            for shard in range(2, count + 1):
                with self.subTest(workflow=workflow, shard=shard):
                    manual_limit = limits[shard][1]
                    self.assertLessEqual(UNIT_JOB_OVERHEAD_SECONDS + estimates[shard - 1],
                                         UNIT_LIMIT_SHARE * manual_limit * 60)

    def test_a_manual_run_of_a_tree_without_parts_keeps_every_module_whole(self):
        # an older release tree: the same modules, no SPLIT_MARKER in the split modules
        count, _ = configured_shards()
        legacy_plan, _ = shards.assign(shards.modules(), count)
        self.assertIn(shards.REDACTION_FLOOR, legacy_plan[0])
        with tempfile.TemporaryDirectory(prefix="unit-legacy-") as directory:
            for name in shards.modules():
                (Path(directory) / (name + ".py")).write_text("", encoding="utf-8")
            args = ("--tests", directory, "--shards", str(count))
            report = self.run_tool(*args, "--check", "--ignore-stale-weights", event="workflow_dispatch")
            self.assertEqual(report.returncode, 0, report.stdout + report.stderr)
            self.assertNotIn("split into", report.stdout)
            estimates = [int(value) for value in re.findall(r"estimated (\d+) s", report.stdout)]
            self.assertEqual(len(estimates), count)
            self.assertGreaterEqual(estimates[0], round(shards.WEIGHTS[shards.REDACTION_FLOOR]))
            for number, expected in enumerate(legacy_plan, 1):
                plan = self.run_tool(*args, "--shard", str(number), event="workflow_dispatch")
                self.assertEqual(plan.returncode, 0, plan.stderr)
                self.assertEqual(plan.stdout.splitlines(), expected)

    def test_union_of_the_configured_shards_is_every_test_module_once(self):
        count, _ = configured_shards()
        check = self.run_tool("--shards", str(count), "--check")
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        listed = self.run_tool("--list")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        everything = listed.stdout.split()
        self.assertEqual(everything, shards.modules())
        union = []
        alone = []
        for number in range(1, count + 1):
            with self.subTest(shard=number):
                result = self.run_tool("--shards", str(count), "--shard", str(number))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.split())
                union += result.stdout.split()
                running = self.run_tool("--shards", str(count), "--shard", str(number), "--part", "parallel")
                serial = self.run_tool("--shards", str(count), "--shard", str(number), "--part", "serial")
                self.assertEqual((running.returncode, serial.returncode), (0, 0), running.stderr + serial.stderr)
                self.assertTrue(running.stdout.split())
                self.assertEqual(running.stdout.split() + serial.stdout.split(), result.stdout.split())
                self.assertTrue(set(serial.stdout.split()) <= set(shards.SERIAL_MODULES))
                self.assertFalse(set(running.stdout.split()) & set(shards.SERIAL_MODULES))
                alone += serial.stdout.split()
        parts = {name for name in union if "@" in name}
        self.assertEqual(parts, {shards.unit(module, part, count) for module, (count, _, _) in shards.SPLIT_MODULES.items()
                                 for part in range(count)})
        self.assertEqual(sorted({name.split("@")[0] for name in union}), everything)
        self.assertEqual(len(union), len(set(union)))
        # every time-sensitive module runs alone in exactly one shard
        self.assertEqual(sorted(alone), sorted(shards.SERIAL_MODULES))
        for name in shards.SERIAL_MODULES:
            self.assertIn("run alone afterwards: " + name, check.stdout)
        self.assertEqual(check.stdout.count("(0 run alone afterwards)"), count - len(shards.SERIAL_MODULES))
        for wrong in (("--shards", str(count), "--check", "--part", "serial"), ("--shards", str(count), "--part", "parallel")):
            with self.subTest(arguments=wrong):
                self.assertNotEqual(self.run_tool(*wrong).returncode, 0)

    def test_another_tree_is_split_with_the_tools_of_this_revision(self):
        # a manual CI run tests a released tree whose modules may differ from WEIGHTS
        with tempfile.TemporaryDirectory(prefix="unit-shards-tree-") as directory:
            tree = Path(directory)
            names = shards.modules()[1:] + ["test_only_in_the_tested_tree"]
            for name in names:
                (tree / (name + ".py")).write_text("", encoding="utf-8")
            count, _ = configured_shards()
            strict = self.run_tool("--tests", str(tree), "--shards", str(count), "--check")
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn("weights name missing test modules: " + shards.modules()[0], strict.stderr)
            lenient = self.run_tool("--tests", str(tree), "--shards", str(count), "--check", "--ignore-stale-weights")
            self.assertEqual(lenient.returncode, 0, lenient.stdout + lenient.stderr)
            self.assertIn("modules without a weight", lenient.stdout)
            self.assertIn("test_only_in_the_tested_tree", lenient.stdout)
            self.assertEqual(self.run_tool("--tests", str(tree), "--list").stdout.split(), sorted(names))
            union = []
            for number in range(1, count + 1):
                result = self.run_tool("--tests", str(tree), "--shards", str(count), "--shard", str(number))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.split())
                union += result.stdout.split()
            self.assertEqual(sorted(union), sorted(names))
            self.assertEqual(len(union), len(set(union)))
            # a tree without a serial module: strict --check names it, the manual run ignores it (check() with a
            # missing serial module: SerialModules.test_check_proves_every_serial_module_is_in_one_serial_part)
            for name in shards.SERIAL_MODULES:
                (tree / (name + ".py")).unlink(missing_ok=True)
                strict = self.run_tool("--tests", str(tree), "--shards", str(count), "--check")
                self.assertIn("serial modules name missing test modules: " + name, strict.stderr)
            lenient = self.run_tool("--tests", str(tree), "--shards", str(count), "--check", "--ignore-stale-weights")
            self.assertEqual(lenient.returncode, 0, lenient.stdout + lenient.stderr)
            for number in range(1, count + 1):
                serial = self.run_tool("--tests", str(tree), "--shards", str(count), "--shard", str(number), "--part", "serial")
                self.assertEqual((serial.returncode, serial.stdout), (0, ""), serial.stderr)
        empty = self.run_tool("--tests", str(ROOT / "missing-tests"), "--shards", "2", "--check", "--ignore-stale-weights")
        self.assertNotEqual(empty.returncode, 0)

    def test_shard_numbers_outside_the_split_are_refused(self):
        count, _ = configured_shards()
        for number in ("0", str(count + 1)):
            with self.subTest(shard=number):
                self.assertNotEqual(self.run_tool("--shards", str(count), "--shard", number).returncode, 0)


class Workflow(unittest.TestCase):
    def test_matrix_lists_every_configured_shard(self):
        count, matrix = configured_shards()
        self.assertGreater(count, 1)
        self.assertEqual(matrix, list(range(1, count + 1)))

    def test_tooling_job_checks_the_split_and_unit_jobs_use_it(self):
        text = workflow_text()
        self.assertIn("        if: ${{ github.event_name != 'workflow_dispatch' }}\n"
                      '        run: python3 -B release/unit_shards.py --shards "$UNIT_SHARDS" --check\n', text)
        self.assertIn("        if: ${{ github.event_name == 'workflow_dispatch' }}\n"
                      '        run: python3 -B "$CI_TOOLS"/release/unit_shards.py --tests tests/v1 --shards "$UNIT_SHARDS" --check'
                      ' --ignore-stale-weights\n', text)
        block = run_block("Run the installed product unit tests")
        for part in ("parallel", "serial"):
            self.assertIn('python3 -B "$CI_TOOLS"/release/unit_shards.py --tests tests/v1 --shards "$UNIT_SHARDS" --shard "$SHARD"'
                          ' --part %s > "$RUNNER_TEMP/unit-%s"' % (part, part), block)
        self.assertIn('xargs -r -a "$RUNNER_TEMP/unit-parallel" -n1 -P "$(nproc)" bash -c "$run_module" _ || status=$?', block)
        self.assertIn('bash -c "$run_module" _ "$module" || status=1\ndone 3< "$RUNNER_TEMP/unit-serial"', block)
        self.assertLess(block.index("xargs -r -a"), block.index('done 3< "$RUNNER_TEMP/unit-serial"'))
        self.assertEqual(block.count("docker run -i --rm"), 2)
        self.assertIn('test "$installed" = "$(python3 -B "$CI_TOOLS"/release/unit_shards.py --tests tests/v1 --list)"', block)
        self.assertIn('-B - --tests /opt/netops/tests --list < "$CI_TOOLS"/release/unit_shards.py', block)
        for job in ("tooling", "unit"):
            with self.subTest(job=job):
                self.assertIn("      CI_TOOLS: ${{ github.event_name == 'workflow_dispatch' && 'ci-tools' || '.' }}\n",
                              job_bodies(text)[job])
        commands = " ".join(block.replace("\\\n", " ").split())
        self.assertIn(UNIT_DOCKER, commands)
        self.assertIn('python3 -B "$CI_TOOLS"/release/unit_completion.py reconcile '
                      '--units "$RUNNER_TEMP/unit-modules" --logs test-logs/unit --image "$ref" '
                      '--source "$GITHUB_WORKSPACE" --isolated "$CI_TOOLS"/release/run_isolated_unit.sh '
                      '--shard "$SHARD" --shards "$UNIT_SHARDS" | tee test-logs/unit/summary.txt || status=1', commands)
        self.assertNotIn("unittest discover -s /opt/netops/tests", text)
        self.assertNotIn("--privileged", text)

    def test_workflow_timeouts_match_the_measured_and_estimated_budgets(self):
        count, _ = configured_shards()
        estimates = job_estimate_seconds()
        actual = workflow_unit_timeouts()
        manual_timeout = "${{ github.event_name == 'workflow_dispatch' && matrix.legacy_timeout || matrix.timeout }}"
        for workflow, measured in JOB_MAX_SECONDS.items():
            path = WORKFLOW.with_name(f"{workflow}.yml")
            jobs = job_bodies(path.read_text(encoding="utf-8"))
            expected = {key: (seconds + 35) // 36 for key, seconds in measured.items()}
            if workflow == "ci":
                # One 5 s sample; the floor covers artifact retrieval and check publishing.
                expected["report"] = 5
            expected.update({key: estimated_timeout(seconds) for key, seconds in estimates[workflow].items()})
            if workflow == "ci":
                expected["tooling"] = TOOLING_TIMEOUT_MINUTES
            self.assertEqual(set(jobs), set(expected) | {UNIT_JOBS[workflow]})
            for job, body in jobs.items():
                with self.subTest(workflow=workflow, job=job):
                    limits = re.findall(r"(?m)^    timeout-minutes: (.+?)(?: #.*)?$", body)
                    if job != UNIT_JOBS[workflow]:
                        self.assertEqual(limits, [str(expected[job])])
                        continue
                    self.assertEqual(limits, [manual_timeout])
                    matrix = re.search(r"(?m)^        shard: \[([^\]]+)\]$", body)[1].split(", ")
                    rows = unit_timeout_rows(body)
                    self.assertCountEqual([member for member, _, _ in rows], matrix)
                    self.assertEqual([member for member, _, legacy in rows if legacy], ["1"])
        deployed = unit_timeouts(count, DEPLOYED_UNIT_SHARD_SECONDS, DEPLOYED_MANUAL_SHARD_1_SECONDS)
        if actual != deployed:
            self.assertEqual(actual, unit_timeouts(count, UNIT_SHARD_SECONDS, MANUAL_SHARD_1_SECONDS))

    def test_every_tooling_leg_is_estimated_below_60_percent_of_its_limit(self):
        items = re.findall(r"(?m)^            item: (\S+)$", job_bodies(workflow_text())["tooling"])
        self.assertEqual(items, list(TOOLING_LEG_SECONDS))
        self.assertEqual(REPORT_TOOLING.split(), items)
        for item, seconds in TOOLING_LEG_SECONDS.items():
            with self.subTest(item=item):
                self.assertLessEqual(seconds, TOOLING_LIMIT_SHARE * TOOLING_TIMEOUT_MINUTES * 60)

    def test_the_candidate_runs_the_ci_unit_shards_on_the_pushed_arm64_image(self):
        count, matrix = configured_shards()
        candidate = CANDIDATE.read_text(encoding="utf-8")
        body = job_bodies(candidate)["unit-arm64"]
        self.assertIn("    needs: build\n    runs-on: ubuntu-24.04-arm\n", body)
        self.assertIn('      CI_TOOLS: "."\n      UNIT_SHARDS: "%d"\n' % count, body)
        self.assertEqual(re.search(r"(?m)^        shard: \[([0-9, ]+)\]$", body)[1].split(", "), [str(n) for n in matrix])
        # the same run block as the unit job of ci.yml, byte for byte
        self.assertEqual(run_block("Run the installed product unit tests", "  unit-arm64:\n" + body),
                         run_block("Run the installed product unit tests"))
        self.assertEqual(candidate.count("      - name: Run the installed product unit tests\n"), 1)
        # the image is the pushed arm64 digest of the build job: pulled by digest, never built here
        pull = run_block("Pull the pushed arm64 image by digest", "  unit-arm64:\n" + body)
        self.assertIn("          DIGEST: ${{ needs.build.outputs.digest_arm64 }}\n"
                      "          CONFIG: ${{ needs.build.outputs.config_arm64 }}\n", body)
        self.assertIn('[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]', pull)
        self.assertIn('[[ "$CONFIG" =~ ^sha256:[0-9a-f]{64}$ ]]', pull)
        self.assertIn('ref="$IMAGE@$DIGEST"', pull)
        self.assertIn('docker pull --platform linux/arm64 "$ref"', pull)
        self.assertIn('test "$(docker image inspect --format \'{{.Id}}\' "$ref")" = "$CONFIG"', pull)
        self.assertIn('> "$RUNNER_TEMP/netops-ci-unit.iid"', pull)
        # the digest comes as a job output; the image artifact with the saved tar is never downloaded here
        self.assertNotIn("download-artifact", body)
        self.assertNotIn("docker load", body)
        self.assertNotIn(".docker.tar", body)
        build = job_bodies(candidate)["build"]
        self.assertIn("    outputs:\n      digest_arm64: ${{ steps.push.outputs.digest_arm64 }}\n"
                      "      config_arm64: ${{ steps.push.outputs.config_arm64 }}\n", build)
        push = run_block("Build and push the image by digest", "  build:\n" + build)
        self.assertIn("      - name: Build and push the image by digest\n        id: push\n", build)
        self.assertIn('echo "digest_$ARCH=$(cat "out/digest-$ARCH.txt")"', push)
        self.assertIn('echo "config_$ARCH=$(cat "out/config-$ARCH.txt")"', push)
        self.assertIn('} >> "$GITHUB_OUTPUT"', push)
        self.assertLess(push.index('grep -Eqx \'sha256:[0-9a-f]{64}\' "out/digest-$ARCH.txt"'), push.index("$GITHUB_OUTPUT"))
        # the only build is the test stage on the pulled digest (TestImage), never the product
        self.assertEqual(re.findall(r"docker build[^\n]*", body), [TEST_IMAGE_BUILD])
        self.assertNotIn("buildx", body)
        self.assertLess(body.index("Pull the pushed arm64 image by digest"), body.index("Run the installed product unit tests"))
        self.assertNotIn("unittest discover", candidate)

    @staticmethod
    def write_unit_modules(root, replacements):
        tests = root / "tests/v1"
        tests.mkdir(parents=True)
        for module in ("test_a", "test_b", "test_c"):
            (tests / (module + ".py")).write_text("""import os, unittest
class Cases(unittest.TestCase):
    def test_one(self):
        if __name__ == "test_a" and os.environ["FAULT"] == "skip":
            self.skipTest("unavailable")
    def test_two(self): pass
    def test_three(self): pass

def load_tests(loader, suite, pattern):
    part = os.getenv("NETOPS_TEST_PART")
    if part is None:
        return suite
    method = ("test_one", "test_two", "test_three")[int(part)]
    return unittest.TestSuite([Cases(method)])
""", encoding="utf-8")
        if replacements:
            (tests / "test_capture_operator.py").write_text("""import os, unittest
class CaptureOperator(unittest.TestCase):
    def test_existing_gateway_lock_is_reused_after_privilege_drop(self):
        if os.getpid() != 1:
            self.skipTest("requires the container bootstrap capabilities")
""", encoding="utf-8")
            (tests / "test_redaction_secret_class_values.py").write_text("""import unittest
class SecretClassValues(unittest.TestCase):
    def test_the_record_copy_is_current(self):
        self.skipTest("the product image holds tests/v1 without components/")
""", encoding="utf-8")
            (tests.parent / "test_installed_test_sources.py").write_text("""import os, unittest
class InstalledSkipsRunInTheSource(unittest.TestCase):
    def id(self):
        return super().id() + ("_other" if os.environ["FAULT"] == "wrong-id" else "")
    def test_the_record_copy_is_current(self): pass
""", encoding="utf-8")

    @staticmethod
    def write_unit_docker(docker):
        # Run the actual Python passed to Docker, simulating only the image, mounts and PID namespace.
        docker.write_text(r"""#!/bin/bash
set -eu -o pipefail
if [[ "$1 $2" == "image inspect" ]]; then
    echo "$5 $IMAGE_ARCH"
    exit
fi
call="$*"
while [[ "$1" != "$ref" ]]; do shift; done
shift
case "$3" in
    --tests|identity) exec python3 "$@" ;;
    source)
        [[ "$call" == *"--volume $GITHUB_WORKSPACE:/repo:ro --workdir /repo/tests "* ]]
        cd tests
        exec python3 "$@" ;;
    serve)
        [[ "$call" == *"--user 0:0 "* ]]
        cd tests/v1
        if [[ "$FAULT" == missing ]]; then exit 0; fi
        exec python3 -B -c 'import os, sys
os.getpid = lambda: 1
os.geteuid = lambda: 0
exec(sys.stdin.read())' "${@:3}" ;;
esac
unit="${@: -1}"
printf '%s\nenvironment=%s/%s\n' "$call" "${NETOPS_TEST_PART-unset}" "${NETOPS_TEST_PARTS-unset}" > "$CALLS/$unit"
echo "start $unit" >> "$EVENTS"
echo "fixture output $unit"
cd tests/v1
code=0
if [[ "$FAULT" == truncated && "$unit" == test_a ]]; then
    python3 "$@" 2>&1 | sed '/^NETOPS-UNIT \["end"/d' || code=$?
else
    python3 "$@" || code=$?
fi
echo "end $unit" >> "$EVENTS"
if [[ "$unit" == "$FAIL_MODULE" && "$FAIL_CODE" != 0 ]]; then exit "$FAIL_CODE"; fi
exit "$code"
""", encoding="utf-8")
        docker.chmod(0o700)

    def check_unit_pipeline(self, failing=0, tools_directory=".", failing_module="test_a",
                            names=("test_a", "test_b", "test_c"), workflow=WORKFLOW, fault=""):
        with tempfile.TemporaryDirectory(prefix="unit-pipeline-") as directory:
            root = Path(directory).resolve()
            release = root / tools_directory / "release"
            release.mkdir(parents=True)
            for script in ("unit_completion.py", "run_isolated_unit.sh"):
                shutil.copyfile(ROOT / "release" / script, release / script)
            replacements = "test_capture_operator" in names
            self.write_unit_modules(root, replacements)
            # the last unit (test_c) is the time-sensitive module of the shard; a unit <module>@<K>of<N> is a part
            (release / "unit_shards.py").write_text(
                "import sys\n"
                "names = %r\n"
                "if '--list' in sys.argv:\n"
                "    names = sorted({name.split('@')[0] for name in names})\n"
                "elif '--part' in sys.argv:\n"
                "    names = names[-1:] if sys.argv[sys.argv.index('--part') + 1] == 'serial' else names[:-1]\n"
                "print('\\n'.join(names))\n" % (names,), encoding="utf-8")
            temp = root / "runner-temp"
            temp.mkdir()
            (temp / "netops-ci-test.iid").write_text("sha256:" + "a" * 64 + "\n", encoding="utf-8")
            tools = root / "bin"
            tools.mkdir()
            calls = root / "calls"
            calls.mkdir()
            self.write_unit_docker(tools / "docker")
            if failing == 255:
                (tools / "nproc").write_text("#!/bin/sh\nprintf '1\\n'\n", encoding="utf-8")
                (tools / "nproc").chmod(0o700)
            arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
            environment = dict(os.environ, RUNNER_TEMP=str(temp), SHARD="1", UNIT_SHARDS="1", CALLS=str(calls),
                               CI_TOOLS=tools_directory, EVENTS=str(root / "events"), FAIL_MODULE=failing_module,
                               FAIL_CODE=str(int(failing)), GITHUB_WORKSPACE=str(root), FAULT=fault,
                               IMAGE_ARCH="other" if fault == "arch" else arch,
                               GITHUB_EVENT_NAME="workflow_dispatch" if tools_directory != "." else "push",
                               PATH=str(tools) + os.pathsep + os.environ.get("PATH", os.defpath))
            block = run_block("Run the installed product unit tests", workflow.read_text(encoding="utf-8"))
            result = subprocess.run(["bash", "-c", block], cwd=root, env=environment,
                                    capture_output=True, text=True, timeout=60)
            diagnostic = result.stdout + result.stderr
            self.assertEqual(result.returncode != 0, bool(failing or fault), diagnostic)
            self.assertEqual(sorted(os.listdir(calls)), sorted(names), diagnostic)
            logs = root / "test-logs/unit"
            for name in names:
                with self.subTest(module=name):
                    call = (calls / name).read_text(encoding="utf-8")
                    module, _, part = name.partition("@")
                    self.assertIn(" -B - run %s\n" % name, call)
                    self.assertIn("environment=%s\n" % ("/".join(part.split("of")) if part else "unset/unset"), call)
                    self.assertIn("--network none --read-only", call)
                    self.assertIn("--cap-drop ALL", call)
                    self.assertIn("--security-opt no-new-privileges --user 51000:51000", call)
                    log = (logs / (name + ".log")).read_text(encoding="utf-8")
                    self.assertIn("fixture output " + name, log)
                    if part:
                        method = ("one", "two", "three")[int(part.split("of")[0])]
                        self.assertIn(f'["success", "{module}.Cases.test_{method}"]', log)
                    code = int(failing) if name == failing_module else 0
                    if fault == "skip" and name == "test_a":
                        code = 1
                        self.assertIn("Ran 3 tests", log)
                    self.assertIn("[%s] exit=%d" % (name, code), result.stdout)
            summary = (logs / "summary.txt").read_text(encoding="utf-8")
            if fault:
                self.assertEqual(summary, "")
                reason = {"skip": "missing or unacceptable result", "truncated": "incomplete plan",
                          "arch": "image ID or architecture mismatch", "wrong-id": "replacement IDs differ",
                          "missing": "serve: missing or malformed plan"}
                self.assertIn(reason[fault], result.stderr)
            else:
                passed = sum(1 if "@" in name else 3 for name in names if name.split("@")[0] in ("test_a", "test_b", "test_c"))
                skipped = 2 if replacements else 0
                total = passed + skipped
                self.assertIn(f"shard 1/1: {len(names)} units, {total} planned, {total} started, {passed} passed, "
                              f"{skipped} skipped, {int(replacements)} source and {int(replacements)} isolated "
                              f"replacements, {total} completed", summary)
                self.assertIn(summary, result.stdout)
                if replacements:
                    for mode, name in (
                            ("source", "test_installed_test_sources.InstalledSkipsRunInTheSource.test_the_record_copy_is_current"),
                            ("serve", "test_capture_operator.CaptureOperator.test_existing_gateway_lock_is_reused_after_privilege_drop")):
                        self.assertIn(f'["success", "{name}"]', (logs / f"replacement-{mode}.log").read_text())
            # the serial module starts only after all parallel units ended, and nothing runs beside it
            events = (root / "events").read_text(encoding="utf-8").splitlines()
            self.assertEqual(events[-2:], ["start test_c", "end test_c"], events)
            self.assertEqual(sorted(events[:-2]), sorted(["%s %s" % (event, name) for name in names[:-1] for event in ("start", "end")]),
                             events)
            self.assertIn("[test_c] serial: alone after the parallel part", result.stdout)

    def test_unit_pipeline_all_modules_pass(self):
        for tools in (".", "ci-tools"):
            with self.subTest(tools=tools):
                self.check_unit_pipeline(failing=False, tools_directory=tools)

    def test_unit_pipeline_requires_complete_logs_and_the_native_image(self):
        for fault in ("skip", "truncated", "arch"):
            with self.subTest(fault=fault):
                self.check_unit_pipeline(fault=fault)

    def test_unit_pipeline_replaces_only_the_exact_skipped_ids_in_the_tested_tree(self):
        names = ("test_capture_operator", "test_redaction_secret_class_values", "test_c")
        for workflow, tools in ((WORKFLOW, "."), (WORKFLOW, "ci-tools"), (CANDIDATE, ".")):
            for fault in ("", "wrong-id", "missing"):
                with self.subTest(workflow=workflow.name, tools=tools, fault=fault):
                    self.check_unit_pipeline(tools_directory=tools, workflow=workflow, names=names, fault=fault)

    def test_unit_pipeline_failure_propagates_after_other_modules_finish(self):
        for workflow, tools in ((WORKFLOW, "."), (WORKFLOW, "ci-tools"), (CANDIDATE, ".")):
            for code in (1, 125, 255):
                with self.subTest(workflow=workflow.name, tools=tools, code=code):
                    self.check_unit_pipeline(failing=code, tools_directory=tools, workflow=workflow)

    def test_unit_pipeline_runs_every_part_of_a_split_module_with_its_part(self):
        names = ("test_a", "test_b@0of3", "test_b@2of3", "test_b@1of3", "test_c")
        self.check_unit_pipeline(failing=False, names=names)
        for code in (1, 255):
            with self.subTest(code=code):
                self.check_unit_pipeline(failing=code, failing_module="test_b@2of3", names=names)

    def test_unit_pipeline_refuses_a_malformed_part(self):
        with tempfile.TemporaryDirectory(prefix="unit-part-") as directory:
            root = Path(directory)
            (root / "test-logs" / "unit").mkdir(parents=True)
            run_module = re.search(r"(?ms)^run_module='\n(.*?)^'$", run_block("Run the installed product unit tests"))[1]
            for unit in ("test_b@xof2", "test_b@1of", "test_b@of2", "test_b@1of2;true"):
                with self.subTest(unit=unit):
                    result = subprocess.run([shutil.which("bash"), "-c", run_module, "_", unit], cwd=root, capture_output=True, text=True,
                                            timeout=60, env=dict(os.environ, PATH="/nonexistent"))
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("[%s] not a test unit" % unit, result.stdout)

    def test_unit_pipeline_failure_of_a_serial_module_fails_the_shard(self):
        for code in (1, 255):
            with self.subTest(code=code):
                self.check_unit_pipeline(failing=code, failing_module="test_c")


def dockerfile_stages(text=None):
    """(FROM line, instruction lines) of every stage of the Dockerfile, continuation lines joined, comments dropped."""
    text = DOCKERFILE.read_text(encoding="utf-8") if text is None else text
    stages = []
    for line in re.sub(r"\\\n", " ", text).splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("FROM "):
            stages.append((line, []))
        else:
            stages[-1][1].append(line)
    return stages


class TestImage(unittest.TestCase):
    """F-11: the published image has no tests; the unit layer runs in a test image built on the tested product."""

    def test_the_production_image_is_the_default_target_and_carries_no_tests(self):
        stages = dockerfile_stages()
        names = [re.search(r" AS ([a-z]+)$", line)[1] for line, _ in stages]
        self.assertEqual(names, ["base", "builder", "runtime", "test", "production"])
        froms = dict(zip(names, (line for line, _ in stages)))
        self.assertEqual(froms["test"], "FROM runtime AS test")
        # the last stage (what docker build and the candidate build publish) is the runtime stage unchanged
        self.assertEqual(stages[-1], ("FROM runtime AS production", []))
        bodies = dict(zip(names, (body for _, body in stages)))
        self.assertEqual(bodies["test"][0], "COPY tests/v1 /opt/netops/tests")
        for name in ("base", "builder", "runtime", "production"):
            with self.subTest(stage=name):
                self.assertFalse([line for line in bodies[name] if "tests" in line or "/opt/netops" in line])
        runtime = " ".join(bodies["runtime"])
        self.assertIn("pip uninstall --root-user-action=ignore --yes authlib websockets watchfiles pip", runtime)
        # the engine regression builds its tester FROM the product image: apk and venv (ensurepip) must stay
        self.assertNotIn("apk del", runtime)
        self.assertNotIn("ensurepip", runtime)
        # pip check runs while every dependency is still installed
        self.assertLess(runtime.index("pip check"), runtime.index("pip uninstall"))
        self.assertTrue(any(line.startswith("HEALTHCHECK ") for line in bodies["runtime"]))

    def test_both_unit_jobs_build_the_same_test_image_on_their_tested_product(self):
        blocks = {}
        for workflow, job in UNIT_JOBS.items():
            with self.subTest(workflow=workflow):
                text = WORKFLOW.with_name(workflow + ".yml").read_text(encoding="utf-8")
                body = job_bodies(text)[job]
                self.assertEqual(body.count("      - name: %s\n" % TEST_IMAGE_STEP), 1)
                self.assertIn("      - name: %s\n        env:\n          PRODUCT: %s\n        run: |\n"
                              % (TEST_IMAGE_STEP, TEST_IMAGE_PRODUCT[workflow]), body)
                blocks[workflow] = run_block(TEST_IMAGE_STEP, "  %s:\n" % job + body)
                self.assertEqual(blocks[workflow].count(TEST_IMAGE_BUILD), 1)
                self.assertNotIn("--pull", blocks[workflow])
                # the product iid is written before (build or pull), the unit tests read the test image after
                order = ["Run the image selftest", TEST_IMAGE_STEP, "Run the installed product unit tests"]
                if workflow == "candidate":
                    order[0] = "Pull the pushed arm64 image by digest"
                self.assertEqual(sorted(order, key=body.index), order)
                unit = run_block("Run the installed product unit tests", "  %s:\n" % job + body)
                self.assertTrue(unit.startswith('set -euo pipefail\nref="$(cat "$RUNNER_TEMP/netops-ci-test.iid")"\n'))
                self.assertNotIn("netops-ci-unit.iid", unit)
        self.assertEqual(blocks["ci"], blocks["candidate"])
        selftest = run_block("Run the image selftest")
        self.assertIn('ref="$(cat "$RUNNER_TEMP/netops-ci-unit.iid")"', selftest)

    def run_test_image_step(self, product_layers, test_layers, product_id="sha256:" + "b" * 64):
        with tempfile.TemporaryDirectory(prefix="test-image-") as directory:
            root = Path(directory)
            temp = root / "runner-temp"
            temp.mkdir()
            (temp / "netops-ci-unit.iid").write_text("sha256:" + "b" * 64 + "\n", encoding="utf-8")
            tools = root / "bin"
            tools.mkdir()
            (root / "product-layers").write_text("".join(layer + "\n" for layer in product_layers), encoding="utf-8")
            (root / "test-layers").write_text("".join(layer + "\n" for layer in test_layers), encoding="utf-8")
            docker = tools / "docker"
            docker.write_text(
                "#!/bin/bash\n"
                "printf '%s\\n' \"$*\" >> \"$ROOT/calls\"\n"
                "if [ \"$1\" = build ]; then printf 'sha256:%s' \"$(printf c%.0s {1..64})\" > \"${@: -2:1}\"; exit 0; fi\n"
                "if [[ \"$*\" == *'{{.Id}}'* ]]; then printf '%s\\n' \"$PRODUCT_ID\"; exit 0; fi\n"
                "if [ \"${@: -1}\" = \"sha256:$(printf b%.0s {1..64})\" ]; then cat \"$ROOT/product-layers\"; else cat \"$ROOT/test-layers\"; fi\n",
                encoding="utf-8")
            docker.chmod(0o700)
            environment = dict(os.environ, RUNNER_TEMP=str(temp), ROOT=str(root), PRODUCT="netops-ci-product:" + HEAD,
                               PRODUCT_ID=product_id, PATH=str(tools) + os.pathsep + os.environ.get("PATH", os.defpath))
            result = subprocess.run(["bash", "-c", run_block(TEST_IMAGE_STEP)], cwd=root, env=environment,
                                    capture_output=True, text=True, timeout=60)
            calls = (root / "calls").read_text(encoding="utf-8") if (root / "calls").exists() else ""
            return result.returncode, calls

    def test_the_test_image_must_start_with_every_layer_of_the_product(self):
        product = ["sha256:" + c * 64 for c in "123"]
        code, calls = self.run_test_image_step(product, product + ["sha256:" + "4" * 64])
        self.assertEqual(code, 0, calls)
        self.assertIn("build --target test --build-context runtime=docker-image://netops-ci-product:%s" % HEAD, calls)
        for name, layers in (("rebuilt product", ["sha256:" + "9" * 64] + product[1:] + ["sha256:" + "4" * 64]),
                             ("no test layer", product), ("missing product layer", product[:2] + ["sha256:" + "4" * 64])):
            with self.subTest(case=name):
                self.assertNotEqual(self.run_test_image_step(product, layers)[0], 0)
        # a tag that no longer names the tested product image is refused before any build
        code, calls = self.run_test_image_step(product, product + ["sha256:" + "4" * 64], product_id="sha256:" + "d" * 64)
        self.assertNotEqual(code, 0)
        self.assertEqual([call for call in calls.splitlines() if call.startswith("build")], [])


CHECKOUT_SOURCE = """      - name: Check out source
        uses: actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0 # v7.0.0
        with:
          ref: ${{ github.event_name == 'workflow_dispatch' && inputs.ref || '' }}
          persist-credentials: false
"""
CHECKOUT_TOOLS = """      - name: Check out the CI tools of this workflow revision
        if: ${{ github.event_name == 'workflow_dispatch' }}
        uses: actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0 # v7.0.0
        with:
          ref: ${{ github.sha }}
          path: ci-tools
          persist-credentials: false
"""
HEAD = "1" * 40
TAGGED = "2" * 40
REPORT_TOOLING = "root release acceptance sign-1 sign-2"


def expected_items(shards):
    return (["tooling-" + item for item in REPORT_TOOLING.split()] + ["unit-%d" % shard for shard in range(1, shards + 1)]
            + ["transfer"])


class ManualRun(unittest.TestCase):
    """workflow_dispatch tests the code of a released ref and reports the result on its commit."""

    def test_trigger_takes_a_required_ref(self):
        text = workflow_text()
        self.assertIn("  workflow_dispatch:\n    inputs:\n      ref:\n        description: Tag or commit SHA to test\n"
                      "        required: true\n        type: string\n", text)
        self.assertIn('  push:\n    branches:\n      - "**"\n    tags:\n      - "**"\n', text)
        self.assertIn("  pull_request:\n", text)

    def test_manual_jobs_test_the_input_ref_and_load_tools_from_the_workflow_revision(self):
        jobs = job_bodies()
        self.assertEqual(set(jobs), {"tooling", "unit", "transfer", "report"})
        for job in ("tooling", "unit", "transfer"):
            with self.subTest(job=job):
                body = jobs[job]
                self.assertEqual(body.count("uses: actions/checkout@"), 2)
                self.assertEqual(body.count(CHECKOUT_SOURCE), 1)
                self.assertEqual(body.count(CHECKOUT_TOOLS), 1)
                self.assertLess(body.index(CHECKOUT_SOURCE), body.index("      - name: Identify the tested commit\n"))
                # no shared matrix output: every item reports its own tested commit as an artifact
                self.assertNotIn("    outputs:\n", body)
                self.assertIn("        id: tested\n", body)
        self.assertIn("          ref: ${{ github.sha }}", jobs["report"])
        self.assertNotIn("inputs.ref", jobs["report"].split("      - name: Record")[0])

    def test_the_tested_commit_names_the_image(self):
        text = workflow_text()
        identity = run_block("Identify the tested commit")
        # GITHUB_SHA / github.sha only in the identity step (push, pull_request) of tooling, unit and transfer
        # and for the CI tools checkouts of tooling, unit, transfer and report
        self.assertEqual(text.count("GITHUB_SHA"), 3 * identity.count("GITHUB_SHA"))
        self.assertEqual(text.count("github.sha"), 4)
        build = run_block("Build the native product image from locked dependencies")
        self.assertIn('--build-arg SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"', build)
        self.assertEqual(build.count('"netops-ci-product:$TESTED_SHA"'), 2)
        self.assertEqual(text.count("      - name: Build the native product image from locked dependencies\n"), 1)
        # no engine job: the engine regression runs outside GitHub Actions on the candidate image; only the log of
        # test_engine_completion.py is read by release/execution_ids.py (--engine)
        self.assertNotIn("engine", text.replace("test_engine_completion", "").replace('--engine "$release/', ""))

    def run_identity(self, event):
        with tempfile.TemporaryDirectory(prefix="tested-commit-") as directory:
            root = Path(directory)
            git = lambda *args: subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True)
            git("init", "-q")
            (root / "file").write_text("tree\n", encoding="utf-8")
            git("add", "file")
            git("-c", "user.name=ci", "-c", "user.email=ci@example.invalid", "commit", "-q", "-m", "tree")
            head = git("rev-parse", "HEAD").stdout.strip()
            environment = dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_SHA=HEAD,
                               GITHUB_ENV=str(root / "env"), GITHUB_OUTPUT=str(root / "output"))
            result = subprocess.run(["bash", "-c", run_block("Identify the tested commit")], cwd=root, env=environment,
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return head, (root / "env").read_text(), (root / "output").read_text()

    def test_identity_is_github_sha_for_push_and_the_checked_out_commit_for_a_manual_run(self):
        for event in ("push", "pull_request"):
            with self.subTest(event=event):
                _, env, output = self.run_identity(event)
                self.assertEqual(env, "TESTED_SHA=%s\n" % HEAD)
                self.assertEqual(output, "sha=%s\n" % HEAD)
        head, env, output = self.run_identity("workflow_dispatch")
        self.assertNotEqual(head, HEAD)
        self.assertEqual(env, "TESTED_SHA=%s\n" % head)
        self.assertEqual(output, "sha=%s\n" % head)

    def test_only_the_report_job_may_write_checks(self):
        text = workflow_text()
        self.assertIn("\npermissions:\n  contents: read\n\n", text)
        self.assertEqual(text.count("checks: write"), 1)
        self.assertEqual(re.findall(r"(?m)^ *[a-z-]+: write$", text), ["      checks: write"])
        report = job_bodies(text)["report"]
        self.assertIn("    if: ${{ always() && github.event_name == 'workflow_dispatch' }}\n"
                      "    needs: [tooling, unit, transfer]\n", report)
        self.assertIn("    permissions:\n      checks: write\n      contents: read\n", report)
        self.assertIn("          GH_TOKEN: ${{ github.token }}\n", report)
        # inputs reach the shell only through the environment
        self.assertEqual(text.count("inputs.ref"), 4)
        self.assertIn("          REF: ${{ inputs.ref }}\n", report)

    def run_report(self, results, ref="v1.0.12", shards="5", extra=(), kept=(), marks=True):
        """results maps an item (tooling-<item>, unit-<n>) to the SHA it uploaded; absent = no artifact.
        Every expected item ran in attempt 2 (mark ci-ran-2-<item>) except the items in kept, which Re-run failed
        jobs kept from attempt 1 (mark ci-ran-1-<item>); marks=False: no mark at all."""
        with tempfile.TemporaryDirectory(prefix="ci-report-") as directory:
            root = Path(directory)
            tools = root / "bin"
            tools.mkdir()
            (tools / "gh").write_text(
                "#!/bin/bash\n"
                "printf '%s\\n' \"$@\" > \"$CALLS/$(ls \"$CALLS\" | wc -l)\"\n"
                "if [ \"$1 $2\" = \"api repos/owner/repo/commits/$EXPECTED_PATH\" ] && [ \"$3 $4\" = \"--jq .sha\" ]; then\n"
                "  printf '%s\\n' \"$TAGGED\"; exit 0; fi\n"
                "if [ \"$1 $2 $3 $4\" = 'api --method POST repos/owner/repo/check-runs' ]; then printf 'https://checks.invalid/1\\n'; exit 0; fi\n"
                "exit 3\n", encoding="utf-8")
            (tools / "jq").write_text(
                "#!%s\n"
                "import sys, urllib.parse\n"
                "assert sys.argv[1:3] == ['-rn', '--arg'] and sys.argv[3] == 'ref' and sys.argv[5] == '$ref | @uri', sys.argv\n"
                "print(urllib.parse.quote(sys.argv[4], safe=''))\n" % sys.executable, encoding="utf-8")
            for tool in ("gh", "jq"):
                (tools / tool).chmod(0o700)
            calls = root / "calls"
            calls.mkdir()
            # the layout of actions/download-artifact with a pattern: one directory per artifact
            for item, sha in list(results.items()) + [(name, TAGGED) for name in extra]:
                # a stored "<sha> <attempt>"; names starting with "old:" are artifacts of an earlier attempt
                old = item.startswith("old:")
                name = "ci-result-%s-%s" % ("1" if old else "2", item[4:] if old else item)
                (root / "ci-results" / name).mkdir(parents=True)
                (root / "ci-results" / name / "sha").write_text(sha + (" 1\n" if old else " 2\n"), encoding="utf-8")
            for item in expected_items(int(shards)) if marks else ():
                # actions/download-artifact: the file "attempt" in the directory of the artifact
                name = "ci-ran-%s-%s" % ("1" if item in kept else "2", item)
                (root / "ci-results" / name).mkdir(parents=True)
                (root / "ci-results" / name / "attempt").write_text(name.split("-")[2] + "\n", encoding="utf-8")
            import urllib.parse
            environment = dict(os.environ, CALLS=str(calls), TAGGED=TAGGED, EXPECTED_PATH=urllib.parse.quote(ref, safe=""),
                               GITHUB_REPOSITORY="owner/repo", GITHUB_SERVER_URL="https://server.invalid",
                               GITHUB_RUN_ID="42", ATTEMPT="2", GITHUB_STEP_SUMMARY=str(root / "summary"), REF=ref, GH_TOKEN="token",
                               UNIT_SHARDS=shards, TOOLING_ITEMS=REPORT_TOOLING,
                               PATH=str(tools) + os.pathsep + os.environ.get("PATH", os.defpath))
            result = subprocess.run(["bash", "-c", run_block("Record the result as the check run CI on the tested commit")],
                                    cwd=root, env=environment, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            made = [(calls / name).read_text().splitlines() for name in sorted(os.listdir(calls), key=int)]
            self.assertEqual(len(made), 2, made)
            post = made[1]
            fields = dict(post[index + 1].split("=", 1) for index, value in enumerate(post) if value == "-f")
            self.assertEqual(post[:4], ["api", "--method", "POST", "repos/owner/repo/check-runs"])
            self.assertEqual(fields["name"], "CI")
            self.assertEqual(fields["head_sha"], TAGGED)
            self.assertEqual(fields["status"], "completed")
            self.assertEqual(fields["details_url"], "https://server.invalid/owner/repo/actions/runs/42")
            self.assertEqual(fields["output[title]"], "CI %s for %s" % (fields["conclusion"], ref))
            self.assertIn("`%s`" % ref, "\n".join(post))
            self.assertIn("`%s`" % TAGGED, "\n".join(post))
            # the fake gh writes one argument per line, so the multi-line summary is taken from the step summary
            summary = (root / "summary").read_text().rsplit("\n\nconclusion: ", 1)[0]
            self.assertIn("output[summary]=" + summary, "\n".join(post))
            for item in expected_items(int(shards)):
                # an empty result file counts as missing
                result = results.get("old:" + item if item in kept else item) if marks else None
                state = "missing" if not result else ("success" if result == TAGGED else "other commit")
                self.assertIn("| %s | %s |" % (item, state), summary)
                if state != "success":
                    self.assertIn(item + " (" + state + ")", summary.split("missing or failed: ", 1)[1])
            self.assertIn("conclusion: " + fields["conclusion"], (root / "summary").read_text())
            return fields["conclusion"], summary

    def test_report_is_success_only_when_every_matrix_item_passed_on_the_commit_of_ref(self):
        everything = {item: TAGGED for item in expected_items(5)}
        self.assertEqual(len(everything), len(REPORT_TOOLING.split()) + 5 + 1)
        conclusion, summary = self.run_report(everything)
        self.assertEqual(conclusion, "success")
        self.assertNotIn("missing or failed", summary)
        for item in everything:
            with self.subTest(item=item, artifact="missing"):
                # a failed, cancelled or never started item uploads nothing
                results = dict(everything)
                del results[item]
                conclusion, summary = self.run_report(results)
                self.assertEqual(conclusion, "failure")
                self.assertIn("missing or failed: %s (missing)" % item, summary)
            for other in (HEAD, ""):
                with self.subTest(item=item, sha=other):
                    self.assertEqual(self.run_report(dict(everything, **{item: other}))[0], "failure")
        with self.subTest(stale="artifact of an earlier attempt"):
            # shard 1 passed in attempt 1 and failed in attempt 2: its old result must not complete the set
            results = dict(everything)
            del results["unit-1"]
            results["old:unit-1"] = TAGGED
            conclusion, summary = self.run_report(results)
            self.assertEqual(conclusion, "failure")
            self.assertIn("unit-1 (missing)", summary)
        with self.subTest(artifacts="none"):
            conclusion, summary = self.run_report({})
            self.assertEqual(conclusion, "failure")
            self.assertEqual(summary.split("missing or failed: ", 1)[1].count("(missing)"), len(everything))
        with self.subTest(artifacts="results without marks"):
            conclusion, summary = self.run_report(everything, marks=False)
            self.assertEqual(conclusion, "failure")
            self.assertEqual(summary.split("missing or failed: ", 1)[1].count("(missing)"), len(everything))

    def test_report_after_a_rerun_of_only_the_failed_signing_leg(self):
        # Re-run failed jobs: attempt 1 passed everything but tooling-sign-1; attempt 2 runs only sign-1 (and transfer,
        # which needs the tooling job) and the report. The other items keep their results of attempt 1.
        rerun = ("tooling-sign-1", "transfer")
        kept = [item for item in expected_items(5) if item not in rerun]
        results = dict({"old:" + item: TAGGED for item in kept}, **{item: TAGGED for item in rerun})
        conclusion, summary = self.run_report(results, kept=kept)
        self.assertEqual(conclusion, "success", summary)
        self.assertNotIn("missing or failed", summary)
        # sign-1 failed again: no result of attempt 2, and attempt 1 had none either
        failed = dict(results)
        del failed["tooling-sign-1"]
        conclusion, summary = self.run_report(failed, kept=kept)
        self.assertEqual(conclusion, "failure")
        self.assertIn("missing or failed: tooling-sign-1 (missing)", summary)
        # a kept item counts only with the result of its own attempt and the commit of ref
        for item in ("tooling-root", "unit-3"):
            for stale in ({"old:" + item: HEAD}, {"old:" + item: None}):
                with self.subTest(item=item, stale=stale):
                    changed = {key: value for key, value in dict(results, **stale).items() if value is not None}
                    self.assertEqual(self.run_report(changed, kept=kept)[0], "failure")

    def test_report_expects_one_result_per_configured_shard_and_no_other(self):
        # a sixth shard that never ran fails a run configured for six shards
        self.assertEqual(self.run_report({item: TAGGED for item in expected_items(5)}, shards="6")[0], "failure")
        self.assertEqual(self.run_report({item: TAGGED for item in expected_items(6)}, shards="6")[0], "success")
        conclusion, summary = self.run_report({item: TAGGED for item in expected_items(5)}, extra=("unit-6",))
        self.assertEqual(conclusion, "failure")
        self.assertIn("unit-6 (unexpected)", summary)
        # results of the removed engine jobs or of the former single tooling job are not expected
        for stale in ("engine-admin-1", "tooling"):
            with self.subTest(stale=stale):
                conclusion, summary = self.run_report({item: TAGGED for item in expected_items(5)}, extra=(stale,))
                self.assertEqual(conclusion, "failure")
                self.assertIn(stale + " (unexpected)", summary)

    def test_report_resolves_a_commit_sha_and_quotes_the_ref_in_the_api_path(self):
        everything = {item: TAGGED for item in expected_items(5)}
        self.assertEqual(self.run_report(everything, ref=TAGGED)[0], "success")
        self.assertEqual(self.run_report(everything, ref="../x?y")[0], "success")


if __name__ == "__main__":
    unittest.main()
