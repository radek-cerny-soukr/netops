"""Regression tests for the installed unit runner and host-side shard check."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

RELEASE = Path(__file__).resolve().parents[1]
SCRIPT = RELEASE / "unit_completion.py"
spec = importlib.util.spec_from_file_location("unit_completion", SCRIPT)
completion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(completion)
IMAGE = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
SAMPLE = """import unittest
class Cases(unittest.TestCase):
    def test_a(self): pass
    def test_b(self): pass
    def test_c(self): pass
"""
CAPTURE = "test_capture_operator.CaptureOperator.test_existing_gateway_lock_is_reused_after_privilege_drop"
SOURCE_ID = "test_installed_test_sources.InstalledSkipsRunInTheSource.test_the_record_copy_is_current"


class UnitCompletion(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tests = self.root / "tests/v1"
        self.tests.mkdir(parents=True)
        self.logs = self.root / "logs"
        self.logs.mkdir()
        self.env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"], ref=IMAGE)
        for variable in ("NETOPS_TEST_PART", "NETOPS_TEST_PARTS", "PYTHONPATH"):
            self.env.pop(variable, None)

    def run_sample(self, unit, source, rc, **env):
        module = unit.partition("@")[0]
        (self.tests / (module + ".py")).write_text(source, encoding="utf-8")
        result = subprocess.run([sys.executable, "-B", "-", "run", unit], input=SCRIPT.read_bytes(),
                                cwd=self.tests, env=dict(self.env, **env), timeout=30,
                                capture_output=True)
        self.assertEqual(result.returncode, rc, result.stderr)
        return result

    def record(self, unit="test_sample", source=SAMPLE, rc=0, **env):
        result = self.run_sample(unit, source, rc, **env)
        log = self.logs / (unit + ".log")
        log.write_bytes(result.stderr + result.stdout)
        return log

    def test_stdout_can_arrive_between_events_or_after_the_last_event(self):
        source = SAMPLE.replace("test_b(self): pass", 'test_b(self): print("progress", flush=True)')
        result = self.run_sample("test_sample", source, 0)
        self.assertEqual(result.stdout, b"progress\n")
        # Replay possible Docker deliveries, preserving byte order within each stream.
        err, out = result.stderr, result.stdout
        middle = err.index(b'NETOPS-UNIT ["success", "test_sample.Cases.test_b"]')
        log = self.logs / "test_sample.log"
        for delivery, merged in (
                ("late line", err + out),
                ("late newline", err[:middle - 1] + out[:-1] + err[middle - 1:] + out[-1:]),
                ("middle line", err[:middle] + out + err[middle:]),
                ("partial line", err[:middle] + out[:-1] + err[middle:] + out[-1:])):
            with self.subTest(delivery=delivery):
                log.write_bytes(merged)
                self.assertEqual(completion.check_log(log, "test_sample", completion.identity()), (3, set()))

    def test_extra_or_truncated_records_fail_even_next_to_stdout(self):
        log = self.record()
        original = log.read_bytes()
        start = original.index(b'NETOPS-UNIT ["start"')
        event = original[start:original.index(b"\n", start) + 1]
        for changed in (original[:-2], original[:-1], original + event, original + b"progress" + event,
                        original + b"progress NETOPS-UNIT {\n", original + b"NETOPS-UNIT ",
                        original[:start] + b"progress" + event + original[start:],
                        original.replace(b'"passed", 0]', b'"passed", false]')):
            with self.subTest(tail=changed[-80:]):
                log.write_bytes(changed)
                with self.assertRaises(ValueError):
                    completion.check_log(log, "test_sample", completion.identity())

    def test_load_tests_plans_each_part_before_running_it(self):
        source = SAMPLE + """
import os
def load_tests(loader, tests, pattern):
    return unittest.TestSuite([Cases("test_b" if os.environ["NETOPS_TEST_PART"] == "0" else "test_c")])
"""
        for part in ("0", "1"):
            unit = f"test_sample@{part}of2"
            log = self.record(unit, source, NETOPS_TEST_PART=part, NETOPS_TEST_PARTS="2")
            self.assertEqual(completion.check_log(log, unit, completion.identity()), (1, set()))
            self.assertIn("test_sample.Cases.test_b" if part == "0" else "test_sample.Cases.test_c", log.read_text())
            self.assertNotIn("test_sample.Cases.test_a", log.read_text())
        with self.assertRaises(ValueError):
            completion.check_log(log, "test_sample@0of2", completion.identity())

    def test_wrong_part_count_index_unsplit_environment_and_empty_part_fail(self):
        for unit, part, parts in (("test_sample@0of2", "1", "2"), ("test_sample@0of2", "0", "3"),
                                  ("test_sample@2of2", "2", "2"), ("test_sample", "0", "1")):
            with self.subTest(unit=unit, part=part):
                self.record(unit, rc=1, NETOPS_TEST_PART=part, NETOPS_TEST_PARTS=parts)
        self.record("test_sample@0of2", rc=1)
        self.record("test_sample@0of2", "import unittest", 1, NETOPS_TEST_PART="0", NETOPS_TEST_PARTS="2")

    def test_unknown_middle_skip_entirely_skipped_module_and_fixture_errors_fail(self):
        for change in (
                SAMPLE.replace("def test_b(self): pass", 'def test_b(self): self.skipTest("unavailable")'),
                SAMPLE.replace("class Cases", '@unittest.skip("unavailable")\nclass Cases'),
                SAMPLE + "def setUpModule(): raise RuntimeError()\n",
                SAMPLE + "def tearDownModule(): raise RuntimeError()\n",
                SAMPLE + "    @unittest.expectedFailure\n    def test_d(self): self.fail()\n",
                SAMPLE + "    @unittest.expectedFailure\n    def test_d(self): pass\n",
                SAMPLE + "def load_tests(*args): return unittest.TestSuite([Cases('test_a')] * 2)\n"):
            with self.subTest(case=change):
                log = self.record(source=change, rc=1)
                with self.assertRaises(ValueError):
                    completion.check_log(log, "test_sample", completion.identity())

    def test_each_event_is_required_once_in_order_even_with_a_positive_unittest_count(self):
        log = self.record()
        lines = log.read_text().splitlines()
        self.assertTrue(any(line.startswith("Ran 3 tests") for line in lines))
        self.assertEqual(completion.check_log(log, "test_sample", completion.identity()), (3, set()))

        def reject(changed):
            log.write_text("\n".join(changed) + "\n")
            with self.assertRaises(ValueError):
                completion.check_log(log, "test_sample", completion.identity())

        positions = [i for i, line in enumerate(lines) if line.startswith(completion.PREFIX)]
        for index in positions:
            with self.subTest(event=index):
                reject(lines[:index] + lines[index + 1:])
                reject(lines[:index + 1] + lines[index:])
        first, second = positions[1:3]
        swapped = lines.copy()
        swapped[first], swapped[second] = swapped[second], swapped[first]
        reject(swapped)
        reject([line.replace("test_b", "test_c") for line in lines])
        reject([*lines[:-1], completion.PREFIX + "{"])
        reject([*lines[:-1], lines[-1].replace(", 0]", ", 1]")])

    def test_a_skip_requires_the_expected_method_and_reason_and_successful_replacement(self):
        source = """import unittest
class CaptureOperator(unittest.TestCase):
    def test_existing_gateway_lock_is_reused_after_privilege_drop(self):
        self.skipTest("requires the container bootstrap capabilities")
"""
        unit = CAPTURE.split(".")[0]
        log = self.record(unit, source)
        self.assertEqual(completion.check_log(log, unit, completion.identity()), (1, {CAPTURE}))
        for invalid in (source.replace("capabilities", "access"), source.replace("CaptureOperator", "Other")):
            self.record(unit, invalid, rc=1)
        log = self.record(unit, source)
        with self.assertRaises(ValueError):
            completion.check_log(log, unit, completion.identity(), expected=[CAPTURE])

    def tools(self, directory):
        tools = self.root / directory / "release"
        tools.mkdir(parents=True, exist_ok=True)
        for file in ("unit_completion.py", "run_isolated_unit.sh", "unit_shards.py"):
            shutil.copyfile(RELEASE / file, tools / file)
        docker = self.root / "docker"
        docker.write_text(f"#!{sys.executable} -B\n" + FAKE_DOCKER)
        docker.chmod(0o700)
        return tools

    def reconcile(self, tools, rc=0, shard=1, shards=1, **env):
        result = subprocess.run(
            [sys.executable, "-B", str(tools / SCRIPT.name), "reconcile", "--units", "units", "--logs", "logs",
             "--image", IMAGE, "--source", str(self.root), "--isolated", str(tools / "run_isolated_unit.sh"),
             "--shard", str(shard), "--shards", str(shards)],
            env=dict(self.env, EXPECTED=IMAGE, ARCH=completion.architecture(), **env), cwd=self.root, timeout=30,
            capture_output=True, text=True)
        self.assertEqual(result.returncode, rc, result.stderr + result.stdout)
        return result.stdout

    def test_reconcile_checks_selected_shard_even_when_each_log_is_valid(self):
        tools = self.tools(".")
        self.record("test_a")
        self.record("test_b")
        for units in ("", "test_a\ntest_a\n", "test_a\n"):
            (self.root / "units").write_text(units)
            self.reconcile(tools, rc=1)
        (self.root / "units").write_text("test_a\ntest_b\n")
        self.reconcile(tools, rc=1, shards=2)
        self.assertIn("6 completed", self.reconcile(tools))
        (self.logs / "test_b.log").unlink()
        self.reconcile(tools, rc=1)

    def test_reconcile_counts_events_independently_of_printed_totals(self):
        tools = self.tools(".")
        (self.root / "units").write_text("test_a\ntest_b\n")
        self.record("test_a")
        log = self.record("test_b", SAMPLE.partition("    def test_b")[0])
        events = [line for line in log.read_text().splitlines() if line.startswith(completion.PREFIX)]
        for text in ("", "Ran 08 tests", "Ran x7 tests\nRan -2 tests", "Ran 0 tests"):
            with self.subTest(output=text):
                log.write_text("\n".join([text, *events, ""]))
                self.assertIn("4 planned, 4 started, 4 passed", self.reconcile(tools))

        # A plausible printed count cannot repair a missing, repeated or invalid plan.
        plan = json.loads(events[0].removeprefix(completion.PREFIX))
        invalid_logs = [events[1:], [events[0], *events]]
        for value in ([], "x7", -2):
            invalid_logs.append([completion.PREFIX + json.dumps([*plan[:-1], value]), events[-1]])
        for invalid in invalid_logs:
            with self.subTest(plan=invalid):
                log.write_text("\n".join(["Ran 1 test in 0.1s", *invalid, ""]))
                self.assertEqual(self.reconcile(tools, rc=1), "")

    def test_source_and_isolated_pair_in_both_ci_checkout_layouts(self):
        # The installed modules skip, but the approved replacement methods must actually execute.
        self.record("test_capture_operator", """import os, unittest
class CaptureOperator(unittest.TestCase):
    def id(self):
        return super().id() + ("_other" if os.getenv("FAULT") == "wrong-id" else "")

    def test_existing_gateway_lock_is_reused_after_privilege_drop(self):
        if not os.getenv("ISOLATED"):
            self.skipTest("requires the container bootstrap capabilities")
""")
        self.record("test_redaction_secret_class_values", """import unittest
class SecretClassValues(unittest.TestCase):
    def test_the_record_copy_is_current(self):
        self.skipTest("the product image holds tests/v1 without components/")
""")
        (self.root / "units").write_text("test_capture_operator\ntest_redaction_secret_class_values\n")
        source = self.root / "tests/test_installed_test_sources.py"
        source.write_text("""import unittest
class InstalledSkipsRunInTheSource(unittest.TestCase):
    def test_the_record_copy_is_current(self): pass
""")
        for directory in (".", "ci-tools"):
            tools = self.tools(directory)
            if directory == "ci-tools":
                (self.root / "release/unit_shards.py").write_text("raise SystemExit(1)")
                (self.root / "release/run_isolated_unit.sh").write_text("exit 1")
                (self.root / "ci-tools/tests").mkdir()
            with self.subTest(directory=directory):
                summary = self.reconcile(tools)
                self.assertIn("0 passed, 2 skipped, 1 source and 1 isolated replacements, 2 completed", summary)
                self.assertIn(CAPTURE, (self.logs / "replacement-serve.log").read_text())
                self.assertIn(SOURCE_ID, (self.logs / "replacement-source.log").read_text())
        for fault in ("skip", "wrong-id", "missing", "exit", "other-image", "other-arch"):
            with self.subTest(fault=fault):
                self.reconcile(tools, rc=1, FAULT=fault)
        source.unlink()
        self.reconcile(tools, rc=1)
        self.assertIn("ERROR", (self.logs / "replacement-source.log").read_text())

    def test_image_architecture_and_installed_fingerprint_must_match(self):
        tools = self.tools(".")
        log = self.record()
        (self.root / "units").write_text("test_sample\n")
        self.reconcile(tools, rc=1, ref=OTHER)
        self.reconcile(tools, rc=1, INSPECT_ID=OTHER)
        self.reconcile(tools, rc=1, INSPECT_ARCH="unknown")
        log.write_text(log.read_text().replace(completion.identity()[1], "0" * 64))
        self.reconcile(tools, rc=1)


# Execute the actual stdin program and isolated shell path without requiring a
# Docker socket in tooling CI. Only the container identity and mounts are simulated.
FAKE_DOCKER = """
import os, sys
from pathlib import Path

args = sys.argv[1:]
env = os.environ
if args[:2] == ["image", "inspect"]:
    assert args[-1] == env["EXPECTED"]
    print(env.get("INSPECT_ID", args[-1]), env.get("INSPECT_ARCH", env["ARCH"]))
    sys.exit(0)
assert args[0] == "run" and "-i" in args
image = args.index("-B") - 1
assert args[image] == env["EXPECTED"]
sys.argv = args[image + 2:]
mode = sys.argv[1]
program = sys.stdin.read()
if mode == "source":
    assert args[args.index("--user") + 1] == "51000:51000"
    assert "--cap-add" not in args
    volume = args[args.index("--volume") + 1]
    assert volume == str(Path.cwd()) + ":/repo:ro"
    os.chdir("tests")
if mode == "serve":
    assert args[args.index("--user") + 1] == "0:0"
    os.chdir("tests/v1")
    os.getpid = lambda: 1
    os.geteuid = lambda: 0
    fault = env.get("FAULT")
    if fault != "skip":
        env["ISOLATED"] = "1"
    if fault == "missing":
        sys.exit(0)
    if fault == "exit":
        sys.exit(1)
    if fault == "other-image":
        sys.argv[2] = "sha256:" + "b" * 64
    if fault == "other-arch":
        import platform
        platform.machine = lambda: "x86_64" if env["ARCH"] == "arm64" else "aarch64"
sys.path[0] = os.getcwd()
exec(program)
"""


if __name__ == "__main__":
    unittest.main()
