"""An interrupted signing suite leaves neither its PowerShell container nor its temporary directory behind."""
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

TOOL_TESTS = Path(__file__).resolve().with_name("test_sign_tool.py")
spec = importlib.util.spec_from_file_location("sign_tool_fixture", TOOL_TESTS)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def containers(directory):
    """IDs of the running containers that mount the data of a suite in this temporary directory."""
    return [found for data in Path(directory).glob("sign-suite-*/data")
            for found in subprocess.check_output(["docker", "ps", "-q", "--no-trunc", "--filter", f"volume={data}"],
                                                 text=True, timeout=60).split()]


class SignInterrupt(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(tempfile.TemporaryDirectory(prefix="signint-", ignore_cleanup_errors=True))

    def start(self, workers, *tests):
        env = dict(os.environ, TMPDIR=self.directory, NETOPS_SIGN_TEST_WORKERS=str(workers))
        env.pop(fixture.PART, None)
        # A session of its own: the signal reaches the started process alone, as from a CI runner or kill.
        # A background shell starts its commands with SIGINT ignored; the suite must see it.
        process = subprocess.Popen([sys.executable, "-B", str(TOOL_TESTS), *tests], env=env, start_new_session=True,
                                   preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait, 30)
        self.addCleanup(process.kill)
        return process

    def interrupt(self, number, workers):
        process = self.start(workers)
        deadline = time.monotonic() + 240
        while len(found := containers(self.directory)) < workers:
            self.assertIsNone(process.poll(), "the suite ended before the interrupt")
            self.assertLess(time.monotonic(), deadline, "the suite started no container")
            time.sleep(0.1)
        for container in found:
            self.addCleanup(subprocess.run, ["docker", "rm", "-f", container], capture_output=True, timeout=60)
        process.send_signal(number)
        self.assertNotEqual(process.wait(120), 0)
        running = subprocess.check_output(["docker", "ps", "-q", "--no-trunc"], text=True, timeout=60).split()
        self.assertEqual(sorted(set(found) & set(running)), [])
        self.assertEqual(os.listdir(self.directory), [])

    def test_ctrl_c_removes_the_container_and_the_directory(self):
        self.interrupt(signal.SIGINT, 1)

    def test_termination_of_a_parallel_run_removes_every_container_and_directory(self):
        self.interrupt(signal.SIGTERM, 2)

    def test_a_later_run_removes_the_directory_of_a_killed_run_only(self):
        killed, running, backup = (Path(self.directory, "sign-suite-" + name)
                                   for name in ("killed", "running", "backup"))
        for path in (killed, running, backup):
            (path / "data").mkdir(parents=True)
        for path in (killed, running):
            (path / ".netops-sign-suite").write_text("temporary directory of test_sign_tool.py\n")
        old = time.time() - 3 * fixture.CONTAINER_SECONDS
        for path in (killed, backup):  # the backup of somebody else is as old, but has no mark
            os.utime(path, (old, old))
        self.assertEqual(self.start(1, "SignTool.test_release_type_required").wait(240), 0)
        self.assertEqual(sorted(os.listdir(self.directory)), [backup.name, running.name])

    def test_a_container_of_another_run_with_the_same_name_is_kept(self):
        suite = type("Suite", (fixture.SignTool,), {})
        self.addCleanup(suite.doClassCleanups)
        suite.setUpClass()
        foreign = subprocess.check_output(
            ["docker", "run", "--rm", "-d", "--name", suite.data.parent.name, "--network", "none",
             "--entrypoint", "/bin/sleep", fixture.PWSH, "300"], text=True, timeout=240).strip()
        self.addCleanup(subprocess.run, ["docker", "rm", "-f", foreign], capture_output=True, timeout=60)
        with self.assertRaises(subprocess.CalledProcessError):
            suite.signing_container()
        suite.doClassCleanups()
        self.assertEqual(suite.tearDown_exceptions, [])
        running = subprocess.check_output(["docker", "ps", "-q", "--no-trunc"], text=True, timeout=60).split()
        self.assertIn(foreign, running)


def load_tests(loader, tests, pattern):
    # the same part (NETOPS_SIGN_TEST_PART) as test_sign_tool.py
    return fixture.load_tests(loader, tests, pattern)


if __name__ == "__main__":
    unittest.main()
