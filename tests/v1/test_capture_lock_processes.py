"""The capture overlap lock between separate processes.

Each run is a separate interpreter. The holder is a real `netops capture` run (`capture.main`) whose client blocks
until the test releases it, so it keeps the lock for as long as the test needs. The contender is the real command
line (`netops.launcher`) with an unusable endpoint: a run that gets the lock fails at the client stage with
`gateway_unavailable`, a run that does not get it ends with `capture_running` without calling the Helper.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

# A real capture run that holds its lock until its standard input closes.
HOLDER = r"""
import sys
from types import SimpleNamespace
from netops import capture

class Blocking:
    def __init__(self, args, timeout):
        pass
    def __enter__(self):
        sys.stderr.write("holding\n")
        sys.stderr.flush()
        sys.stdin.read()
        raise OSError("released by the test")
    def __exit__(self, *exc):
        return False

kind, lock_file = sys.argv[1], sys.argv[2] or None
args = SimpleNamespace(kind=kind, lock_file=lock_file, endpoint="https://netops.example/mcp", ca=None,
                       token_file=None, target=None, inventory_group=None, kinds=None)
raise SystemExit(capture.main(args, client_factory=Blocking))
"""

CLI = "from netops.launcher import main; raise SystemExit(main())"


class CaptureLockProcesses(unittest.TestCase):
    def setUp(self):
        # TMPDIR (tempfile) decides where every lock of this test lives.
        self.directory = Path(tempfile.mkdtemp(prefix="capture-lock-"))
        self.addCleanup(self._remove)
        self.env = dict(os.environ, XDG_RUNTIME_DIR=str(self.directory))
        self.holders = []

    def _remove(self):
        for holder in self.holders:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=30)
            for stream in (holder.stdin, holder.stdout, holder.stderr):
                if stream and not stream.closed:
                    stream.close()
        for entry in self.directory.iterdir():
            entry.unlink()
        self.directory.rmdir()

    def hold(self, kind, lock_file=None, *, program=HOLDER, timeout=30):
        holder = subprocess.Popen(
            [sys.executable, "-B", "-c", program, kind, str(lock_file or "")], env=self.env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.holders.append(holder)
        # The client starts only after the lock was taken.
        with ThreadPoolExecutor(max_workers=1) as reader:
            try:
                line = reader.submit(holder.stderr.readline).result(timeout=timeout)
            except TimeoutError:
                holder.kill()
                holder.wait(timeout=30)
                self.fail("holder timed out before confirming the lock")
        self.assertEqual(line, "holding\n", holder.stdout.read() if holder.poll() is not None else "")
        return holder

    def test_partial_holder_line_times_out_and_stops_process(self):
        partial = "import sys, time; sys.stderr.write('holding'); sys.stderr.flush(); time.sleep(2)"
        with self.assertRaisesRegex(AssertionError, "holder timed out"):
            self.hold("state", program=partial, timeout=0.5)
        self.assertIsNotNone(self.holders[-1].poll())

    def release(self, holder):
        holder.stdin.close()
        out = holder.stdout.read()
        self.assertEqual(holder.wait(timeout=30), 1)
        self.assertEqual(json.loads(out)["reason"], "gateway_unavailable")

    def run_cli(self, kind, lock_file=None):
        command = [sys.executable, "-B", "-c", CLI, "capture", "--kind", kind,
                   "--endpoint", "invalid", "--ca", "unused", "--token-file", "unused"]
        if lock_file:
            command += ["--lock-file", str(lock_file)]
        result = subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1, result.stderr)
        return json.loads(result.stdout)

    def test_second_process_with_the_same_lock_file_waits_for_the_first(self):
        lock = self.directory / "capture-instance-a-state.lock"
        holder = self.hold("state", lock)
        # A second process with the same file does not get the lock and does not call the Helper.
        self.assertEqual(self.run_cli("state", lock),
                         {"kind": "state", "status": "failed", "units": [], "reason": "capture_running"})
        # The same file reached through another path name is the same lock.
        link = self.directory / "same-file.lock"
        os.link(lock, link)
        self.assertEqual(self.run_cli("state", link)["reason"], "capture_running")
        self.release(holder)
        # After the first process ended, the next run gets the lock.
        self.assertEqual(self.run_cli("state", lock)["reason"], "gateway_unavailable")
        self.assertTrue(lock.is_file())

    def test_independent_instance_or_kind_with_its_own_file_runs_concurrently(self):
        holder = self.hold("state", self.directory / "capture-instance-a-state.lock")
        # Another instance of the same kind and another kind of the same instance use their own files.
        for kind, name in (("state", "capture-instance-b-state.lock"), ("config", "capture-instance-a-config.lock")):
            with self.subTest(kind=kind, lock=name):
                self.assertEqual(self.run_cli(kind, self.directory / name)["reason"], "gateway_unavailable")
        # Holding them did not release or replace the first lock.
        self.assertEqual(self.run_cli("state", self.directory / "capture-instance-a-state.lock")["reason"],
                         "capture_running")
        self.release(holder)

    def test_default_lock_on_one_host_is_per_kind(self):
        default = self.directory / ("netops-capture-state-%d.lock" % os.getuid())
        holder = self.hold("state")
        self.assertTrue(default.is_file())
        self.assertEqual(self.run_cli("state")["reason"], "capture_running")
        # The explicit path of the default file is the same lock.
        self.assertEqual(self.run_cli("state", default)["reason"], "capture_running")
        self.assertEqual(self.run_cli("config")["reason"], "gateway_unavailable")
        self.release(holder)
        self.assertEqual(self.run_cli("state")["reason"], "gateway_unavailable")


if __name__ == "__main__":
    unittest.main()
