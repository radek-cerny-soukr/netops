"""Every snapshot names its failed condition, is not slowed by its own host process, and waits for a half-finished runc exec."""
import copy
import gc
import math
import os
import subprocess
import sys
import time
from pathlib import Path
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import collect_health_bootstrap_trace as col
import health_bootstrap_profile as profile
import test_health_bootstrap_collector as loop
import test_health_bootstrap_profile as base
import test_redteam_process_profile as red
from test_health_bootstrap_namespace_scope import scope_fixture

BUDGET = {"reason": "namespace-snapshot-budget-exceeded"}


class SnapshotVerdict(unittest.TestCase):
    def setUp(self):
        self.trace = scope_fixture(base.observed_fixture(base.fixture()), outside=True)
        self.sample = self.trace["samples"][1]

    def reason(self, trace=None):
        result = profile.assess_trace(self.trace if trace is None else trace, require_scope=True)
        self.assertIs(result["passed"], False)
        return result["reason"]

    def slow(self, seconds, *failures):
        self.sample["read_started_at"] = self.sample["time"] - seconds
        self.sample["failures"] = list(failures)
        self.sample["scope"]["closed"] = not failures

    def test_closed_snapshot_within_the_limit_passes(self):
        self.sample["read_started_at"] = self.sample["time"] - .199
        self.assertIs(profile.assess_trace(self.trace, require_scope=True)["passed"], True)

    def test_slow_snapshot_reports_measured_time_and_limit(self):
        for failures in ((), (BUDGET,), (BUDGET, BUDGET)):
            with self.subTest(failures=len(failures)):
                self.slow(.2134, *failures)
                self.assertEqual(self.reason(), "namespace-snapshot-over-budget-214ms-limit-200ms")

    def test_the_limit_itself_is_unchanged(self):
        self.slow(.2004)
        self.assertEqual(self.reason(), "namespace-snapshot-over-budget-201ms-limit-200ms")

    def test_open_snapshot_within_the_limit_reports_only_that(self):
        self.sample["scope"]["closed"] = False
        self.sample["failures"] = [{"pid": 4242, "reason": "unclassified-transient-process"}]
        self.assertEqual(self.reason(), "namespace-snapshot-not-closed")
        for value in (None, 1, "true"):
            with self.subTest(closed=value):
                self.sample["scope"]["closed"] = value
                self.assertEqual(self.reason(), "namespace-snapshot-not-closed")

    def test_both_conditions_are_reported_together(self):
        for failures in ([BUDGET, {"pid": 4242, "reason": "unclassified-transient-process"}], [], None):
            with self.subTest(failures=failures):
                self.slow(.3)
                self.sample["failures"] = failures
                self.sample["scope"]["closed"] = False
                self.assertRegex(self.reason(), "^namespace-snapshot-over-budget-30[01]ms-limit-200ms-and-not-closed$")

    def test_reversed_clock_and_invalid_clock_are_refused(self):
        self.slow(-.01)
        self.assertEqual(self.reason(), "namespace-snapshot-clock-reversed")
        self.sample["read_started_at"] = math.nan
        self.assertEqual(self.reason(), "invalid-clock")

    def test_unknown_process_and_incomplete_inventory_are_still_refused(self):
        trace = copy.deepcopy(self.trace)
        trace["samples"][1]["scope"]["inventories"][0]["cgroup_pids"].append(999)
        self.assertEqual(self.reason(trace), "cgroup-process-unclassified")
        trace = copy.deepcopy(self.trace)
        trace["samples"][1]["processes"][1]["argv"] = ["/bin/sh"]
        trace["samples"][1]["scope"]["observed_processes"][1]["argv"] = ["/bin/sh"]
        self.assertEqual(self.reason(trace), "unknown-observed-command")
        trace = copy.deepcopy(self.trace)
        trace["samples"][1]["scope"]["inventories"][0]["complete"] = False
        self.assertEqual(self.reason(trace), "namespace-inventory-authority-or-read-failed")


class PublicReport(unittest.TestCase):
    def test_the_report_names_the_failed_condition_and_no_process_data(self):
        for closed, elapsed, expected in ((True, .2134, "namespace-snapshot-over-budget-214ms-limit-200ms"),
                                          (False, .1, "namespace-snapshot-not-closed")):
            with self.subTest(expected=expected):
                trace = red.valid_trace()
                sample = trace["samples"][1]
                sample["read_started_at"] = sample["time"] - elapsed
                sample["scope"]["closed"] = closed
                sample["failures"] = [] if closed else [{"pid": 4242, "reason": "unclassified-transient-process"}]
                assessment = profile.assess_trace(trace, require_scope=True)
                item, _ = red.ProcessProfileInvocation.invoke(self, {"assessment": assessment, "samples": trace["samples"]}, rc=1)
                self.assertEqual(item[2], "FAIL")
                self.assertTrue(item[3].endswith("; reason=" + expected), item[3])
                self.assertNotIn("4242", item[3])
                self.assertNotIn("transient", item[3])


class CollectionPauses(unittest.TestCase):
    """The real collect() loop: allocation inside a snapshot must not start a garbage collection there."""

    def setUp(self):
        loop.CollectLoop.setUp(self)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(gc.enable if gc.isenabled() else gc.disable)
        gc.enable()
        self.pauses, self.sampling = 0, False
        gc.callbacks.append(self.on_gc)
        self.addCleanup(gc.callbacks.remove, self.on_gc)

    def on_gc(self, phase, info):
        if phase == "start" and self.sampling:
            self.pauses += 1

    def allocating_sample(self, *args, **kwargs):
        self.sampling = True
        try:
            row = loop.CollectLoop.empty_sample()
            row["ballast"] = [[i] for i in range(20000)]
            return row
        finally:
            self.sampling = False

    def test_no_garbage_collection_inside_a_snapshot(self):
        trace = loop.CollectLoop.collect(self, self.allocating_sample, [dict(loop.RUNTIME), dict(loop.RUNTIME)])
        self.assertNotIn("collector_error", trace)
        self.assertGreater(len(trace["samples"]), 20)
        self.assertEqual(self.pauses, 0)
        self.assertTrue(gc.isenabled())

    def test_the_end_is_recorded_before_the_postponed_collection(self):
        resumed, enable = [], gc.enable

        def resume():
            resumed.append(col.clock())
            enable()

        with mock.patch.object(col.gc, "enable", side_effect=resume):
            trace = loop.CollectLoop.collect(self, self.allocating_sample, [dict(loop.RUNTIME), dict(loop.RUNTIME)])
        self.assertEqual(len(resumed), 1)
        self.assertLess(trace["samples"][-1]["time"], trace["end"])
        self.assertLess(trace["end"], resumed[0])

    def test_garbage_collection_is_restored_after_an_error_and_never_forced_on(self):
        loop.CollectLoop.collect(self, col.EvidenceError("process-race"), [dict(loop.RUNTIME)])
        self.assertTrue(gc.isenabled())
        gc.disable()
        loop.CollectLoop.collect(self, loop.CollectLoop.empty_sample, [dict(loop.RUNTIME), dict(loop.RUNTIME)])
        self.assertFalse(gc.isenabled())


class Scheduling(unittest.TestCase):
    """Only the sampling runs under the real-time policy, which needs root; a refusal leaves the collection as it was."""

    def setUp(self):
        self.before = (os.sched_getscheduler(0), os.sched_getparam(0).sched_priority)
        loop.CollectLoop.setUp(self)
        self.addCleanup(self.tmp.cleanup)
        self.seen = set()

    def sample(self, *args, **kwargs):
        self.seen.add(os.sched_getscheduler(0))
        return loop.CollectLoop.empty_sample()

    def after(self):
        return os.sched_getscheduler(0), os.sched_getparam(0).sched_priority

    @unittest.skipUnless(os.geteuid() == 0, "the collector and this policy need root")
    def test_sampling_uses_the_policy_and_restores_it(self):
        loop.CollectLoop.collect(self, self.sample, [dict(loop.RUNTIME), dict(loop.RUNTIME)])
        self.assertEqual(self.seen, {os.SCHED_RR | os.SCHED_RESET_ON_FORK})
        self.assertEqual(self.after(), self.before)
        loop.CollectLoop.collect(self, col.EvidenceError("process-race"), [dict(loop.RUNTIME)])
        self.assertEqual(self.after(), self.before)

    def test_a_refused_policy_does_not_stop_the_collection(self):
        with mock.patch.object(col.os, "sched_setscheduler", side_effect=PermissionError(1, "refused")):
            trace = loop.CollectLoop.collect(self, self.sample, [dict(loop.RUNTIME), dict(loop.RUNTIME)])
        self.assertNotIn("collector_error", trace)
        self.assertEqual(self.seen, {self.before[0]})
        self.assertEqual(self.after(), self.before)


KEY, CGROUP = (200, 10100), base.observed_fixture(base.fixture())["cgroup"]
HEALTH, RUNC = tuple(base.HEALTH), ("runc", "init")
ZERO = {"uids": [0] * 4, "gids": [0] * 4, "groups": [], "nnp": 1, "caps": dict.fromkeys(profile.CAPS, 0)}


def child(seconds):
    return subprocess.Popen([sys.executable, "-c", "import time; print(flush=True); time.sleep(%r)" % seconds],
                            stdout=subprocess.PIPE)


class HalfFinishedExec(unittest.TestCase):
    """Real processes and pidfds; only what /proc says about the synthetic health process is supplied."""

    def start(self, seconds):
        process = child(seconds)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        process.stdout.readline()
        return process

    def handle(self, seconds=30):
        pidfd = os.pidfd_open(self.start(seconds).pid, 0)
        self.addCleanup(os.close, pidfd)
        return {"key": KEY, "directory": 11, "pidfd": pidfd, "evidence": {}}

    def test_waiting_for_a_parent_ends_with_its_exit_and_is_bounded(self):
        process = self.start(30)
        started = time.monotonic()
        col.await_parent_exit(process.pid)
        self.assertGreaterEqual(time.monotonic() - started, .009)
        process.kill()
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
        with mock.patch.object(col.os, "close", side_effect=os.close) as closed:
            col.await_parent_exit(process.pid)
        self.assertEqual(closed.call_count, 1)
        process.wait()
        col.await_parent_exit(process.pid)

    def read_health(self, handle, commands, previous=None):
        said = list(commands)

        def command(pid):
            value = said.pop(0) if len(said) > 1 else said[0]
            if value is None:
                raise col.EvidenceError("empty-process-command")
            return value

        with mock.patch.object(col, "check_binding"), mock.patch.object(col, "proc_stat", return_value=(KEY, 90)), \
                mock.patch.object(col, "command", side_effect=command), mock.patch.object(col, "identity_maps"), \
                mock.patch.object(col, "permissions_at", return_value=ZERO), \
                mock.patch.object(col, "cgroup_path", return_value=CGROUP):
            return col.process(KEY[0], CGROUP, 90, base.CID, base.runtime_fixture(), handle, previous, {})

    def test_first_seen_process_inside_exec_is_read_when_its_command_appears(self):
        for empty in (1, 2, 3):
            with self.subTest(empty=empty):
                row = self.read_health(self.handle(), [None] * empty + [HEALTH])
                self.assertEqual(row["argv"], list(HEALTH))
                self.assertEqual(row["command_wait"]["reads"], empty)
        self.assertNotIn("command_wait", self.read_health(self.handle(), [HEALTH]))

    def test_lasting_empty_unknown_exited_or_already_known_process_is_refused(self):
        exited = self.handle(0)
        deadline = time.monotonic() + 5
        while not col.pidfd_events(exited["pidfd"]) and time.monotonic() < deadline:
            time.sleep(.01)
        known = {"argv": list(HEALTH), "uids": [0] * 4}
        for name, handle, commands, previous, reason in (
                ("lasting", self.handle(), [None], None, "empty-process-command"),
                ("exited", exited, [None, HEALTH], None, "empty-process-command"),
                ("known", self.handle(), [None, HEALTH], known, "empty-process-command"),
                ("unknown", self.handle(), [None, ("/bin/sh",)], None, "unknown-process-command-suppressed")):
            with self.subTest(name=name), self.assertRaises(col.EvidenceError) as caught:
                self.read_health(handle, commands, previous)
            self.assertEqual(caught.exception.args, (reason,))

    def capture(self, exits_after):
        """sample() meets a health process whose runc parent is still exiting; the parent is a real process."""
        parent = self.start(exits_after)
        health = base.root_health()
        health.update(read_started_at=100.0, read_finished_at=100.0, binding={"synthetic": True})

        def read_process(*args):
            if not self.gone(parent.pid):
                raise col.RuntimeExecTransition("runtime-exec-transition-parent-exited",
                                                {"key": list(KEY), "first_argv": list(HEALTH), "first_parent": parent.pid})
            return copy.deepcopy(health)

        handle = {"key": KEY, "directory": 11, "pidfd": 12, "evidence": health["binding"]}
        with mock.patch.object(col, "members", return_value={200}), mock.patch.object(col, "proc_stat", return_value=(KEY, 90)), \
                mock.patch.object(col, "process", side_effect=read_process), \
                mock.patch.object(col, "shim", return_value={}), mock.patch.object(col, "cgroup_path", return_value=CGROUP):
            return col.sample(None, CGROUP, KEY, 90, base.CID, {}, base.runtime_fixture(), {KEY: handle}, 99.9)

    @staticmethod
    def gone(pid):
        with open("/proc/%d/stat" % pid) as stream:
            return stream.read().rsplit(")", 1)[1].split()[0] == "Z"

    def test_health_read_waits_for_the_exiting_parent_within_the_same_three_retries(self):
        result = self.capture(.005)
        self.assertEqual(result["failures"], [])
        self.assertLessEqual(len(result["processes"][0]["exec_transitions"]), 3)
        result = self.capture(30)
        self.assertEqual([item["reason"] for item in result["failures"]], ["runtime-exec-transition-limit"])
        self.assertEqual(len(result["failures"][0]["attempts"]), 4)
        self.assertIs(result["complete"], False)

    def runc_retry(self, exits_after):
        parent = self.start(exits_after)
        inode = mock.Mock(st_dev=88, st_ino=1002)

        def stat_at(directory, pid):
            return KEY, (90 if self.gone(parent.pid) else parent.pid)

        with mock.patch.object(col, "check_binding"), mock.patch.object(col, "stat_at", side_effect=stat_at), \
                mock.patch.object(col.os, "stat", return_value=inode), mock.patch.object(col, "command", return_value=RUNC), \
                mock.patch.object(col, "cgroup_at", return_value=CGROUP), mock.patch.object(col, "identity_maps"), \
                mock.patch.object(col, "shim", return_value={"key": [90, 900]}), \
                mock.patch.object(col, "runtime_parent", side_effect=col.RuntimeParentExited("runtime-parent-exited")):
            return col.runtime_parent_after_enoent({"key": KEY, "directory": 11}, KEY, 90, base.CID, {}, CGROUP, [88, 1002])

    def test_runc_init_read_waits_for_the_exiting_parent_within_its_limits(self):
        parent_pid, parent, proof, retry = self.runc_retry(.005)
        self.assertEqual((parent_pid, parent, proof), (90, (90, 900), None))
        self.assertLessEqual(len(retry["reads"]), 3)
        self.assertLessEqual(retry["read_finished_at"] - retry["read_started_at"], .05)
        with self.assertRaisesRegex(col.EvidenceError, "runtime-parent-retry-exhausted"):
            self.runc_retry(30)


class CommandWaitProfile(unittest.TestCase):
    def assess(self, first=True, **change):
        trace = base.observed_fixture(base.external_fixture())
        seen, target = set(), None
        for sample in trace["samples"]:
            for row in sample["processes"]:
                key = tuple(row["key"])
                if (key not in seen) is first and target is None and (first or key in seen):
                    target = row
                seen.add(key)
        target["command_wait"] = {"reads": 1, "read_started_at": target["read_started_at"],
                                  "read_finished_at": target["read_finished_at"], **change}
        return profile.assess_trace(trace)

    def test_recorded_wait_is_checked(self):
        self.assertIs(self.assess()["passed"], True, self.assess())
        for change in ({"reads": 0}, {"reads": 4}, {"reads": True}, {"read_started_at": 1.0}, {"read_finished_at": 1e9}, {"first": False}):
            with self.subTest(change=change):
                self.assertEqual(self.assess(**change), {"passed": False, "reason": "unverified-command-wait"})


if __name__ == "__main__":
    unittest.main()
