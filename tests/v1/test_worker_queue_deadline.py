"""A Helper request has a bounded wait for the worker's shared slot (CWE-400).

The Helper tests run the real worker, IPC and Helper engine with three simulated targets. They substitute the worker
environment, Linux overview planner and assembler, host-key scan and SSH transport. The first target waits for the test
to release it.
"""

import asyncio
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastmcp import FastMCP
from fastmcp.tools import FunctionTool

from netops import gateway, ipc, worker
from netops_core import ssh
from netops_core.audit import Recorder
from netops_helper import audit, engine, proxy, server
from test_network_overview_bridge import inventory

SLOW, FAST, THIRD = "192.0.2.10", "192.0.2.11", "192.0.2.12"
WAIT = 0.6   # queue wait limit of these tests
LIMIT = 5    # timeout_seconds of the request in the limit test
ANSWER = 4   # a refusal must come well within this many seconds (the old worker never answers)


class QueueDeadline(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from netops_helper.overview import model

        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        state = self.tmp / "state"
        directory = state / "helper"
        directory.mkdir(parents=True)
        (self.tmp / "helper").mkdir()
        inventory(directory, 3)
        self.commands, self.running, self.peak = [], 0, 0
        self.slow_started, self.release = threading.Event(), threading.Event()
        self.addCleanup(self.release.set)
        self.guard = threading.Lock()
        self.fast_delay = 0

        def plan(scope):
            return (model.ReadSpec("kernel", "kernel", ("version",)),)

        def assemble(scope, reads):
            return model.DeviceFacts({"version": "6.8"} if reads["kernel"].text else {})

        def at_ssh(host, port, login, credential, pin, command, **options):
            with self.guard:
                self.commands.append((host, command))
                self.running += 1
                self.peak = max(self.peak, self.running)
            try:
                if host == SLOW and not self.release.is_set():
                    self.slow_started.set()
                    assert self.release.wait(30)
                if host == FAST and self.fast_delay:
                    # like the real transport: a reply later than the timeout it was given is an SshError
                    limit = options.get("timeout_seconds")
                    if limit is not None and self.fast_delay > limit:
                        time.sleep(limit)
                        raise ssh.SshError("ssh to %s did not finish within %.1f seconds" % (host, limit))
                    time.sleep(self.fast_delay)
                return ssh.Result(0, b"Linux node 6.8.0-generic synthetic kernel output\n", "", "", "")
            finally:
                with self.guard:
                    self.running -= 1

        self.enterContext(patch.dict(os.environ, {}))
        self.enterContext(patch.dict(worker.UIDS, {"gateway": os.geteuid(), "helper": os.geteuid()}))
        self.enterContext(patch.object(worker, "TARGET_LOCK_GID", os.getegid()))
        self.enterContext(patch.object(worker.os, "getgroups", return_value=[os.getegid()]))
        self.enterContext(patch.object(worker, "STATE", state))
        self.enterContext(patch.object(worker, "RUNTIME", self.tmp))
        self.enterContext(patch.object(ipc, "RUNTIME", self.tmp))
        self.enterContext(patch.object(worker, "TARGET_LOCK_DIR", self.tmp / "target-locks"))
        self.enterContext(patch.object(worker, "role_environment", return_value=directory))
        self.enterContext(patch.object(proxy, "INVENTORY", directory / "inventory.json"))
        self.enterContext(patch.object(engine, "_lane_directory", return_value=self.tmp / "ssh-lanes"))
        self.enterContext(patch.object(engine.core_hostkey, "scan", return_value="test-pinned-key"))
        self.enterContext(patch.object(engine.core_ssh, "run_command", at_ssh))
        self.enterContext(patch.object(audit, "_RECORDER", Recorder(directory / "operations.jsonl", "helper")))
        self.enterContext(patch.dict(sys.modules, {"netops_helper.overview.linux": SimpleNamespace(plan=plan, assemble=assemble)}))
        self.wait = self.enterContext(patch.object(worker, "QUEUE_WAIT_SECONDS", WAIT, create=True))
        self.serving = asyncio.create_task(worker.run("helper"))
        self.addAsyncCleanup(self.stop)
        for _ in range(300):
            if (self.tmp / "helper/worker.sock").exists():
                break
            if self.serving.done():
                self.serving.result()
            await asyncio.sleep(0.01)
        self.tools = {tool["name"]: tool for tool in (await ipc.rpc("helper", {"action": "list"}))["tools"]}
        self.pending = []

    async def stop(self):
        self.release.set()
        for task in self.pending:
            task.cancel()
        await asyncio.gather(*self.pending, return_exceptions=True)
        self.serving.cancel()
        await asyncio.gather(self.serving, return_exceptions=True)

    def read(self, device, **arguments):
        """One Helper read of one device through the IPC of the gateway, started at once."""
        message = {"action": "call", "name": "network_overview", "arguments": {"targets": [device], **arguments}}
        return self.send(message)

    def ssh_read(self, device):
        """Queue one ssh_read. Closing IPC cancels the wait. Once started, this read continues if IPC closes."""
        message = {"action": "call", "name": "ssh_read",
                   "arguments": {"target": device, "platform": "linux", "query": "kernel"}}
        return self.send(message)

    def send(self, message):
        task = asyncio.create_task(ipc.rpc("helper", message))
        self.pending.append(task)
        return task

    def hosts(self):
        return [host for host, _ in self.commands]

    async def start_slow_read(self):
        slow = self.read("device-0")
        self.assertTrue(await asyncio.to_thread(self.slow_started.wait, 5), self.commands)
        return slow

    async def test_waiting_request_is_refused_in_time_and_never_runs_later(self):
        slow = await self.start_slow_read()
        started = time.monotonic()
        waiting = self.read("device-1")
        done, _ = await asyncio.wait((waiting,), timeout=ANSWER)
        self.assertTrue(done, "the request for the second device is still queued behind the slow device")
        with self.assertRaisesRegex(ipc.RoleUnavailable, "busy"):
            waiting.result()
        self.assertLess(time.monotonic() - started, ANSWER)
        self.release.set()
        self.assertFalse((await slow)["result"]["isError"])
        await asyncio.sleep(0.5)
        self.assertNotIn(FAST, self.hosts(), "a refused request was run afterwards")
        # the capacity is free again: the next request is served
        self.assertFalse((await self.read("device-1"))["result"]["isError"])
        self.assertEqual(self.hosts().count(FAST), 1)

    async def test_refusal_reaches_the_gateway_tool(self):
        slow = await self.start_slow_read()
        tool = gateway.RemoteTool(name="network_overview", role="helper",
                                  parameters=self.tools["network_overview"]["inputSchema"])
        call = asyncio.create_task(tool.run({"targets": ["device-1"]}))
        self.pending.append(call)
        done, _ = await asyncio.wait((call,), timeout=ANSWER)
        self.assertTrue(done, "the gateway tool is still waiting behind the slow device")
        with self.assertRaisesRegex(ipc.RoleUnavailable, "not executed"):
            call.result()
        self.release.set()
        await slow

    async def test_request_names_its_own_limit(self):
        with patch.object(worker, "QUEUE_WAIT_SECONDS", 30):
            slow = await self.start_slow_read()
            waiting = self.read("device-1", timeout_seconds=5)
            done, _ = await asyncio.wait((waiting,), timeout=10)
            self.assertTrue(done, "timeout_seconds of the request does not limit its wait for capacity")
            with self.assertRaisesRegex(ipc.RoleUnavailable, "busy"):
                waiting.result()
            self.release.set()
            await slow

    async def test_cancelled_waiting_request_never_runs(self):
        with patch.object(worker, "QUEUE_WAIT_SECONDS", 30):
            slow = await self.start_slow_read()
            cancelled = self.read("device-1")
            await asyncio.sleep(0.3)
            cancelled.cancel()
            await asyncio.gather(cancelled, return_exceptions=True)
            await asyncio.sleep(0.3)
            self.release.set()
            await slow
            await asyncio.sleep(0.5)
            self.assertNotIn(FAST, self.hosts(), "a cancelled request was run afterwards")
            self.assertFalse((await self.read("device-2"))["result"]["isError"])
            self.assertIn(THIRD, self.hosts())

    async def test_cancelled_waiting_ssh_read_never_runs(self):
        with patch.object(worker, "QUEUE_WAIT_SECONDS", 30):
            slow = await self.start_slow_read()
            cancelled = self.ssh_read("device-1")
            await asyncio.sleep(0.3)
            cancelled.cancel()
            await asyncio.gather(cancelled, return_exceptions=True)
            await asyncio.sleep(0.3)
            self.release.set()
            await slow
            await asyncio.sleep(0.5)
            self.assertNotIn(FAST, self.hosts(), "a cancelled request was run afterwards")
            self.assertFalse((await self.ssh_read("device-2"))["result"]["isError"])
            self.assertIn(THIRD, self.hosts())

    async def test_slow_ssh_read_does_not_hold_back_the_other_device(self):
        slow = self.ssh_read("device-0")
        self.assertTrue(await asyncio.to_thread(self.slow_started.wait, 5), self.commands)
        waiting = self.ssh_read("device-1")
        done, _ = await asyncio.wait((waiting,), timeout=ANSWER)
        self.assertTrue(done, "the request for the second device is still queued behind the slow device")
        with self.assertRaisesRegex(ipc.RoleUnavailable, "busy"):
            waiting.result()
        self.release.set()
        self.assertFalse((await slow)["result"]["isError"])
        await asyncio.sleep(0.5)
        self.assertNotIn(FAST, self.hosts())

    async def test_wait_in_the_queue_counts_against_the_request_limit(self):
        # timeout_seconds=5: about 4 s queued, then the device answers 3 s late. The run gets only what is left of the
        # limit (about 1 s), so the request ends within the limit, not 3 s after it; it ends as an ordinary timeout.
        with patch.object(worker, "QUEUE_WAIT_SECONDS", 30):
            slow = await self.start_slow_read()
            self.fast_delay = 3
            started = time.monotonic()
            waiting = self.read("device-1", timeout_seconds=5)
            await asyncio.sleep(4)
            self.release.set()
            await asyncio.wait((waiting,), timeout=LIMIT + 4)
            self.assertTrue(waiting.done(), "the request is still running long after its limit")
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, LIMIT + 0.8, "the run got the whole limit again after the wait in the queue")
            result = waiting.result()["result"]
            self.assertFalse(result["isError"])
            overview = result["structuredContent"]
            self.assertEqual(overview["status"], "partial", overview)
            self.assertEqual([item["reason"] for item in overview["devices"][0]["missing"]], ["timeout"], overview)
            await slow
            await asyncio.sleep(3)

    async def test_request_without_queue_wait_keeps_its_whole_limit(self):
        self.fast_delay = 3
        started = time.monotonic()
        result = (await self.read("device-1", timeout_seconds=5))["result"]
        self.assertGreaterEqual(time.monotonic() - started, 3)
        overview = result["structuredContent"]
        self.assertEqual([row["reachability"] for row in overview["devices"]], ["reachable"], overview)

    async def test_requests_for_one_target_keep_their_order(self):
        with patch.object(worker, "QUEUE_WAIT_SECONDS", 30):
            slow = await self.start_slow_read()
            order = []
            queued = []
            for index in range(3):
                task = self.read("device-0")
                task.add_done_callback(lambda _, index=index: order.append(index))
                queued.append(task)
                await asyncio.sleep(0.1)
            self.release.set()
            self.assertFalse((await slow)["result"]["isError"])
            for task in queued:
                self.assertFalse((await task)["result"]["isError"])
            self.assertEqual(order, [0, 1, 2])
            self.assertEqual(self.peak, 1, "reads of one target ran at the same time")
            self.assertEqual(self.hosts().count(SLOW), 4)


class SlotContract(unittest.IsolatedAsyncioTestCase):
    """worker._slot controls the Helper queue. Admin uses a plain lock. Auditor bypasses the shared lock."""

    async def test_slot_is_held_for_the_body_and_released_after_it(self):
        lock, reader = asyncio.Lock(), asyncio.StreamReader()
        async with worker._slot(lock, reader, 1):
            self.assertTrue(lock.locked())
        self.assertFalse(lock.locked())

    async def test_wait_ends_with_refusal_and_does_not_take_the_lock_later(self):
        lock, reader = asyncio.Lock(), asyncio.StreamReader()
        await lock.acquire()
        with self.assertRaises(worker._Dropped) as caught:
            async with worker._slot(lock, reader, 0.1):
                self.fail("the body ran without the slot")
        self.assertTrue(caught.exception.refused)
        lock.release()
        await asyncio.wait_for(lock.acquire(), 1)

    async def test_closed_connection_ends_the_wait_without_refusal(self):
        lock, reader = asyncio.Lock(), asyncio.StreamReader()
        await lock.acquire()
        waiting = asyncio.create_task(self.enter(lock, reader))
        await asyncio.sleep(0.05)
        reader.feed_eof()
        with self.assertRaises(worker._Dropped) as caught:
            await asyncio.wait_for(waiting, 1)
        self.assertFalse(caught.exception.refused)
        lock.release()
        await asyncio.wait_for(lock.acquire(), 1)

    async def test_connection_closed_when_the_slot_becomes_free_does_not_run_the_body(self):
        lock, reader = asyncio.Lock(), asyncio.StreamReader()
        reader.feed_eof()
        ran = []
        with self.assertRaises(worker._Dropped) as caught:
            async with worker._slot(lock, reader, 5):
                ran.append(True)
        self.assertFalse(caught.exception.refused)
        self.assertEqual(ran, [])
        self.assertFalse(lock.locked())

    async def test_cancelled_wait_leaves_the_lock_free(self):
        lock, reader = asyncio.Lock(), asyncio.StreamReader()
        await lock.acquire()
        waiting = asyncio.create_task(self.enter(lock, reader))
        await asyncio.sleep(0.05)
        waiting.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await waiting
        lock.release()
        await asyncio.wait_for(lock.acquire(), 1)

    async def test_handler_cancelled_after_the_lock_was_taken_leaves_it_free(self):
        # the capacity is granted, the handler is cancelled while the slot still settles its two tasks
        class SlowToCancel:
            async def read(self, count):
                try:
                    await asyncio.sleep(30)
                except asyncio.CancelledError:
                    await asyncio.sleep(0.3)
                    raise
        lock = asyncio.Lock()
        entering = asyncio.create_task(self.enter(lock, SlowToCancel()))
        await asyncio.sleep(0.1)
        entering.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await entering
        self.assertFalse(lock.locked(), "a cancelled request kept the lock of the role")
        await asyncio.wait_for(lock.acquire(), 1)

    @staticmethod
    async def enter(lock, reader):
        async with worker._slot(lock, reader, 5):
            pass


class _GatedList(FastMCP):
    """A real FastMCP server whose first tool listing waits for the test (the operation that holds the worker)."""
    def __init__(self, gated=True):
        super().__init__("gated")
        self.add_tool(FunctionTool.from_function(lambda: "ok", name="ping"))
        self.gate = asyncio.Event()
        self.entered = []
        self.first = gated

    async def list_tools(self, *arguments, **options):
        self.entered.append(time.monotonic())
        if self.first:
            self.first = False
            await self.gate.wait()
        return await super().list_tools(*arguments, **options)


class OtherRoles(unittest.IsolatedAsyncioTestCase):
    """Admin and Auditor keep the behaviour they had before the Helper queue limit (real worker.run, real socket)."""

    async def serve(self, role):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        directory = self.tmp / "state" / role
        directory.mkdir(parents=True)
        (self.tmp / role).mkdir()
        self.module = SimpleNamespace(mcp=_GatedList(), delegated_mcp=_GatedList(gated=False), configure=lambda **options: None)
        self.enterContext(patch.dict(os.environ, {}))
        self.enterContext(patch.dict(worker.UIDS, {"gateway": os.geteuid(), role: os.geteuid()}))
        self.enterContext(patch.object(worker, "TARGET_LOCK_GID", os.getegid()))
        self.enterContext(patch.object(worker.os, "getgroups", return_value=[os.getegid()] if role in worker.TARGET_LOCK_ROLES else []))
        self.enterContext(patch.object(worker, "RUNTIME", self.tmp))
        self.enterContext(patch.object(ipc, "RUNTIME", self.tmp))
        self.enterContext(patch.object(worker, "role_environment", return_value=directory))
        self.enterContext(patch.object(worker, "auditor_settings", return_value=worker.AUDITOR_DEFAULTS))
        self.enterContext(patch.object(worker, "admin_devices", return_value=False))
        self.enterContext(patch.object(worker.importlib, "import_module", return_value=self.module))
        self.enterContext(patch.object(worker, "QUEUE_WAIT_SECONDS", 0.3, create=True))
        self.serving = asyncio.create_task(worker.run(role))
        self.pending = []
        self.addAsyncCleanup(self.stop)
        for _ in range(300):
            if (self.tmp / role / "worker.sock").exists():
                break
            if self.serving.done():
                self.serving.result()
            await asyncio.sleep(0.01)

    async def stop(self):
        self.module.mcp.gate.set()
        await asyncio.gather(*self.pending, return_exceptions=True)
        self.serving.cancel()
        await asyncio.gather(self.serving, return_exceptions=True)

    def ask(self, role, **arguments):
        task = asyncio.create_task(ipc.rpc(role, {"action": "list", **arguments}))
        self.pending.append(task)
        return task

    async def test_admin_waits_for_the_shared_lock_without_a_limit(self):
        await self.serve("admin")
        first = self.ask("admin")
        await asyncio.sleep(0.2)
        entered = len(self.module.mcp.entered)
        second = self.ask("admin")
        await asyncio.sleep(1.2)   # four times the queue limit of the Helper
        self.assertFalse(second.done(), "the Admin request did not wait for the shared lock: %r" % (
            second.exception() if second.done() and not second.cancelled() else second))
        self.assertEqual(len(self.module.mcp.entered), entered, "the Admin operations ran at the same time")
        self.module.mcp.gate.set()
        for answer in (await first, await second):
            self.assertEqual([tool["name"] for tool in answer["tools"]], ["ping"])
        self.assertGreater(len(self.module.mcp.entered), entered)

    async def test_auditor_is_not_queued(self):
        await self.serve("auditor")
        first = self.ask("auditor")
        await asyncio.sleep(0.2)
        second = await asyncio.wait_for(self.ask("auditor"), 3)
        self.assertEqual([tool["name"] for tool in second["tools"]], ["ping", "ping"])
        self.assertFalse(first.done())
        self.module.mcp.gate.set()
        await first


if __name__ == "__main__":
    unittest.main()
