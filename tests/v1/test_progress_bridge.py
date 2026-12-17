"""The Helper worker supplies the gateway's progress sink only for the call that asked."""

import asyncio
import json
import unittest
from types import SimpleNamespace

from netops import gateway, ipc, worker
from netops_core import tools as progress


class Proxy:
    emitted = None
    session_secrets = {}
    transport_secrets = ()

    def request(self, raw):
        return raw

    def response(self, raw):
        return raw


class Server:
    def __init__(self):
        self.seen = []

    async def call_tool(self, name, arguments):
        self.seen.append(progress.transport())
        sink = progress.transport()
        if sink is not None:
            await sink(0, 4, "triage_vpn: 0 of at most 4 reads (started)")
            await sink(1, 4, "triage_vpn: 1 of at most 4 reads (system_status)")
        return SimpleNamespace(content=[], structured_content={"ok": True}, is_error=False, meta=None)


class ProgressBridge(unittest.IsolatedAsyncioTestCase):
    def test_gateway_and_worker_cancellation_contract(self):
        expected = {"network_overview", "history_capture", "topology", "config_backup"}
        self.assertEqual(gateway.CANCELLABLE_TOOLS, expected)
        self.assertEqual(worker.CANCELLABLE_TOOLS, expected)
        self.assertEqual(worker.OWNED_TOOLS, expected)

    def bridge(self):
        bridge = worker.HelperBridge.__new__(worker.HelperBridge)
        bridge.proxy = Proxy()
        return bridge

    async def test_overview_relays_each_target_in_order_with_the_helper_transport(self):
        from netops_helper import progress as helper_progress, server

        reports, transports = [], []

        async def sink(done, total, text):
            reports.append((done, total, text))
            transports.append(helper_progress.transport())

        # Two skipped targets exercise the real overview runner without opening a connection.
        plan = {
            "remaining_ms": 5000, "started_at": "2026-01-01T00:00:00Z", "secrets": [],
            "selection": {"returned": 2, "remaining": 0, "unverified": 2},
            "rows": [{"target": name, "platform": "linux", "context": None, "reason": "auth_failed"}
                     for name in ("edge-a", "edge-b")],
        }
        result = await self.bridge().call(server.mcp, "network_overview", {"overview_plan": plan}, sink)
        self.assertFalse(result["isError"])
        self.assertEqual(reports, [
            (1, 2, "Network overview target processed"),
            (2, 2, "Network overview target processed"),
        ])
        self.assertIsNone(helper_progress.transport())
        self.assertIsNone(progress.transport())
        self.assertEqual(transports, [sink, sink])

    async def test_the_sink_is_bound_for_the_call_that_asked_and_unbound_afterwards(self):
        got, server = [], Server()

        async def sink(done, total, text):
            got.append((done, total, text))

        result = await self.bridge().call(server, "triage_vpn", {"target": "t", "tunnel": "T1"}, sink)
        self.assertEqual(result["structuredContent"], {"ok": True})
        self.assertEqual([item[:2] for item in got], [(0, 4), (1, 4)])
        self.assertIs(server.seen[0], sink)
        self.assertIsNone(progress.transport())

    async def test_worker_relays_core_steps_through_the_helper_thread(self):
        from netops_helper import server

        reports = []

        async def sink(done, total, text):
            reports.append((done, total, text))

        def read():
            progress.Steps("triage_vpn").read("system_status")
            return {"ok": True}

        class TriageServer:
            async def call_tool(self, name, arguments):
                result = await server._triage(None, read)
                return SimpleNamespace(content=[], structured_content=result, is_error=False, meta=None)

        result = await self.bridge().call(TriageServer(), "triage_vpn", {}, sink)
        self.assertTrue(result["structuredContent"]["ok"])
        self.assertEqual(reports, [
            (0, 6, "triage_vpn: 0 of at most 6 reads (started)"),
            (1, 6, "triage_vpn: 1 of at most 6 reads (system_status)"),
        ])
        self.assertIsNone(progress.transport())

    async def test_a_call_without_a_sink_sees_none(self):
        server = Server()
        await self.bridge().call(server, "triage_vpn", {"target": "t", "tunnel": "T1"})
        self.assertEqual(server.seen, [None])

    async def test_the_lines_written_to_the_gateway_are_exactly_what_the_gateway_accepts(self):
        line = worker.progress_line(1, 4, "triage_vpn: 1 of at most 4 reads (system_status)")
        self.assertTrue(line.endswith(b"\n") and b"\n" not in line[:-1])
        self.assertEqual(ipc.progress_report(json.loads(line)["progress"]),
                         {"progress": 1, "total": 4, "message": "triage_vpn: 1 of at most 4 reads (system_status)"})
        self.assertEqual(set(json.loads(line)), {"progress"})
        self.assertEqual(worker.PROGRESS_TOOLS, {"triage_health", "triage_routing", "triage_vpn", "triage_slb", "network_overview",
                                                  "history_capture", "topology"})


if __name__ == "__main__":
    unittest.main()
