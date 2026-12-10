"""Public input contract of the history, backup, topology and client tools in the HTTPS Helper bridge.

A tool is listed only with its implementation; the contract installs a recording implementation through the
registration tables of its package and reads the schemas the gateway worker publishes.
"""

import asyncio
from contextlib import ExitStack
import unittest
from unittest.mock import patch

from netops import worker
from netops_helper import backup, clients, history, registry, server, topology

PAGE = {"limit", "offset", "max_bytes"}
SELECTION = {"targets", "groups", "inventory_groups"}
CONTRACT = {
    "history_capture": (set(), SELECTION | {"kinds", "managed_switches", "limit", "after", "timeout_seconds"}),
    "history_changes": ({"since"}, SELECTION | PAGE | {"until", "kinds", "selection_sha256"}),
    "config_backup": ({"target", "platform"}, set()),
    "config_drift": ({"target", "platform"}, {"base_snapshot", "other_snapshot", "offset", "limit"}),
    "topology": (set(), SELECTION | {"source", "max_age_seconds", "limit", "timeout_seconds"}),
    "client_inventory": (set(), SELECTION | PAGE | {"new_since", "vlan_id", "mac", "as_of", "selection_sha256"}),
}


def listed():
    return {tool["name"]: tool for tool in asyncio.run(worker.HelperBridge().tools(server.mcp))}


class HistoryBridgeContract(unittest.TestCase):
    def test_implemented_tools_are_published(self):
        tools = listed()
        self.assertEqual(set(CONTRACT) & set(tools), set(CONTRACT))
        self.assertEqual(len(tools), 39)

    def test_client_inventory_output_schema_admits_null_last_seen_at(self):
        from jsonschema import validate

        tool = listed()["client_inventory"]
        schema = tool["outputSchema"]
        row = {
            "mac": "00:00:5e:00:53:02", "locally_administered": True,
            "vendor_source": None, "attachments": [], "currently_attached": "unknown",
            "first_seen_at": "2026-11-27T00:00:00Z", "last_seen_at": None,
            "ips": [], "names": [], "new": "unknown", "sources": [],
        }
        validate({"ok": True, "status": "partial", "clients": [row]}, schema)

    def test_unimplemented_tools_are_not_published(self):
        active = set(CONTRACT) - registry.unpublished()
        with ExitStack() as unpublished:
            for module in set(registry.PACKAGES.values()):
                unpublished.enter_context(patch.dict(module.TOOLS, clear=True))
            if active:
                server.mcp.disable(names=active, components={"tool"})
            try:
                tools = listed()
            finally:
                if active:
                    server.mcp.enable(names=active, components={"tool"})
        self.assertFalse(set(CONTRACT) & set(tools))
        self.assertEqual(len(tools), 33)

    def test_published_schemas_are_exact_and_closed(self):
        initially_unpublished = set(registry.unpublished())
        def implementation(*args):
            return {"status": "complete"}

        hidden = registry.unpublished()
        with patch.dict(history.TOOLS, {"history_capture": implementation, "history_changes": implementation}), \
                patch.dict(history.PLANNERS, {"history_capture": lambda scope, arguments: []}), \
                patch.dict(topology.TOOLS, {"topology": implementation}), \
                patch.dict(topology.PLANNERS, {"topology": lambda scope, arguments: []}), \
                patch.dict(clients.TOOLS, {"client_inventory": implementation}), \
                patch.dict(backup.TOOLS, {"config_backup": implementation, "config_drift": implementation}):
            server.mcp.enable(names=set(CONTRACT), components={"tool"})
            try:
                tools = listed()
            finally:
                if initially_unpublished:
                    server.mcp.disable(names=initially_unpublished, components={"tool"})
        self.assertEqual(set(CONTRACT), registry.NEW_TOOLS)
        for name, (required, optional) in CONTRACT.items():
            schema = tools[name]["inputSchema"]
            self.assertIs(schema["additionalProperties"], False, name)
            # disclosure is published by every tool; the gateway checks it and never passes it on
            self.assertEqual(set(schema["properties"]) - {"disclosure"}, required | optional, name)
            self.assertEqual(set(schema.get("required", ())), required, name)
        changes = tools["history_changes"]["inputSchema"]["properties"]
        self.assertEqual(changes["selection_sha256"]["pattern"], registry.SHA256_PATTERN)
        client = tools["client_inventory"]["inputSchema"]["properties"]
        self.assertEqual(client["as_of"]["pattern"], registry.UTC_PATTERN)
        self.assertEqual(client["selection_sha256"]["pattern"], registry.SHA256_PATTERN)
        self.assertEqual(tools["topology"]["inputSchema"]["properties"]["source"]["enum"], ["snapshot", "live"])
        self.assertEqual(tools["history_capture"]["inputSchema"]["properties"]["kinds"]["maxItems"], 16)
        for name in ("network_overview", "switch_read"):
            self.assertIs(tools[name]["inputSchema"]["additionalProperties"], False, name)
        self.assertEqual(len(tools), 39)


if __name__ == "__main__":
    unittest.main()
