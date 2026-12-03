"""A-REG (Admin 1.0.14 registration, task Admin registration): the changeset slots of the Admin MCP server.

Through the FastMCP client: without the changeset implementation (M0) the four tools and the changeset_id argument of
admin_status are neither listed nor callable; with a stand-in of the documented M0 entry points the published tools
keep the rules of the server (approved hash, mcp_undo, the operation lock, refusals with their codes).
"""
from __future__ import annotations

import asyncio
import dataclasses
import importlib.util
import json
import sys
import types

import pytest

fastmcp = pytest.importorskip("fastmcp")

from fake_fortios import FakeFortiOS  # noqa: E402
from test_execute import make_runtime  # noqa: E402

from netops_admin import changeset, mcp_server  # noqa: E402
from netops_admin.errors import Rejected  # noqa: E402


# ---------------------------------------------------------------------------------------------------- MCP server

def outcome(server, name, arguments):
    async def run():
        async with fastmcp.Client(server) as client:
            try:
                result = await client.call_tool(name, arguments, raise_on_error=False)
            except Exception as error:  # an unknown tool may surface as a protocol error
                return {"error": type(error).__name__}
            if result.is_error:
                return {"error": result.content[0].text if result.content else "error"}
            return result.structured_content or json.loads(result.content[0].text)

    return asyncio.run(run())


def tools(server):
    async def run():
        async with fastmcp.Client(server) as client:
            return {tool.name: tool.input_schema for tool in await client.list_tools()}

    return asyncio.run(run())


@pytest.fixture
def served(tmp_path, monkeypatch):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    def build_runtime(config):
        runtime.config = config
        return runtime

    monkeypatch.setattr(mcp_server, "build_runtime", build_runtime)
    return runtime


def test_the_changeset_tools_are_neither_listed_nor_callable_without_the_implementation(served, monkeypatch):
    monkeypatch.setattr(changeset, "implementation", lambda: None)
    spec = importlib.util.spec_from_file_location("areg_unpublished_mcp", mcp_server.__file__)
    unpublished = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, unpublished)
    spec.loader.exec_module(unpublished)
    monkeypatch.setattr(unpublished, "_CONFIGURATION", served.config)
    monkeypatch.setattr(unpublished, "build_runtime", lambda config: served)
    listed = tools(unpublished.mcp)
    assert sorted(listed) == sorted(unpublished.TOOL_NAMES) == sorted(unpublished.published_tool_names())
    assert mcp_server.CHANGESET_TOOL_NAMES == changeset.TOOL_NAMES
    assert not set(listed) & set(mcp_server.CHANGESET_TOOL_NAMES)
    assert set(listed["admin_status"]["properties"]) == {"change_id", "request_id"}
    for name, arguments in (("admin_changeset_preview", {"changeset_id": "abcde", "reason": "r", "user_request": "u",
                                                         "steps": []}),
                            ("admin_changeset_status", {"changeset_id": "abcde"})):
        assert "error" in outcome(unpublished.mcp, name, arguments)
    answer = outcome(unpublished.mcp, "admin_status", {"changeset_id": "abcde"})
    assert "error" in answer or (answer["result"] == "unknown-operation"
                                 and "changeset_not_found" not in answer.get("reason_codes", []))


class StandIn:
    """The documented M0 entry points, recording their calls."""

    def __init__(self):
        self.calls = []
        self.refuse = None

    def _answer(self, name, answer, *args, **keywords):
        self.calls.append((name, args, keywords))
        if self.refuse is not None:
            raise self.refuse
        return answer

    def preview(self, runtime, document, *, issue):
        return self._answer("preview", {"result": "ready", "changeset_sha256": "a" * 64}, document, issue=issue)

    def apply(self, runtime, document, expected, *, ticket):
        answer = ({"result": "rejected", "reason_codes": ["changeset_plan_changed"]} if expected is None else
                  {"result": "confirmed", "steps": [], "record_persisted": True})
        return self._answer("apply", answer, document, expected, ticket=ticket)

    def undo_preview(self, runtime, changeset_id, reason, *, issue, interrupted=False):
        return self._answer("undo_preview", {"result": "ready", "changeset_undo_sha256": "b" * 64}, changeset_id,
                            reason, issue=issue, interrupted=interrupted)

    def undo(self, runtime, changeset_id, reason, expected, *, ticket):
        return self._answer("undo", {"result": "reverted", "manual_steps": []}, changeset_id, reason, expected,
                            ticket=ticket)

    def status(self, runtime, changeset_id, *, steps):
        found = None if changeset_id == "missing-id" else {"changeset_id": changeset_id, "result": "confirmed"}
        return self._answer("status", found, changeset_id, steps=steps)

    def listing(self, runtime):
        return self._answer("listing", {"changesets": []})


@pytest.fixture
def published(served, monkeypatch):
    run = StandIn()
    monkeypatch.setattr(changeset, "implementation", lambda: types.SimpleNamespace(run=run, cli=None))
    server = fastmcp.FastMCP("netops-admin-changeset-test")
    server.tool(name="admin_status", description="status")(mcp_server.admin_status)
    mcp_server.register_changeset(server)
    return served, run, server


STEPS = [{"device": "lab", "table": "firewall address", "op": "create", "key": "m0-a",
          "changes": {"subnet": "192.0.2.40/32"}},
         {"device": "edge", "table": "vlan", "op": "create", "key": "netops-m0", "changes": {"tag": "3915"}}]
DOCUMENT = {"changeset_id": "m0-smoke-202611251200", "reason": "smoke", "user_request": "run the smoke",
            "steps": STEPS}


def test_the_published_tools_call_the_entry_points(published, monkeypatch):
    runtime, run, server = published
    listed = tools(server)
    assert sorted(listed) == sorted(("admin_status", *mcp_server.CHANGESET_TOOL_NAMES))
    assert set(listed["admin_status"]["properties"]) == {"change_id", "request_id", "changeset_id"}
    assert set(listed["admin_changeset_apply"]["properties"]) == {*DOCUMENT, "expected_changeset_sha256"}
    assert set(listed["admin_changeset_undo"]["required"]) == {"changeset_id", "reason",
                                                               "expected_changeset_undo_sha256"}
    assert mcp_server.published_tool_names() == mcp_server.TOOL_NAMES + mcp_server.CHANGESET_TOOL_NAMES

    assert outcome(server, "admin_changeset_preview", DOCUMENT)["result"] == "ready"
    assert run.calls[-1] == ("preview", (DOCUMENT,), {"issue": True})
    applied = outcome(server, "admin_changeset_apply", dict(DOCUMENT, expected_changeset_sha256="a" * 64))
    assert applied["result"] == "confirmed"
    assert run.calls[-1] == ("apply", (DOCUMENT, "a" * 64), {"ticket": True})
    assert outcome(server, "admin_changeset_undo_preview", {"changeset_id": "abcde", "reason": "back"})["result"] == \
        "ready"
    assert run.calls[-1] == ("undo_preview", ("abcde", "back"), {"issue": False, "interrupted": False})
    status = outcome(server, "admin_status", {"changeset_id": "abcde"})
    assert status["changeset_id"] == "abcde" and "configuration" in status
    assert run.calls[-1] == ("status", ("abcde",), {"steps": True})


def test_the_published_tools_keep_the_server_rules(published, monkeypatch):
    runtime, run, server = published
    calls = len(run.calls)
    # §33: the implementation consumes the ticket and rejects apply without an approved hash
    missing = outcome(server, "admin_changeset_apply", DOCUMENT)
    assert missing["result"] == "rejected" and missing["reason_codes"] == ["changeset_plan_changed"]
    assert run.calls[-1] == ("apply", (DOCUMENT, None), {"ticket": True})
    # the bound undo is opt-in (mcp_undo), like admin_undo
    disabled = outcome(server, "admin_changeset_undo", {"changeset_id": "abcde", "reason": "back",
                                                        "expected_changeset_undo_sha256": "b" * 64})
    assert disabled["reason_codes"] == ["mcp_undo_disabled"] and "admin_changeset_undo" in disabled["reasons"][0]
    assert len(run.calls) == calls + 1
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", dataclasses.replace(runtime.config, mcp_undo=True))
    undone = outcome(server, "admin_changeset_undo", {"changeset_id": "abcde", "reason": "back",
                                                      "expected_changeset_undo_sha256": "b" * 64})
    assert undone["result"] == "reverted"
    assert run.calls[-1] == ("undo", ("abcde", "back", "b" * 64), {"ticket": True})
    assert outcome(server, "admin_changeset_undo_preview", {"changeset_id": "abcde", "reason": "back"})["result"] == \
        "ready"
    assert run.calls[-1][2]["issue"] is True
    # one operation of the server at a time; the status read does not wait for it
    assert mcp_server._ACTIVE.acquire(blocking=False)
    try:
        busy = outcome(server, "admin_changeset_preview", DOCUMENT)
        assert busy["result"] == "rejected" and "another operation" in busy["reasons"][0]
        assert outcome(server, "admin_status", {"changeset_id": "abcde"})["result"] == "confirmed"
    finally:
        mcp_server._ACTIVE.release()
    # a refusal of the implementation keeps its codes and details
    run.refuse = Rejected(["the changeset ID was used"], reason_codes=["changeset_id_reused"],
                          reason_details=[{"code": "changeset_id_reused"}])
    refused = outcome(server, "admin_changeset_preview", DOCUMENT)
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["changeset_id_reused"]
    assert refused["reason_details"] == [{"code": "changeset_id_reused"}]
    run.refuse = None


def test_the_status_with_changeset_id(published):
    runtime, run, server = published
    missing = outcome(server, "admin_status", {"changeset_id": "missing-id"})
    assert missing["result"] == "unknown-operation" and missing["reason_codes"] == ["changeset_not_found"]
    mixed = outcome(server, "admin_status", {"changeset_id": "abcde", "change_id": "0" * 32})
    assert mixed["result"] == "rejected" and mixed["reason_codes"] == ["changeset_input_invalid"]
    # without changeset_id it is the admin_status of an operation, as before
    calls = len(run.calls)
    assert outcome(server, "admin_status", {"change_id": "0" * 32})["result"] == "unknown-operation"
    assert outcome(server, "admin_status", {})["reasons"] == ["no operation matches"]
    assert len(run.calls) == calls
