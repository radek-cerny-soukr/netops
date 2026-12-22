"""The MCP parameter admin_gate of admin_apply, admin_preview, admin_schema_apply and admin_schema_preview (#23 K2).

tools/list publishes admin_gate as an optional string with the single value enforce and without a default: the earlier
``"default": null`` advertised a value the published type rejects. The gateway validates the arguments of a call
against this published inputSchema (jsonschema, like ``netops.gateway.RemoteTool.run``), so through NetOps a client
can omit admin_gate or send enforce; null and any other value are -32602 there.

The Admin MCP server itself (FastMCP, called directly as the worker does) keeps its validation: an omitted admin_gate
and null are the same Python None (the mode of the call is not changed), enforce makes the call stricter
(admin_gate_source request) and any other value is -32602 with field admin_gate before the tool runs.

Each case runs the real FastMCP server of Admin (tools/list and tools/call, parameter validation and _gated); only the
step after the gate (the preview or apply itself) is replaced by a recorder of the effective gate input, because the
tested behaviour is the parameter and not the device work.
"""
from __future__ import annotations

import asyncio
import json

import jsonschema
import pytest

fastmcp = pytest.importorskip("fastmcp")

from netops_admin import gate, mcp_server  # noqa: E402
from netops_admin.errors import Rejected  # noqa: E402

TOOLS = ("admin_apply", "admin_preview", "admin_schema_apply", "admin_schema_preview")
OMITTED = object()
CHANGE = {"device": "lab", "table": "firewall address", "op": "create", "key": "gate-parameter",
          "changes": {"subnet": "192.0.2.34/32"}, "reason": "gate parameter", "user_request": "add a host",
          "request_id": "gate-parameter-0001"}
SCHEMA = {"device": "lab", "operations": [{"path": "firewall address", "scope": None, "owners": {}, "op": "create",
                                           "changes": {"name": "gate-parameter"}}],
          "reason": "gate parameter", "user_request": "add a host", "request_id": "gate-parameter-0001"}
ARGUMENTS = {"admin_apply": dict(CHANGE, expected_plan_sha256="a" * 64), "admin_preview": CHANGE,
             "admin_schema_apply": dict(SCHEMA, expected_plan_sha256="a" * 64), "admin_schema_preview": SCHEMA}


def _schemas():
    async def run():
        async with fastmcp.Client(mcp_server.mcp) as client:
            return {tool.name: tool.input_schema for tool in await client.list_tools()}
    return asyncio.run(run())


@pytest.fixture
def recorded(monkeypatch):
    """The effective gate input of each call that passed the parameter validation."""
    seen = []

    def record(*args):
        seen.append(gate.current().request)
        return mcp_server.rejected(Rejected(["recorded"]))

    monkeypatch.setattr(mcp_server, "_admin_apply", record)
    monkeypatch.setattr(mcp_server, "_admin_preview", record)
    monkeypatch.setattr(mcp_server, "_schema_run", record)
    return seen


def call(name, value):
    arguments = dict(ARGUMENTS[name])
    if value is not OMITTED:
        arguments["admin_gate"] = value

    async def run():
        async with fastmcp.Client(mcp_server.mcp) as client:
            result = await client.call_tool(name, arguments, raise_on_error=False)
            if result.structured_content is not None:
                return result.structured_content
            text = result.content[0].text
            return json.loads(text[text.index("{"):])

    return asyncio.run(run())


@pytest.mark.parametrize("name", TOOLS)
def test_tools_list_declares_admin_gate_without_a_default(name):
    schema = _schemas()[name]
    assert schema["properties"]["admin_gate"] == mcp_server.ADMIN_GATE_SCHEMA
    assert "default" not in schema["properties"]["admin_gate"]
    assert "admin_gate" not in schema.get("required", ())


@pytest.mark.parametrize("name", TOOLS)
def test_published_schema_accepts_only_omission_and_enforce(name):
    # the check the gateway runs on the arguments of a call against the published inputSchema
    schema = _schemas()[name]
    validator = jsonschema.validators.validator_for(schema)(schema)
    for value, accepted in ((OMITTED, True), ("enforce", True), (None, False), ("warn", False), ("", False)):
        arguments = dict(ARGUMENTS[name])
        if value is not OMITTED:
            arguments["admin_gate"] = value
        errors = {tuple(error.absolute_path) for error in validator.iter_errors(arguments)}
        assert errors == (set() if accepted else {("admin_gate",)}), (name, value, errors)


@pytest.mark.parametrize("name", TOOLS)
def test_server_validation_of_admin_gate(recorded, name):
    # omitted: the call runs with the mode of the call unchanged
    assert call(name, OMITTED)["result"] == "rejected" and recorded == [None]
    # null: the same as omitted (the validation result of 1.0.24 kept)
    assert call(name, None)["result"] == "rejected" and recorded == [None, None]
    # enforce: the call runs and the gate input requests enforce
    assert call(name, "enforce")["result"] == "rejected" and recorded == [None, None, gate.ENFORCE]
    # any other value: -32602 before the tool runs
    for value in ("warn", "standard", ""):
        answer = call(name, value)
        assert answer["code"] == -32602 and "netops mode set" in answer["message"], (name, value, answer)
        assert answer["data"] == {"category": "invalid_params", "field": "admin_gate",
                                  "hint": "admin_gate accepts only enforce"}
    assert recorded == [None, None, gate.ENFORCE]


@pytest.mark.parametrize("name", TOOLS)
def test_admin_submit_refuses_null_like_the_published_schema(recorded, name):
    # admin_submit checks the arguments against the published parameters of the tool: null is refused before
    # anything is submitted (the result of 1.0.24 kept), the relaxing value is -32602
    async def run(arguments):
        async with fastmcp.Client(mcp_server.mcp) as client:
            result = await client.call_tool("admin_submit", {"request_id": "gate-parameter-submit-0001", "tool": name,
                                                             "arguments": arguments}, raise_on_error=False)
            if result.structured_content is not None:
                return result.structured_content
            text = result.content[0].text
            return json.loads(text[text.index("{"):])

    arguments = dict(ARGUMENTS[name], request_id="gate-parameter-submit-0001" if name.endswith("_apply")
                     else "gate-parameter-0001")
    refused = asyncio.run(run(dict(arguments, admin_gate=None)))
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["submission_input_invalid"], refused
    relaxed = asyncio.run(run(dict(arguments, admin_gate="warn")))
    assert relaxed["code"] == -32602 and relaxed["data"]["field"] == "arguments.admin_gate", relaxed
    assert recorded == []


@pytest.mark.parametrize("name", TOOLS)
def test_direct_call_and_submission_fingerprint_without_admin_gate(recorded, name):
    # a direct call (admin_submit runs the tool function itself) that omits admin_gate runs as without it
    function = getattr(mcp_server, name)
    assert function(**ARGUMENTS[name])["result"] == "rejected" and recorded == [None]
    # the fingerprint of a submission without admin_gate is the one of 1.0.18: no admin_gate key
    omitted = mcp_server._submission_arguments(function, ARGUMENTS[name])
    assert omitted == mcp_server._submission_arguments(function, dict(ARGUMENTS[name], admin_gate=None))
    assert b"admin_gate" not in omitted
    assert b'"admin_gate":"enforce"' in mcp_server._submission_arguments(function, dict(ARGUMENTS[name],
                                                                                        admin_gate="enforce"))
