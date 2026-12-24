"""Check real tool replies against the ``outputSchema`` that the Helper bridge publishes in ``tools/list``."""

import asyncio
import copy
from functools import cache

from jsonschema import Draft202012Validator

# Tools whose replies are described field by field.
DESCRIBED = ("history_capture", "config_backup")


@cache
def published():
    from netops import worker
    from netops_helper import server

    return {tool["name"]: tool.get("outputSchema") for tool in asyncio.run(worker.HelperBridge().tools(server.mcp))}


def nodes(schema, path="$"):
    """Every subschema with its path."""
    if isinstance(schema, dict):
        yield path, schema
        for name, part in schema.get("properties", {}).items():
            yield from nodes(part, f"{path}.{name}")
        for key in ("items", "additionalProperties"):
            yield from nodes(schema.get(key), f"{path}[{key}]")
        for part in schema.get("anyOf", ()):
            yield from nodes(part, path)


def generic(schema):
    """Paths of the objects that name neither their fields nor the type of their values."""
    return [path for path, node in nodes(schema) if node.get("type") == "object" and "properties" not in node
            and not isinstance(node.get("additionalProperties"), dict)]


def closed(schema):
    """The schema that also refuses a field it does not describe."""
    schema = copy.deepcopy(schema)
    for _, node in nodes(schema):
        if "properties" in node:
            node["additionalProperties"] = False
    return schema


def check(name, reply):
    """A successful or failed reply with structured content fits the schema and has no undescribed field.

    An error of the call itself (a JSON-RPC error or a refusal) is no result of the tool, as for MCP clients.
    """
    structured = reply.get("structuredContent")
    if name not in DESCRIBED or reply.get("isError") or structured is None:
        return reply
    schema = published()[name]
    for candidate in (schema, closed(schema)):
        errors = [f"{error.json_path}: {error.message}" for error in
                  Draft202012Validator(candidate).iter_errors(structured)]
        assert not errors, errors
    return reply
