"""Synthetic MCP captures shared by role and API comparison tests."""
import copy
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def registered_tools():
    """Every tool name the product registers for its roles (the registries, read as the verifier reads them)."""
    spec = importlib.util.spec_from_file_location("support_matrix_of_the_tree", ROOT / "release" / "support_matrix.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return sorted(set().union(*module.tool_names_by_role(ROOT).values()))


def tool(name, props=("target",), description=None):
    return {"name": name, "description": description or name + " tool",
            "inputSchema": {"type": "object", "properties": {p: {"type": "string"} for p in props}, "required": ["target"]},
            "outputSchema": {"type": "object"}}


FIRST_TOOLS = [tool("helper_status", ()), tool("read_query_catalog", ("offset", "limit")), tool("ssh_read"), tool("target_scope")]
# The four tools the upgrade scenario calls come first; the rest are the other tools of the roles, which tools/list must carry.
BASE_TOOLS = FIRST_TOOLS + [tool(name) for name in registered_tools() if name not in {t["name"] for t in FIRST_TOOLS}]
CATALOG = {"fortios": {"get_status": [], "arp_table": []}, "linux": {"kernel": [], "uptime": []}}


def reply(content, error=False):
    return {"jsonrpc": "2.0", "id": 3, "result": {"structuredContent": content, "isError": error}}


def pages(catalog, size=2, total=None, sha="a" * 64):
    rows = [(p, q) for p in sorted(catalog) for q in sorted(catalog[p])]
    out = []
    for start in range(0, len(rows), size):
        part = rows[start:start + size]
        page = {"ok": True, "queries": {}, "query_metadata": {}, "total": len(rows) if total is None else total,
                "offset": start, "returned": len(part), "catalog_sha256": sha,
                "next_offset": start + size if start + size < len(rows) else None}
        for p, q in part:
            page["queries"].setdefault(p, {})[q] = catalog[p][q]
            page["query_metadata"].setdefault(p, {})[q] = {"description": q}
        out.append({"http": 200, "reply": reply(page)})
    return out


ADC_STATUS = {"device": "upgrade-adc", "run_id": 2, "findings_total": 0, "age_hours": 1.0,
              "coverage": {"complete": False,
                           "inherent_gaps": [{"rule_id": "fortiadc.tls.factory-certificate", "reason": "factory-provenance-unproven"}],
                           "actionable_gaps": [{"rule_id": "fortiadc.lb.pool-no-health-check", "reason": "visibility:networking"}]}}


NOT_ENROLLED = "The target alias is not present in the credential vault."


def mcp(tools=None, catalog=None, scope=None, status_error=False, extra="", status=None, **page_args):
    catalog = CATALOG if catalog is None else catalog
    tools = BASE_TOOLS if tools is None else tools  # only None means "the default tools": [] is an empty list
    first = pages(catalog, 25, **page_args)[0]["reply"]
    return {"probes": {"no_token": 401, "token": 200, "wrong_token": 401},
            "calls": {"tools/list": {"http": 200, "reply": {"result": {"tools": copy.deepcopy(tools)}}},
                      # A server without prompts answers with the explicit "method not found"; no capture is no answer.
                      "prompts/list": {"http": 200, "reply": {"jsonrpc": "2.0", "id": 3, "error": {"code": -32601, "message": "Method not found"}}},
                      "audit_status": {"http": 200, "reply": reply({"tenant": "default", "devices": [copy.deepcopy(ADC_STATUS), {"device": "upgrade-fw", "run_id": 1, "findings_total": 1, "age_hours": 1.0}]})},
                      "admin_status": {"http": 200, "reply": reply({"request_id": "upgrade-check-request", "change_id": "a" * 32, "status": "finished", "result": "confirmed"})},
                      "helper_status": {"http": 200, "reply": reply(dict({"ok": True, "version": "<v>", "note": extra}, **(status or {})), status_error)},
                      "target_scope": {"http": 200, "reply": reply(scope or {"target": "linux-a", "egress": "direct", "queries": ["kernel"]})},
                      "read_query_catalog": {"http": 200, "reply": first},
                      "read_query_catalog_pages": pages(catalog, **page_args),
                      "ssh_read_not_enrolled": {"http": 200, "reply": reply({"error": NOT_ENROLLED}, True)}}}
