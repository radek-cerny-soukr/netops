"""Topology of selected targets from authorized discovery, port and redundancy reads."""

from __future__ import annotations

import time

from ..overview import model
from .graph import graph
from .plan import plan, snapshot_kind


def run(request, arguments, cancelled, deadline):
    from .. import engine
    from .collect import collect

    source = arguments["source"]
    collected, secrets = collect(request, source, arguments["max_age_seconds"], cancelled, deadline)
    def check():
        if cancelled.is_set() or time.monotonic() >= deadline:
            raise TimeoutError

    try:
        check()
        nodes, edges, unknown, missing = graph(collected, check=check)
        check()
    except TimeoutError:
        nodes, edges, unknown, missing = [], [], [], [{"reason": "timeout"}]
    selection = request["selection"]
    if selection["remaining"]:
        missing.append({"reason": "selection_limit"})
    partial = bool(missing or selection["unverified"] or selection.get("unknown_inventory_groups")
                   or any(node["missing"] for node in nodes)
                   or any(edge["status"] != "confirmed" for edge in edges))
    result = {"status": "partial" if partial else "complete", "source": source,
              "started_at": request["started_at"], "finished_at": model.utc_now(),
              "device_output_trust": "untrusted", "selection": selection,
              "nodes": nodes, "edges": edges, "unknown_neighbors": unknown, "missing": missing}
    result = engine._overview_redact(result, secrets=secrets)
    if cancelled.is_set() or time.monotonic() >= deadline:
        result.update(status="partial", nodes=[], edges=[], unknown_neighbors=[], missing=[{"reason": "timeout"}])
    elif model.encoded_size(result) > model.MAX_OUTPUT:
        result.update(status="partial", nodes=[], edges=[], unknown_neighbors=[],
                      missing=[*result["missing"], {"reason": "output_limit"}])
    return result


TOOLS = {"topology": run}
PLANNERS = {"topology": plan}
