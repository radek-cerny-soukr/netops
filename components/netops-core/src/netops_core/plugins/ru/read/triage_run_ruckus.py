"""The steps of the Helper diagnostics that only Ruckus Unleashed has.

The Helper asks for a step by its name at a fixed point and hands over what the step needs of the role: `engine` (its
names are read at each use) and the state `p` of one read."""

from __future__ import annotations

from typing import Any

from . import ssh_ruckus, triage_health_ruckus, wifi_parse_ruckus

PLATFORMS = frozenset({"ruckus_unleashed"})
DIAGNOSTICS = {"triage_health": PLATFORMS, "wifi_triage": PLATFORMS}


def vantage_name(platform, tool):
    if tool in {"wifi_triage", "triage_health"}:
        tool += "_ruckus"
    return tool


def refusals():
    return ssh_ruckus.PrivilegedUserActive


def refused_result(engine, p, refused):
    return {"ok": False, "platform": p.normalized, "query": p.query, "reason": "transport_error",
            "error_code": refused.code, "error": str(refused)}


def raw_text(engine, p):
    return engine._redact_ruckus_read(p.auth, p.query, p.output)


def absent_object(engine, p):
    if p.rc in (0, None) and wifi_parse_ruckus.RUCKUS_NOT_FOUND.search(p.cleaned):
        # wireless path: an object read of an absent client/AP/station is an answer for wifi_triage, not a failed read.
        return {"ok": True, "absent": True, "platform": p.normalized, "query": p.query, "rc": p.rc,
                "content_sha256": engine.digest_text(p.cleaned), "total_bytes": len(p.cleaned.encode("utf-8")),
                "text": p.cleaned}
    return None


def triage_health(engine, auth, triage, clock):
    steps = engine.progress.Steps("triage_health", total=5)

    def read_ruckus(query: str) -> dict[str, Any]:
        try:
            return engine.triage_health_read(auth, "ruckus_unleashed", query)
        finally:
            steps.read(query)

    result = triage_health_ruckus.run_ruckus(
        read_ruckus, clock, auth.enabled_queries, host=engine.plugin_host.host())
    return {"target": auth.alias, "vantage": engine._triage_vantage(auth, "triage_health"), **result}


def triage_wifi(engine, auth, triage, mac, ip, summary, name, history_limit, history_offset):
    result = ssh_ruckus._triage_wifi_ruckus(auth, mac, ip, summary, name, history_limit, history_offset,
                                            services=engine._RUCKUS)
    if result.get("error_code") == ssh_ruckus.PrivilegedUserActive.code:
        result["error"] = str(ssh_ruckus.PrivilegedUserActive())
    return result
