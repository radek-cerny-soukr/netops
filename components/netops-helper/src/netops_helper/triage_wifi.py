"""wifi_triage: one Wi-Fi client followed through the controller reads a read-only FortiOS account can make.

Qualified only for the FortiGate-80F 8.0.2 build0251 measurement behind wifi_parse. The verdict is
`fault_found` for a fault-level finding; RF is reported separately as incomplete, a concern or
no_rf_fault_found. The switch port behind the AP remains unverified; there is no healthy verdict.
"""

from __future__ import annotations

import re
import time

from .triage_health import C9800_HA_QUERIES

_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


def _fortios():
    """The wireless rules of the Fortinet plugin, loaded on first use."""
    from . import plugin_host
    return plugin_host.family_layer("fortinet", "read.wifi_events")


def __getattr__(name):
    if name in {"LOCATE_NOT_CORRELATED", "valid_ip", "_source", "overview"}:
        return getattr(_fortios(), name)
    raise AttributeError(name)


def valid_mac(value: object) -> bool:
    return isinstance(value, str) and _MAC.fullmatch(value) is not None


def validate_history(history_limit=100, history_offset=0):
    from .switch_pages import validate
    try:
        validate(history_limit, history_offset, _fortios().MAX_RESULT_BYTES)
    except ValueError as error:
        raise ValueError(str(error).replace("limit", "history_limit").replace("offset", "history_offset")) from None


def run(read, clock, mac, ip, alias, live=None, *, pause=time.sleep, **options):
    from . import plugin_host, wifi_parse, wifi_relevance
    from .wifi_policy import thresholds
    return _fortios().run(read, clock, mac, ip, alias, live, plugin_host=plugin_host, wifi_parse=wifi_parse,
                          wifi_relevance=wifi_relevance, checked_thresholds=thresholds, valid_mac=valid_mac, pause=pause,
                          **options)


def full_page(result, history_limit=100, history_offset=0):
    return _fortios().full_page(result, history_limit, history_offset, validate_history=validate_history)


def c9800_read(read, query, parameters=None):
    from .wifi_parse import summarize_c9800

    response = read(query, parameters)
    if not response.get("ok"):
        return {"complete": False, "records": [],
                "reason": response.get("reason") or response.get("error_code", "device_cli_error")}
    parsed = summarize_c9800(query, response["text"])
    if response.get("content_sha256"):
        parsed["source"] = {"query": query, "content_sha256": response["content_sha256"]}
    return parsed


def c9800_identity(read, function):
    from netops_core import c9800, tested
    from .normalization import IdentityError, parse_identity

    response = read("version", None)
    version = response.get("text", "")
    if not (response.get("ok") and c9800.CONTROLLER_IMAGE.search(version)):
        return None
    try:
        identity = parse_identity("cisco_xe", version)
    except IdentityError:
        return None
    support = tested.support("IOS XE", identity["os_version"], c9800.DOCUMENTED_RELEASES,
                             model=identity["model"], function=function)
    return {"identity": identity, "firmware_support": support,
            "source": {"query": "version", "content_sha256": response.get("content_sha256")}}


def run_c9800(read, mac, alias, *, summary=False):
    from .wifi_parse import c9800_ap

    result = {"ok": False, "target": alias, "verdict": "incomplete", "missing": [], "sources": []}
    identity = c9800_identity(read, "wifi_triage for Catalyst 9800")
    if identity is None:
        result["missing"].append({"step": "version", "reason": "identity_unverified"})
        return result
    result["sources"].append(identity.pop("source"))
    result.update(ok=True, **identity)
    detail = c9800_read(read, "c9800_client_detail", {"mac": mac})
    stats = c9800_read(read, "c9800_client_stats")
    aps = c9800_read(read, "c9800_aps")
    for query, item in (("c9800_client_detail", detail), ("c9800_client_stats", stats), ("c9800_aps", aps)):
        if item.get("source"):
            result["sources"].append(item["source"])
        if not item["complete"]:
            result["missing"].append({"step": query, "reason": item.get("reason", "incomplete")})
    client = next((row for row in detail["records"] if row["mac"] == mac), None)
    ap = c9800_ap(client, aps["records"]) if client else None
    if ap is None:
        result["missing"].append({"step": "c9800_aps", "reason": "ap_join_unverified"})
    result.update(client=client, ap=ap, verdict="incomplete" if result["missing"] else "associated")
    if not summary:
        result["controller_statistics"] = stats["records"]
    if client:
        result["next_steps"] = [{"tool": "locate_endpoint",
                                 "arguments": {"targets": [alias], "endpoint": mac}}]
    return result


def c9800_ha(read, os_version):
    result = {"missing": [], "sources": []}
    redundancy, chassis = (c9800_read(lambda query, _: read(query), query) for query in C9800_HA_QUERIES)
    for query, item in zip(C9800_HA_QUERIES, (redundancy, chassis)):
        if item.get("source"):
            result["sources"].append(item["source"])
        if not item["complete"]:
            result["missing"].append({"step": query, "reason": item.get("reason", "incomplete")})
    system = next(iter(redundancy["records"]), {})
    processors = {row["role"]: row for row in system.get("processors", ())}
    roles = {row["role"].lower(): row for row in chassis["records"]}
    if len(chassis["records"]) != 2 or roles.keys() != processors.keys() or roles.keys() != {"active", "standby"}:
        result["missing"].append({"step": "ha", "reason": "pair_unverified"})
    result["ha"] = {"state": "incomplete", "redundancy": system, "chassis": chassis["records"]}
    if not result["missing"]:
        local, peer = processors["active"], processors["standby"]
        # IOS XE's show version may zero-pad the minor release, unlike Image Version.
        version = lambda value: re.sub(r"(?<=\.)0(?=\d)", "", value)
        same_slots = all(roles[role]["slot"] == processors[role]["slot"] for role in roles)
        comparable = same_slots and roles["active"]["local"] and not roles["standby"]["local"]
        if not comparable:
            result["missing"].append({"step": "ha", "reason": "chassis_role_mismatch"})
        else:
            synchronized = (
                local["state"] == "ACTIVE" and peer["state"] == "STANDBY HOT"
                and version(local["version"]) == version(peer["version"]) == version(os_version)
                and system["configured_mode"].casefold() == system["operating_mode"].casefold() == "sso"
                and system["communications"] == "Up" and all(row["state"] == "Ready" for row in roles.values())
            )
            result["ha"]["state"] = "synchronized" if synchronized else "degraded"
    return result
