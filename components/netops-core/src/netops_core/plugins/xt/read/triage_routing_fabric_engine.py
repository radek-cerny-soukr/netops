"""Fabric Engine routing triage: the tables of the GlobalRouter in the form that the shared evaluation reads.

The switch marks the best route with B in the TYPE column, which the common table does not keep, so the routes are read
from the text. The other tables are those of the reader; one that is not complete, also because the transport did not
report the end of the reply, is not used at all."""

import ipaddress
import re

from netops_core.read.triage_health import missing_read

from .triage_routing_exos import evaluate, unidentified

READS = {"routes": "route_table", "interfaces": "ip_interfaces", "arp": "arp", "ospf_neighbors": "ospf_neighbors",
         "bgp_summary": "bgp_summary"}
TABLE = "GlobalRouter"
_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_ROUTE = re.compile(rf"\s*({_IPV4})\s+({_IPV4})\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+([A-Z]\w*)\s+\d+\s+([A-Z]+)\s+(\d+)\s*")
_ROUTE_START = re.compile(rf"\s*{_IPV4}\s")
_PROTOCOLS = {"LOC": "connected", "STAT": "static"}
# The next hop of a static route that drops its traffic.
_DISCARD = "255.255.255.255"


def _routes(answer):
    rows = []
    for line in answer["text"].splitlines():
        if not _ROUTE_START.match(line):
            continue
        found = _ROUTE.fullmatch(line)
        if not found:
            return None
        destination, mask, hop, router, cost, interface, protocol, kind, preference = found.groups()
        protocol = _PROTOCOLS.get(protocol, protocol.lower())
        connected = protocol == "connected"
        # B best, E one of several equal routes, U unresolved. The next hop of a local route is the switch itself.
        rows.append({"prefix": str(ipaddress.IPv4Network(f"{destination}/{mask}", strict=False)),
                     "next_hop": None if connected else hop, "local": hop if connected else None,
                     "interface": interface, "protocol": protocol, "metric": int(cost), "preference": int(preference),
                     "active": ("B" in kind or "E" in kind) and "U" not in kind, "discard": hop == _DISCARD,
                     **({"next_hop_vrf": router} if router not in ("-", TABLE) else {})})
    return rows if len(rows) == len(answer["rows"]) else None


def _interfaces(answer):
    # The route table names an interface by its VLAN, and a loopback by 0.
    return [{"route_name": item["vlan_id"] and str(item["vlan_id"]),
             "interface": item["interface"], "ip": item["ip"], "prefix_length": item["prefix_length"],
             "admin_status": {"enable": "up", "disable": "down"}.get(item["admin_status"], item["admin_status"]),
             "oper_status": item["oper_status"]} for item in answer["rows"]]


def _parse(part, answer):
    if answer["status"] not in ("ok", "empty"):
        return None
    if part == "routes":
        return _routes(answer)
    if part == "interfaces":
        return _interfaces(answer)
    return {item["ip"]: True for item in answer["rows"]} if part == "arp" else answer["rows"]


def run(address, read, clock, *, normalization):
    """`read` answers as `page_fabric_engine.fabric_engine_session`; "version" also has `identity` and
    `firmware_support`."""
    version = read("version")
    if not version.get("ok") or version["identity"] is None:
        return unidentified("fabric_engine", TABLE, address, missing_read("version", version)
                            if not version.get("ok") else {"step": "version", "reason": "unparsed"})
    account, software = read("account"), read("software")
    result = evaluate(address, read, clock, READS, _parse, normalization=normalization)
    failed = [missing_read(step, answer) for step, answer in (("account", account), ("software", software))
              if not answer.get("ok")]
    if software.get("ok") and (software["read_state"] != "ok" or version["identity"]["build"] is None):
        failed.append({"step": "software", "reason": "unparsed"})
    if failed:
        result.update(missing=[*failed, *result["missing"]], verdict="incomplete")
    unverified = {"warnings": account["warnings"], "vantage": account["vantage"]("triage_routing")} if (
        "warnings" in account) else {}
    return {"ok": True, "platform": "fabric_engine", "address": address, "table": TABLE,
            "identity": version["identity"], **version["firmware_support"], **unverified, **result}
