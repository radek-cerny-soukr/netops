"""FortiOS routing triage: the evaluation of the route, policy-route, SD-WAN and ARP reads and the run over them.

The parsers of the reads (`route_lookup`, `policy_routes`, `arp_table`, `sdwan_health`), `vdom_mode` and
`firmware_support` stay with the host and arrive in `RoutingServices`; this module holds no state and does no I/O
except the `read` callable it is given.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from typing import Callable

from . import _vpn_health, ssh_page
from .triage_flow import _INTERFACE_NAME
from .triage_health import Unparsed, UnsupportedPlatform, _utc, missing_read


@dataclass(frozen=True)
class RoutingServices:
    route_lookup: Callable
    policy_routes: Callable
    arp_table: Callable
    sdwan_health: Callable
    vdom_mode: Callable
    firmware_support: Callable


STEPS = ("system_status", "route_lookup", "policy_routes_ipv4", "sdwan_health", "arp_table")
NOT_SIMULATED = (
    "policy route and SD-WAN rule match on source, ports, protocol and ingress interface",
    "SD-WAN member selection inside a matching rule",
    "firewall policy, NAT and session state",
    "recursive next-hop resolution",
)


def member_interface(member):
    # FortiOS names allow only letters, digits, space, "-" and "_" (Fortinet naming rules,
    # https://community.fortinet.com/fortigate-3/technical-tip-naming-rules-and-character-restrictions-98552),
    # so a "/" in a member name always separates "<interface>/<member name>" (8.0.2: LTE-1/MOD-1-LTE).
    name = member["member"]
    return name.split("/", 1)[0] if name else None


def fib_interfaces(route):
    return {hop["interface"] for hop in (route or {}).get("next_hops", ())
            if hop["fib"] and hop["interface"] is not None}


def source(query, answer, moment):
    return {"call": "triage_routing", "query": query, "content_sha256": answer["content_sha256"],
            "captured_at": _utc(moment)}


def evaluate(address, parsed, sources, alias):
    findings = []
    hypotheses = []
    next_steps = []
    route = parsed.get("route_lookup", False)
    if route is None:
        findings.append({"id": "F-ROUTE-NONE", "layer": "routing", "object": "route:" + address,
                         "fact": "% Network not in table", "sources": [sources["route_lookup"]]})
        next_steps.append({"tool": "ssh_read", "arguments": {"platform": "fortinet", "query": "routing_table"},
                           "why": "full IPv4 table: which covering or default route is absent"})
    hops = [hop for hop in (route or {}).get("next_hops", ()) if hop["fib"]] if route else []
    members = parsed.get("sdwan_health") or []
    for hop in hops:
        if hop["recursive"] or hop["interface"] is None:
            continue
        for member in members:
            if member_interface(member) == hop["interface"] and member["state"] == "dead":
                findings.append({"id": "F-EGRESS-SDWAN-DEAD", "layer": "sdwan",
                                 "object": "sdwan:%s:%d" % (member["health_check"], member["seq"]),
                                 "fact": "next hop via %s; Seq(%d %s): state(dead)" % (
                                     hop["interface"], member["seq"], member["member"]),
                                 "sources": [sources["route_lookup"], sources["sdwan_health"]]})
                step = {"tool": "ssh_read", "arguments": {"platform": "fortinet", "query": "sdwan_member_detail",
                                                          "parameters": {"member": str(member["seq"])}},
                        "why": "member detail of the dead egress member (the member must be enrolled)"}
                if step not in next_steps:
                    next_steps.append(step)
    arp = parsed.get("arp_table")
    if arp is not None:
        for hop in hops:
            if hop["gateway"] is None or hop["recursive"]:
                continue
            if hop["interface"] is None:
                continue
            rows = [row for row in arp if row["address"] == hop["gateway"] and row["interface"] == hop["interface"]]
            if any(not row["complete"] for row in rows) and not any(row["complete"] for row in rows):
                findings.append({"id": "F-NEXTHOP-ARP-INCOMPLETE", "layer": "neighbor", "object": "arp:" + hop["gateway"],
                                 "fact": "gateway %s has an ARP entry with hardware address 00:00:00:00:00:00" % hop["gateway"],
                                 "sources": [sources["route_lookup"], sources["arp_table"]]})
            elif not rows:
                if any(row["address"] == hop["gateway"] for row in arp):
                    text = ("gateway %s has no ARP entry on egress interface %s (it is in the ARP table only on "
                            "another interface): it may not have answered ARP there, or the entry aged out" % (
                                hop["gateway"], hop["interface"]))
                else:
                    text = ("gateway %s is not in the ARP table: it may not have answered ARP, "
                            "or the entry aged out" % hop["gateway"])
                hypotheses.append({"id": "H-NEXTHOP-NO-ARP", "basis": [sources["route_lookup"], sources["arp_table"]],
                                   "text": text})
    proute = parsed.get("policy_routes_ipv4")
    if proute:
        for entry in proute["covering"]:
            hypotheses.append({"id": "H-POLICY-ROUTE", "basis": [sources["policy_routes_ipv4"]],
                               "text": "policy route id=%d%s covers %s; when its source, port and ingress match, "
                                       "it overrides the routing-table result" % (
                                           entry["id"], " (SD-WAN rule %s)" % entry["service"] if entry["service"] else "",
                                           address)})
        if proute["unevaluated"]:
            hypotheses.append({"id": "H-POLICY-UNEVALUATED", "basis": [sources["policy_routes_ipv4"]],
                               "text": "policy route ids %s use internet services, negation or no destination "
                                       "list and were not evaluated" % ", ".join(str(i) for i in proute["unevaluated"])})
    interface = next((hop["interface"] for hop in hops if hop["interface"] is not None
                      and _INTERFACE_NAME.fullmatch(hop["interface"])), None)
    if interface is not None:
        next_steps.extend(
            {"tool": "fortios_diagnostics",
             "arguments": {"target": alias, "recipe": recipe, "address": address, "interface": interface},
             "why": "measure from the firewall through %s, the interface of the first forwarding next hop "
                    "(the target must enroll the recipe, the address and this interface)" % interface}
            for recipe in ("ping", "traceroute")
        )
    return findings, hypotheses, next_steps


def run(read, clock, address, alias, services):
    started = clock()
    target = str(ipaddress.IPv4Address(address))
    first = read("system_status", None)
    if not first.get("ok"):
        raise UnsupportedPlatform("config_platform_not_supported: the identity read failed")
    ident = _vpn_health.identity(first["text"])
    support = services.firmware_support(ident, _vpn_health.IDENTITIES, "triage_routing")
    scope = _vpn_health.vdom_scope(first["text"])
    parsed = {}
    sources = {}
    missing = []
    checked = ["system_status"]
    for query in STEPS[1:]:
        moment = clock()
        answer = read(query, {"address": target} if query == "route_lookup" else None)
        if not answer.get("ok"):
            missing.append(missing_read(query, answer))
            continue
        if not _vpn_health.in_vdom(scope, answer):
            # Multi-VDOM: data not read in the verified session VDOM never feeds the verdict.
            missing.append({"step": query, "reason": "vdom_unverified"})
            continue
        text = answer["text"]
        if query == "sdwan_health" and (not text.strip() or text.strip() in ssh_page.SDWAN_NOT_RUNNING):
            missing.append({"step": query, "reason": "not_applicable"})
            continue
        if not text.strip():
            missing.append({"step": query, "reason": "empty"})
            continue
        sources[query] = source(query, answer, moment)
        try:
            if query == "route_lookup":
                parsed[query] = services.route_lookup(text)
            elif query == "policy_routes_ipv4":
                parsed[query] = services.policy_routes(text, target)
            elif query == "sdwan_health":
                parsed[query] = services.sdwan_health(text)
            else:
                parsed[query] = services.arp_table(text)
        except (Unparsed, ValueError):
            parsed.pop(query, None)
            missing.append({"step": query, "reason": "unparsed"})
        else:
            checked.append(query)
    findings, hypotheses, next_steps = evaluate(target, parsed, sources, alias)
    gaps = [item for item in missing if item["reason"] != "not_applicable"]
    if gaps:
        verdict = "incomplete"
    elif findings:
        verdict = "fault_found"
    else:
        verdict = "no_fault_in_checked_data"
    arp = parsed.get("arp_table")
    route = parsed.get("route_lookup")
    gateways = []
    if route and arp is not None:
        for hop in route["next_hops"]:
            if hop["fib"] and hop["gateway"] and not hop["recursive"]:
                rows = [row for row in arp if row["address"] == hop["gateway"] and row["interface"] == hop["interface"]]
                gateways.append({"gateway": hop["gateway"],
                                 "arp": "unknown" if hop["interface"] is None else
                                 "absent" if not rows else
                                 "complete" if any(row["complete"] for row in rows) else "incomplete"})
    sdwan = parsed.get("sdwan_health")
    egress = fib_interfaces(route)
    chain = {
        "route": route,
        "policy_routes": parsed.get("policy_routes_ipv4"),
        "sdwan": None if sdwan is None else {
            "egress_members": [m for m in sdwan if member_interface(m) in egress],
            "member_names_shown": all(m["member"] for m in sdwan)},
        "gateways": gateways if route and arp is not None else None,
    }
    return {
        "ok": True,
        "identity": ident,
        "vdom_mode": services.vdom_mode(first["text"]),
        "vdom": scope["vdom"] if scope else None,
        "current_vdom": scope["vdom"] if scope else None,
        "address": target,
        "started_at": _utc(started),
        "finished_at": _utc(clock()),
        "chain": chain,
        "findings": findings,
        "hypotheses": hypotheses,
        "next_steps": next_steps,
        "missing": missing,
        "checked": checked,
        "dataplane_simulated": False,
        "not_simulated": list(NOT_SIMULATED),
        "verdict": verdict,
        **_vpn_health.firmware_fields(support),
    }
