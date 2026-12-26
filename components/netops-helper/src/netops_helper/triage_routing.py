from __future__ import annotations

import ipaddress
import re

from .triage_health import Unparsed, UnsupportedPlatform, _lines, _parse  # noqa: F401  (the refusals of the calls below)


def _fortios():
    """The routing rules of the Fortinet plugin, loaded on first use."""
    from . import plugin_host
    return plugin_host.family_layer("fortinet", "read.routing_parsers")


def vdom_mode(text):
    return _parse(_fortios().vdom_mode, text)


def route_lookup(text):
    return _parse(_fortios().route_lookup, text)


def policy_routes(text, address, *, include_tuple_criteria=False):
    return _parse(_fortios().policy_routes, text, address, include_tuple_criteria=include_tuple_criteria)


def arp_table(text):
    return _parse(_fortios().arp_table, text)


def run(read, clock, address, alias):
    from . import plugin_host
    return _fortios().run(read, clock, address, alias, plugin_host=plugin_host)


def route_database(text, start, end):
    return _parse(_fortios().route_database, text, start, end)


def bgp_neighbors(text, start, end):
    return _parse(_fortios().bgp_neighbors, text, start, end)


def _junos_route(text, address):
    from .tables import route_junos

    if not text.strip():
        return []
    rows, unknown = route_junos(text, include_next_hop_type=True)
    requested = ipaddress.IPv4Address(address)
    if (unknown or not rows or any(requested not in ipaddress.ip_network(row["prefix"]) for row in rows)
            or not re.search(r"(?m)^[ \t]*State: <[^>\r\n]*\bActive\b", text)):
        raise Unparsed()
    return rows


def _junos_ospf(text):
    from .tables import ospf_neighbors

    if not text.strip() or text.strip() == "OSPF is not running":
        return []
    rows, unknown = ospf_neighbors(text, "junos")
    if unknown or not re.search(r"(?m)^Address\s+(?:Intf|Interface)\s+State\s+ID\s+Pri\s+Dead", text):
        raise Unparsed()
    return rows


def _junos_bgp(text):
    from .tables import junos_bgp_peers

    rows, unknown = junos_bgp_peers(text)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if lines and lines[-1] == "BGP is not running" and not unknown and not rows:
        return []
    counts = re.findall(r"(?m)^Groups: \d+ Peers: (\d+) Down peers: (\d+)[ \t]*$", text)
    if (unknown or not counts or sum(int(total) for total, _ in counts) != len(rows)
            or sum(int(down) for _, down in counts) != sum(row["state"] != "Established" for row in rows)):
        raise Unparsed()
    return rows


def run_junos(profile, read, clock, address):
    from .triage_health import junos_checks, junos_verdict

    result, parsed = junos_checks(profile, "triage_routing", read, clock, {
        "route_lookup": lambda text: _junos_route(text, address),
        "ospf_neighbors": _junos_ospf,
        "bgp_summary": _junos_bgp,
    }, {"route_lookup": {"address": address}})
    result["address"] = address
    result["chain"] = parsed
    findings = []
    for rule, query, data in (
        ("no_active_route", "route_lookup", [{"address": address}] if parsed.get("route_lookup") == [] else []),
        ("discarding_route", "route_lookup", [
            row for row in parsed.get("route_lookup", ()) if row.get("next_hop_type") in {"Discard", "Reject"}
        ]),
        ("ospf_adjacency_incomplete", "ospf_neighbors", [
            row for row in parsed.get("ospf_neighbors", ()) if row["state"] in {"down", "attempt", "init",
                                                                               "exstart", "exchange", "loading"}
        ]),
        ("bgp_peer_down", "bgp_summary", [
            row for row in parsed.get("bgp_summary", ()) if row["state"] != "Established"
        ]),
    ):
        findings.extend({"rule": rule, "fact": fact, "sources": [result["sources"][query]]} for fact in data)
    return junos_verdict(result, findings)


# router routing IOS diagnostics are individual read-only catalogue queries, independent of
# the FortiOS routing triage above. Full protocol/CEF/PBR details remain raw CLI;
# only the address/RIB/VRF outputs below have normalized table adapters.
IOS_TABLES = {
    'vrfs': 'vrf', 'vrf_route_lookup': 'route', 'vrf_arp_table': 'neighbor_l3',
    'vrf_ip_interfaces': 'ip_interface', 'ipv6_route_table': 'route',
    'ip_interface_details': 'ip_interface', 'ipv6_interface_details': 'ip_interface',
}


def ios_vrfs(table, text):
    from . import tables as t
    previous = None
    def handle(raw, value):
        nonlocal previous
        if re.fullmatch(r'Name\s+Default RD\s+Interfaces?', value):
            return []
        match = re.fullmatch(r'(\S+)\s+((?:\d+(?:\.\d+)?|(?:\d{1,3}\.){3}\d{1,3}):\d+|<not set>)(?:\s+(\S+))?', value)
        if match:
            identifier = match[2].split(':', 1)[0]
            if identifier.count('.') == 3:
                ipaddress.IPv4Address(identifier)
            elif '.' in identifier and any(int(part) > 65535 for part in identifier.split('.')):
                return None
            previous = match[1]
            return t.record(table, name=previous, rd=match[2] if match[2] != '<not set>' else None,
                            interfaces=[t.port(match[3])] if match[3] else [])
        if previous and re.fullmatch(r'\S+', value):
            return t.record(table, name=previous, interfaces=[t.port(value)])
        return None
    rows, unknown = t.scan(text, handle)
    merged = {}
    for row in rows:
        if row['name'] not in merged:
            merged[row['name']] = row
        else:
            merged[row['name']]['interfaces'].extend(row['interfaces'])
    return list(merged.values()), unknown


def ios_vrf_interfaces(table, text):
    from . import tables as t
    def handle(raw, value):
        if re.fullmatch(r'Interface\s+IP-Address\s+VRF\s+Protocol', value):
            return []
        match = re.fullmatch(r'(\S+)\s+(\S+)\s+(\S+)\s+(up|down)', value)
        if match:
            if match[2] == 'unassigned':
                return []
            return t.record(table, interface=t.port(match[1]), ip=str(ipaddress.IPv4Address(match[2])),
                            vrf=match[3], oper_status=match[4])
        return None
    return t.scan(text, handle)


def ios_read(query, text, parameters, state, platform="cisco_ios"):
    """Normalize a complete IOS capture, preserving CLI output separately in ssh_read."""
    from . import tables as t
    if query not in IOS_TABLES:
        return {}
    result = t.parse(platform, IOS_TABLES[query], query, text, status=state)
    if (parameters or {}).get('vrf'):
        for row in result['records']:
            row['vrf'] = parameters['vrf']
    return {'normalized': result}


def ios_vrf_routes(table, text):
    from . import tables as t
    body = re.sub(r'(?m)^Routing Table: [^\r\n]+[\r\n]*', '', text)
    rows, unknown = t.route_ios(body)
    if rows and all(row['next_hop'] is None and row['interface'] is None for row in rows):
        return [], [{'line': n, 'text': raw} for n, raw in enumerate(text.splitlines(), 1) if raw.strip()]
    return rows, unknown


# IOS runbooks report local observations, with line references into the redacted
# catalogue snapshot. Each check stays independent of unavailable reads.
CISCO_RUNBOOK_TESTED = {
    "cisco_ios": ("IOS", ("15.9(3)M12", "15.2(20200924:215240)")),
    "cisco_xe": ("IOS XE", ("17.18.2",)),
}


def cisco_runbook_plan(tool, args):
    address = args.get("address", args.get("dst"))
    vrf = args.get("vrf")
    route = ("vrf_route_lookup", {"address": address, "vrf": vrf}) if vrf else ("route_lookup", {"address": address})
    if tool == "triage_port":
        reads = [("interface_details", {"interface": args["interface"]}), ("stp_tree", {})]
    elif tool == "triage_routing":
        reads = [route, ("vrf_arp_table", {"vrf": vrf})] if vrf else [route]
        if args.get("sla_id") is not None:
            reads.append(("ip_sla_statistics", {}))
    else:
        reads = [("ip_interface_details", {"interface": args["interface"]}), route, ("cef_lookup", {"address": address}),
                 ("ip_policy", {}), ("route_maps", {}), ("ipv4_access_lists", {})]
    return [("version", {}), *reads]


class CiscoRunbook:
    def __init__(self, read, plan, platform):
        self.read = read
        self.platform = platform
        self.plan = dict(plan)
        self.sources = {}
        self.findings = {}
        self.captures = {}
        self.unparsed = {}

    def capture(self, query, parameters=None):
        from . import normalization

        if query not in self.captures:
            parameters = self.plan[query] if parameters is None else parameters
            item = self.read(query, parameters)
            output = item.get("untrusted_device_output", "")
            state = item.get("_capture_state") or normalization.output_status(output, rc=item.get("rc"), profile=self.platform)
            if not item.get("ok"):
                state = (state if state not in {"ok", "empty"} else
                         item.get("reason") or item.get("error_code") or "read_failed")
            elif item.get("complete") is not True or item.get("next_offset") is not None:
                state = "truncated" if item.get("truncated") or item.get("next_offset") else "incomplete"
            self.sources[query] = {"status": state, "parameters": parameters,
                                   "content_sha256": item.get("content_sha256")}
            self.captures[query] = output if state in {"ok", "empty"} else None
            if (query == "ip_sla_statistics" and state == "incomplete" and item.get("ok")
                    and item.get("_capture_state") == "ok" and item.get("next_offset") is None
                    and "ip_sla" in item):
                # The full capture arrived, but the typed read could not verify the records.
                from .fhrp import xe_ip_sla

                self.unparsed[query] = xe_ip_sla(output)["unparsed_lines_text"]
        return self.captures[query]

    @staticmethod
    def lines(query, text, pattern):
        return [(match, {"query": query, "line_number": number, "untrusted_device_output": line})
                for number, line in enumerate(text.splitlines(), 1)
                if (match := re.fullmatch(pattern, line.strip()))]

    def found(self, check, status, *evidence, **fields):
        self.findings[check] = {"status": status, "evidence": list(evidence), **fields}

    def unknown(self, check, query, reason="unparsed", *evidence, **fields):
        state = self.sources[query]["status"]
        self.found(check, "unknown", *evidence, query=query, reason=reason if state in {"ok", "empty"} else state, **fields)

    def result(self):
        missing = [{"check": check, "query": finding["query"], "reason": finding["reason"]}
                   for check, finding in self.findings.items() if finding["status"] == "unknown"]
        return {"ok": not missing, "verdict": "incomplete" if missing else "observations",
                "findings": self.findings, "sources": self.sources, "missing": missing}


_CISCO_LINK = r"([A-Za-z0-9][A-Za-z0-9:/.-]{0,63}) is (up|down|administratively down|reset), line protocol is (up|down)(?: \([^()]+\))?"


def cisco_interface_line(runbook, query, text, interface):
    from .normalization import normalize_port

    lines = runbook.lines(query, text, _CISCO_LINK)
    if len(lines) == 1 and normalize_port(lines[0][0][1])["name"].lower() == normalize_port(interface)["name"].lower():
        return lines[0]
    return None


def run_cisco_port(runbook, interface):
    from . import tables

    query = "interface_details"
    text = runbook.capture(query)
    line = cisco_interface_line(runbook, query, text, interface) if text else None
    if line:
        match, evidence = line
        runbook.found("link", "up" if match[2] == match[3] == "up" else "down", evidence,
                      link_state=match[2], line_protocol=match[3])
    else:
        runbook.unknown("link", query)
    query = "stp_tree"
    text = runbook.capture(query)
    rows, unknown = tables.stp_tree(text or "", "ios")
    selected = [row for row in rows if row["port"].lower() == tables.port(interface).lower()]
    instances = runbook.lines(query, text or "", r"(?:VLAN\d{4}|MST\d+)")
    headers = runbook.lines(query, text or "", r"Interface\s+Role\s+Sts\s+Cost\s+Prio\.Nbr\s+Type")
    absent = runbook.lines(query, text or "", r"No spanning tree instances? exist(?:s)?\.")
    if not unknown and len(absent) == 1 and not instances:
        runbook.found("spanning_tree", "no_instances", absent[0][1])
    elif not unknown and selected and len(instances) == len(headers):
        observations = []
        for match, evidence in runbook.lines(query, text, r"(\S+)\s+(\S+)\s+(\S+)\s+\d+\s+\d+\.\d+\s+.+"):
            if tables.port(match[1]).lower() != tables.port(interface).lower():
                continue
            instance = next((line for _, line in reversed(instances) if line["line_number"] < evidence["line_number"]), None)
            if instance is not None:
                observations.append((instance, evidence))
        if len(observations) == len(selected):
            runbook.found("spanning_tree", "state_observed", *(line for pair in observations for line in pair),
                          instances=[{"instance": row["instance"], "state": row["state"]} for row in selected])
        else:
            runbook.unknown("spanning_tree", query)
    else:
        runbook.unknown("spanning_tree", query, "interface_not_listed" if instances and not unknown
                        and len(instances) == len(headers) else "unparsed")


def cisco_route(runbook, address, vrf=None):
    from . import tables

    query = "vrf_route_lookup" if vrf else "route_lookup"
    table = vrf or "global"
    text = runbook.capture(query, {"address": address, "vrf": vrf} if vrf else {"address": address})
    absent = runbook.lines(query, text or "", r"% (?:Subnet|Network) not in table|% Route not found")
    scope = runbook.lines(query, text or "", r"Routing Table: (\S+)")
    scope_ok = (len(scope) == 1 and scope[0][0][1] == vrf) if vrf else not scope
    route_text = re.sub(r"(?m)^Routing Table: \S+[ \t]*$", "", text or "")
    if len(absent) == 1 and route_text.strip() == absent[0][1]["untrusted_device_output"].strip() and (scope_ok or not scope):
        runbook.found("route", "not_in_table", *(line for _, line in [*scope, *absent]), table=table)
        return []
    rows, unknown = tables.route_ios(route_text)
    prefixes = runbook.lines(query, text or "", r"Routing entry for .+")
    protocol = runbook.lines(query, text or "", r'Known via "[^"]+", .+')
    paths = runbook.lines(query, text or "", r"\*?\s*(?:directly connected, via \S+|[0-9.]+(?:, .+)?)")
    metrics = runbook.lines(query, text or "", r"Route metric is \d+, traffic share count is \d+.*")
    if (not scope_ok or unknown or len(prefixes) != 1 or len(protocol) != 1 or not rows
            or len(rows) != len(paths) or len(paths) != len(metrics)
            or any(not (row["interface"] or row["next_hop"])
                   or ipaddress.IPv4Address(address) not in ipaddress.IPv4Network(row["prefix"]) for row in rows)):
        runbook.unknown("route", query, table=table)
        return []
    runbook.found("route", "route_observed", *(line for _, line in [*scope, *prefixes, *protocol, *paths]),
                  records=rows, table=table)
    return rows


def run_cisco_routing(runbook, address, vrf, sla_id):
    from . import tables
    from .triage_health import xe_ip_sla

    routes = cisco_route(runbook, address, vrf)
    if vrf:
        query = "vrf_arp_table"
        if len(routes) == 1 and routes[0]["interface"] and routes[0]["interface"].lower() != "null0":
            next_hop = routes[0]["next_hop"] or address
            output = runbook.capture(query)
            result = tables.parse(runbook.platform, "neighbor_l3", query, output or "", status="ok")
            rows = [row for row in result["records"] if row["ip"] == next_hop and row.get("interface")
                    and row["interface"].lower() == routes[0]["interface"].lower()]
            lines = runbook.lines(query, output or "", rf"Internet\s+{re.escape(next_hop)}\s+.+\s+(\S+)")
            lines = [line for match, line in lines if tables.port(match[1]).lower() == routes[0]["interface"].lower()]
            if result["coverage"]["complete"] and len(rows) == len(lines) == 1:
                runbook.found("vrf_neighbor", "resolved" if rows[0]["mac"] else "unresolved",
                              *runbook.findings["route"]["evidence"], *lines, record=rows[0])
            else:
                runbook.unknown("vrf_neighbor", query, "neighbor_not_identified")
        else:
            runbook.found("vrf_neighbor", "unknown", query=query, reason="route_next_hop_not_identified")
    if sla_id is not None:
        query = "ip_sla_statistics"
        text = runbook.capture(query)
        summary = xe_ip_sla(text or "")
        blocks = runbook.lines(query, text or "", r"IPSLA operation id: (\d+)")
        selected = [line for match, line in blocks if int(match[1]) == sla_id]
        if summary["complete"] and len(selected) == 1:
            start, = selected
            end = next((line["line_number"] for _, line in blocks if line["line_number"] > start["line_number"]), None)
            for match, line in runbook.lines(query, text, r"Latest operation return code: (.+)"):
                if start["line_number"] < line["line_number"] and (end is None or line["line_number"] < end):
                    runbook.found("ip_sla", "operation_observed", start, line, id=sla_id, return_code=match[1])
                    return
        unparsed = runbook.unparsed.get(query, summary["unparsed_lines_text"])
        runbook.unknown("ip_sla", query, "operation_not_listed" if summary["complete"] else "unparsed",
                        **({"unparsed_lines_text": unparsed} if unparsed else {}))
# --- firewall routing (1.0.12): routing information base and BGP neighbor detail ------------------------------------------------


# --- eos health (1.0.12): EOS routing summaries of single ssh_read queries (not steps of the FortiOS triage) ------
# Measured on cEOS 4.36.1F (GNS3 netops-emulated environment, 2026-11-18). The raw redacted output stays in untrusted_device_output.
def eos_ospf_neighbors(text):
    """Structure `show ip ospf neighbor` (cEOS 4.36.1F). FULL and 2WAY (DROTHER peers on a broadcast segment) are
    healthy; any other adjacency state is a finding. A row of another shape makes the state incomplete."""
    from . import tables

    rows, unknown = tables.ospf_neighbors(text, "eos", eos_details=True)
    header = any(tables.EOS_OSPF_HEADER.fullmatch(line.strip()) for line in _lines(text))
    for row in rows:
        row["state"] = row["state"].upper()
    findings = [{"id": "F-EOS-OSPF-NOT-FULL", "object": "ospf:%s:%s" % (row["vrf"], row["neighbor_id"]),
                 "fact": "adjacency %s on %s" % (row["state"], row["interface"])}
                for row in rows if row["state"] not in ("FULL", "2WAY")]
    states = {}
    for row in rows:
        states[row["state"]] = states.get(row["state"], 0) + 1
    state = "incomplete" if unknown or (rows and not header) else "ok" if rows else "empty"
    return {"state": state, "neighbors": rows, "by_state": states, "unreadable_lines": len(unknown),
            "findings": findings}


def eos_bgp_summary(text):
    """Summarize the EOS BGP peer table using the existing normalized state and counter parser."""
    from . import normalization, tables

    lines = [line.strip() for line in _lines(text) if line.strip() and line.strip() != "> show ip bgp summary"]
    inactive = len(lines) == 1 and (
        normalization.eos_bgp_disabled(lines[0])
        or re.fullmatch(r"% BGP (?:inactive|not active)(?: at line \d+)?", lines[0]) is not None
    )
    peers, unknown = ([], []) if inactive else tables.bgp_peers("\n".join(lines), "eos")
    states = {}
    for peer in peers:
        states[peer["state"]] = states.get(peer["state"], 0) + 1
    unreadable = len(unknown) + sum(peer["state"] == "Established" and peer["prefixes"] is None for peer in peers)
    header = any(re.match(r"Neighbor\s+V\s+AS\s+", line) for line in lines)
    if inactive:
        state = "not_applicable"
    elif unreadable or (peers and not header):
        state = "incomplete"
    else:
        state = "ok" if peers else "empty" if header else "unparsed"
    return {"state": state, "peers": peers, "by_state": states, "unreadable_lines": unreadable}


def eos_route_lookup(text, address):
    """Structure `show ip route <address>` (cEOS 4.36.1F). The matching route follows the legend; when only the
    `Gateway of last resort` block is printed the address is reached by the default route."""
    from . import tables
    missing_hops = []
    rows, unknown = tables.route_eos(text, missing_hops=missing_hops)
    unreadable = len(unknown) + len(missing_hops)
    target = ipaddress.IPv4Address(address)
    routes = [{"prefix": row["prefix"], "protocol": row["protocol"], "next_hop": row["next_hop"],
               "interface": row["interface"]} for row in rows]
    prefixes = sorted({row["prefix"] for row in routes}, key=lambda value: -ipaddress.ip_network(value).prefixlen)
    covering = [value for value in prefixes if target in ipaddress.ip_network(value)]
    if unreadable or not routes or not covering:
        return {"state": "incomplete" if routes or unreadable else "empty", "address": address, "matched_prefix": None,
                "default_route": None, "routes": routes, "unreadable_lines": unreadable}
    best = covering[0]
    return {"state": "ok", "address": address, "matched_prefix": best, "default_route": best == "0.0.0.0/0",
            "routes": [route for route in routes if route["prefix"] == best], "unreadable_lines": 0}


def eos_routing_payload(query, text, parameters, capture_state):
    if query == "ospf_neighbors":
        summary, key = eos_ospf_neighbors(text), "ospf_summary"
    elif query == "bgp_summary":
        summary, key = eos_bgp_summary(text), "bgp_summary"
    elif query == "route_lookup":
        summary, key = eos_route_lookup(text, parameters["address"]), "route_lookup_summary"
    else:
        return {}
    if capture_state not in (None, "ok", "empty") and summary["state"] in ("ok", "empty"):
        summary["state"] = "incomplete"
    return {key: summary}


def nxos_path_route(text, address):
    """Validate a default-VRF lookup and its reported number of best unicast paths."""
    from .tables import route_nxos

    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or lines[0] != 'IP Route Table for VRF "default"':
        return 'unparsed', []
    body = [line for line in lines[1:] if line not in (
        "'*' denotes best ucast next-hop", "'**' denotes best mcast next-hop",
        "'[x/y]' denotes [preference/metric]", "'%<string>' in via output denotes VRF <string>",
    )]
    if body == ['Route not found']:
        return 'empty', []
    if not body:
        return 'unparsed', []
    header = re.fullmatch(r'([.0-9]+/\d+), ubest/mbest: (\d+)/(\d+)(?:, attached)?', body[0])
    if not header:
        return 'unparsed', []
    try:
        if ipaddress.IPv4Address(address) not in ipaddress.IPv4Network(header[1]):
            return 'unparsed', []
        rows, unknown = route_nxos(text)
        best = [row for row, line in zip(rows, body[1:]) if line.startswith('*via ')]
        if (unknown or len(rows) != len(body) - 1 or
                any(not re.match(r'^\*{0,2}via ', line) or '%' in line for line in body[1:]) or
                len(best) != int(header[2]) or not best or
                any(row['prefix'] != header[1] or row['interface'] is None for row in best)):
            return 'unparsed', []
    except ValueError:
        return 'unparsed', []
    return 'ok', best
