"""Junos diagnostic rules and network overview declarations."""

from __future__ import annotations

from importlib import import_module
import ipaddress
import re
from types import MappingProxyType

from netops_core.api import Unparsed, UnsupportedPlatform
from netops_core.read.normalization import IdentityError
from netops_core.read.triage_health import _keep_unparsed, _nonblank_lines, _once, _utc, missing_read

ADAPTERS = MappingProxyType({"juniper_junos": "junos", "juniper_junos_els": "junos"})
_LOADERS = {"junos": lambda: import_module(".overview.junos", __package__)}
IDENTITY_QUERIES = dict.fromkeys(("juniper_junos", "juniper_junos_els"), "version")


def bind_health(identity, firmware):
    """Bind only stateless parsers. The caller supplies the read and clock on each invocation."""
    global parse_identity, firmware_fields
    parse_identity, firmware_fields = identity, firmware


def bind_port(raw_text, parse_errors):
    global _raw_text, port_errors_junos
    _raw_text, port_errors_junos = raw_text, parse_errors


def bind_routing(load_tables):
    global _routing_tables
    _routing_tables = load_tables


_SRX_POLICY = re.compile(
    r"(?mi)^[ \t]*Policy:[ \t]*(\S+?),[ \t]*action-type:[ \t]*([^,\n]+),[^\n]*?"
    r"\bState:[ \t]*([^,\n]+),[ \t]*Index:[ \t]*(\d+)"
)
_SRX_POLICY_ZONE_PAIR = re.compile(r"(?mi)^[ \t]*From zone:[ \t]*([^,\n]+),[ \t]*To zone:[ \t]*([^,\n]+)")


def srx_policies(text):
    """SRX policy and match-policy output share the same policy record header."""
    rows = []
    blocks = re.split(r"(?mi)(?=^[ \t]*Policy:)", text)
    complete = True
    for block in blocks[1:]:
        header = _SRX_POLICY.match(block)
        if header is None:
            complete = False
            continue
        name, action, state, index = header.groups()
        zones = _SRX_POLICY_ZONE_PAIR.search(block)
        if zones is None:
            complete = False
        rows.append({"name": name, "action": action.strip(), "state": state.strip(), "index": int(index),
                     "from_zone": zones[1].strip() if zones else None, "to_zone": zones[2].strip() if zones else None})
    default = re.search(r"(?mi)^[ \t]*Default policy:[ \t]*(\S+)", blocks[0])
    complete = complete and bool(rows or default)
    return {"records": rows, "default_policy": default[1] if default else None, "complete": complete}


_SRX_HITS_HEADER = re.compile(
    r"(?i)index[ \t]+from zone[ \t]+to zone[ \t]+name[ \t]+policy count((?:[ \t]+action)(?:[ \t]+redirects?)?)?")
_SRX_HITS_TOTAL = re.compile(r"(?i)Number of polic(?:y|ies):[ \t]*(\d+)")
_SRX_HITS_DETAIL = {"url-categories": ("url_categories", re.compile(r"(?i)Name[ \t]+Count")),
                    "dynamic-applications": ("dynamic_applications", re.compile(r"(?i)Name[ \t]+Application Count"))}


def srx_policy_hits(text):
    """Every documented `show security policies hit-count` layout (Juniper CLI reference J-C7B534872022).

    The classic table (`index ... policy count`) always ends with `Number of policy: N`, so it is complete only
    with that footer and a matching row count. The Junos 21.2+ table (`Logical system:` heading, `Action` and
    optional `Redirect(s)` column) has no footer: there it is complete when a heading row was read, every row
    has all heading columns and policy indexes are unique per logical system; a footer, when present, must still
    match. `detail` URL-category and dynamic-application sub-tables are attached to the preceding policy. Any
    line that is none of these makes the result incomplete, so the read is reported as `unparsed`.
    """
    rows, sections = [], []
    section = detail = None
    complete = True
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        logical = re.fullmatch(r"(?i)Logical system:[ \t]*(\S+)", line)
        header = _SRX_HITS_HEADER.fullmatch(line)
        total = _SRX_HITS_TOTAL.fullmatch(line)
        if logical or header and (section is None or section["columns"] is not None):
            section = {"logical_system": logical[1] if logical else None, "columns": None, "rows": [], "total": None}
            sections.append(section)
            detail = None
            if logical:
                continue
        if header:
            extra = (header[1] or "").split()
            section["columns"] = 5 + len(extra)
            section["redirect"] = len(extra) == 2
            continue
        if section is None or section["columns"] is None or section["total"] is not None:
            complete = False
            continue
        if total:
            section["total"] = int(total[1])
            detail = None
            continue
        fields = line.split()
        if (len(fields) == section["columns"] and fields[0].isascii() and fields[0].isdecimal()
                and fields[4].isascii() and fields[4].isdecimal()
                and (not section["redirect"] or fields[6].isascii() and fields[6].isdecimal())):
            index, source, destination, name, hits = fields[:5]
            row = {"index": int(index), "from_zone": source, "to_zone": destination, "name": name, "hits": int(hits),
                   "action": fields[5] if len(fields) > 5 else None,
                   "redirect": int(fields[6]) if len(fields) > 6 else None,
                   "logical_system": section["logical_system"]}
            section["rows"].append(row)
            rows.append(row)
            detail = None
            continue
        kind = _SRX_HITS_DETAIL.get(line.lower())
        if kind and section["rows"]:
            detail = {"key": kind[0], "heading": kind[1], "seen_heading": False}
            section["rows"][-1].setdefault(kind[0], [])
            continue
        if detail and not detail["seen_heading"] and detail["heading"].fullmatch(line):
            detail["seen_heading"] = True
            continue
        item = re.fullmatch(r"(\S+)[ \t]+(\d+)", line)
        if detail and detail["seen_heading"] and item:
            section["rows"][-1][detail["key"]].append({"name": item[1], "count": int(item[2])})
            continue
        complete = False
    for part in sections:
        if part["columns"] is None:
            complete = False
        elif part["total"] is None:
            # Only the classic layout documents a footer; without it that table may be cut off.
            complete = complete and part["columns"] > 5
        else:
            complete = complete and part["total"] == len(part["rows"])
        indexes = [row["index"] for row in part["rows"]]
        complete = complete and len(indexes) == len(set(indexes))
        for row in part["rows"]:
            for key, _ in _SRX_HITS_DETAIL.values():
                complete = complete and bool(row.get(key, True))
    return {"records": rows, "complete": complete and bool(sections)}


_SRX_SESSION = re.compile(r"(?m)^[ \t]*Session ID:\s*(\d+),\s*Policy name:\s*([^,\n]+),([^\n]*)")
_SRX_WING = re.compile(
    r"(?m)^[ \t]*(In|Out):\s*(\S+)/(\d+)\s*-->\s*(\S+)/(\d+);(\w+)"
    r"[^\n]*?\bIf:\s*(\S+?)(?:,|$)"
)


def srx_sessions(text):
    """Compare the original tuple with the reverse of the reply tuple to identify NAT."""
    rows = []
    counts = re.findall(r"(?mi)^[ \t]*Total sessions:\s*(\d+)[ \t]*$", text)
    headers = list(_SRX_SESSION.finditer(text))
    for index, header in enumerate(headers):
        session_id, policy, fields = header.groups()
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        wings = {}
        for direction, src, src_port, dst, dst_port, protocol, interface in _SRX_WING.findall(text, header.end(), end):
            wings[direction] = {"src": src, "src_port": int(src_port), "dst": dst,
                                "dst_port": int(dst_port), "protocol": protocol, "interface": interface}
        timeout = re.search(r"\bTimeout:\s*(\d+)", fields)
        original, reply = wings.get("In"), wings.get("Out")
        translation = None
        if original and reply:
            translation = {}
            for side, reverse in (("src", "dst"), ("dst", "src")):
                translated = {"address": reply[reverse], "port": reply[f"{reverse}_port"]}
                if (original[side], original[f"{side}_port"]) != (translated["address"], translated["port"]):
                    translation[side] = translated
        rows.append({"id": int(session_id), "policy": policy.strip(), "timeout": int(timeout[1]) if timeout else None,
                     "original": original, "reply": reply, "translation": translation})
    complete = bool(counts) and sum(map(int, counts)) == len(rows) and all(
        row["translation"] is not None and row["timeout"] is not None for row in rows
    )
    return {"records": rows, "complete": complete}


_SRX_NAT_RULE = re.compile(r"(?mi)^[ \t]*(?:source|destination) NAT rule:\s*(\S+)\s+Rule-set:\s*(\S+)")


def _srx_nat_addresses(text, name):
    match = re.search(rf"(?m)^[ \t]*{name} addresses[ \t]*:[ \t]*([^\n]+)", text)
    if match is None:
        return []
    addresses = [match[1].strip()]
    for line in text[match.end():].splitlines()[1:]:
        if not re.fullmatch(r"[ \t]+[0-9a-fA-F.:/]+(?:[ \t]+-[ \t]+[0-9a-fA-F.:/]+)?[ \t]*", line):
            break
        addresses.append(line.strip())
    return addresses


def srx_nat_rules(text):
    rows = []
    headers = list(_SRX_NAT_RULE.finditer(text))
    for index, header in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        block = text[header.end():end]
        fields = {}
        for line in block.splitlines():
            key, separator, value = line.partition(":")
            if separator:
                fields[key.strip()] = value.strip()
        hits = fields.get("Translation hits", "")
        rows.append({"name": header[1], "rule_set": header[2],
                     "from": fields.get("From zone") or fields.get("From interface") or fields.get("From routing instance"),
                     "to": fields.get("To zone") or fields.get("To interface") or fields.get("To routing instance"),
                     "source_addresses": _srx_nat_addresses(block, "Source"),
                     "destination_addresses": _srx_nat_addresses(block, "Destination"),
                     "action": fields.get("Action"), "translation_hits": int(hits) if hits.isdecimal() else None})
    total = re.search(r"(?mi)^Total (?:destination-nat )?rules:\s*(\d+)", text)
    complete = bool(total and int(total[1]) == len(rows)) and all(
        row["action"] and row["translation_hits"] is not None for row in rows
    )
    return {"records": rows, "complete": complete}


def _junos_alarms(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if lines == ["No alarms currently active"]:
        return []
    count = re.fullmatch(r"(\d+) alarms? currently active", lines[0]) if lines else None
    if (not count or len(lines) < 2 or lines[1].split() != ["Alarm", "time", "Class", "Description"]
            or len(lines) - 2 != int(count[1])):
        raise Unparsed()
    alarms = []
    for line in lines[2:]:
        item = re.fullmatch(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \S+)\s+(\w+)\s+(.+)", line)
        if not item:
            raise Unparsed()
        alarms.append({"time": item[1], "class": item[2], "description": item[3].strip('"')})
    return alarms


def _junos_routing_engine(text):
    engines = []
    for block in re.split(r"(?m)^Routing Engine status:[ \t]*$", text)[1:]:
        for slot in re.split(r"(?m)(?=^[ \t]+Slot \d+:)", block):
            if not slot.strip():
                continue
            position = re.search(r"(?m)^[ \t]*Slot (\d+):", slot)
            memory = int(_once(r"^[ \t]*Memory utilization[ \t]+(\d{1,3}) percent[ \t]*$", slot))
            cpu = re.search(
                r"(?m)^[ \t]*(5 min CPU utilization|CPU utilization):[ \t]*\n"
                r"(?:[ \t]+\w+[ \t]+\d{1,3} percent[ \t]*\n)*?"
                r"[ \t]+Idle[ \t]+(\d{1,3}) percent[ \t]*$", slot,
            )
            if not cpu or memory > 100 or int(cpu[2]) > 100:
                raise Unparsed()
            engines.append({"slot": int(position[1]) if position else None, "memory_used_percent": memory,
                            "cpu_used_percent": 100 - int(cpu[2]),
                            "cpu_sample": "5_minutes" if cpu[1].startswith("5 min") else "reported"})
    if not engines:
        raise Unparsed()
    return engines


def _junos_environment(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) < 2 or lines[0].split() != ["Class", "Item", "Status", "Measurement"]:
        raise Unparsed()
    rows = []
    for line in lines[1:]:
        columns = re.split(r"[ \t]{2,}", line, maxsplit=2)
        if len(columns) < 2 or columns[1].lower() not in {
            "ok", "testing", "failed", "check", "abnormal", "alarm", "absent", "present", "offline", "online",
        }:
            raise Unparsed()
        rows.append({"item": columns[0], "status": columns[1].lower(),
                     "measurement": columns[2] if len(columns) == 3 else None})
    return rows


def _junos_ntp(text):
    state = _once(r"^associd=0 status=[0-9a-fA-F]{4} \w+, (sync_\w+),", text)
    stratum = int(_once(r"\bstratum=(\d{1,2}),", text))
    if stratum > 16:
        raise Unparsed()
    return {"synchronized": state not in {"sync_unspec", "sync_alarm"} and 1 <= stratum < 16,
            "stratum": stratum, "source": state}


def junos_checks(profile, tool, read, clock, parsers, parameters=None):
    """Read enrolled Junos facts and keep each observed result when another step fails."""
    from netops_core import tested
    from .query_catalog.junos import TESTED_JUNOS_PLATFORM

    identity = read("version", None)
    if not identity.get("ok"):
        raise UnsupportedPlatform("config_platform_not_supported: the Junos identity read failed")
    try:
        ident = parse_identity(profile, identity["text"])
    except IdentityError:
        raise UnsupportedPlatform("config_platform_not_supported: Junos identity could not be read") from None
    support = tested.support("Junos", ident["os_version"], TESTED_JUNOS_PLATFORM, model=ident["model"], function=tool)
    sources = {"version": {"query": "version", "content_sha256": identity["content_sha256"], "captured_at": _utc(clock())}}
    missing = []
    parsed, coverage = {}, {}
    for query, parser in parsers.items():
        moment = clock()
        answer = read(query, (parameters or {}).get(query))
        if not answer.get("ok"):
            missing.append(missing_read(query, answer))
            continue
        sources[query] = {"query": query, "content_sha256": answer["content_sha256"], "captured_at": _utc(moment)}
        try:
            parsed[query] = parser(answer["text"])
        except (Unparsed, ValueError):
            missing.append({"step": query, "reason": "empty" if not answer["text"].strip() else "unparsed"})
            if tool == "triage_health":
                _keep_unparsed(coverage, query, _nonblank_lines(answer["text"]))
    result = {"ok": True, "platform": profile, "identity": ident, "checked": ["version", *parsed],
              "missing": missing, "sources": sources, **firmware_fields(support)}
    if tool == "triage_health":
        result["coverage"] = coverage
    return result, parsed


def junos_verdict(result, findings):
    result["findings"] = findings
    result["verdict"] = ("incomplete" if result["missing"] else
                         "fault_found" if findings else "no_fault_in_checked_data")
    return result


def run_junos_health(profile, read, clock):
    result, parsed = junos_checks(profile, "triage_health", read, clock, {
        "routing_engine": _junos_routing_engine, "environment": _junos_environment,
        "system_alarms": _junos_alarms, "chassis_alarms": _junos_alarms, "ntp_status": _junos_ntp,
    })
    result["chain"] = parsed
    findings = []

    def add(rule, query, fact):
        findings.append({"rule": rule, "fact": fact, "sources": [result["sources"][query]]})

    for query in ("system_alarms", "chassis_alarms"):
        for alarm in parsed.get(query, ()):
            add("active_alarm", query, alarm)
    for engine in parsed.get("routing_engine", ()):
        if engine["memory_used_percent"] >= 90:
            add("high_memory_utilization", "routing_engine", engine)
        if engine["cpu_sample"] == "5_minutes" and engine["cpu_used_percent"] >= 90:
            add("high_cpu_utilization", "routing_engine", engine)
    for item in parsed.get("environment", ()):
        if item["status"] in {"failed", "check", "abnormal", "alarm"}:
            add("environment_fault", "environment", item)
    if "ntp_status" in parsed and not parsed["ntp_status"]["synchronized"]:
        add("ntp_not_synchronized", "ntp_status", parsed["ntp_status"])
    return junos_verdict(result, findings)


def run_junos_port(interface, read_raw):
    """Correlate the selected physical port's Junos operational evidence."""
    import re

    parameters = {'interface': interface}
    evidence = {}
    missing, unavailable, findings = [], [], []
    no_switching_family = False
    last_flap = None
    for query, scoped in (
        ('interface_details', True), ('ethernet_switching_interface', True),
        ('stp_interface_detail', True), ('lacp_interface', True), ('poe_interfaces', False),
        ('interface_optics', True), ('lldp_neighbors_interface', True),
    ):
        item = read_raw(query, parameters if scoped else None)
        evidence[query] = item
        text = _raw_text(item)
        status = item.get('status')
        truncated = item.get('truncated') or item.get('next_offset') is not None or status == 'truncated'
        if truncated:
            evidence[query] = {**item, 'truncated': True, 'complete': False}
            missing.append(query)
            continue
        if (query == 'ethernet_switching_interface' and no_switching_family and not text
                and item.get('rc') == 0 and item.get('error_code') == 'empty'):
            evidence[query] = {
                **{key: value for key, value in item.items() if key not in ('error', 'error_code')},
                'ok': True, 'status': 'not_applicable', 'complete': True,
                'normalized': {**item['normalized'], 'status': 'not_applicable'},
            }
            unavailable.append(query)
            continue
        if item.get('ok') and status == 'not_applicable' and item.get('rc') == 0:
            unavailable.append(query)
            continue
        if item.get('rc') == 0 and not text and query in ('interface_optics', 'lldp_neighbors_interface'):
            evidence[query] = {**item, 'ok': True, 'status': 'empty'}
            continue
        if not item.get('ok') or status not in ('ok', 'unparsed'):
            missing.append(query)
            continue
        if query == 'interface_details':
            rows, _ = port_errors_junos(text)
            row = next((row for row in rows if row['port'] == interface), {})
            last_flap = row.get('last_flap')
            no_switching_family = (row.get('oper_status') is not None
                                   and not re.search(r'(?mi)^[ \t]*Protocol (?:eth-switch|ethernet-switching)\b', text))
            if row.get('oper_status') is None:
                missing.append(query)
            elif row['oper_status'] == 'down':
                findings.append({'code': 'link_down', 'source': query, 'port': interface,
                                 'admin_status': row['admin_status']})
            counters = {field: row[field] for field in ('rx_errors', 'tx_errors', 'crc') if row.get(field)}
            if counters:
                findings.append({'code': 'cumulative_errors_present', 'source': query, 'counters': counters})
        if query == 'ethernet_switching_interface':
            reasons = sorted(set(re.findall(
                r'(?mi)[,·][ \t]*(disabled by bpdu[- ]control|blocked by stp)[ \t]*$', text)))
            for reason in reasons:
                findings.append({'code': 'spanning_tree_protection', 'source': query,
                                 'port': interface, 'device_reason': reason})
        if query == 'stp_interface_detail' and re.search(
                r'(?mi)^\s*Port state\s*:\s*(?:BLK|Blocking|Discarding)\b', text):
            findings.append({'code': 'stp_not_forwarding', 'source': query, 'port': interface})
    verdict = 'incomplete' if missing or unavailable else 'findings' if findings else 'no_fault_observed'
    return {'ok': not missing, 'interface': interface, 'last_flap': last_flap, 'evidence': evidence, 'missing': missing,
            'unavailable': unavailable, 'findings': findings, 'verdict': verdict}


def _junos_route(text, address):
    route_junos = _routing_tables().route_junos

    if not text.strip():
        return []
    rows, unknown = route_junos(text, include_next_hop_type=True)
    requested = ipaddress.IPv4Address(address)
    if (unknown or not rows or any(requested not in ipaddress.ip_network(row["prefix"]) for row in rows)
            or not re.search(r"(?m)^[ \t]*State: <[^>\r\n]*\bActive\b", text)):
        raise Unparsed()
    return rows


def _junos_ospf(text):
    ospf_neighbors = _routing_tables().ospf_neighbors

    if not text.strip() or text.strip() == "OSPF is not running":
        return []
    rows, unknown = ospf_neighbors(text, "junos")
    if unknown or not re.search(r"(?m)^Address\s+(?:Intf|Interface)\s+State\s+ID\s+Pri\s+Dead", text):
        raise Unparsed()
    return rows


def _junos_bgp(text):
    junos_bgp_peers = _routing_tables().junos_bgp_peers

    rows, unknown = junos_bgp_peers(text)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if lines and lines[-1] == "BGP is not running" and not unknown and not rows:
        return []
    counts = re.findall(r"(?m)^Groups: \d+ Peers: (\d+) Down peers: (\d+)[ \t]*$", text)
    if (unknown or not counts or sum(int(total) for total, _ in counts) != len(rows)
            or sum(int(down) for _, down in counts) != sum(row["state"] != "Established" for row in rows)):
        raise Unparsed()
    return rows


def run_junos_routing(profile, read, clock, address):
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
