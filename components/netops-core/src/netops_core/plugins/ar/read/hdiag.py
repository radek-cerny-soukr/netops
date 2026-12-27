"""EOS diagnostic rules and network overview declarations."""

from __future__ import annotations

from importlib import import_module
import ipaddress
import re
from types import MappingProxyType

from netops_core.read.triage_health import _lines

from .query_catalog.arista import LOG_WINDOW_QUERIES as EOS_LOG_WINDOW_QUERIES

ADAPTERS = MappingProxyType({"arista_eos": "eos"})
_LOADERS = {"eos": lambda: import_module(".overview.eos", __package__)}
IDENTITY_QUERIES = dict.fromkeys(("arista_eos",), "version")

QUERIES = frozenset({
    ('arista_eos', 'route', query) for query in
    ('ipv6_route_table', 'ipv6_route_table_vrf', 'ipv6_route_lookup', 'ipv6_route_lookup_vrf')
})


def bind_health(severities, helper_note):
    """Use the host's shared log vocabulary and annotation pattern."""
    global EOS_SEVERITIES, _HELPER_NOTE
    EOS_SEVERITIES, _HELPER_NOTE = severities, helper_note


def bind_port(raw_text, port_name):
    """Bind the Helper's stateless conversions, never a target or an authorized read."""
    global _raw_text, normalize_port
    _raw_text, normalize_port = raw_text, port_name


def bind_routing(load_tables):
    global _routing_tables
    _routing_tables = load_tables


def eos_routes(table, text):
    """Reuse EOS multipath records; a header or an unfinished route is not an empty RIB."""
    tables = _routing_tables()
    rows, unknown = tables.route_eos(text)
    if not rows and not unknown and not re.search(r'Displaying 0 of [0-9]+ IPv6 routing table entries', text):
        unknown = [{'line': n, 'text': line} for n, line in enumerate(text.splitlines(), 1) if line.strip()]
    # A trailing prefix without its forwarding line is a cut capture, even after valid records.
    numbered = [(n, line) for n, line in enumerate(text.splitlines(), 1) if line.strip()]
    if numbered and re.fullmatch(r'[A-Z][A-Z0-9 ]*\s+[0-9A-Fa-f:]+/[0-9]+(?: \[\d+/\d+\])?', numbered[-1][1].strip()):
        n, line = numbered[-1]
        if not any(item['line'] == n for item in unknown):
            unknown.append({'line': n, 'text': line})
    return rows, unknown


_TOP_LOAD = re.compile(r"top - \S+ up .*load average: ([\d.]+), ([\d.]+), ([\d.]+)\s*")
_TOP_TASKS = re.compile(r"Tasks:\s+(\d+) total,\s+(\d+) running,\s+(\d+) sleeping,\s+(\d+) stopped,\s+(\d+) zombie\s*")
_TOP_CPU = re.compile(r"%Cpu\(s\):\s*" + r",\s*".join(r"([\d.]+) " + key for key in
                                                       ("us", "sy", "ni", "id", "wa", "hi", "si", "st")) + r"\s*")
_TOP_MEM = re.compile(r"(KiB|MiB) Mem :\s+([\d.]+) total,\s+([\d.]+) free,\s+([\d.]+) used,\s+([\d.]+) buff/cache\s*")
_TOP_SWAP = re.compile(r"(KiB|MiB) Swap:\s+([\d.]+) total,\s+([\d.]+) free,\s+([\d.]+) used\.\s+([\d.]+) avail Mem\s*")
_TOP_HEAD = re.compile(r"\s*PID\s+USER\s+PR\s+NI\s+VIRT\s+RES\s+SHR\s+S\s+%CPU\s+%MEM\s+TIME\+\s+COMMAND\s*")
_TOP_ROW = re.compile(r"\s*(\d+)\s+(\S+)\s+(\S+)\s+(-?\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+([A-Z])\s+([\d.]+)\s+([\d.]+)"
                      r"\s+(\S+)\s+(\S.*?)\s*")
CPU_IDLE_MIN_PERCENT = 10.0
MEMORY_AVAILABLE_MIN_PERCENT = 10.0


def eos_cpu(text):
    """Structure `show processes top once` (cEOS 4.36.1F, procps top batch frame): load, tasks, CPU states,
    memory and the five busiest processes. Findings use fixed limits: CPU idle below 10 %, available memory below
    10 % of total, zombie processes. The frame is one snapshot as the switch prints it, not an average."""
    lines = _lines(text)
    found = {}
    for name, pattern in (("load", _TOP_LOAD), ("tasks", _TOP_TASKS), ("cpu", _TOP_CPU), ("mem", _TOP_MEM),
                          ("swap", _TOP_SWAP), ("head", _TOP_HEAD)):
        hits = [index for index, line in enumerate(lines) if pattern.fullmatch(line)]
        if len(hits) != 1:
            return {"state": "unparsed", "findings": []}
        found[name] = (hits[0], pattern.fullmatch(lines[hits[0]]))
    rows, unreadable = [], 0
    for line in lines[found["head"][0] + 1:]:
        if not line.strip():
            continue
        row = _TOP_ROW.fullmatch(line)
        if not row:
            unreadable += 1
            continue
        rows.append({"pid": int(row[1]), "user": row[2], "cpu_percent": float(row[9]), "memory_percent": float(row[10]),
                     "command": row[12]})
    load, tasks, cpu, mem, swap = (found[name][1] for name in ("load", "tasks", "cpu", "mem", "swap"))
    scale = 1 / 1024 if mem[1] == "KiB" else 1
    memory = {"total_mib": round(float(mem[2]) * scale, 1), "free_mib": round(float(mem[3]) * scale, 1),
              "used_mib": round(float(mem[4]) * scale, 1), "buff_cache_mib": round(float(mem[5]) * scale, 1),
              "available_mib": round(float(swap[5]) * (1 / 1024 if swap[1] == "KiB" else 1), 1)}
    cpu_states = dict(zip(("user", "system", "nice", "idle", "iowait", "hardware_irq", "software_irq", "steal"),
                          (float(value) for value in cpu.groups())))
    task_counts = dict(zip(("total", "running", "sleeping", "stopped", "zombie"), (int(value) for value in tasks.groups())))
    findings = []
    if cpu_states["idle"] < CPU_IDLE_MIN_PERCENT:
        findings.append({"id": "F-EOS-CPU-BUSY", "fact": "CPU idle %.1f %% < %.0f %%" % (cpu_states["idle"], CPU_IDLE_MIN_PERCENT)})
    if memory["total_mib"] and memory["available_mib"] * 100 / memory["total_mib"] < MEMORY_AVAILABLE_MIN_PERCENT:
        findings.append({"id": "F-EOS-MEMORY-LOW", "fact": "available memory %.1f of %.1f MiB < %.0f %%" % (
            memory["available_mib"], memory["total_mib"], MEMORY_AVAILABLE_MIN_PERCENT)})
    if task_counts["zombie"]:
        findings.append({"id": "F-EOS-ZOMBIE", "fact": "%d zombie processes" % task_counts["zombie"]})
    return {"state": "incomplete" if unreadable or len(rows) != task_counts["total"] else "ok",
            "load_average": [float(value) for value in load.groups()], "tasks": task_counts,
            "cpu_percent": cpu_states, "memory": memory, "process_count": len(rows), "unreadable_lines": unreadable,
            "top_processes": sorted(rows, key=lambda row: (-row["cpu_percent"], row["pid"]))[:5],
            "findings": findings}


def eos_reload_cause(text):
    """Structure `show reload cause` (cEOS 4.36.1F): titled sections underlined with dashes. The Reload Cause
    section is required; Recommended Action and Debugging Information are listed when present."""
    lines = _lines(text)
    sections, current = {}, None
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        if re.fullmatch(r"-+", line.strip()):
            if current is None or sections[current]:
                return {"state": "unparsed", "causes": []}
            continue
        title = re.fullmatch(r"(\S[^:]*):", line.strip())
        if title and index + 1 < len(lines) and re.fullmatch(r"-+", lines[index + 1].strip()):
            current = title[1]
            if current in sections:
                return {"state": "unparsed", "causes": []}
            sections[current] = []
            continue
        if current is None:
            return {"state": "unparsed", "causes": []}
        sections[current].append(line.strip())
    if "Reload Cause" not in sections:
        return {"state": "unparsed", "causes": []}
    known = {"Reload Cause", "Recommended Action", "Debugging Information"}
    return {"state": "ok" if set(sections) <= known else "incomplete",
            "causes": sections["Reload Cause"],
            "recommended_action": sections.get("Recommended Action") or [],
            "debugging_information_lines": len(sections.get("Debugging Information", ())),
            "other_sections": sorted(set(sections) - known)}


def eos_ntp_status(text):
    """Structure `show ntp status`. `NTP is disabled.` is measured on cEOS 4.36.1F; the synchronized form
    `synchronized to NTP server (<address>) at stratum <n>` and the state word `unsynchronised` follow the Arista
    Switch Administration Commands guide (https://www.arista.com/en/um-eos/eos-switch-administration-commands)."""
    body = [line.strip() for line in _lines(text) if line.strip()]
    if body == ["NTP is disabled."]:
        return {"state": "ok", "enabled": False, "synchronized": None, "server": None, "stratum": None, "findings": []}
    head = body[0] if body else ""
    found = re.fullmatch(r"synchroni[sz]ed to (?:NTP server|local clock) ?(?:\(([0-9A-Fa-f:.]+)\))? at stratum (\d+)", head)
    if found:
        return {"state": "ok", "enabled": True, "synchronized": True, "server": found[1], "stratum": int(found[2]),
                "findings": []}
    if re.fullmatch(r"unsynchroni[sz]ed\b.*", head):
        return {"state": "ok", "enabled": True, "synchronized": False, "server": None, "stratum": None,
                "findings": [{"id": "F-EOS-NTP-UNSYNC", "fact": head}]}
    return {"state": "unparsed", "enabled": None, "synchronized": None, "server": None, "stratum": None, "findings": []}


_EOS_ENVIRONMENT_FIELDS = {
    "System temperature status is": "temperature_status",
    "Action on overheat": "action_on_overheat",
    "Recovery mode when power-cycle upon overheat": "overheat_recovery_mode",
    "Restrict recovery when ambient temperature is at or above": "overheat_recovery_limit",
    "System cooling status is": "cooling_status",
    "Number of cooling zones is": "cooling_zones",
}
_EOS_NO_POWER_SUPPLIES = re.compile(r"% There seem to be no power supplies connected\.(?: at line \d+)?")


def eos_environment(text):
    """Extract available environment fields from the cEOS 4.36.1F capture."""
    fields, unreadable = {}, 0
    for raw in _lines(text):
        line = raw.strip()
        if not line or line == "> show system environment all":
            continue
        if _EOS_NO_POWER_SUPPLIES.fullmatch(line):
            fields["power_supplies_present"] = False
            continue
        label, _, value = line.partition(":")
        key = _EOS_ENVIRONMENT_FIELDS.get(label)
        value = value.strip()
        if not key or not value or key in fields or (key == "cooling_zones" and not re.fullmatch(r"[0-9]{1,9}", value)):
            unreadable += 1
            continue
        fields[key] = int(value) if key == "cooling_zones" else value
    state = "unparsed" if not fields else "incomplete"
    if not unreadable and {"temperature_status", "cooling_status"} <= fields.keys() and "power_supplies_present" not in fields:
        state = "ok"
    return {"state": state, **fields, "unreadable_lines": unreadable}


def eos_health_payload(query, text, capture_state, start=0, end=0, parameters=None, unreadable=0):
    """The structured eos health object of one EOS ssh_read; only a complete capture is summarized as measured."""
    if query in EOS_LOG_WINDOW_QUERIES:
        from .hcfg import eos_log_summary
        summary = eos_log_summary(text, start, end, parameters, unreadable=unreadable,
                                  EOS_SEVERITIES=EOS_SEVERITIES, _HELPER_NOTE=_HELPER_NOTE)
        key = "log_summary"
    elif query == "cpu":
        summary, key = eos_cpu(text), "cpu_summary"
    elif query == "reload_cause":
        summary, key = eos_reload_cause(text), "reload_cause_summary"
    elif query == "ntp_status":
        summary, key = eos_ntp_status(text), "ntp_summary"
    elif query == "environment":
        summary, key = eos_environment(text), "environment_summary"
    else:
        return {}
    if query not in EOS_LOG_WINDOW_QUERIES:
        # These reads already deliver the redacted CLI capture in the main output pages.
        summary["unparsed_lines_text"] = []
    if capture_state not in (None, "ok", "empty") and summary["state"] in ("ok", "empty"):
        summary["state"] = "incomplete"
    return {key: summary}


# eos ports EP02: EOS port triage over the existing EOS reads. Absent optional features are
# reported with the device's own answer and never turned into a fault or a healthy claim.
EOS_TABLES = ('interface', 'port_vlan', 'interface_errors', 'stp_port_counters', 'mac_entry')
EOS_RAW = ('lldp_neighbors_interface', 'lacp_peer_interface', 'mlag_interfaces', 'interface_poe',
           'interface_optics', 'interfaces_errdisabled')
# Exact, observed cEOS 4.36 answers that mean "this feature does not apply to the port/switch".
_EOS_ABSENT = {
    'lacp_peer_interface': r'Interface \S+ is not a member of a port channel\.',
    'mlag_interfaces': r'No MLAG ports configured',
    'interface_poe': r'(?:> show poe interface \S+\n)?% (?:Invalid input|Unavailable command \(not supported on this hardware platform\)) at line 1',
}


def run_eos(interface, read_table, read_raw):
    import re

    evidence, missing, unavailable, findings = {}, [], [], []
    for table in EOS_TABLES:
        item = read_table(table)
        evidence[table] = item
        complete = item.get('coverage', {}).get('complete')
        if table == 'port_vlan':
            # The whole-switch join can lack fields of other ports; the selected port decides.
            complete = (item.get('status') == 'ok' and bool(item.get('records')) and not item.get('unparsed')
                        and all(row.get('mode') != 'unknown' for row in item['records']))
        if item.get('status') not in ('ok', 'empty', 'not_applicable') or not complete:
            missing.append(table)
    aggregate = bool(re.fullmatch(r'Port-Channel\d+', interface))
    for query in EOS_RAW:
        if aggregate and query in ('lacp_peer_interface', 'lldp_neighbors_interface', 'interface_poe', 'interface_optics'):
            continue        # physical-port reads: the members of a Port-Channel carry LACP, LLDP, PoE and optics
        params = {'interface': interface} if query not in ('mlag_interfaces', 'interfaces_errdisabled') else None
        item = read_raw(query, params)
        evidence[query] = item
        text = _raw_text(item)
        pattern = _EOS_ABSENT.get(query)
        complete = not item.get('truncated') and item.get('next_offset') is None
        if pattern and complete and item.get('rc') in (0, 1) and re.fullmatch(pattern, text):
            evidence[query] = {**item, 'status': 'not_applicable', 'ok': True}
            if query == 'interface_poe':
                # cEOS without PoE hardware; a read-only account sees the same command as invalid input.
                unavailable.append(query)
            continue
        if query in ('interface_optics', 'interfaces_errdisabled') and complete and item.get('rc') == 0 and not text:
            # No transceiver data for this port / no err-disabled port on the switch.
            evidence[query] = {**item, 'status': 'not_present' if query == 'interface_optics' else 'empty', 'ok': True}
            continue
        status = (item.get('normalized') or {}).get('status', item.get('status'))
        if not item.get('ok') or not complete or status in ('truncated', 'permission_denied', 'transport_error', 'timeout', 'unsupported'):
            missing.append(query)
    lacp = evidence.get('lacp_peer_interface')
    channel = re.search(r'(?m)^Port Channel (Port-Channel\d+):', _raw_text(lacp)) if lacp and 'lacp_peer_interface' not in missing else None
    vlan = evidence['port_vlan']
    if (channel and 'port_vlan' in missing and vlan['status'] == 'ok' and vlan['records'] and not vlan['unparsed']
            and vlan.get('next_offset') is None and all(row.get('mode') == 'unknown' for row in vlan['records'])
            and {source['query'] for source in vlan['sources'] if source['status'] in ('ok', 'empty')}
            >= {'interfaces_trunk', 'interfaces'}):
        # A bundled member has no VLAN membership of its own; the Port-Channel carries it.
        missing.remove('port_vlan')
        evidence['port_vlan'] = {**vlan, 'status': 'not_applicable', 'member_of': channel[1]}
    for row in evidence['interface'].get('records', []):
        if row.get('oper_status') == 'down':
            findings.append({'code': 'link_down', 'source': 'interface', 'port': interface})
    if 'interfaces_errdisabled' not in missing:
        name = normalize_port(interface)['name']
        for line in _raw_text(evidence['interfaces_errdisabled']).splitlines():
            cells = line.split()
            if cells and not line.startswith('Port') and _same_port(cells[0], name):
                findings.append({'code': 'errdisabled', 'source': 'interfaces_errdisabled', 'line': line.strip()})
    for row in evidence['interface_errors'].get('records', []):
        counters = {key: row[key] for key in ('crc', 'rx_errors', 'tx_errors', 'discards_in', 'discards_out') if row.get(key)}
        if counters:
            findings.append({'code': 'cumulative_errors_present', 'source': 'interface_errors', 'counters': counters,
                             'meaning': 'Cumulative counters do not prove an ongoing fault; compare another measurement.'})
    for row in evidence['stp_port_counters'].get('records', []):
        if row.get('state') != 'forwarding':
            findings.append({'code': 'stp_not_forwarding', 'source': 'stp_port_counters', 'instance': row['instance'],
                             'role': row['role'], 'state': row['state']})
        errors = {key: row[key] for key in ('bpdu_tagged_errors', 'bpdu_other_errors') if row.get(key)}
        if errors:
            findings.append({'code': 'stp_bpdu_errors', 'source': 'stp_port_counters', 'counters': errors})
    if lacp and 'lacp_peer_interface' not in missing and lacp.get('status') != 'not_applicable':
        for line in _raw_text(lacp).splitlines():
            m = re.match(r'\s*(\S+)\s+(\S+)\s+\|', line)
            if m and m[1] not in ('Port',) and m[2] != 'Bundled':
                findings.append({'code': 'lacp_not_bundled', 'source': 'lacp_peer_interface', 'status': m[2]})
    mlag = evidence['mlag_interfaces']
    if 'mlag_interfaces' not in missing:
        selected_port = normalize_port(channel[1] if channel else interface)['name']
        summary = mlag.get('mlag_members', {})
        selected = [member for member in summary.get('members', []) if _same_port(member['local_port'], selected_port)]
        table_gap = {'table', 'members', 'capture'}.intersection(summary.get('missing_fields', []))
        if (summary.get('state') == 'partial' and (table_gap or not selected)
                or any(member['missing_fields'] for member in selected)):
            # A gap confined to another identified row does not affect the selected port.
            missing.append('mlag_interfaces')
        for member in selected:
            if (member['state'] in ('disabled', 'inactive', 'active-partial')
                    or 'down' in (member['local_status'], member['remote_status'])):
                findings.append({'code': 'mlag_member_degraded', 'source': 'mlag_interfaces', 'mlag_id': member['id'],
                                 'port': selected_port, 'state': member['state'], 'local_status': member['local_status'],
                                 'remote_status': member['remote_status']})
    return {'ok': not missing, 'interface': interface, 'evidence': evidence, 'findings': findings,
            'missing': missing, 'unavailable': unavailable,
            'verdict': 'incomplete' if missing else 'findings' if findings else 'no_fault_observed'}


def _same_port(cell, name):
    try:
        return normalize_port(cell)['name'] == name
    except ValueError:
        return False


# --- eos health (1.0.12): EOS routing summaries of single ssh_read queries (not steps of the FortiOS triage) ------
# Measured on cEOS 4.36.1F (GNS3 netops-emulated environment, 2026-11-18). The raw redacted output stays in untrusted_device_output.
def eos_ospf_neighbors(text):
    """Structure `show ip ospf neighbor` (cEOS 4.36.1F). FULL and 2WAY (DROTHER peers on a broadcast segment) are
    healthy; any other adjacency state is a finding. A row of another shape makes the state incomplete."""
    tables = _routing_tables()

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
    from . import hport as normalization
    tables = _routing_tables()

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
    tables = _routing_tables()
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
