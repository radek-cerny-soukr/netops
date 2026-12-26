"""Fabric Engine port triage: the queries of one port, their evidence and the findings.

Finding codes and rules are those of the Switch Engine check (`triage_port_exos`) where the switch reports the same
fact. A disabled port is no finding, and an error counter is a total since it was cleared, not proof of a fault."""

import re

from netops_core.read.triage_health import _nonblank_lines, missing_read

from . import fabric_engine_health_tables

# (evidence, query, whether the query takes the port). The port list comes first: it proves that the port exists.
READS = (
    ("interface", "port_state", False), ("port_name", "port_name", True), ("port_l1", "port_l1", True),
    ("port_vlan", "port_vlan", True), ("interface_errors", "port_errors", True),
    ("optics_port", "optics_basic", True), ("optics_temperature", "optics_temperature", True),
    ("optics_voltage", "optics_voltage", True), ("optics_detail", "optics_detail", True),
    ("lldp_neighbor", "lldp_neighbors_port", True), ("lag", "lag", False),
    ("lacp_member", "lacp_actor_port", True), ("mac_entry", "mac_table", False),
    ("poe_port", "poe_port", False), ("poe_power", "poe_power_measurement", False),
)
# No catalogue query reads the first; the reply with the second has not been measured, so its text is only quoted.
UNAVAILABLE = ("spanning_tree_state", "optical_power")
MAC_LIMIT = 100
_PORT_TABLES = frozenset({"port_vlan", "optics_basic", "optics_temperature", "optics_voltage", "lldp_neighbors_port",
                          "lacp_actor_port"})
_POE_TABLES = frozenset({"poe_port", "poe_power_measurement"})
_ERRORS = ("crc", "alignment", "long_frames", "short_frames", "carrier_errors")
_RULER = re.compile(r"[-=* ]{3,}")
_NAME_TITLES = re.compile(r"NUM +(NAME) +(DESCRIPTION) +(STATUS) +DUPLEX +SPEED +VLAN *")
_NAME_CELLS = re.compile(r"(up|down|testing|unknown) +(half|full) +(\d+) +(\S+)")
_L1_TITLES = re.compile(r"NUM +NEG\. +AUTO-NEG +ADVERTISEMENTS +ORIGIN +DPLX SPD +DPLX SPD +TX-FLW-CTRL +TX-FLW-CTRL *")
# A port without link prints no operating duplex.
_L1_CELLS = re.compile(r"(true|false) +(true|false) +(.+?) +(\S+) +(half|full) +(\d+) +(?:(half|full) +)?(\d+)"
                       r" +(enable|disable) +(enable|disable)")


def _port_name(line, titles, interface):
    name, description, status = (titles.start(group) for group in (1, 2, 3))
    match = _NAME_CELLS.fullmatch(line[status:].strip())
    if not match or line[:name].strip() != interface or any(line[at - 1] != " " for at in (description, status)):
        return None
    return {"port": interface, "name": line[name:description].strip() or None,
            "description": line[description:status].strip() or None, "oper_status": match[1], "duplex": match[2],
            "speed_mbps": int(match[3]), "vlan_mode": match[4]}


def _port_l1(line, _, interface):
    port, _, cells = line.strip().partition(" ")
    match = _L1_CELLS.fullmatch(cells.strip())
    if not match or port != interface:
        return None
    return {"port": port, "auto_negotiation": match[1] == "true", "oper_auto_negotiation": match[2] == "true",
            "advertisements": match[3].split(), "origin": match[4], "admin_duplex": match[5],
            "admin_speed_mbps": int(match[6]), "oper_duplex": match[7], "oper_speed_mbps": int(match[8]),
            "admin_tx_flow_control": match[9] == "enable", "oper_tx_flow_control": match[10] == "enable"}


def _one_row(text, titles, row, interface):
    """The single row below the last title line, and the numbers of the other lines there."""
    records, unknown, found = [], [], None
    for number, line in enumerate(text.splitlines(), 1):
        if found is None:
            found = titles.fullmatch(line)
        elif line.strip() and not _RULER.fullmatch(line.strip()):
            record = row(line, found, interface)
            if record and not records:
                records.append(record)
            else:
                unknown.append(number)
    return records, unknown, bool(records) and not unknown and text.endswith("\n")


def _covers(members, port):
    """Whether a member list of the switch, such as `1/1-1/2` or `1/5`, names the port."""
    wanted = tuple(map(int, port.split("/")))
    for member in members:
        first, _, last = member.partition("-")
        first = first.split("/")
        last = last.split("/") if last else first
        if len(last) == 1:
            last = [*first[:-1], *last]
        if tuple(map(int, first)) <= wanted <= tuple(map(int, last)):
            return True
    return False


def _records(query, answer, interface):
    """Records of the port, unknown line numbers, completeness and applicability of one answered query."""
    text, state = answer["text"], answer["read_state"]
    if query in ("port_name", "port_l1"):
        titles, row = (_NAME_TITLES, _port_name) if query == "port_name" else (_L1_TITLES, _port_l1)
        records, unknown, complete = _one_row(text, titles, row, interface)
        return records, unknown, complete and state == "ok", True
    if query == "port_errors" or query in _POE_TABLES:
        rows, unknown, coverage = fabric_engine_health_tables.table(query, state, text, [interface])
        # A complete PoE reply that names the port without a row says that the port has no PoE.
        records = [row for row in rows if row["port"] == interface]
        without = not coverage["applicable"] or (coverage["complete"] and not records)
        return records, [item["line"] for item in unknown], coverage["complete"], not without
    rows, unknown = answer["rows"], [item["line"] for item in answer["unknown"]]
    complete = answer["status"] in ("ok", "empty")
    if query == "port_state":
        rows = [row for row in rows if row["name"] == interface]
    elif query == "lag":
        rows = [row for row in rows if _covers([*row["members"], *row.get("local_members", ())], interface)]
    elif query in _PORT_TABLES:
        found = [row for row in rows if row.get("port", row.get("local_port")) == interface]
        complete, rows = complete and len(found) == len(rows), found
    return rows, unknown, complete, True


def _on_port(rows, interface, groups):
    """Local addresses learned on the port itself or on the MLT that it is a member of."""
    names = {f"mlt-{group['mlt_id']}" for group in groups}
    return [row for row in rows if not row["remote"]
            and (row["port"] == interface or row["destination"].casefold() in names)]


def findings_for(evidence, interface):
    def rows(name):
        return evidence.get(name, {}).get("records", ())

    findings = []
    if any(row["admin_status"] == "up" for row in rows("interface")):
        # The two queries are read at different times; either of them may see the port down.
        down = [name for name in ("interface", "port_name") if any(row["oper_status"] == "down" for row in rows(name))]
        if down:
            findings.append({"code": "link_down", "source": down[0], "port": interface})
    for row in rows("interface_errors"):
        if counters := {name: row[name] for name in _ERRORS if row[name]}:
            findings.append({"code": "cumulative_errors_present", "source": "interface_errors", "counters": counters,
                             "meaning": "Cumulative counters do not prove an ongoing fault; compare another measurement."})
    for row in rows("lacp_member"):
        # Only an attached port can collect and distribute; the further state words are not documented.
        if row["aggregating"] and not row["attached_aggregate"]:
            findings.append({"code": "lacp_not_collecting_distributing", "source": "lacp_member"})
    for row in rows("poe_port"):
        if row["status"].casefold() in ("fault", "otherfault"):
            findings.append({"code": "poe_fault", "source": "poe_port", "fault": row["status"]})
    for name, value in (("optics_temperature", "temperature_c"), ("optics_voltage", "voltage_v")):
        for row in rows(name):
            # A module without thresholds prints equal ones.
            if row["low_alarm"] < row["high_alarm"] and not row["low_alarm"] < row[value] < row["high_alarm"]:
                findings.append({"code": "optical_alarm", "source": name, "alerts": [
                    {field: row[field] for field in (value, "low_alarm", "high_alarm")}]})
    return findings


def run(interface, read):
    """`read` answers as `page_fabric_engine.fabric_engine_session`; "version" also has `identity` and
    `firmware_support`."""
    evidence, missing, unverified = {}, [], {}

    def result(identity=None, support=None):
        findings = findings_for(evidence, interface)
        return {"ok": not missing, "platform": "fabric_engine", "interface": interface, "identity": identity,
                **(support or {}), **unverified, "evidence": evidence, "findings": findings, "missing": missing,
                "unavailable": list(UNAVAILABLE),
                "verdict": "incomplete" if missing else "findings" if findings else "no_fault_observed"}

    version = read("version")
    if not version.get("ok") or version["identity"] is None:
        missing.append(missing_read("version", version) if not version.get("ok") else
                       {"step": "version", "reason": "unparsed"})
        return result()
    known = version["identity"], version["firmware_support"]
    account = read("account")
    if not account.get("ok"):
        missing.append(missing_read("account", account))
    elif "warnings" in account:
        unverified = {"warnings": account["warnings"], "vantage": account["vantage"]("triage_port")}
    for name, query, _ in READS:
        answer = read(query)
        if not answer.get("ok"):
            item = missing_read(query, answer)
            evidence[name] = {"query": query, "status": item["reason"], "records": []}
            missing.append(item)
            continue
        records, unknown, complete, applicable = _records(query, answer, interface)
        if query == "port_state" and complete and not records:
            # The replies to the port queries only repeat that the port is unknown.
            evidence[name] = {"query": query, "status": "empty", "records": []}
            missing.append({"step": query, "reason": "port_not_found",
                            "detail": f"The switch does not list port {interface}"})
            return result(*known)
        item = evidence[name] = {
            "query": query, "records": records,
            "status": "not_applicable" if not applicable else "incomplete" if not complete else
                      "ok" if records or (query == "optics_detail" and answer["status"] == "ok") else "empty"}
        if query == "mac_table":
            # Without the verified MLT membership only the addresses learned on the port itself are known to be its own.
            member = evidence["lag"]["status"] in ("ok", "empty")
            found = _on_port(records, interface, evidence["lag"]["records"] if member else ())
            item.update(records=found[:MAC_LIMIT], total=len(found) if member else None)
            if not member:
                item["status"] = "incomplete"
                missing.append({"step": query, "reason": "lag_unverified"})
            elif complete and not found:
                item["status"] = "empty"
        elif query in ("port_state", "port_name") and any(row["oper_status"] not in ("up", "down") for row in records):
            item["status"] = "incomplete"
            missing.append({"step": query, "reason": "unknown_state"})
        elif query == "optics_detail" and item["status"] != "empty":
            item["untrusted_device_output"] = answer["text"]
        if applicable and not complete:
            lines = answer["text"].splitlines()
            item["unparsed"] = ([{"line": number, "text": lines[number - 1]} for number in unknown] or
                                [{"text": line} for line in (() if records else _nonblank_lines(answer["text"]))])
            missing.append({"step": query, "reason": "unparsed"})
    states = {row["oper_status"] for name in ("interface", "port_name") for row in evidence[name]["records"]}
    if states == {"up", "down"}:
        missing.append({"step": "port_name", "reason": "state_changed",
                        "detail": "port_state and port_name report a different operating state"})
    software = read("software")
    if not software.get("ok"):
        missing.append(missing_read("software", software))
    elif software["read_state"] != "ok" or known[0]["build"] is None:
        missing.append({"step": "software", "reason": "unparsed"})
    return result(*known)
