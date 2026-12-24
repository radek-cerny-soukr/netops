"""triage_health of Ruckus Unleashed."""

from __future__ import annotations

import re

from netops_core.api import UnsupportedPlatform
from netops_core.read.triage_health import _keep_unparsed, _utc, missing_read

from . import triage_wifi_ruckus as triage_wifi, wifi_parse_ruckus as wifi_parse


# Unleashed reports controller resources and current AP roles separately from radio mesh topology.
_RUCKUS_HEALTH_FIELDS = {
    "System Overview": {"Uptime": "uptime"},
    "Devices Overview": {"Number of APs": "ap_count"},
    "Memory Utilization": {"Used Bytes": "used_kb", "Free Bytes": "free_kb",
                           "Used Percentage": "used_percent", "Free Percentage": "free_percent"},
    "Dedicated Master": {"Status": "enabled"},
    "Smart Redundancy": {"Status": "enabled", "Local Connect Status": "local_status",
                         "Peer Connect Status": "peer_status", "Peer IP Address": "peer_ip"},
}
_RUCKUS_HEALTH_NUMBERS = {"ap_count": r"(\d+)", "used_kb": r"(\d+)\s*\(kB\)",
                         "free_kb": r"(\d+)\s*\(kB\)", "used_percent": r"(\d+)%", "free_percent": r"(\d+)%"}
_RUCKUS_REBOOT = re.compile(r"Activities= AP\[[^\]]*?(" + r"(?:[\da-f]{2}:){5}[\da-f]{2}"
                            r")\] warm boot successfully,\s*last reboot reason \[([^\]]+)\]\.?", re.IGNORECASE)
_RUCKUS_REJOIN = re.compile(r"Activities= AP\[[^\]]*?(" + r"(?:[\da-f]{2}:){5}[\da-f]{2}"
                            r")\] joins with uptime \[\d+\] s and last disconnected reason \[([^\]]+)\]\.?",
                            re.IGNORECASE)
_RUCKUS_AP_REFERENCE = r"(?:AP\[[^\[\]]+\]|[\w:.-]+)"
_RUCKUS_MESH_DISCONNECT = re.compile(
    rf"(?:Activities\s*=\s*)?Mesh (?P<ap>{_RUCKUS_AP_REFERENCE}) disconnects from "
    rf"(?P<root_ap>{_RUCKUS_AP_REFERENCE})", re.IGNORECASE)


def _ruckus_system_health(text):
    data = {section: {} for section in _RUCKUS_HEALTH_FIELDS}
    unparsed = []
    for number, path, key, value in wifi_parse._ruckus_walk(text):
        if len(path) != 1 or path[0] not in data or value is None:
            continue
        fields = data[path[0]]
        field = _RUCKUS_HEALTH_FIELDS[path[0]].get(key)
        if field is None:
            continue
        pattern = _RUCKUS_HEALTH_NUMBERS.get(field)
        match = re.fullmatch(pattern, value) if pattern else None
        if not value or value == "\0" or field in fields or (pattern and match is None):
            unparsed.append(number)
        else:
            fields[field] = int(match[1]) if match else value
    return data, unparsed


def _ruckus_ap_history(history):
    """Most recent retained reboot and rejoin with an explicit reason, by AP MAC."""
    observations = {}
    for event in history:
        if not event["time"]:
            continue
        for label, pattern in (("last_reported_restart", _RUCKUS_REBOOT), ("last_reported_rejoin", _RUCKUS_REJOIN)):
            match = pattern.fullmatch(event["message"] or "")
            if match:
                observations.setdefault(match[1].lower(), {}).setdefault(
                    label, {"time": event["time"], "reason": match[2]})
    return observations


def _ruckus_mesh_disconnects(history):
    """Retained mesh-to-root disconnections, including APs absent from current inventory."""
    disconnects = []
    for event in history:
        match = _RUCKUS_MESH_DISCONNECT.fullmatch(event["message"] or "")
        if match and event["time"]:
            disconnects.append({"time": event["time"], "severity": event["severity"], **match.groupdict()})
    return disconnects


def run_ruckus(read, clock, enabled_queries, *, host):
    started = clock()
    missing, findings, checked, sources = [], [], [], {}
    coverage = {}
    parsers = {"access_points": wifi_parse._ruckus_ap_inventory, "ethernet_info": wifi_parse.parse_ruckus_ethinfo,
               "events": wifi_parse.parse_ruckus_events, "events_activities": wifi_parse.parse_ruckus_events,
               "mesh_topology": wifi_parse.parse_ruckus_mesh}

    def get(query):
        if query not in enabled_queries:
            missing.append({"step": query, "reason": "not_enabled"})
            return None
        moment = clock()
        answer = read(query)
        if not answer.get("ok") or answer.get("absent"):
            missing.append(missing_read(query, answer))
            return None
        sources[query] = {"call": "triage_health", "query": query,
                          "content_sha256": answer["content_sha256"], "captured_at": _utc(moment)}
        return answer["text"]

    def parse(query):
        text = get(query)
        if text is None:
            return None
        result = parsers[query](text, keep_unparsed=True)
        _keep_unparsed(coverage, query, result["unparsed_lines_text"])
        if result["unparsed_count"] or result.get("incomplete"):
            missing.append({"step": query, "reason": "unparsed" if result["unparsed_count"] else "incomplete",
                            "lines": result["unparsed"]})
        else:
            checked.append(query)
        return result["records"]

    identity, system = {}, {}
    sysinfo = get("system_info")
    if sysinfo is not None:
        try:
            identity = triage_wifi.ruckus_identity(sysinfo)
        except UnsupportedPlatform:
            pass
        system, lines = _ruckus_system_health(sysinfo)
        raw_lines = sysinfo.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        _keep_unparsed(coverage, "system_info", [raw_lines[number - 1] for number in lines])
        if lines or not identity or not system["System Overview"].get("uptime") or (
                system["Devices Overview"].get("ap_count") is None
                or len(system["Memory Utilization"]) != len(_RUCKUS_HEALTH_FIELDS["Memory Utilization"])):
            missing.append({"step": "system_info", "reason": "incomplete", "lines": lines[:20]})
        else:
            checked.append("system_info")
    support = triage_wifi.ruckus_support(identity, "triage_health")

    aps = parse("access_points")
    ethernet = parse("ethernet_info")
    event_query = "events_activities" if "events_activities" in enabled_queries else "events"
    events = parse(event_query)
    history = _ruckus_ap_history(events or [])
    mesh = parse("mesh_topology")

    master_macs = [ap["mac"] for ap in aps or [] if ap["mac"] and (ap["role"] or "").lower() == "master"]
    reported_count = system.get("Devices Overview", {}).get("ap_count")
    expected_master = identity.get("mac")
    dedicated = system.get("Dedicated Master") or {}
    dedicated_enabled = dedicated.get("enabled") == "Enabled"
    redundancy = system.get("Smart Redundancy") or None
    if dedicated_enabled and redundancy is None:
        missing.append({"step": "system_info", "reason": "incomplete",
                        "detail": "Dedicated Master is enabled but Smart Redundancy status is unavailable"})
    elif redundancy and redundancy.get("enabled") == "Enabled":
        local, peer = redundancy.get("local_status"), redundancy.get("peer_status")
        if not redundancy.get("peer_ip") or {local, peer} != {"Active", "Standby"}:
            missing.append({"step": "system_info", "reason": "incomplete",
                            "detail": "Smart Redundancy does not report an active and a standby endpoint"})
    inventory_complete = "access_points" in checked and "system_info" in checked
    if inventory_complete and (reported_count != len(aps) or master_macs != [expected_master]):
        inventory_complete = False
        missing.append({"step": "access_points", "reason": "incomplete",
                        "detail": "AP count or master MAC differs between system and AP inventory"})

    for ap in aps or []:
        observations = history.get(ap["mac"], {})
        ap["last_reported_restart"] = observations.get("last_reported_restart")
        ap["last_reported_rejoin"] = observations.get("last_reported_rejoin")
        ap["active_wired_ports"] = [port["interface"] for port in ap["lan_ports"]
                                   if port["interface"] and (port["logical_link"] or "").lower() == "up"]
        if not (ap["role"] and ap["mesh"] and ap.get("poe_mode") and ap["lan_ports"]
                and all(port["interface"] and port["physical_link"] for port in ap["lan_ports"])):
            missing.append({"step": "access_points", "reason": "incomplete",
                            "detail": "A listed AP lacks role, mesh, PoE or LAN link facts", "mac": ap["mac"]})
        # Dedicated Master runs as a controller with its radios disabled.
        is_dedicated_master = dedicated_enabled and expected_master is not None and ap["mac"] == expected_master
        if not ap["radios"] and not is_dedicated_master:
            missing.append({"step": "access_points", "reason": "incomplete",
                            "detail": "A listed AP lacks radio blocks", "mac": ap["mac"]})

    if inventory_complete and "mesh_topology" in checked:
        inventory = {ap["mac"] for ap in aps}
        if any(row["mac"] not in inventory for row in mesh):
            missing.append({"step": "mesh_topology", "reason": "incomplete",
                            "detail": "Mesh topology contains an AP absent from the AP inventory"})
        if any(row["role"] == "mesh" and row["uplink_db"] is None for row in mesh):
            missing.append({"step": "mesh_topology", "reason": "incomplete",
                            "detail": "One or more mesh members do not report uplink signal"})
        if not mesh and any((ap["mesh"] or "").lower() in {"root ap", "mesh ap"} for ap in aps):
            missing.append({"step": "mesh_topology", "reason": "incomplete",
                            "detail": "An AP has an explicit mesh role but the topology lists no APs"})

    master = next((ap for ap in aps or [] if ap["mac"] == expected_master and ap["mac"] in master_macs), None)
    if inventory_complete and "ethernet_info" in checked and master is not None:
        port_status = {row["interface"]: row["physical_link"].lower() for row in ethernet}
        if any(port_status.get(port["interface"]) != port["physical_link"].split()[0].lower()
               for port in master["lan_ports"] if port["physical_link"]):
            missing.append({"step": "ethernet_info", "reason": "incomplete",
                            "detail": "Master Ethernet link states differ between the Ethernet read and AP inventory"})
        elif (master["lan_ports"] and not master["active_wired_ports"]
              and all(state == "down" for state in port_status.values())
              and (master["mesh"] or "").lower() == "disabled"):
            findings.append({"rule": "no_master_wired_link", "severity": "fault", "mac": expected_master,
                             "sources": [sources[query] for query in ("access_points", "ethernet_info")]})

    return {
        "ok": sysinfo is not None, "platform": "ruckus_unleashed", "identity": identity or None,
        "started_at": _utc(started), "finished_at": _utc(clock()),
        "chain": {
            "resources": {"uptime": system.get("System Overview", {}).get("uptime"),
                          "memory": system.get("Memory Utilization") or None},
            "ethernet": {"controller_mac": expected_master, "ports": ethernet},
            "access_points": aps, "reported_ap_count": reported_count,
            "master": {"macs": master_macs, "dedicated": dedicated or None,
                       "smart_redundancy": redundancy},
            "mesh_topology": mesh,
            "mesh_disconnect_events": _ruckus_mesh_disconnects(events) if events is not None else None,
        },
        "unavailable_metrics": ["CPU utilization", "Ethernet error counters", "member firmware versions"],
        "checked": checked, "missing": missing, "findings": findings, "sources": sources, "coverage": coverage,
        "verdict": "incomplete" if missing else "fault_found" if findings else "no_fault_in_checked_data",
        **host.triage_health.firmware_fields(support),
    }
