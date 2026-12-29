"""Cisco diagnostic steps, health parsers and read-only routing and flow runbooks."""

from __future__ import annotations

import ipaddress
import re
from functools import partial

from netops_core.read.normalization import IdentityError
from netops_core.read.triage_health import _keep_unparsed, _nonblank_lines, _utc, missing_read


def bind(load_host):
    """Keep the host lazy. Its construction imports the shared diagnostic rules."""
    global _host
    _host = load_host


def bind_engine(engine):
    """The public calls use the shared engine, including its audit and scope checks."""
    global _engine
    _engine = engine


def engine_triage___role_steps():
    from . import family_cisco_triage
    return {platform: family_cisco_triage for platform in family_cisco_triage.PLATFORMS}


def engine_triage___family(platform):
    return engine_triage___role_steps().get(platform)


def engine_triage___serving(platform, tool):
    family = engine_triage___family(platform)
    return family if family is not None and platform in family.DIAGNOSTICS.get(tool, ()) else None


engine_triage___TRIAGE_VANTAGE = {
    "triage_health_ios": ("device_cli_read", "IOS uptime, CPU, memory, environment and NTP",
                          "client traffic and the path beyond the device"),
    "triage_health_xe": ("device_cli_read", "IOS XE uptime, CPU, memory, platform resources, environment and NTP",
                         "client traffic and the path beyond the device"),
    "triage_health_nxos": ("device_cli_read", "NX-OS uptime, CPU, memory, module, environment and NTP state",
                           "client traffic and the path beyond the device"),
}


def engine_triage___triage_read(auth, platform, query, parameters=None, inventory=None):
    return _engine._triage_read(auth, platform, query, parameters, inventory)


def engine_triage___triage_vantage(auth, tool):
    return _engine._triage_vantage(auth, tool)


def engine_triage__triage_health(auth):
    return _engine.triage_health(auth)


def engine_triage__triage_routing(auth, address, vrf=None, sla_id=None):
    return _engine.triage_routing(auth, address, vrf, sla_id)


def engine_triage__triage_flow(auth, src, dst, port, proto, source_port=None, *, interface=None):
    return _engine.triage_flow(auth, src, dst, port, proto, source_port, interface=interface)


def engine_triage__triage_wifi(auth, mac=None, ip=None, summary=False, name=None, history_limit=100, history_offset=0):
    return _engine.triage_wifi(auth, mac, ip, summary, name, history_limit, history_offset)


def engine_triage__triage_port(auth, interface, domain='s0'):
    return _engine.triage_port(auth, interface, domain)


# IOS and IOS XE health counters and operational detail. The process commands include a
# long per-process table. Their summaries below use the independent CLI totals.
triage_health___XE_NUMBER = r"[+-]?\d+(?:\.\d*)?"
triage_health___XE_CPU = re.compile(
    r"(?m)^CPU utilization for five seconds: (\d+)%(?:/(\d+)%)?; "
    r"one minute: (\d+)%; five minutes: (\d+)%\s*$"
)
triage_health___XE_POOL = re.compile(r"(?m)^([^\n]+?) Pool Total:\s*(\d+)\s+Used:\s*(\d+)\s+Free:\s*(\d+)[ \t]*$")
triage_health___XE_FAN = re.compile(r"(?i)(?:(?:Switch|Device) \d+:? )?FAN(?:[ -]+\S+)? is (.+)")
triage_health___XE_TEMP = re.compile(r"^(?:([A-Za-z][\w /-]{0,63}) )?Temperature Value:[ \t]*(-?\d+) Degree Celsius$", re.I)
triage_health___XE_POWER = re.compile(r"\d+[A-Z]\s+\S+\s+\S+\s+(.+?)\s{2,}\S+\s+\S+\s+[\d/]+")


def triage_health__xe_cpu(text):
    found = triage_health___XE_CPU.search(text)
    if not found:
        return None
    five, interrupt, minute, five_minutes = (int(value) if value is not None else None for value in found.groups())
    return {"five_seconds_percent": five, "interrupt_percent": interrupt, "one_minute_percent": minute,
            "five_minutes_percent": five_minutes, "five_seconds_minus_five_minutes_pp": five - five_minutes}


def triage_health__xe_memory(text):
    pools = {}
    for match in triage_health___XE_POOL.finditer(text):
        name, total, used, free = match.groups()
        total, used, free = int(total), int(used), int(free)
        if not total or used + free != total or name in pools:
            return None
        pools[name] = {"total_bytes": total, "used_bytes": used, "free_bytes": free,
                       "used_percent": round(100 * used / total, 2)}
    return pools if "Processor" in pools else None


def triage_health__xe_environment(text, unparsed=None):
    fans, temperatures, power_supplies = [], [], []
    unparsed = [] if unparsed is None else unparsed
    for raw in text.splitlines():
        line = raw.strip()
        if match := triage_health___XE_FAN.fullmatch(line):
            fans.append({"name": line[:match.start(1)].removesuffix(" is "), "state": match[1]})
        elif match := triage_health___XE_TEMP.fullmatch(line):
            temperatures.append({"name": match[1] or "Temperature", "celsius": int(match[2])})
        elif match := re.fullmatch(r"Temp:\s*(\S+)\s+(\S+)\s+(\S+)\s+(-?\d+) Celsius", line):
            temperatures.append({"name": match[1], "location": match[2], "state": match[3], "celsius": int(match[4])})
        elif match := triage_health___XE_POWER.fullmatch(line):
            power_supplies.append({"slot": line.split()[0], "state": match[1]})
        elif match := re.fullmatch(r"(\d+)\s+Built-in\s{2,}(Good|Bad)", line, re.I):
            power_supplies.append({"slot": match[1], "state": match[2]})
        elif match := re.fullmatch(r"(\d+[A-Z])\s+Not Present", line, re.I):
            power_supplies.append({"slot": match[1], "state": "Not Present"})
        elif match := re.fullmatch(r"(?:System )?Temperature State:\s*(\S+)", line, re.I):
            if temperatures:
                temperatures[-1]["state"] = match[1]
            else:
                unparsed.append(raw)
        elif line and not re.match(
                r"(?:[- ]+$|(?:(?:Switch|Device) \d+:? )?(?:SYSTEM )?TEMPERATURE is |(?:Yellow|Red) Threshold\s*:|SW\s+PID\s+Serial#"
                r"|SW\s+Status\s+RPS Name|\d+\s+<>\s+<>$|Sensor List:|Sensor\s+Location\s+State\s+Reading)", line, re.I):
            unparsed.append(raw)
    if not (fans or temperatures or power_supplies):
        return None
    return {"fans": fans, "temperatures": temperatures, "power_supplies": power_supplies,
            "complete": bool(fans and temperatures and power_supplies and not unparsed), "unparsed_lines": len(unparsed)}


def triage_health__xe_platform_resources(text, unparsed=None):
    resources = []
    unparsed = [] if unparsed is None else unparsed
    for raw in text.splitlines():
        line = raw.strip()
        if not line or re.match(r"Resource\s+Usage|[- ]+$|\*?\s*[HWC] - |.*(?:RP|ESP)\d?,.*Slot", line):
            continue
        columns = re.split(r"[ \t]{2,}", line)
        if len(columns) == 6 and columns[-1] in {"H", "W", "C"}:
            resources.append(dict(zip(("resource", "usage", "maximum", "warning", "critical", "state"), columns)))
        else:
            unparsed.append(raw)
    return {"resources": resources, "complete": not unparsed, "unparsed_lines": len(unparsed)} if resources else None


triage_health___XE_NTP_HEADER = re.compile(r"address\s+ref clock\s+st\s+when\s+poll\s+reach\s+delay\s+offset\s+disp")
triage_health___XE_NTP_LEGEND = re.compile(
    r"\*\s+(?:primary \(synced\)|sys\.peer),(?:\s*[*#+x-]\s++[^\s,][^,]*,)+\s*~\s+configured"
)
triage_health___XE_NTP_CANDIDATE = re.compile(r",\s*([+-])\s+candidate(?=,)")
triage_health___XE_NTP_PEER = re.compile(
    rf"([*#+\-~]*)(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+([0-3]?[0-7]{{1,2}})\s+"
    rf"({triage_health___XE_NUMBER})\s+({triage_health___XE_NUMBER})\s+([+-]?\d+(?:\.\d*)?)"
)


def triage_health__xe_ntp_status(text):
    if text.strip() == "%NTP is not enabled.":
        return {"enabled": False, "synchronized": False}
    clock = re.search(
        r"(?m)^Clock is (synchronized|unsynchronized), stratum (\d+)"
        r"(?:, reference assoc id \d+)?"
        r"(?:, (?:reference is (\S[^\r\n]*?)|no reference clock))?[ \t]*$", text)
    if not clock:
        return None
    offset = re.search(rf"(?m)^clock offset is ({triage_health___XE_NUMBER}) msec\b", text)
    synchronized = clock[1] == "synchronized"
    return {"enabled": True, "synchronized": synchronized, "stratum": int(clock[2]),
            "reference": clock[3], "offset_ms": float(offset[1]) if offset else None,
            "complete": not synchronized or bool(offset and clock[3])}


def triage_health__xe_ntp_associations(text, *, include_candidate=True, unparsed=None):
    lines = _nonblank_lines(text)
    if not lines:
        return {"peers": [], "complete": True, "unparsed_lines": 0}
    if not triage_health___XE_NTP_HEADER.fullmatch(lines[0].strip()):
        return None
    peers = []
    unparsed = [] if unparsed is None else unparsed
    legend = False
    candidate_marks = {"-"}  # Cisco's documented legend uses - candidate.
    for raw in lines[1:]:
        line = raw.strip()
        if triage_health___XE_NTP_LEGEND.fullmatch(line):
            legend = True
            candidate_marks = set(triage_health___XE_NTP_CANDIDATE.findall(line))
            continue
        match = triage_health___XE_NTP_PEER.fullmatch(line)
        if not match or int(match[7], 8) > 255 or legend:
            unparsed.append(raw)
            continue
        marks, address, reference, stratum, when, poll, reach, delay, offset, dispersion = match.groups()
        register = int(reach, 8)
        peer = {"address": address, "reference": reference, "stratum": int(stratum), "when": when,
                "poll_seconds": int(poll), "reach_octal": reach, "successful_polls": register.bit_count(),
                "reachable": bool(register), "configured": "~" in marks, "selected": "*" in marks,
                "selection_mark": marks.replace("~", ""), "delay_ms": float(delay),
                "offset_ms": float(offset), "dispersion_ms": float(dispersion)}
        peers.append(peer)
    if include_candidate:
        for peer in peers:
            peer["candidate"] = bool(candidate_marks.intersection(peer["selection_mark"]))
    return {"peers": peers, "complete": legend and not unparsed, "unparsed_lines": len(unparsed)}


triage_health__XE_HEALTH_QUERIES = ("version", "cpu", "memory", "environment", "platform_resources", "ntp_status", "ntp_associations")
triage_health__C9800_HA_QUERIES = ("c9800_redundancy", "c9800_chassis_rmi")


triage_health__IOS_HEALTH_QUERIES = tuple(query for query in triage_health__XE_HEALTH_QUERIES if query != "platform_resources")
triage_health__IOS_HEALTH_TESTED = ("15.9(3)M12", "15.2(20200924:215240)")
triage_health__XE_HEALTH_TESTED = ("17.18.2",)


def triage_health__run_ios_health(profile, read, clock, *, check_c9800_ha=False):
    """Summarize the IOS family resource and NTP readings available to the account."""
    from netops_core import tested
    parse_identity = _host().normalization.parse_identity

    captured_at = _utc(clock())
    fields, missing, sources, findings = {}, [], [], []
    coverage = {}
    parsers = {"cpu": triage_health__xe_cpu, "memory": triage_health__xe_memory, "ntp_status": triage_health__xe_ntp_status}
    row_parsers = {"environment": triage_health__xe_environment, "platform_resources": triage_health__xe_platform_resources,
                   "ntp_associations": lambda text, unparsed: triage_health__xe_ntp_associations(
                       text, include_candidate=profile == "cisco_xe", unparsed=unparsed)}
    identity = None
    version_text = ""
    for query in triage_health__IOS_HEALTH_QUERIES if profile == "cisco_ios" else triage_health__XE_HEALTH_QUERIES:
        answer = read(query)
        if not answer["ok"]:
            missing.append(missing_read(query, answer))
        else:
            sources.append({key: answer[key] for key in ("query", "content_sha256", "total_bytes")})
            if query == "version":
                version_text = answer["text"]
                try:
                    identity = parse_identity(profile, version_text)
                except IdentityError:
                    pass
                if not identity or not identity.get("uptime"):
                    missing.append({"step": query, "reason": "unparsed"})
                    if not identity:
                        _keep_unparsed(coverage, query, _nonblank_lines(version_text))
            else:
                text = answer["text"]
                unparsed = []
                summary = row_parsers[query](text, unparsed) if query in row_parsers else parsers[query](text)
                _keep_unparsed(coverage, query, _nonblank_lines(text) if summary is None else unparsed)
                if summary is not None:
                    fields[query] = summary
                if summary is None or not summary.get("complete", True):
                    missing.append({"step": query, "reason": "unparsed"})
        if query == "version" and identity is None:
            break

    ntp = fields.pop("ntp_status", {})
    if associations := fields.pop("ntp_associations", None):
        ntp["peers"] = associations["peers"]
        ntp["associations_complete"] = associations["complete"]
        if any(not peer["reachable"] for peer in associations["peers"]):
            findings.append({"rule": "ntp_peer_unreachable", "query": "ntp_associations"})
        if ntp.get("synchronized") and associations["complete"] and not any(
                peer["selected"] and peer["reachable"] for peer in associations["peers"]):
            missing.append({"step": "ntp_associations", "reason": "unparsed"})
    if ntp.get("enabled") and not ntp["synchronized"]:
        findings.append({"rule": "ntp_not_synchronized", "query": "ntp_status"})
    if ntp.get("enabled") is False:
        findings.append({"rule": "ntp_disabled", "query": "ntp_status"})
    if ntp:
        fields["ntp"] = ntp
    if any(item["state"] in {"W", "C"} for item in fields.get("platform_resources", {}).get("resources", [])):
        findings.append({"rule": "platform_resource_threshold", "query": "platform_resources"})
    environment = fields.get("environment", {})
    if (any(item.get("state", "").upper() in {"YELLOW", "RED", "WARNING", "CRITICAL"}
            for item in environment.get("temperatures", []))
            or any(item["state"].upper() not in {"OK", "GOOD", "NOT PRESENT"}
                   for item in environment.get("fans", []) + environment.get("power_supplies", []))):
        findings.append({"rule": "environment_alarm", "query": "environment"})
    os_name, versions = (("IOS", triage_health__IOS_HEALTH_TESTED) if profile == "cisco_ios"
                         else ("IOS XE", triage_health__XE_HEALTH_TESTED))
    if check_c9800_ha and identity:
        from ..identity.c9800 import CONTROLLER_IMAGE, DOCUMENTED_RELEASES
        from .hwifi import triage_wifi__c9800_ha as c9800_ha

        if CONTROLLER_IMAGE.search(version_text):
            ha = c9800_ha(read, identity["os_version"])
            fields["ha"] = ha["ha"]
            missing.extend(ha["missing"])
            sources.extend(ha["sources"])
            if ha["ha"]["state"] == "degraded":
                findings.append({"rule": "c9800_ha_degraded", "query": "c9800_redundancy"})
            versions = DOCUMENTED_RELEASES
        else:
            missing.append({"step": "ha", "reason": "identity_unverified"})
    support = (_host().triage_health.firmware_fields(tested.support(os_name, identity["os_version"], versions,
                                  model=identity["model"], function="triage_health")) if identity else {})
    return {"ok": identity is not None, "captured_at": captured_at, "identity": identity, **fields, **support,
            "sources": sources, "missing": missing, "coverage": coverage, "complete": not missing, "findings": findings,
            "verdict": "incomplete" if missing else "fault_found" if findings else "no_fault_in_checked_data"}


triage_health__NXOS_HEALTH_QUERIES = ("version", "system_resources", "environment", "modules", "processes_cpu",
                       "ntp_status", "ntp_associations")
triage_health___NXOS_LOAD = re.compile(r"(?m)^Load average:\s+1 minute: (\d+(?:\.\d+)?)\s+5 minutes: (\d+(?:\.\d+)?)\s+15 minutes: (\d+(?:\.\d+)?)$")
triage_health___NXOS_CPU = re.compile(r"(?m)^CPU states\s*:\s+(\d+(?:\.\d+)?)% user,\s+(\d+(?:\.\d+)?)% kernel,\s+(\d+(?:\.\d+)?)% idle$")
triage_health___NXOS_MEMORY = re.compile(r"(?m)^Memory usage:\s+(\d+)K total,\s+(\d+)K used,\s+(\d+)K free$")
triage_health___NXOS_TREND = re.compile(r"(?m)^CPU utilization for five seconds: (\d+)%/(\d+)%; one minute: (\d+)%; five minutes: (\d+)%$")
triage_health___NXOS_PROCESS = re.compile(r"\s*(\d+)\s+\d+\s+\d+\s+\d+\s+(\d+(?:\.\d+)?)%\s+(\S+)\s*")
triage_health___NXOS_MODULE = re.compile(r"(\d+)\s+(\d+)\s+(.+?)\s{2,}(\S+)\s{2,}(.+?)\s*")
triage_health___NXOS_NTP_STATUS = re.compile(r"Distribution\s*:\s*(Enabled|Disabled)\s+Last operational state:\s*([^\n]+)")
triage_health___NXOS_NTP_PEER = re.compile(r"([*+=-]?)(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+([0-7]{1,3})\s+"
                            r"(\d+\.\d+)\s*([\w.-]*)")


def triage_health__nxos_resources(text):
    data = {}
    if load := triage_health___NXOS_LOAD.search(text):
        data["load_average"] = dict(zip(("one_minute", "five_minutes", "fifteen_minutes"), map(float, load.groups())))
    if cpu := triage_health___NXOS_CPU.search(text):
        data["cpu_percent"] = dict(zip(("user", "kernel", "idle"), map(float, cpu.groups())))
    if memory := triage_health___NXOS_MEMORY.search(text):
        data["memory_kib"] = dict(zip(("total", "used", "free"), map(int, memory.groups())))
    if state := re.search(r"(?m)^Current memory status:\s+(\S+)\s*$", text):
        data["memory_status"] = state[1]
    return data, len(data) == 4


def triage_health__nxos_cpu_trend(text, unparsed):
    processes = [{"pid": int(row[1]), "cpu_one_second_percent": float(row[2]), "process": row[3]}
                 for line in text.splitlines() if (row := triage_health___NXOS_PROCESS.fullmatch(line))]
    data = {"top_processes": sorted(processes, key=lambda row: -row["cpu_one_second_percent"])[:5]}
    trend = triage_health___NXOS_TREND.search(text)
    if trend:
        data.update(dict(zip(("five_seconds_percent", "interrupt_five_seconds_percent", "one_minute_percent",
                              "five_minutes_percent"), map(int, trend.groups()))))
    table = text.split("CPU util", 1)[0]
    candidate_rows = [line for line in table.splitlines() if line.lstrip()[:1].isdigit()]
    row_count = len(candidate_rows)
    unparsed.extend(line for line in candidate_rows if not triage_health___NXOS_PROCESS.fullmatch(line))
    return data, bool(processes and trend) and row_count == len(processes)


def triage_health__nxos_modules(text, unparsed):
    rows = []
    first_table = text.strip().split("\n\n", 1)[0].splitlines()
    if len(first_table) < 2 or not first_table[0].startswith("Mod Ports "):
        unparsed.extend(_nonblank_lines(text))
        return rows, False
    raw_lines = text.splitlines()
    start = next(index for index, line in enumerate(raw_lines) if line.strip())
    for line, raw in zip(first_table[2:], raw_lines[start + 2:]):
        if row := triage_health___NXOS_MODULE.fullmatch(line):
            rows.append({"slot": int(row[1]), "ports": int(row[2]), "model": row[4], "state": row[5].removesuffix(" *")})
        else:
            unparsed.append(raw)
    header = re.search(r"(?m)^Mod[ \t]+Online Diag Status[ \t]*\n---[ \t]+-+[ \t]*\n", text)
    if not header:
        return rows, False
    diagnostic_lines = re.split(r"\n[ \t]*\n", text[header.end():], maxsplit=1)[0].splitlines()
    diagnostics = {}
    for line in diagnostic_lines:
        if match := re.fullmatch(r"[ \t]*(\d+)[ \t]+(Pass|Fail)[ \t]*", line, re.I):
            if int(match[1]) in diagnostics:
                unparsed.append(line)
            diagnostics[int(match[1])] = match[2]
        else:
            unparsed.append(line)
    for row in rows:
        if row["slot"] in diagnostics:
            row["online_diagnostic_status"] = diagnostics[row["slot"]]
    return rows, (bool(rows) and len(rows) == len(first_table) - 2
                  and len(diagnostics) == len(diagnostic_lines) == len(rows)
                  and diagnostics.keys() == {row["slot"] for row in rows})


def triage_health__nxos_environment(text, unparsed=None):
    section = None
    tables = {"fan": [], "temperature": [], "power": []}
    unavailable = []
    unparsed = [] if unparsed is None else unparsed
    for raw in text.splitlines():
        line = raw.strip()
        if line in {"Fan:", "Temperature:", "Power Supply:"}:
            section = {"Fan:": "fan", "Temperature:": "temperature", "Power Supply:": "power"}[line]
        elif line == "Power Usage Summary:":
            section = "power_usage"
        elif line.startswith("No power info, as no System Controller Module"):
            unavailable.append("power")
        elif (not line.strip("- ") or line.startswith(
                ("Fan ", "Module   Sensor", "(Celsius)", "Voltage:", "Power ", "Supply ", "(Watts"))):
            continue
        elif section == "power_usage" and line.startswith("Total "):
            continue
        elif section == "temperature" and (row := re.fullmatch(
                r"(\d+)\s+(\S+)\s+(-?\d+)\s+(-?\d+)\s+(-?\d+)\s+(\S+)", line)):
            tables[section].append({"module": int(row[1]), "sensor": row[2], "major_celsius": int(row[3]),
                                    "minor_celsius": int(row[4]), "current_celsius": int(row[5]), "state": row[6]})
        elif section == "power" and (row := re.fullmatch(
                r"(\d+)\s+(\S+)\s+(\d+) W\s+(\d+) W\s+(\d+) W\s+(.+)", line)):
            tables[section].append({"supply": int(row[1]), "model": row[2], "output_watts": int(row[3]),
                                    "input_watts": int(row[4]), "capacity_watts": int(row[5]), "state": row[6]})
        elif section == "fan" and (row := re.fullmatch(r"(\S+)\s+(?:(\S+)\s+)?(\S+)\s+(\S+)\s+(\S+)", line)):
            tables[section].append({"fan": row[1], "model": row[2], "direction": row[4], "state": row[5]})
        else:
            unparsed.append(raw)
    unavailable.extend(name for name, readings in tables.items() if not readings and name not in unavailable)
    return {**tables, "unavailable": unavailable, "unparsed_lines": len(unparsed)}, not unavailable and not unparsed


def triage_health__nxos_ntp(distribution, peer_status, unparsed):
    result = {"synchronized": None, "offset_ms": None, "offset_status": "not_reported", "peers": []}
    status_match = triage_health___NXOS_NTP_STATUS.fullmatch(distribution.strip()) if distribution is not None else None
    if status_match:
        result.update(distribution=status_match[1].lower(), distribution_state=status_match[2])
    if peer_status is None:
        return result, False, bool(status_match)
    lines = peer_status.strip().splitlines()
    raw_lines = _nonblank_lines(peer_status)
    declared = re.fullmatch(r"Total peers\s*:\s*(\d+)", lines[0]) if lines else None
    if raw_lines and declared is None:
        unparsed.append(raw_lines[0])
    for raw in raw_lines[1:]:
        line = raw.strip()
        if (not line or set(line) == {"-"} or line.startswith(("- selected for sync", "* - selected for sync",
                                                              "- - peer mode", "remote "))):
            continue
        peer = triage_health___NXOS_NTP_PEER.fullmatch(line)
        if not peer or int(peer[6], 8) > 255:
            unparsed.append(raw)
            continue
        mark, remote, local, stratum, poll, reach, delay, vrf = peer.groups()
        result["peers"].append({"remote": remote, "local": local, "vrf": vrf or None, "stratum": int(stratum),
                                "poll_seconds": int(poll), "reach_octal": reach, "delay_ms": float(delay),
                                "reachable": bool(int(reach, 8)), "selected": mark == "*"})
    peers = result["peers"]
    complete = not lines or (declared is not None and int(declared[1]) == len(peers) and not unparsed)
    selected = [peer for peer in peers if peer["selected"]]
    if len(selected) > 1 or any(not peer["reachable"] or peer["stratum"] == 16 for peer in selected):
        complete = False
    if complete:
        result["synchronized"] = bool(selected)
    return result, complete, bool(status_match)


def triage_health__run_nxos(read, clock):
    from netops_core import tested
    parse_identity = _host().normalization.parse_identity

    captured_at = _utc(clock())
    identity = None
    fields, missing, sources, findings = {}, [], [], []
    coverage = {}
    ntp = {}
    parsers = {"processes_cpu": triage_health__nxos_cpu_trend, "modules": triage_health__nxos_modules, "environment": triage_health__nxos_environment}
    for query in triage_health__NXOS_HEALTH_QUERIES:
        answer = read(query)
        if not answer["ok"]:
            missing.append(missing_read(query, answer))
        else:
            sources.append({key: answer[key] for key in ("query", "content_sha256", "total_bytes")})
            text = answer["text"]
            if query == "version":
                try:
                    identity = parse_identity("cisco_nxos", text)
                except IdentityError:
                    pass
                if not identity or not identity.get("uptime"):
                    missing.append({"step": query, "reason": "unparsed"})
                    if not identity:
                        _keep_unparsed(coverage, query, _nonblank_lines(text))
            elif query == "system_resources" or query in parsers:
                unparsed = []
                if query == "system_resources":
                    fields[query], complete = triage_health__nxos_resources(text)
                    if not fields[query]:
                        unparsed = _nonblank_lines(text)
                else:
                    fields[query], complete = parsers[query](text, unparsed)
                _keep_unparsed(coverage, query, unparsed)
                if not complete:
                    no_sensors = (query == "environment" and not fields[query]["unparsed_lines"]
                                  and len(fields[query]["unavailable"]) == 3 and "No power info" in text)
                    missing.append({"step": query, "reason": "not_applicable" if no_sensors else "unparsed"})
            else:
                ntp[query] = text
        if query == "version" and identity is None:
            break

    if ntp:
        unparsed = []
        fields["ntp"], peers_complete, status_complete = triage_health__nxos_ntp(ntp.get("ntp_status"), ntp.get("ntp_associations"), unparsed)
        _keep_unparsed(coverage, "ntp_associations", unparsed)
        if "ntp_status" in ntp and not status_complete:
            _keep_unparsed(coverage, "ntp_status", _nonblank_lines(ntp["ntp_status"]))
        for query, complete in (("ntp_status", status_complete), ("ntp_associations", peers_complete)):
            if query in ntp and not complete:
                missing.append({"step": query, "reason": "unparsed"})
        if peers_complete and not fields["ntp"]["synchronized"]:
            findings.append({"rule": "ntp_not_synchronized", "query": "ntp_associations"})
        if any(not peer["reachable"] for peer in fields["ntp"]["peers"]):
            findings.append({"rule": "ntp_peer_unreachable", "query": "ntp_associations"})
    if fields.get("system_resources", {}).get("memory_status", "OK") != "OK":
        findings.append({"rule": "memory_status", "query": "system_resources"})
    if any(row["state"].lower() not in {"ok", "active", "standby", "ha-standby"}
           or row.get("online_diagnostic_status", "").lower() == "fail" for row in fields.get("modules", [])):
        findings.append({"rule": "module_status", "query": "modules"})
    if any(row["state"].lower() not in {"ok", "none", "absent", "notpresent"} for name in ("fan", "temperature", "power")
           for row in fields.get("environment", {}).get(name, [])):
        findings.append({"rule": "environment_status", "query": "environment"})
    support = (_host().triage_health.firmware_fields(tested.support("NX-OS", identity["os_version"], ("9.3(12)",),
                                  model=identity["model"], function="triage_health")) if identity else {})
    return {"ok": identity is not None, "captured_at": captured_at, "identity": identity, **fields, **support,
            "sources": sources, "missing": missing, "coverage": coverage, "complete": not missing, "findings": findings,
            "verdict": "incomplete" if missing else "fault_found" if findings else "no_fault_in_checked_data"}


# IOS routing diagnostics are individual read-only catalogue queries.
# Full protocol/CEF/PBR details remain raw CLI.
# only the address/RIB/VRF outputs below have normalized table adapters.
triage_routing__IOS_TABLES = {
    'vrfs': 'vrf', 'vrf_route_lookup': 'route', 'vrf_arp_table': 'neighbor_l3',
    'vrf_ip_interfaces': 'ip_interface', 'ipv6_route_table': 'route',
    'ip_interface_details': 'ip_interface', 'ipv6_interface_details': 'ip_interface',
}


def triage_routing__ios_vrfs__handle(t, table):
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
    return handle


def triage_routing__ios_vrfs(table, text):
    t = _host().tables
    handle = triage_routing__ios_vrfs__handle(t, table)
    rows, unknown = t.scan(text, handle)
    merged = {}
    for row in rows:
        if row['name'] not in merged:
            merged[row['name']] = row
        else:
            merged[row['name']]['interfaces'].extend(row['interfaces'])
    return list(merged.values()), unknown


def triage_routing__ios_vrf_interfaces__handle(t, table):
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
    return handle


def triage_routing__ios_vrf_interfaces(table, text):
    t = _host().tables
    handle = triage_routing__ios_vrf_interfaces__handle(t, table)
    return t.scan(text, handle)


def triage_routing__ios_read(query, text, parameters, state, platform="cisco_ios"):
    """Normalize a complete IOS capture, preserving CLI output separately in ssh_read."""
    t = _host().tables
    if query not in triage_routing__IOS_TABLES:
        return {}
    result = t.parse(platform, triage_routing__IOS_TABLES[query], query, text, status=state)
    if (parameters or {}).get('vrf'):
        for row in result['records']:
            row['vrf'] = parameters['vrf']
    return {'normalized': result}


def triage_routing__ios_vrf_routes(table, text):
    from .tables import tables__route_ios as route_ios
    body = re.sub(r'(?m)^Routing Table: [^\r\n]+[\r\n]*', '', text)
    rows, unknown = route_ios(body)
    if rows and all(row['next_hop'] is None and row['interface'] is None for row in rows):
        return [], [{'line': n, 'text': raw} for n, raw in enumerate(text.splitlines(), 1) if raw.strip()]
    return rows, unknown


# IOS runbooks report local observations, with line references into the redacted
# catalogue snapshot. Each check stays independent of unavailable reads.
triage_routing__CISCO_RUNBOOK_TESTED = {
    "cisco_ios": ("IOS", ("15.9(3)M12", "15.2(20200924:215240)")),
    "cisco_xe": ("IOS XE", ("17.18.2",)),
}


def triage_routing__cisco_runbook_plan(tool, args):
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


class triage_routing__CiscoRunbook:
    def __init__(self, read, plan, platform):
        self.read = read
        self.platform = platform
        self.plan = dict(plan)
        self.sources = {}
        self.findings = {}
        self.captures = {}
        self.unparsed = {}

    def capture(self, query, parameters=None):
        normalization = _host().normalization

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


triage_routing___CISCO_LINK = r"([A-Za-z0-9][A-Za-z0-9:/.-]{0,63}) is (up|down|administratively down|reset), line protocol is (up|down)(?: \([^()]+\))?"


def triage_routing__cisco_interface_line(runbook, query, text, interface):
    normalize_port = _host().normalization.normalize_port

    lines = runbook.lines(query, text, triage_routing___CISCO_LINK)
    if len(lines) == 1 and normalize_port(lines[0][0][1])["name"].lower() == normalize_port(interface)["name"].lower():
        return lines[0]
    return None


def triage_routing__run_cisco_port(runbook, interface):
    from .tables import tables__stp_tree as stp_tree
    tables = _host().tables

    query = "interface_details"
    text = runbook.capture(query)
    line = triage_routing__cisco_interface_line(runbook, query, text, interface) if text else None
    if line:
        match, evidence = line
        runbook.found("link", "up" if match[2] == match[3] == "up" else "down", evidence,
                      link_state=match[2], line_protocol=match[3])
    else:
        runbook.unknown("link", query)
    query = "stp_tree"
    text = runbook.capture(query)
    rows, unknown = stp_tree(text or "", "ios")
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


def triage_routing__cisco_route(runbook, address, vrf=None):
    from .tables import tables__route_ios as route_ios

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
    rows, unknown = route_ios(route_text)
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


def triage_routing__run_cisco_routing(runbook, address, vrf, sla_id):
    tables = _host().tables
    from .fhrp import xe_ip_sla

    routes = triage_routing__cisco_route(runbook, address, vrf)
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


def triage_routing__nxos_path_route(text, address):
    """Validate a default-VRF lookup and its reported number of best unicast paths."""
    from .tables import tables__route_nxos as route_nxos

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


triage_routing__CiscoRunbook____init__ = triage_routing__CiscoRunbook.__init__
triage_routing__CiscoRunbook__capture = triage_routing__CiscoRunbook.capture
triage_routing__CiscoRunbook__found = triage_routing__CiscoRunbook.found
triage_routing__CiscoRunbook__lines = triage_routing__CiscoRunbook.lines
triage_routing__CiscoRunbook__result = triage_routing__CiscoRunbook.result
triage_routing__CiscoRunbook__unknown = triage_routing__CiscoRunbook.unknown


triage_flow__NXOS_PATH_REQUIRED = ('version', 'interface_details', 'route_lookup')


def triage_flow__nxos_path_plan(interface, address, *, normalization=None):
    """Existing catalogue reads, in the default IPv4 VRF.

    The proxy passes its normalization: it plans before any read and never builds the host."""
    from netops_core.read import tables

    port = _host().tables.port if normalization is None else partial(tables.port, normalization)
    scoped = {'interface': interface}
    plan = [
        ('version', None), ('interface_details', scoped), ('route_lookup', {'address': address}),
        ('stp_interface_detail', scoped), ('lldp_neighbor_interface', scoped),
        ('forwarding_ipv4_route', None), ('ipv4_access_lists_summary', None), ('arp_table', None),
    ]
    if port(interface).startswith('Port-channel'):
        plan.append(('vpc_status', None))
    return plan


def triage_flow___nxos_fib(text, address):
    """Read matching rows in the default/base FIB, per reported slot."""
    slots, slot, table, header = {}, None, False, False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r'[-+=]+', line):
            continue
        label = re.fullmatch(r'slot\s+(\d+)', line)
        if label and label[1] not in slots:
            slot, table, header = label[1], False, False
            slots[slot] = []
            continue
        if slot is not None and line == 'IPv4 routes for table default/base' and not table:
            table = True
            continue
        if table and not header and [field.strip() for field in line.split('|')] == [
            'Prefix', 'Next-hop', 'Interface', 'Labels', 'Partial Install',
        ]:
            header = True
            continue
        fields = line.split()
        if not header or len(fields) != 3:
            return 'unparsed', []
        prefix, hop, interface = fields
        try:
            network = ipaddress.IPv4Network(prefix)
            if hop not in {'Attached', 'Drop', 'Receive'}:
                ipaddress.IPv4Address(hop)
        except ValueError:
            return 'unparsed', []
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9/.-]*', interface):
            return 'unparsed', []
        slots[slot].append((network, hop, interface))
    if not slots or any(not rows for rows in slots.values()):
        return 'unparsed', []
    matches = []
    dest = ipaddress.IPv4Address(address)
    for slot, rows in slots.items():
        candidates = [(network, hop, interface) for network, hop, interface in rows if dest in network]
        longest = max((network.prefixlen for network, _, _ in candidates), default=-1)
        matches.extend({'slot': int(slot), 'prefix': str(network), 'next_hop': hop, 'interface': interface}
                       for network, hop, interface in candidates if network.prefixlen == longest)
    return ('ok' if matches else 'empty'), matches


def triage_flow__nxos_path_run(read, interface, address):
    tables = _host().tables

    profile = 'cisco_nxos'
    selected_port = tables.port(interface)
    findings, missing, sources = {}, [], {}
    routes = []
    identity = None

    for query, parameters in triage_flow__nxos_path_plan(interface, address):
        neighbors = {(route['next_hop'] or address, route['interface']) for route in routes
                     if route['protocol'] != 'local' and route['interface'] != 'Null0'}
        if query == 'arp_table' and not neighbors:
            continue
        answer = read(query, parameters)
        output = answer.get('untrusted_device_output', '')
        state = answer.get('_capture_state')
        records = None
        if (answer.get('error_code') == 'empty' or answer.get('reason') == 'identity_empty'
                or (answer['ok'] and not output.strip())):
            state = 'missing'
        elif not answer['ok']:
            state = answer.get('reason') or answer.get('error_code') or answer.get('status') or 'device_cli_error'
        elif not answer.get('complete') or answer.get('next_offset') is not None:
            normalized = answer.get('normalized', {})
            state = normalized.get('status') if normalized.get('status') not in ('ok', 'empty', None) else 'truncated'
        elif query == 'version' and state == 'ok':
            identity = answer.get('normalized', {}).get('identity')
            state = 'ok' if identity else 'unparsed'
        elif state in ('ok', 'empty'):
            if query == 'interface_details':
                header = re.match(r'^([^\s]+) is (up|down)(?:\s|$)', output.lstrip())
                if (header and tables.port(header[1]) == selected_port and
                        re.search(r'(?m)^\s*\d+ Tx pause[ \t]*$', output)):
                    records = [{'port': selected_port, 'link_state': header[2]}]
                else:
                    state = 'unparsed'
            elif query == 'route_lookup':
                state, routes = triage_routing__nxos_path_route(output, address)
                records = routes if state in ('ok', 'empty') else None
            elif query == 'forwarding_ipv4_route':
                state, fib = triage_flow___nxos_fib(output, address)
                records = fib if state in ('ok', 'empty') else None
            elif query == 'vpc_status':
                vpc = answer.get('vpc', {})
                state = vpc.get('state', 'unparsed')
                if state == 'measured':
                    state = 'ok'
                    records = [row for row in vpc.get('members', []) if tables.port(row['port']) == selected_port]
            else:
                normalized = answer.get('normalized')
                if query == 'arp_table':
                    normalized = tables.parse(profile, 'neighbor_l3', query, output, status=state)
                    counts = re.findall(r'(?m)^Total number of entries:\s*(\d+)[ \t]*$', output)
                    if counts != [str(len(normalized['records']))]:
                        normalized = None
                state = 'unparsed'
                if normalized and normalized['coverage']['complete']:
                    state = normalized['status']
                    records = normalized['records']
                    if query == 'arp_table':
                        records = [row for row in records if (row['ip'], row['interface']) in neighbors]
                    elif query == 'ipv4_access_lists_summary':
                        ports = {selected_port, *(route['interface'] for route in routes)}
                        records = [{'name': row['name'], **{
                            key: [binding for binding in row[key] if tables.port(binding['interface']) in ports]
                            for key in ('configured_interfaces', 'active_interfaces')
                        }} for row in records]
                        records = [row for row in records if row['configured_interfaces'] or row['active_interfaces']]
        state = state or 'unparsed'
        if records is not None and len(records) > 20:
            records, state = records[:20], 'record_limit'
        if records is not None and state in ('ok', 'empty', 'record_limit'):
            findings[query] = {'source': query, 'records': records}
        elif query != 'version' and state in ('ok', 'empty'):
            state = 'unparsed'
        if state not in ('ok', 'empty'):
            missing.append({'source': query, 'reason': state})

        digest = answer.get('content_sha256')
        sources[query] = {'status': state, **({'content_sha256': digest} if digest else {})}
        if query == 'version' and identity is None:
            break

    return {
        'ok': not missing, 'verdict': 'incomplete' if missing else 'observed',
        'platform': profile, 'vrf': 'default', 'interface': selected_port, 'destination': address,
        'identity': identity, 'findings': findings, 'missing': missing, 'sources': sources,
        'rib_status': ('route_observed' if routes else 'route_not_found')
        if 'route_lookup' in findings else 'unknown',
        'vantage': {'packets_sent': False, 'scope': 'Local port, default IPv4 RIB/FIB, ARP and IPv4 ACL bindings. '
                    'ACL rules and packet delivery are unevaluated. vPC observations are local to this switch.'},
    }


def triage_flow___cisco_ingress_vrf(runbook, interface):
    query = "ip_interface_details"
    text = runbook.capture(query) or ""
    if not triage_routing__cisco_interface_line(runbook, query, text, interface):
        return None
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    vpn = [line for line in lines if re.match(r"(?:VPN|(?:ip )?VRF)\b", line, re.I)]
    # The WCCP tail follows the VPN field on IOS and IOS XE routed IPv4 ports.
    # Require it before treating an absent VPN field as the global table.
    if (not vpn or runbook.platform != "cisco_ios") and not any(
        re.fullmatch(r"IPv4 WCCP Redirect exclude is (?:enabled|disabled)", line) for line in lines
    ):
        return None
    if not vpn:
        return ""
    if len(vpn) == 1:
        match = re.fullmatch(r'VPN Routing/Forwarding "([A-Za-z0-9][A-Za-z0-9_.:-]{0,63})"', vpn[0])
        if match:
            return match[1]
    return None


def triage_flow___cisco_cef(runbook, destination, vrf):
    query = "vrf_cef_lookup" if vrf else "cef_lookup"
    parameters = {"address": destination, "vrf": vrf} if vrf else {"address": destination}
    table = vrf or "global"
    text = runbook.capture(query, parameters) or ""
    prefixes = runbook.lines(query, text, r"(\d+\.\d+\.\d+\.\d+/\d+), epoch \d+(?:, .+)?")
    paths = runbook.lines(query, text, r"(?:attached to|nexthop \d+\.\d+\.\d+\.\d+) (\S+)")
    recursions = runbook.lines(query, text, r"recursive via \d+\.\d+\.\d+\.\d+(?:/\d+)?")
    adjacency = runbook.lines(query, text, r"Adj source: IP adj out of \S+, addr \d+\.\d+\.\d+\.\d+ [0-9A-Fa-f]+"
                             r"|Dependent covered prefix type adjfib, cover \d+\.\d+\.\d+\.\d+/\d+"
                             r"|\d+ RR source \[no flags\]")
    if (len(prefixes) != 1 or not paths
            or sum(map(len, (prefixes, paths, recursions, adjacency))) != sum(bool(line.strip()) for line in text.splitlines())):
        runbook.unknown("cef", query, table=table)
        return
    try:
        network = ipaddress.IPv4Network(prefixes[0][0][1])
    except ValueError:
        runbook.unknown("cef", query, table=table)
        return
    if ipaddress.IPv4Address(destination) not in network:
        runbook.unknown("cef", query, "destination_not_covered", table=table)
        return
    egress = [match[1] for match, _ in paths]
    runbook.found("cef", "discard_path_observed" if all(name.lower() == "null0" for name in egress) else "path_observed",
                  *(line for _, line in [*prefixes, *recursions, *paths]), prefix=str(network),
                  egress_interfaces=egress, table=table)


def triage_flow___cisco_ingress_acl(runbook, interface):
    query = "ip_interface_details"
    text = runbook.capture(query) or ""
    line = triage_routing__cisco_interface_line(runbook, query, text, interface)
    disabled = runbook.lines(query, text, r"Internet protocol processing disabled")
    acls = runbook.lines(query, text, r"Inbound\s+(Common\s+)?access list is (not set|[A-Za-z0-9_.-]+)")
    if line and len(disabled) == 1:
        runbook.found("ingress_acl", "ipv4_processing_disabled", line[1], disabled[0][1])
    elif (line and any(match[1] is None for match, _ in acls) and len({bool(match[1]) for match, _ in acls}) == len(acls)
          and sum(bool(re.match(r"Inbound\s+(?:Common\s+)?access list\b", row.strip())) for row in text.splitlines()) == len(acls)):
        names = [match[2] for match, _ in acls if match[2] != "not set"]
        runbook.found("ingress_acl", "bindings_observed" if names else "no_binding", line[1],
                      *(evidence for _, evidence in acls), access_lists=names)
        return names
    else:
        runbook.unknown("ingress_acl", query)
    return []


def triage_flow___cisco_policy_maps(runbook, interface):
    normalize_port = _host().normalization.normalize_port

    query = "ip_policy"
    text = runbook.capture(query) or ""
    headers = runbook.lines(query, text, r"Interface\s+Route map")
    bindings = runbook.lines(query, text, r"([A-Za-z][A-Za-z0-9./-]*\d[A-Za-z0-9./-]*)\s+([A-Za-z0-9_.-]+)")
    if (len(headers) != 1 or len(headers) + len(bindings) != sum(bool(line.strip()) for line in text.splitlines())
            or any(line["line_number"] < headers[0][1]["line_number"] for _, line in bindings)):
        runbook.unknown("ip_policy", query)
        return []
    port = normalize_port(interface)["name"].lower()
    selected = [(match, line) for match, line in bindings if normalize_port(match[1])["name"].lower() == port]
    if not selected:
        runbook.found("ip_policy", "no_binding", headers[0][1], interface=interface)
        return []
    if len(selected) != 1:
        runbook.unknown("ip_policy", query, "ambiguous_binding")
        return []
    match, binding = selected[0]
    name = match[2]
    runbook.found("ip_policy", "binding_observed", binding, route_map=name)
    return triage_flow___cisco_route_map(runbook, name, binding)


def triage_flow___cisco_route_map__block(line, end):
    def block(rows):
        return [(row, ref) for row, ref in rows if line["line_number"] < ref["line_number"] < end]
    return block


def triage_flow___cisco_route_map(runbook, name, binding):
    query = "route_maps"
    text = runbook.capture(query) or ""
    headings = runbook.lines(query, text, r"route-map (\S+), (permit|deny), sequence (\d+)")
    matches = runbook.lines(query, text, r"ip address \(access-lists\): ([A-Za-z0-9_. -]+)")
    sets = runbook.lines(query, text, r"interface (\S+)")
    counters = runbook.lines(query, text, r"Policy routing matches: (\d+) packets, (\d+) bytes")
    markers = runbook.lines(query, text, r"(?:Match|Set) clauses:")
    if len(headings) + len(matches) + len(sets) + len(counters) + len(markers) != sum(
            bool(line.strip()) for line in text.splitlines()):
        runbook.unknown("route_map", query)
        return []
    clauses, evidence, names = [], [binding], []
    for index, (header, line) in enumerate(headings):
        if header[1] != name:
            continue
        end = headings[index + 1][1]["line_number"] if index + 1 < len(headings) else float("inf")
        block = triage_flow___cisco_route_map__block(line, end)

        block_matches, block_sets, block_counters, block_markers = map(block, (matches, sets, counters, markers))
        if len(block_counters) != 1 or [ref["untrusted_device_output"].strip() for _, ref in block_markers] != [
                "Match clauses:", "Set clauses:"]:
            runbook.unknown("route_map", query)
            return []
        match_marker, set_marker = (ref["line_number"] for _, ref in block_markers)
        counter_line = block_counters[0][1]["line_number"]
        if (any(not match_marker < ref["line_number"] < set_marker for _, ref in block_matches)
                or any(not set_marker < ref["line_number"] < counter_line for _, ref in block_sets)
                or counter_line <= set_marker):
            runbook.unknown("route_map", query)
            return []
        names.extend(acl for row, _ in block_matches for acl in row[1].split())
        interfaces = [row[1] for row, _ in block_sets]
        clauses.append({"sequence": int(header[3]), "action": header[2], "set_interfaces": interfaces,
                        "sets_null0": header[2] == "permit" and [name.lower() for name in interfaces] == ["null0"],
                        "policy_matches": int(block_counters[0][0][1])})
        evidence.extend([line, *(ref for _, ref in [*block_matches, *block_sets, *block_counters])])
    if not clauses:
        runbook.unknown("route_map", query, "route_map_not_listed")
        return []
    runbook.found("route_map", "clauses_observed", *evidence, route_map=name, clauses=clauses)
    return names


def triage_flow___cisco_acl_evidence(runbook, names):
    _ios_acl_rows = _host().tables.ios_acl_rows

    query = "ipv4_access_lists"
    text = runbook.capture(query) or ""
    parsed, unknown = _ios_acl_rows(text)
    records = [record for record in parsed if record["family"] == "ipv4" and record["name"] in names]
    if unknown or len(records) != len(names) or {record["name"] for record in records} != names:
        runbook.unknown("access_lists", query, "unparsed" if unknown else "access_list_not_listed")
        return
    headings = runbook.lines(query, text, r"(?:IPv6|Standard IP|Extended IP) access list (\S+)(?: \([^()]+\))*")
    evidence = []
    rules = runbook.lines(query, text, r"(?:\d+ )?(?:permit|deny) .+")
    for index, (match, line) in enumerate(headings):
        if match[1] in names:
            evidence.append(line)
            end = headings[index + 1][1]["line_number"] if index + 1 < len(headings) else float("inf")
            evidence.extend(ref for _, ref in rules if line["line_number"] < ref["line_number"] < end)
    runbook.found("access_lists", "definitions_observed", *evidence, access_lists=sorted(names))


def triage_flow__run_cisco_flow(runbook, interface, destination):
    vrf = triage_flow___cisco_ingress_vrf(runbook, interface)
    if vrf is None:
        for check in ("route", "cef"):
            runbook.unknown(check, "ip_interface_details", "ingress_vrf_unverified", table=None)
    else:
        triage_routing__cisco_route(runbook, destination, vrf)
        triage_flow___cisco_cef(runbook, destination, vrf)
    acl_names = set(triage_flow___cisco_ingress_acl(runbook, interface) + triage_flow___cisco_policy_maps(runbook, interface))
    if acl_names:
        triage_flow___cisco_acl_evidence(runbook, acl_names)
