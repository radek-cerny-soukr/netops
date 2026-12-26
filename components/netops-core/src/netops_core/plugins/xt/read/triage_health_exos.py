"""Switch Engine (EXOS) health triage: the queries, their parsers and the findings.

The role's normalization arrives as a parameter."""

import re

from netops_core import api, tested
from netops_core.identity import image_banners
from netops_core.read.triage_health import _keep_unparsed, _nonblank_lines, _utc, missing_read

from . import switch_mlag_exos

EXOS_HEALTH_QUERIES = ("version", "switch", "memory", "cpu_monitoring", "temperature",
                       "fans", "power", "stacking", "mlag_peer", "ntp")
# Match the sensor label by words so malformed whitespace is scanned only once per separator.
_EXOS_TEMPERATURE = re.compile(
    r"(\S++(?:\s++\S++)*?\s++:\s++\S++)\s+(-?\d+(?:\.\d+)?)\s+(\w+)\s+-?\d+\s+-?\d+\s*-\s*-?\d+\s+-?\d+")
_EXOS_STACK_ROW = re.compile(r"(\*?)([\da-f:]{17})\s+(\d+|-)\s+(\S+)\s+(\S+)\s+([C-][A-][O-])", re.I)


def _exos_match(pattern, text):
    matches = list(re.finditer(pattern, text, re.M))
    return matches[0] if len(matches) == 1 else None


def _exos_memory(text):
    fields = {}
    for key, label in (("total", "Total DRAM"), ("system", "System"), ("user", "User"), ("free", "Free")):
        matches = re.findall(rf"(?m)^\s*{label}[ \t]+\(KB\):[ \t]*(\d+)[ \t]*$", text)
        if len(matches) != 1:
            return None
        fields[key + "_kb"] = int(matches[0])
    total = fields["total_kb"]
    if not total or total != fields["system_kb"] + fields["user_kb"] + fields["free_kb"]:
        return None
    return {**fields, "used_percent": round(100 * (total - fields["free_kb"]) / total, 2)}


def _exos_cpu(text):
    row = _exos_match(r"(?m)^System[ \t]+([\d.]+(?:[ \t]+[\d.]+){9})[ \t]*$", text)
    if row is None:
        return None
    try:
        values = [float(value) for value in row[1].split()[:8]]
    except ValueError:
        return None
    if any(not 0 <= value <= 100 for value in values):
        return None
    return dict(zip(("five_seconds_percent", "ten_seconds_percent", "thirty_seconds_percent",
                     "one_minute_percent", "five_minutes_percent", "thirty_minutes_percent",
                     "one_hour_percent", "max_percent"), values))


def _exos_temperatures(text, unparsed=None):
    raw_lines = _nonblank_lines(text)
    lines = [line.strip() for line in raw_lines]
    if len(lines) < 3 or not lines[0].startswith("Field Replaceable Units") or not lines[1].startswith("---"):
        if unparsed is not None:
            unparsed.extend(raw_lines)
        return [], False
    rows = [_EXOS_TEMPERATURE.fullmatch(line) for line in lines[2:]]
    if unparsed is not None:
        unparsed.extend(line for line, row in zip(raw_lines[2:], rows) if row is None)
    return [{"sensor": row[1], "celsius": float(row[2]), "state": row[3]} for row in rows if row], all(rows)


def _exos_hardware(text, header, unparsed=None):
    blocks = re.split(rf"(?m)^({header}) information:[ \t]*$", text)
    entries = []
    if unparsed is not None:
        unparsed.extend(_nonblank_lines(blocks[0]))
    for name, block in zip(blocks[1::2], blocks[2::2]):
        state = _exos_match(r"(?m)^[ \t]*State[ \t]*:[ \t]*(\S[^\n]*)$", block)
        if state:
            entries.append({"name": name, "state": state[1].strip()})
        elif unparsed is not None:
            unparsed.extend(_nonblank_lines(block))
    return entries, bool(entries) and len(entries) == len(blocks) // 2 and not blocks[0].strip()


def _exos_stacking(text, unparsed=None):
    setting = _exos_match(r"(?m)^stacking-support:[ \t]+(Enabled|Disabled)[ \t]+(Enabled|Disabled)[ \t]*$", text)
    if setting and setting[2] == "Disabled":
        return {"configured": setting[1], "enabled": False}, "Flags:" in text
    topology = _exos_match(r"(?m)^Active Topology is a (.+)$", text)
    raw_lines = _nonblank_lines(text)
    lines = [line.strip() for line in raw_lines]
    if not topology or len(lines) < 6 or not lines[2].startswith("Node MAC Address") or not lines[3].startswith("--"):
        return None, False
    end = next((index for index, line in enumerate(lines[4:], 4) if line.startswith("* - Indicates")), len(lines))
    rows = [_EXOS_STACK_ROW.fullmatch(line) for line in lines[4:end]]
    if unparsed is not None:
        unparsed.extend(line for line, row in zip(raw_lines[4:end], rows) if row is None)
    nodes = [{"mac": row[2], "slot": int(row[3]) if row[3] != "-" else None, "state": row[4],
              "role": row[5], "flags": row[6], "local": bool(row[1])} for row in rows if row]
    complete = end < len(lines) and all(rows) and sum(node["local"] for node in nodes) == 1
    return {"enabled": True, "active_topology": topology[1], "nodes": nodes}, complete


# ExtremeXOS builds of the health, overview and log reads.
EXOS_HEALTH_TESTED = ("33.6.1.14", "33.7.1.6-patch1-11")
# ssh_read log_history also ran live on universal hardware (1.0.18 catalogue runs of 2026-12-06): the model is the
# System Type of show switch, which the log read takes for its clock.
EXOS_LOG_TESTED = EXOS_HEALTH_TESTED + (("5320-48T-8XE-SwitchEngine", "33.7.1.6-patch1-32"),
                                        ("4220-12P-4X-SwitchEngine", "33.7.1.6-patch1-32"))


def exos_firmware(identity, version_text, function, builds=EXOS_HEALTH_TESTED):
    version = identity["os_version"]
    # The image banner through the Core identity interface: exactly one banner of this version with a patch build.
    patches = [banner for banner in image_banners(api.Family.EXTREME, version_text)
               if banner.version == version and banner.build]
    return {"firmware_support": tested.support(
        "Switch Engine", f"{version}-{patches[0].build}" if len(patches) == 1 else version, builds,
        model=identity["model"], function=function,
    )}


def run_exos(read, clock, *, normalization):
    captured_at = _utc(clock())
    fields, sources, missing, findings = {}, [], [], []
    coverage = {}
    identity = None

    def record(query, condition, rule):
        if condition:
            findings.append({"query": query, "rule": rule})

    for query in EXOS_HEALTH_QUERIES:
        answer = read(query)
        if not answer.get("ok"):
            missing.append(missing_read(query, answer))
            if query == "version":
                break
            continue
        text = answer["text"]
        complete = True
        unparsed = []
        if query == "version":
            try:
                identity = normalization.parse_identity("exos", text)
            except normalization.IdentityError:
                missing.append({"step": query, "reason": "unparsed"})
                _keep_unparsed(coverage, query, _nonblank_lines(text))
                break
            version_text = text
            sources.append(normalization.source_record(query, text, "ok"))
            continue
        if query == "switch":
            try:
                normalization.supplement_identity(identity, query, text)
            except normalization.IdentityError:
                complete = False
            state = _exos_match(r"(?m)^Current State:[ \t]*(\S+)[ \t]*$", text)
            data = {"state": state[1]} if state else None
            complete = complete and bool(identity["model"] and identity["uptime"])
            record(query, state and state[1] != "OPERATIONAL", "switch_not_operational")
        elif query == "memory":
            data = _exos_memory(text)
            record(query, data and data["used_percent"] >= 90, "memory_utilization_high")
        elif query == "cpu_monitoring":
            data = _exos_cpu(text)
            record(query, data and data["five_minutes_percent"] >= 90, "sustained_cpu_utilization_high")
        elif query == "temperature":
            data, complete = _exos_temperatures(text, unparsed)
            record(query, any(sensor["state"] != "Normal" for sensor in data), "temperature_alarm")
        elif query in {"fans", "power"}:
            header = r"Slot-\d+ FanTray" if query == "fans" else r"PowerSupply \d+"
            data, complete = _exos_hardware(text, header, unparsed)
            normal = {"Empty", "Operational" if query == "fans" else "Powered On"}
            record(query, any(device["state"] not in normal for device in data), "hardware_alarm")
        elif query == "stacking":
            data, complete = _exos_stacking(text, unparsed)
            record(query, data and any(node["state"] != "Active" or "O" in node["flags"]
                                       for node in data.get("nodes", [])), "stack_node_outside_active_topology")
        elif query == "mlag_peer":
            data = switch_mlag_exos.finished_peer(switch_mlag_exos.summarize_peer(text), text)
            complete = data["state"] in ("measured", "not_configured")
            record(query, any(peer["checkpoint_status"] == "Down" for peer in data["peers"]), "mlag_checkpoint_down")
        else:  # show ntp reports the global administrative state only.
            state = _exos_match(r"(?m)^NTP[ \t]*:[ \t]*(Enabled|Disabled)[ \t]*$", text)
            data = {"enabled": state[1] == "Enabled", "synchronized": None} if state else None
            if state and data["enabled"]:
                missing.append({"step": query, "reason": "ntp_synchronization_unreported"})
            record(query, state and not data["enabled"], "ntp_disabled")
        if data is not None:
            fields[query] = data
        _keep_unparsed(coverage, query, _nonblank_lines(text) if data is None else unparsed)
        sources.append(normalization.source_record(query, text, "ok" if data is not None and complete else "incomplete"))
        if data is None or not complete:
            missing.append({"step": query, "reason": "unparsed"})

    support = exos_firmware(identity, version_text, "triage_health") if identity else {}
    return {"ok": identity is not None, "captured_at": captured_at, "identity": identity, **fields, **support,
            "sources": sources, "missing": missing, "coverage": coverage, "complete": not missing, "findings": findings,
            "verdict": "incomplete" if missing else "fault_found" if findings else "no_fault_in_checked_data"}
