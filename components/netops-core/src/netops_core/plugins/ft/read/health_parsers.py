"""FortiOS health rules behind the Helper triage: the parsers of the resource, session, HA, update and port reads, the
findings and the standalone hardware sensor read.

The runner and the parsers it owns are in `triage_health`, the identity and the VDOM scope in `_vpn_health`. The role
keeps its public names as calls of this module and turns `api.Unparsed` and `api.UnsupportedPlatform` into its own."""

import re

from netops_core import platforms
from netops_core.api import Unparsed
from netops_core.read.triage_health import _key, _lines, _once

# The rest of the health rules, so that the role finds all of them in one module.
from .fortios_vdom import VDOM_ADMIN_GLOBAL
from ._vpn_health import firmware_support, identity, in_vdom, vdom_fields, vdom_scope  # noqa: F401
from .triage_health import (  # noqa: F401
    _expiry, _metric, crash_log, ha_checksum, multi_vdom, ntp_status, ports_of_vdom, sdwan_health,
)

# Only the per-VDOM refusal carries fixed advice alongside its error code.
EXTRA_REASONS = frozenset({"vdom_unverified", "vdom_membership_unverified", VDOM_ADMIN_GLOBAL})
DETAIL_REASONS = frozenset({VDOM_ADMIN_GLOBAL})

_CONSERVE = {
    "mode": r"^memory conserve mode:\s+(on|off)\s*$",
    "used": r"^memory used:\s+\d+ MB\s+(\d+)% of total RAM\s*$",
    "freeable": r"^memory freeable:\s+\d+ MB\s+(\d+)% of total RAM\s*$",
    "extreme": r"^memory used \+ freeable threshold extreme:\s+\d+ MB\s+(\d+)% of total RAM\s*$",
    "red": r"^memory used threshold red:\s+\d+ MB\s+(\d+)% of total RAM\s*$",
    "green": r"^memory used threshold green:\s+\d+ MB\s+(\d+)% of total RAM\s*$",
}
_CONSERVE_OTHER = re.compile(r"^total RAM:\s+\d+ MB\s*$")


def conserve(text):
    values = {name: _once(pattern, text) for name, pattern in _CONSERVE.items()}
    known = [re.compile(p) for p in _CONSERVE.values()] + [_CONSERVE_OTHER]
    for line in _lines(text):
        if line.strip() and not any(p.match(line) for p in known):
            raise Unparsed()
    result = {"memory_conserve_mode": values["mode"]}
    for name in ("used", "freeable", "extreme", "red", "green"):
        result[name + "_percent"] = int(values[name])
    return result


def performance(text):
    cpu = _once(r"^CPU states:\s+\d+% user\s+\d+% system\s+\d+% nice\s+(\d+)% idle\b", text)
    memory = _once(r"^Memory:\s+\d+k total,\s+\d+k used \(([\d.]+)%\)", text)
    return {"cpu_idle_percent": int(cpu), "memory_used_percent": float(memory)}


def session_stats(text):
    result = {}
    for name in ("session_count", "setup_rate", "memory_tension_drop", "extreme_low_mem"):
        result[name] = int(_once(r"(?<![\w])" + name + r"=(\d+)\b", text))
    return result


def ha_status(text):
    lines = _lines(text)
    heads = [index for index, line in enumerate(lines) if line.startswith("HA Health Status:")]
    if len(heads) != 1:
        raise Unparsed()
    value = lines[heads[0]].split(":", 1)[1].strip()
    warnings = []
    for line in lines[heads[0] + 1:]:
        if not line[:1].isspace():
            break
        if line.strip():
            warnings.append(line.strip())
    if not value and not warnings:
        raise Unparsed()
    mode = _once(r"^Mode:[ \t]*(\S[^\n]*?)\s*$", text)
    return {"mode": mode, "health_status": value if value else None, "warnings": warnings}


def autoupdate_versions(text):
    lines = _lines(text)
    packages = []
    for index, line in enumerate(lines):
        if re.fullmatch(r"-{3,}", line.strip()) and index and lines[index - 1].strip():
            packages.append({"package": lines[index - 1].strip(), "start": index + 1})
    if not packages:
        raise Unparsed()
    result = []
    for number, item in enumerate(packages):
        end = packages[number + 1]["start"] - 2 if number + 1 < len(packages) else len(lines)
        body = "\n".join(lines[item["start"]:end])
        fields = {}
        for key, label in (("version", "Version"), ("contract_expiry", "Contract Expiry Date"),
                           ("last_update_attempt", "Last Update Attempt"), ("result", "Result")):
            matches = re.findall(r"(?m)^" + label + r":[ \t]*(\S[^\n]*?)\s*$", body)
            if len(matches) > 1:
                raise Unparsed()
            fields[key] = matches[0] if matches else None
        if item["package"] == "FDS Address" and fields["version"] is None:
            continue
        if fields["contract_expiry"] is not None:
            _expiry(fields["contract_expiry"])
        result.append({"package": item["package"], **fields})
    return result


def physical_interfaces(text, *, identity: platforms.DeviceIdentity | None = None):
    if identity is not None and identity.os != "fortios":
        raise Unparsed()
    ports = []
    for line in _lines(text):
        stripped = line.strip()
        name = re.fullmatch(r"==\[([^\]]+)\]", stripped)
        if name:
            ports.append({"name": name.group(1), "status": None, "speed": None})
            continue
        if not ports:
            continue
        status = re.fullmatch(r"status: (up|down)", stripped)
        if status:
            if ports[-1]["status"] is not None:
                raise Unparsed()
            ports[-1]["status"] = status.group(1)
        speed = re.fullmatch(r"speed: (.+)", stripped)
        if speed:
            ports[-1]["speed"] = speed.group(1)
    if not ports or any(port["status"] is None for port in ports):
        raise Unparsed()
    return ports


PARSERS = {
    "conserve_state": conserve, "performance": performance, "session_stats": session_stats,
    "ha_status": ha_status, "ha_checksum": ha_checksum, "ntp_status": ntp_status,
    "autoupdate_versions": autoupdate_versions, "physical_interfaces": physical_interfaces,
    "sdwan_health": sdwan_health,
}


def findings_for(parsed, sources, captured):
    found = []

    def add(rule, query, obj, fact):
        found.append({"id": rule, "layer": "runtime", "object": obj, "fact": fact, "sources": [sources[query]]})

    data = parsed.get("conserve_state")
    if data:
        if data["memory_conserve_mode"] == "on":
            add("F-CONSERVE-ON", "conserve_state", "memory", "memory conserve mode: on")
        if data["used_percent"] >= data["red_percent"]:
            add("F-MEM-RED", "conserve_state", "memory",
                "memory used %d%% >= threshold red %d%%" % (data["used_percent"], data["red_percent"]))
        if data["used_percent"] + data["freeable_percent"] >= data["extreme_percent"]:
            add("F-MEM-EXTREME", "conserve_state", "memory",
                "memory used + freeable %d%% >= threshold extreme %d%%" % (
                    data["used_percent"] + data["freeable_percent"], data["extreme_percent"]))
    data = parsed.get("ha_status")
    if data and (data["health_status"] != "OK" or data["warnings"]):
        add("F-HA-STATUS", "ha_status", "ha",
            "HA Health Status: " + "; ".join(([data["health_status"]] if data["health_status"] else []) + data["warnings"]))
    data = parsed.get("ha_checksum")
    if data:
        members = data["members"]
        for row in ("global", "all"):
            values = {name: rows[row] for name, rows in members.items()}
            if len(set(values.values())) > 1:
                add("F-HA-CHECKSUM", "ha_checksum", "ha:" + row,
                    "checksum %s differs between members %s" % (row, ", ".join(sorted(values))))
    data = parsed.get("ntp_status")
    if data and data["ntpsync"] == "enabled" and data["synchronized"] == "no":
        add("F-NTP-UNSYNC", "ntp_status", "ntp", "synchronized: no, ntpsync: enabled")
    for item in parsed.get("autoupdate_versions") or ():
        expiry = item["contract_expiry"]
        if expiry is not None and expiry != "n/a" and _expiry(expiry) < captured["autoupdate_versions"].date():
            add("F-UPDATE-EXPIRED", "autoupdate_versions", "update:" + item["package"],
                "Contract Expiry Date: " + expiry)
    for member in parsed.get("sdwan_health") or ():
        if member["state"] == "dead":
            add("F-SDWAN-DEAD", "sdwan_health", "sdwan:%s:%d" % (member["health_check"], member["seq"]),
                "state(dead)")
    return found


def run(read, clock, *, call):
    """The FortiOS triage_health; `call` is the role's `plugin_host.plugin_call`, which pins the operation to its host."""
    return call("triage_health", "fortios", dict(read=read, clock=clock, conserve=conserve, session_stats=session_stats,
                                                 findings_for=findings_for))


# --- FortiGate hardware sensors and crash log ---------------------------------------------------------
# These standalone reads were measured on FortiGate-80F 8.0.2 build0251 with a read-only account.
SENSORS_QUERY = "hardware_sensors"
_SENSOR_HEAD = re.compile(r"[ \t]*\[HW monitor sensors\][ \t]*")
_SENSOR_LINE = re.compile(r"[ \t]*(\d+)[ \t]+(\S.*?)[ \t]*\.{2,}[ \t]+(\S.*?)[ \t]*")
_SENSOR_READING = re.compile(r"(-?\d+(?:\.\d+)?)[ \t]+([A-Za-z%]+)")
# Linear form (verification): the label ends on a non-blank character and the value starts and ends on a character that
# is not space/tab, so no neighbouring unbounded quantifiers share characters (was lazy label + lazy value).
_SENSOR_DETAIL = re.compile(r"[ \t]+([A-Za-z](?:[A-Za-z /-]*[A-Za-z/-])?)[ \t]*:[ \t]*((?:[^ \t\n](?:[^\n]*[^ \t\n])?)?)[ \t]*")


def hardware_sensors(text, start, end):
    """Parse `execute sensor detail` (80F / FortiOS 8.0.2 build0251).

    `[HW monitor sensors]`, then per sensor `<n> <name> ....  <reading>` and indented `<label> : <value>` lines
    (Type, Sensor status, Alarm, Value, thresholds such as Upper critical). Only the sensors the model reports are
    listed. Sensors whose line starts in [start, end) of the UTF-8 output are returned; counts cover the whole
    output. A line of another shape or a missing header make the state incomplete; a sensor the device prints
    without an Alarm line keeps alarm null (counted in sensors_without_alarm_line).
    """
    sensors, page, current, unreadable, position, header = [], [], None, 0, 0, False
    for raw in text.splitlines(keepends=True):
        line_start, position = position, position + len(raw.encode("utf-8"))
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        if _SENSOR_HEAD.fullmatch(line):
            header = True
            continue
        head = _SENSOR_LINE.fullmatch(line)
        detail = _SENSOR_DETAIL.fullmatch(line) if head is None and current is not None else None
        if head:
            reading = _SENSOR_READING.fullmatch(head[3])
            current = {"index": int(head[1]), "name": head[2], "reading": head[3],
                       "value": float(reading[1]) if reading else None, "unit": reading[2] if reading else None,
                       "absent": head[3].upper().startswith("ABSENT"),
                       "type": None, "sensor_status": None, "alarm": None, "thresholds": {}}
            sensors.append(current)
            if start <= line_start < end:
                page.append(current)
        elif detail:
            key, value = _key(detail[1]), detail[2].rstrip(" \t")
            if key == "type":
                current["type"] = value
            elif key == "sensor_status":
                current["sensor_status"] = value
            elif key == "alarm" and value.lower() in ("yes", "no"):
                current["alarm"] = value.lower() == "yes"
            elif "critical" in key or "threshold" in key:
                try:
                    current["thresholds"][key] = float(value)
                except ValueError:
                    unreadable += 1
            elif key != "value":
                unreadable += 1
        else:
            unreadable += 1
    # Measured: the 80F prints no Alarm line for two of its temperature sensors; alarm stays null there.
    no_alarm_line = sum(1 for sensor in sensors if sensor["alarm"] is None)
    state = "incomplete" if unreadable or (sensors and not header) else "ok" if sensors else "empty"
    return {"state": state, "total_sensors": len(sensors), "unreadable_lines": unreadable,
            "unparsed_lines_text": [],  # The device text is already available through ssh_read pages.
            "sensors_without_alarm_line": no_alarm_line,
            "alarms": [sensor["name"] for sensor in sensors if sensor["alarm"]],
            "absent": [sensor["name"] for sensor in sensors if sensor["absent"]],
            "sensors": page}
