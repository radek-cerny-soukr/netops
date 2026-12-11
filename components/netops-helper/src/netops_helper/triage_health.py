from __future__ import annotations

from datetime import datetime, timezone
import re

from .query_catalog.arista import LOG_WINDOW_QUERIES as EOS_LOG_WINDOW_QUERIES
# Parts moved out of this module into their own files; their names stay importable from here.
from .fhrp import (  # noqa: F401
    NXOS_GATEWAY_QUERIES, XE_DETAIL_KEYS, _FHRP_AFTER_AUTH, _FHRP_AUTH, _NXOS_GATEWAY_IGNORED, _NXOS_HSRP_GROUP,
    _NXOS_HSRP_HISTORY, _NXOS_VRRP_GROUP, _NXOS_VRRP_TRANSITION, _XE_CHANGES, _XE_FHRP_LABELS, _XE_FHRP_OTHER,
    _XE_GROUP, _XE_SLA_FIELDS, _XE_TRACK_CONSUMER, _XE_TRACK_HEADER, _XE_TRACK_OBJECT, _XE_TRACK_PORT,
    _XE_TRACK_STATE, _XE_TRACK_TYPE, _xe_blocks, nxos_gateway_detail, xe_detail, xe_gateway_detail, xe_ip_sla,
    xe_redact_fhrp, xe_tracking,
)
from .fortiextender import (  # noqa: F401
    EXTENDER_FIRMWARE_QUERY, EXTENDER_MODEM_QUERY, _MODEM_SIGNAL_FIELDS, fortiextender_firmware,
    fortiextender_modem_status,
)
from .log_cisco import (  # noqa: F401
    EOS_SEVERITIES, _EOS_LOG_INTERFACE, _EOS_LOG_LINE, _EOS_LOG_LOCAL_FIELDS, _EOS_LOG_TAG, _HELPER_NOTE,
    _IOS_LOG_PAGER, _IOS_LOG_SEVERITY, _IOS_LOG_TIMESTAMP, _NXOS_LOG_ENTRY, _NXOS_LOG_IFACE, _NXOS_MONTHS,
    _XE_CLOCK_DATE, _XE_LOG_BUFFER, _XE_LOG_ENTRY, _XE_LOG_INTERFACE, _XE_MONTHS, _eos_log_local_interfaces,
    _xe_log_clock, _xe_log_stamp, eos_filter_log_interface, eos_log_summary, ios_log_warnings, nxos_log_history,
    nxos_logging_info, xe_log_history,
)
from .log_exos import (  # noqa: F401
    _EXOS_LOG_LEVELS, _EXOS_LOG_PORT, _exos_log_records, exos_log_clock, exos_log_history, exos_log_oldest,
)

# Tested identities of triage_health and triage_vpn: not a gate. On another model or
# build the triage runs with firmware_support "untested" and a warning; a reply of an unknown shape is reported as
# unparsed or missing (verdict incomplete), as on a tested identity.
IDENTITIES = frozenset({
    ("FortiGate-60F", "7.6.8", "3744"),
    ("FortiGate-80F", "8.0.2", "0251"),
})
STEPS = (
    ("identity", "system_status"),
    ("resources", "conserve_state"),
    ("resources", "performance"),
    ("sessions", "session_stats"),
    ("ha", "ha_status"),
    ("ha", "ha_checksum"),
    ("ntp", "ntp_status"),
    ("updates", "autoupdate_versions"),
    ("links", "physical_interfaces"),
    ("links", "sdwan_health"),
)
PLANNED_READS = len(STEPS)
REQUIRED = frozenset({"system_status", "conserve_state", "performance", "session_stats", "ha_status",
                      "ntp_status", "autoupdate_versions", "physical_interfaces"})
REASONS = frozenset({"timeout", "truncated", "empty", "unsupported", "permission_denied",
                     "device_cli_error", "transport_error", "unparsed", "not_applicable", "vdom_unverified",
                     "vdom_membership_unverified", "vdom_admin_global_scope_unavailable"})
VERDICTS = frozenset({"fault_found", "no_fault_in_checked_data", "incomplete"})


def missing_read(step, answer, reasons=REASONS):
    """The missing entry of a failed read; a transport failure and a read refused to a per-VDOM administrator
    keep their class and fixed advice."""
    reason = answer.get("reason") if isinstance(answer, dict) else None
    item = {"step": step, "reason": reason if reason in reasons else "device_cli_error"}
    if reason in ("timeout", "transport_error", "vdom_admin_global_scope_unavailable") and \
            isinstance(answer.get("error_code"), str):
        item.update(error_code=answer["error_code"], error=answer.get("error"))
    return item


class UnsupportedPlatform(ValueError):
    pass


def vdom_scope(text):
    """The VDOM scope the status names: vdom_mode and vdom; an unverified status gives vdom None.

    A status without exactly one VDOM mode and current VDOM line is unverified (never taken for no-VDOM).
    """
    from .fortios_vdom import VdomRefused, scope
    try:
        return scope(text)
    except VdomRefused as refused:
        return refused.scope or {"vdom_mode": "unverified", "vdom": None}


def in_vdom(found, answer):
    """A read counts only for a verified scope; in multi-VDOM only when read in the session VDOM context."""
    if found is None or found.get("vdom") is None:
        return False
    return found["vdom_mode"] == "disable" or answer.get("vdom") == found["vdom"]


def vdom_fields(found):
    """Additive result fields: the VDOM mode and the VDOM the checked data belongs to (null when not known)."""
    return {"vdom_mode": found["vdom_mode"] if found else None, "vdom": found["vdom"] if found else None}


def multi_vdom(found):
    return bool(found) and found.get("vdom_mode") == "multiple" and found.get("vdom") is not None


def ports_of_vdom(ports, answer, vdom):
    """The physical ports of one VDOM and the count of the others, owners from `show system interface`.

    Measured (verification): `get system interface physical` lists the ports of every VDOM in any VDOM context.
    The engine reads `show system interface` (set vdom) in the same context and passes `interface_vdoms`;
    without it, or for a port it does not name, None (the ports are not assigned to the VDOM).
    """
    owners = answer.get("interface_vdoms")
    if not isinstance(owners, dict) or any(port["name"] not in owners for port in ports):
        return None
    kept = [port for port in ports if owners[port["name"]] == vdom]
    return kept, len(ports) - len(kept)


class Unparsed(ValueError):
    pass


def _nonblank_lines(text):
    return [line for line in text.splitlines() if line.strip()]


def _keep_unparsed(coverage, query, lines):
    if lines:
        coverage[query] = {"unparsed_lines_text": lines}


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
    from . import normalization
    from .query_catalog.junos import TESTED_JUNOS_PLATFORM

    identity = read("version", None)
    if not identity.get("ok"):
        raise UnsupportedPlatform("config_platform_not_supported: the Junos identity read failed")
    try:
        ident = normalization.parse_identity(profile, identity["text"])
    except normalization.IdentityError:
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


def run_junos(profile, read, clock):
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


def _once(pattern, text):
    found = re.findall(pattern, text, re.M)
    if len(found) != 1:
        raise Unparsed()
    return found[0]


def _lines(text):
    return [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]


def identity(text):
    """The FortiOS identity of the status read; only an unreadable identity or another product is refused."""
    from netops_core import platforms
    try:
        found = tuple(platforms.version_record(text))
    except platforms.VersionRecordError:
        raise UnsupportedPlatform("config_platform_not_supported: one exact FortiOS identity is required") from None
    from .fortios_diagnostics import well_formed
    if not well_formed(found):
        raise UnsupportedPlatform("config_platform_not_supported: one exact FortiOS identity is required")
    if not found[0].startswith(platforms.PRODUCT_HARDWARE["fortios"]):
        raise UnsupportedPlatform("config_platform_not_supported: the target is not a FortiOS product")
    return {"product": found[0], "version": found[1], "build": found[2]}


def firmware_support(ident, tested, function):
    """firmware_support of a triage identity against its tested identities (netops_core.tested; never a refusal)."""
    from .fortios_diagnostics import fortios_support
    return fortios_support((ident["product"], ident["version"], ident["build"]), tested, function)


def firmware_fields(support):
    """firmware_support only; outside the tested versions no warning is added."""
    return {"firmware_support": support}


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


def ha_checksum(text):
    members = {}
    current = None
    block = None
    for line in _lines(text):
        stripped = line.strip()
        header = re.fullmatch(r"=+ (\S+) =+", stripped)
        if header:
            current = header.group(1)
            if current in members:
                raise Unparsed()
            members[current] = {}
            block = None
            continue
        if current is None or not stripped:
            continue
        if stripped in ("checksum", "debugzone"):
            block = stripped
            continue
        row = re.fullmatch(r"([A-Za-z0-9_.-]+): ((?:[0-9a-f]{2} ){15}[0-9a-f]{2})", stripped)
        if block == "checksum" and row:
            members[current][row.group(1)] = row.group(2)
    if len(members) < 2 or any(not {"global", "all"} <= set(rows) for rows in members.values()):
        raise Unparsed()
    return {"members": members}


def ntp_status(text):
    found = _once(r"^synchronized: (yes|no), ntpsync: (enabled|disabled)\b", text)
    servers = [{"server": name, "address": address, "state": state} for name, address, state in
               re.findall(r"(?m)^[^\S\n]*ipv[46] server\(([^)\s]*)\)\s+([0-9A-Fa-f:.]+)\s+--\s+([a-z]+)", text)]
    return {"synchronized": found[0], "ntpsync": found[1], "servers": servers}


def _expiry(value):
    if value == "n/a":
        return None
    try:
        return datetime.strptime(" ".join(value.split()), "%a %b %d %Y").date()
    except ValueError:
        raise Unparsed() from None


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


def physical_interfaces(text):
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


def _metric(name, rest):
    found = re.search(name + r"\(([\d.]+)%?\)", rest)
    return float(found.group(1)) if found else None


SDWAN_NOT_RUNNING = ("SD-WAN health monitor is not running.", "SD-WAN daemon is not running.")


def sdwan_health(text):
    members = []
    check = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        head = re.fullmatch(r"Health Check\(([^()]+)\):", stripped)
        if head:
            check = head.group(1)
            continue
        seq = re.fullmatch(r"Seq\((\d+)(?: ([^()]+))?\): state\((alive|dead)\)(.*)", stripped)
        if not seq or check is None:
            raise Unparsed()
        rest = seq.group(4)
        members.append({"health_check": check, "seq": int(seq.group(1)), "member": seq.group(2),
                        "state": seq.group(3), "packet_loss": _metric("packet-loss", rest),
                        "latency": _metric("latency", rest), "jitter": _metric("jitter", rest)})
    if not members:
        raise Unparsed()
    return members


PARSERS = {
    "conserve_state": conserve, "performance": performance, "session_stats": session_stats,
    "ha_status": ha_status, "ha_checksum": ha_checksum, "ntp_status": ntp_status,
    "autoupdate_versions": autoupdate_versions, "physical_interfaces": physical_interfaces,
    "sdwan_health": sdwan_health,
}


def _utc(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


_NEXT = {
    "F-CONSERVE-ON": ("hardware_memory", "memory detail behind conserve mode"),
    "F-MEM-RED": ("hardware_memory", "memory detail behind the red threshold"),
    "F-MEM-EXTREME": ("hardware_memory", "memory detail behind the extreme threshold"),
    "F-HA-CHECKSUM": ("ha_checksum", "Admin Guide: synchronization can take minutes; repeat the checksum read"),
}


def run(read, clock):
    started = clock()
    missing = []
    parsed = {}
    sources = {}
    captured = {}
    checked = []
    first = read("system_status")
    if not first.get("ok"):
        raise UnsupportedPlatform("config_platform_not_supported: the identity read failed")
    ident = identity(first["text"])
    support = firmware_support(ident, IDENTITIES, "triage_health")
    scope = vdom_scope(first["text"])
    multiple = multi_vdom(scope)
    data_scopes = {}
    coverage = {}
    other_vdom_ports = None
    ha_reason = None
    for area, query in STEPS[1:]:
        if query == "ha_checksum":
            if ha_reason is not None:
                # The refused ha_status's reason, with its error_code and error when it has them.
                missing.append({**ha_reason, "step": query})
                continue
            if (parsed["ha_status"]["mode"] or "").lower() == "standalone":
                missing.append({"step": query, "reason": "not_applicable"})
                continue
        moment = clock()
        answer = read(query)
        captured[query] = moment
        if not answer.get("ok"):
            missing.append(missing_read(query, answer))
        elif not in_vdom(scope, answer):
            missing.append({"step": query, "reason": "vdom_unverified"})
        elif not answer["text"].strip():
            missing.append({"step": query, "reason": "not_applicable" if query == "sdwan_health" else "empty"})
        elif query == "sdwan_health" and answer["text"].strip() in SDWAN_NOT_RUNNING:
            missing.append({"step": query, "reason": "not_applicable"})
        else:
            sources[query] = {"call": "triage_health", "query": query,
                              "content_sha256": answer["content_sha256"], "captured_at": _utc(moment)}
            from .fortios_vdom import DATA_SCOPES
            data_scope = DATA_SCOPES.get(query, answer.get("data_scope", "vdom"))
            try:
                parsed[query] = PARSERS[query](answer["text"])
            except Unparsed:
                missing.append({"step": query, "reason": "unparsed"})
                if not multiple or data_scope not in ("all_vdoms", "unverified"):
                    _keep_unparsed(coverage, query, _nonblank_lines(answer["text"]))
            else:
                if multiple and data_scope in ("all_vdoms", "unverified"):
                    # A listing of every VDOM: only the ports assigned to this VDOM are its links.
                    assigned = ports_of_vdom(parsed[query], answer, scope["vdom"]) \
                        if query == "physical_interfaces" else None
                    if assigned is None:
                        del parsed[query]
                        sources.pop(query, None)
                        missing.append({"step": query, "reason": "vdom_membership_unverified"})
                        continue
                    parsed[query], other_vdom_ports = assigned
                    data_scope = "vdom"
                if multiple:
                    data_scopes[query] = data_scope
                checked.append(query)
        if query == "ha_status" and "ha_status" not in parsed:
            ha_reason = {key: value for key, value in missing[-1].items() if key in ("reason", "error_code", "error")}
    findings = findings_for(parsed, sources, captured)
    if multiple:
        for item in findings:
            # Each finding names the scope of the data it was found in (device-wide or this VDOM).
            item["data_scope"] = data_scopes.get(item["sources"][0]["query"], "vdom")
    gaps = [item for item in missing if item["reason"] != "not_applicable"]
    absent = [query for query in REQUIRED - {"system_status"} if query not in parsed]
    if gaps or absent:
        verdict = "incomplete"
    elif findings:
        verdict = "fault_found"
    else:
        verdict = "no_fault_in_checked_data"
    conserve_data = parsed.get("conserve_state")
    ha = parsed.get("ha_status")
    chain = {
        "resources": {"conserve": conserve_data, "performance": parsed.get("performance")},
        "sessions": parsed.get("session_stats"),
        "ha": {"mode": ha["mode"] if ha else None,
               "health_status": ha["health_status"] if ha else None,
               "warnings": ha["warnings"] if ha else None,
               "checksum": parsed.get("ha_checksum")},
        "ntp": parsed.get("ntp_status"),
        "updates": parsed.get("autoupdate_versions"),
        "links": {"physical": parsed.get("physical_interfaces"), "sdwan": parsed.get("sdwan_health")},
    }
    if multiple:
        # Multi-VDOM: every part names the scope of its data; device-wide counters are not data of the VDOM.
        if chain["sessions"] is not None:
            chain["sessions"] = {**chain["sessions"], "data_scope": data_scopes["session_stats"]}
        if other_vdom_ports is not None:
            chain["links"]["other_vdom_ports"] = other_vdom_ports
    next_steps = []
    for item in findings:
        step = _NEXT.get(item["id"])
        if step and not any(existing["arguments"]["query"] == step[0] for existing in next_steps):
            next_steps.append({"tool": "ssh_read", "arguments": {"platform": "fortinet", "query": step[0]},
                               "why": step[1]})
    return {
        "ok": True,
        "identity": ident,
        **vdom_fields(scope),
        **({"data_scopes": {"system_status": "device", **data_scopes}} if multiple else {}),
        "started_at": _utc(started),
        "finished_at": _utc(clock()),
        "chain": chain,
        "findings": findings,
        "hypotheses": [],
        "next_steps": next_steps,
        "missing": missing,
        "coverage": coverage,
        "checked": ["system_status"] + checked,
        "verdict": verdict,
        **firmware_fields(support),
    }


# --- FortiGate hardware sensors and crash log ---------------------------------------------------------
# These standalone reads were measured on FortiGate-80F 8.0.2 build0251 with a read-only account.
SENSORS_QUERY = "hardware_sensors"
CRASH_LOG_QUERY = "crash_log"
_SENSOR_HEAD = re.compile(r"[ \t]*\[HW monitor sensors\][ \t]*")
_SENSOR_LINE = re.compile(r"[ \t]*(\d+)[ \t]+(\S.*?)[ \t]*\.{2,}[ \t]+(\S.*?)[ \t]*")
_SENSOR_READING = re.compile(r"(-?\d+(?:\.\d+)?)[ \t]+([A-Za-z%]+)")
# Linear form (verification): the label ends on a non-blank character and the value starts and ends on a character that
# is not space/tab, so no neighbouring unbounded quantifiers share characters (was lazy label + lazy value).
_SENSOR_DETAIL = re.compile(r"[ \t]+([A-Za-z](?:[A-Za-z /-]*[A-Za-z/-])?)[ \t]*:[ \t]*((?:[^ \t\n](?:[^\n]*[^ \t\n])?)?)[ \t]*")


def _key(label):
    return re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")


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


_CRASH_ENTRY = re.compile(r"(\d+): (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?: (.*?))?[ \t]*")
_CRASH_INTERVAL = re.compile(r"[ \t]*Crash log interval is (\d+) seconds[ \t]*")
_CRASH_MAX = re.compile(r"[ \t]*Max crash log line number: (\d+)[ \t]*")
_CRASH_KILLED = re.compile(r"the killed daemon is (\S+?): (?:pid=\d+ )?status=(0x[0-9a-fA-F]+)")


def crash_log(text, start, end):
    """Parse `diagnose debug crashlog read` (80F / FortiOS 8.0.2 build0251).

    Every line is `<n>: <YYYY-MM-DD hh:mm:ss> <text>`; a long record continues on further numbered lines. The
    trailer names the crash log interval and the maximum line number. Entries whose line starts in [start, end)
    are returned; the counts and the per-daemon kill summary cover the whole output. No entry is `empty` (a read
    the device refused never reaches this parser: ssh_read reports it as an error). A line of another shape makes
    the state incomplete. Times are the device wall clock and need not be in order (clock changes, HA members).
    """
    entries, page, unreadable, position = 0, [], 0, 0
    interval = maximum = first = last = None
    kills = {}
    for raw in text.splitlines(keepends=True):
        line_start, position = position, position + len(raw.encode("utf-8"))
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        entry = _CRASH_ENTRY.fullmatch(line)
        if entry:
            entries += 1
            message = entry[3] or ""
            first = first or entry[2]
            last = entry[2]
            killed = _CRASH_KILLED.search(message)
            if killed:
                item = kills.setdefault(killed[1], {"daemon": killed[1], "count": 0, "nonzero_status": 0,
                                                    "last_time": None})
                item["count"] += 1
                item["nonzero_status"] += int(killed[2], 16) != 0
                item["last_time"] = entry[2]
            if start <= line_start < end:
                page.append({"line": int(entry[1]), "time": entry[2], "text": message})
            continue
        found = _CRASH_INTERVAL.fullmatch(line) or _CRASH_MAX.fullmatch(line)
        if found and found.re is _CRASH_INTERVAL and interval is None:
            interval = int(found[1])
        elif found and found.re is _CRASH_MAX and maximum is None:
            maximum = int(found[1])
        else:
            unreadable += 1
    state = "incomplete" if unreadable else "ok" if entries else "empty"
    return {"state": state, "total_lines": entries, "unreadable_lines": unreadable,
            "first_time": first, "last_time": last, "interval_seconds": interval, "max_lines": maximum,
            "full": bool(maximum) and entries >= maximum,
            "daemon_kills": sorted(kills.values(), key=lambda item: (-item["count"], item["daemon"])),
            "entries": page,
            "time_note": "Times are the FortiGate wall clock without a time zone, in the order the log stores them."}


# IOS and IOS XE health counters and operational detail. The process commands include a
# long per-process table. Their summaries below use the independent CLI totals.
_XE_NUMBER = r"[+-]?\d+(?:\.\d*)?"
_XE_CPU = re.compile(
    r"(?m)^CPU utilization for five seconds: (\d+)%(?:/(\d+)%)?; "
    r"one minute: (\d+)%; five minutes: (\d+)%\s*$"
)
_XE_POOL = re.compile(r"(?m)^([^\n]+?) Pool Total:\s*(\d+)\s+Used:\s*(\d+)\s+Free:\s*(\d+)[ \t]*$")
_XE_FAN = re.compile(r"(?i)(?:(?:Switch|Device) \d+:? )?FAN(?:[ -]+\S+)? is (.+)")
_XE_TEMP = re.compile(r"^(?:([A-Za-z][\w /-]{0,63}) )?Temperature Value:[ \t]*(-?\d+) Degree Celsius$", re.I)
_XE_POWER = re.compile(r"\d+[A-Z]\s+\S+\s+\S+\s+(.+?)\s{2,}\S+\s+\S+\s+[\d/]+")


def xe_cpu(text):
    found = _XE_CPU.search(text)
    if not found:
        return None
    five, interrupt, minute, five_minutes = (int(value) if value is not None else None for value in found.groups())
    return {"five_seconds_percent": five, "interrupt_percent": interrupt, "one_minute_percent": minute,
            "five_minutes_percent": five_minutes, "five_seconds_minus_five_minutes_pp": five - five_minutes}


def xe_memory(text):
    pools = {}
    for match in _XE_POOL.finditer(text):
        name, total, used, free = match.groups()
        total, used, free = int(total), int(used), int(free)
        if not total or used + free != total or name in pools:
            return None
        pools[name] = {"total_bytes": total, "used_bytes": used, "free_bytes": free,
                       "used_percent": round(100 * used / total, 2)}
    return pools if "Processor" in pools else None


def xe_environment(text, unparsed=None):
    fans, temperatures, power_supplies = [], [], []
    unparsed = [] if unparsed is None else unparsed
    for raw in text.splitlines():
        line = raw.strip()
        if match := _XE_FAN.fullmatch(line):
            fans.append({"name": line[:match.start(1)].removesuffix(" is "), "state": match[1]})
        elif match := _XE_TEMP.fullmatch(line):
            temperatures.append({"name": match[1] or "Temperature", "celsius": int(match[2])})
        elif match := re.fullmatch(r"Temp:\s*(\S+)\s+(\S+)\s+(\S+)\s+(-?\d+) Celsius", line):
            temperatures.append({"name": match[1], "location": match[2], "state": match[3], "celsius": int(match[4])})
        elif match := _XE_POWER.fullmatch(line):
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


def xe_platform_resources(text, unparsed=None):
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


_XE_NTP_HEADER = re.compile(r"address\s+ref clock\s+st\s+when\s+poll\s+reach\s+delay\s+offset\s+disp")
_XE_NTP_LEGEND = re.compile(
    r"\*\s+(?:primary \(synced\)|sys\.peer),(?:\s*[*#+x-]\s++[^\s,][^,]*,)+\s*~\s+configured"
)
_XE_NTP_CANDIDATE = re.compile(r",\s*([+-])\s+candidate(?=,)")
_XE_NTP_PEER = re.compile(
    rf"([*#+\-~]*)(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+([0-3]?[0-7]{{1,2}})\s+"
    rf"({_XE_NUMBER})\s+({_XE_NUMBER})\s+([+-]?\d+(?:\.\d*)?)"
)


def xe_ntp_status(text):
    if text.strip() == "%NTP is not enabled.":
        return {"enabled": False, "synchronized": False}
    clock = re.search(
        r"(?m)^Clock is (synchronized|unsynchronized), stratum (\d+)"
        r"(?:, reference assoc id \d+)?"
        r"(?:, (?:reference is (\S[^\r\n]*?)|no reference clock))?[ \t]*$", text)
    if not clock:
        return None
    offset = re.search(rf"(?m)^clock offset is ({_XE_NUMBER}) msec\b", text)
    synchronized = clock[1] == "synchronized"
    return {"enabled": True, "synchronized": synchronized, "stratum": int(clock[2]),
            "reference": clock[3], "offset_ms": float(offset[1]) if offset else None,
            "complete": not synchronized or bool(offset and clock[3])}


def xe_ntp_associations(text, *, include_candidate=True, unparsed=None):
    lines = _nonblank_lines(text)
    if not lines:
        return {"peers": [], "complete": True, "unparsed_lines": 0}
    if not _XE_NTP_HEADER.fullmatch(lines[0].strip()):
        return None
    peers = []
    unparsed = [] if unparsed is None else unparsed
    legend = False
    candidate_marks = {"-"}  # Cisco's documented legend uses - candidate.
    for raw in lines[1:]:
        line = raw.strip()
        if _XE_NTP_LEGEND.fullmatch(line):
            legend = True
            candidate_marks = set(_XE_NTP_CANDIDATE.findall(line))
            continue
        match = _XE_NTP_PEER.fullmatch(line)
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


XE_HEALTH_QUERIES = ("version", "cpu", "memory", "environment", "platform_resources", "ntp_status", "ntp_associations")
C9800_HA_QUERIES = ("c9800_redundancy", "c9800_chassis_rmi")


IOS_HEALTH_QUERIES = tuple(query for query in XE_HEALTH_QUERIES if query != "platform_resources")
IOS_HEALTH_TESTED = ("15.9(3)M12", "15.2(20200924:215240)")
XE_HEALTH_TESTED = ("17.18.2",)


def run_ios_health(profile, read, clock, *, check_c9800_ha=False):
    """Summarize the IOS family resource and NTP readings available to the account."""
    from netops_core import tested
    from .normalization import IdentityError, parse_identity

    captured_at = _utc(clock())
    fields, missing, sources, findings = {}, [], [], []
    coverage = {}
    parsers = {"cpu": xe_cpu, "memory": xe_memory, "ntp_status": xe_ntp_status}
    row_parsers = {"environment": xe_environment, "platform_resources": xe_platform_resources,
                   "ntp_associations": lambda text, unparsed: xe_ntp_associations(
                       text, include_candidate=profile == "cisco_xe", unparsed=unparsed)}
    identity = None
    version_text = ""
    for query in IOS_HEALTH_QUERIES if profile == "cisco_ios" else XE_HEALTH_QUERIES:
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
    os_name, versions = (("IOS", IOS_HEALTH_TESTED) if profile == "cisco_ios"
                         else ("IOS XE", XE_HEALTH_TESTED))
    if check_c9800_ha and identity:
        from netops_core.c9800 import CONTROLLER_IMAGE, DOCUMENTED_RELEASES
        from .triage_wifi import c9800_ha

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
    support = (firmware_fields(tested.support(os_name, identity["os_version"], versions,
                                  model=identity["model"], function="triage_health")) if identity else {})
    return {"ok": identity is not None, "captured_at": captured_at, "identity": identity, **fields, **support,
            "sources": sources, "missing": missing, "coverage": coverage, "complete": not missing, "findings": findings,
            "verdict": "incomplete" if missing else "fault_found" if findings else "no_fault_in_checked_data"}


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
    from netops_core import tested

    version = identity["os_version"]
    image = re.escape(version)
    patch = _exos_match(rf"^Image[ \t]*:[ \t]*(?:ExtremeXOS|Extreme Networks Switch Engine) version {image}[ \t]+({image}-patch[\w.-]+)\b",
                        version_text)
    return firmware_fields(tested.support(
        "Switch Engine", patch[1] if patch else version, builds, model=identity["model"], function=function,
    ))


def run_exos(read, clock):
    from . import normalization
    from .switch_mlag_exos import summarize_peer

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
                identity = normalization.parse_identity("extreme_exos", text)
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
            data = summarize_peer(text)
            complete = data["state"] == "measured"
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
        summary = eos_log_summary(text, start, end, parameters, unreadable=unreadable)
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
    from . import wifi_parse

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


def run_ruckus(read, clock, enabled_queries):
    from . import wifi_parse, triage_wifi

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
        **firmware_fields(support),
    }


NXOS_HEALTH_QUERIES = ("version", "system_resources", "environment", "modules", "processes_cpu",
                       "ntp_status", "ntp_associations")
_NXOS_LOAD = re.compile(r"(?m)^Load average:\s+1 minute: (\d+(?:\.\d+)?)\s+5 minutes: (\d+(?:\.\d+)?)\s+15 minutes: (\d+(?:\.\d+)?)$")
_NXOS_CPU = re.compile(r"(?m)^CPU states\s*:\s+(\d+(?:\.\d+)?)% user,\s+(\d+(?:\.\d+)?)% kernel,\s+(\d+(?:\.\d+)?)% idle$")
_NXOS_MEMORY = re.compile(r"(?m)^Memory usage:\s+(\d+)K total,\s+(\d+)K used,\s+(\d+)K free$")
_NXOS_TREND = re.compile(r"(?m)^CPU utilization for five seconds: (\d+)%/(\d+)%; one minute: (\d+)%; five minutes: (\d+)%$")
_NXOS_PROCESS = re.compile(r"\s*(\d+)\s+\d+\s+\d+\s+\d+\s+(\d+(?:\.\d+)?)%\s+(\S+)\s*")
_NXOS_MODULE = re.compile(r"(\d+)\s+(\d+)\s+(.+?)\s{2,}(\S+)\s{2,}(.+?)\s*")
_NXOS_NTP_STATUS = re.compile(r"Distribution\s*:\s*(Enabled|Disabled)\s+Last operational state:\s*([^\n]+)")
_NXOS_NTP_PEER = re.compile(r"([*+=-]?)(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+([0-7]{1,3})\s+"
                            r"(\d+\.\d+)\s*([\w.-]*)")


def nxos_resources(text):
    data = {}
    if load := _NXOS_LOAD.search(text):
        data["load_average"] = dict(zip(("one_minute", "five_minutes", "fifteen_minutes"), map(float, load.groups())))
    if cpu := _NXOS_CPU.search(text):
        data["cpu_percent"] = dict(zip(("user", "kernel", "idle"), map(float, cpu.groups())))
    if memory := _NXOS_MEMORY.search(text):
        data["memory_kib"] = dict(zip(("total", "used", "free"), map(int, memory.groups())))
    if state := re.search(r"(?m)^Current memory status:\s+(\S+)\s*$", text):
        data["memory_status"] = state[1]
    return data, len(data) == 4


def nxos_cpu_trend(text, unparsed):
    processes = [{"pid": int(row[1]), "cpu_one_second_percent": float(row[2]), "process": row[3]}
                 for line in text.splitlines() if (row := _NXOS_PROCESS.fullmatch(line))]
    data = {"top_processes": sorted(processes, key=lambda row: -row["cpu_one_second_percent"])[:5]}
    trend = _NXOS_TREND.search(text)
    if trend:
        data.update(dict(zip(("five_seconds_percent", "interrupt_five_seconds_percent", "one_minute_percent",
                              "five_minutes_percent"), map(int, trend.groups()))))
    table = text.split("CPU util", 1)[0]
    candidate_rows = [line for line in table.splitlines() if line.lstrip()[:1].isdigit()]
    row_count = len(candidate_rows)
    unparsed.extend(line for line in candidate_rows if not _NXOS_PROCESS.fullmatch(line))
    return data, bool(processes and trend) and row_count == len(processes)


def nxos_modules(text, unparsed):
    rows = []
    first_table = text.strip().split("\n\n", 1)[0].splitlines()
    if len(first_table) < 2 or not first_table[0].startswith("Mod Ports "):
        unparsed.extend(_nonblank_lines(text))
        return rows, False
    raw_lines = text.splitlines()
    start = next(index for index, line in enumerate(raw_lines) if line.strip())
    for line, raw in zip(first_table[2:], raw_lines[start + 2:]):
        if row := _NXOS_MODULE.fullmatch(line):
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


def nxos_environment(text, unparsed=None):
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


def nxos_ntp(distribution, peer_status, unparsed):
    result = {"synchronized": None, "offset_ms": None, "offset_status": "not_reported", "peers": []}
    status_match = _NXOS_NTP_STATUS.fullmatch(distribution.strip()) if distribution is not None else None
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
        peer = _NXOS_NTP_PEER.fullmatch(line)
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


def run_nxos(read, clock):
    from netops_core import tested
    from .normalization import IdentityError, parse_identity

    captured_at = _utc(clock())
    identity = None
    fields, missing, sources, findings = {}, [], [], []
    coverage = {}
    ntp = {}
    parsers = {"processes_cpu": nxos_cpu_trend, "modules": nxos_modules, "environment": nxos_environment}
    for query in NXOS_HEALTH_QUERIES:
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
                    fields[query], complete = nxos_resources(text)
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
        fields["ntp"], peers_complete, status_complete = nxos_ntp(ntp.get("ntp_status"), ntp.get("ntp_associations"), unparsed)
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
    support = (firmware_fields(tested.support("NX-OS", identity["os_version"], ("9.3(12)",),
                                  model=identity["model"], function="triage_health")) if identity else {})
    return {"ok": identity is not None, "captured_at": captured_at, "identity": identity, **fields, **support,
            "sources": sources, "missing": missing, "coverage": coverage, "complete": not missing, "findings": findings,
            "verdict": "incomplete" if missing else "fault_found" if findings else "no_fault_in_checked_data"}
