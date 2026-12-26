from __future__ import annotations

from functools import cache
from types import SimpleNamespace
import re

from netops_core import api
from netops_core.read.triage_health import (  # noqa: F401
    REASONS, VERDICTS, _keep_unparsed, _key, _lines, _nonblank_lines, _once as _core_once, _utc, missing_read,
)

from .query_catalog.arista import LOG_WINDOW_QUERIES as EOS_LOG_WINDOW_QUERIES
# Parts moved out of this module into their own files; their names stay importable from here.
from .fhrp import (  # noqa: F401
    NXOS_GATEWAY_QUERIES, XE_DETAIL_KEYS, _FHRP_AFTER_AUTH, _FHRP_AUTH, _NXOS_GATEWAY_IGNORED, _NXOS_HSRP_GROUP,
    _NXOS_HSRP_HISTORY, _NXOS_VRRP_GROUP, _NXOS_VRRP_TRANSITION, _XE_CHANGES, _XE_FHRP_LABELS, _XE_FHRP_OTHER,
    _XE_GROUP, _XE_SLA_FIELDS, _XE_TRACK_CONSUMER, _XE_TRACK_HEADER, _XE_TRACK_OBJECT, _XE_TRACK_PORT,
    _XE_TRACK_STATE, _XE_TRACK_TYPE, _xe_blocks, nxos_gateway_detail, xe_detail, xe_gateway_detail, xe_ip_sla,
    xe_redact_fhrp, xe_tracking,
)
from .log_cisco import (  # noqa: F401
    EOS_SEVERITIES, _EOS_LOG_INTERFACE, _EOS_LOG_LINE, _EOS_LOG_LOCAL_FIELDS, _EOS_LOG_TAG, _HELPER_NOTE,
    _IOS_LOG_PAGER, _IOS_LOG_SEVERITY, _IOS_LOG_TIMESTAMP, _NXOS_LOG_ENTRY, _NXOS_LOG_IFACE, _NXOS_MONTHS,
    _XE_CLOCK_DATE, _XE_LOG_BUFFER, _XE_LOG_ENTRY, _XE_LOG_INTERFACE, _XE_MONTHS, _eos_log_local_interfaces,
    _xe_log_clock, _xe_log_stamp, eos_filter_log_interface, eos_log_summary, ios_log_warnings, nxos_log_history,
    nxos_logging_info, xe_log_history,
)

# The host itself binds these rules. Loading one must not construct the host again.
_NO_HOST = SimpleNamespace(host=None)


@cache
def _health_rule(name):
    from . import plugin_host
    return plugin_host.capability("triage_health." + name, "fortios", services=_NO_HOST)


def __getattr__(name):
    if name in {"STEPS", "PLANNED_READS", "REQUIRED", "IDENTITIES", "SDWAN_NOT_RUNNING", "CRASH_LOG_QUERY",
                "_NEXT", "_CRASH_ENTRY", "_CRASH_INTERVAL", "_CRASH_MAX", "_CRASH_KILLED"}:
        return _health_rule(name.lstrip("_"))
    if name in {"EXOS_HEALTH_QUERIES", "EXOS_LOG_TESTED", "_exos_match", "_exos_memory", "_exos_cpu",
                "_exos_temperatures", "_exos_hardware", "_exos_stacking"}:
        return getattr(_exos(), name)
    raise AttributeError(name)


class UnsupportedPlatform(ValueError):
    pass


class Unparsed(ValueError):
    pass


def _parse(function, *args, **keywords):
    """Keep the exceptions caught by Helper callers on the outside of the plugin boundary."""
    try:
        return function(*args, **keywords)
    except api.Unparsed as error:
        raise Unparsed(*error.args) from error
    except api.UnsupportedPlatform as error:
        raise UnsupportedPlatform(*error.args) from error


# The FortiOS rules are in the Fortinet plugin, the Switch Engine rules in the Extreme plugin; both load on first use.
def _fortios():
    from . import plugin_host
    return plugin_host.family_layer("fortinet", "read.health_parsers")


def _exos(name="read.triage_health_exos"):
    """A Switch Engine triage module of the Extreme plugin; triage_port reaches its module here as well."""
    from . import plugin_host
    return plugin_host.xt_layer(name)


def vdom_scope(text):
    return _parse(_fortios().vdom_scope, text)


def identity(text):
    return _parse(_fortios().identity, text)


def firmware_support(ident, tested, function):
    return _parse(_fortios().firmware_support, ident, tested, function)


def performance(text):
    return _parse(_fortios().performance, text)


def ha_status(text):
    return _parse(_fortios().ha_status, text)


def autoupdate_versions(text):
    return _parse(_fortios().autoupdate_versions, text)


def physical_interfaces(text, *, identity=None):
    return _parse(_fortios().physical_interfaces, text, identity=identity)


def sdwan_health(text):
    return _parse(_fortios().sdwan_health, text)


def hardware_sensors(text, start, end):
    return _parse(_fortios().hardware_sensors, text, start, end)


def crash_log(text, start, end):
    return _parse(_fortios().crash_log, text, start, end)


def run(read, clock):
    from . import plugin_host
    return _parse(_fortios().run, read, clock, call=plugin_host.plugin_call)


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
    return _parse(_core_once, pattern, text)


def firmware_fields(support):
    return {"firmware_support": support}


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


def exos_firmware(identity, version_text, function, *builds):
    return _exos().exos_firmware(identity, version_text, function, *builds)


def run_exos(read, clock):
    from . import normalization
    return _exos().run_exos(read, clock, normalization=normalization)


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
