"""Fabric Engine health triage: the queries and the findings over their parsed tables.

A finding needs a threshold: the one the switch prints (temperature, PoE), its own state word (power supplies, fans,
PoE) or the limit that the Switch Engine check uses (CPU, memory). Table usage, error counters since the last clear
and the log are returned as facts. The role's normalization arrives as a parameter."""

from netops_core.read.triage_health import _keep_unparsed, _nonblank_lines, _utc, missing_read

from . import fabric_engine_health_tables

# The port list comes before the error counters, which it verifies. The log is last: it is the longest reply.
FABRIC_ENGINE_HEALTH_QUERIES = (
    "khi_performance_cpu", "khi_performance_memory", "khi_resource_scaling", "sys_info_power", "sys_info_fan",
    "temperature", "poe_main", "port_state", "port_errors_all", "log_messages")
LOG_LINES = 20


def _temperature_rule(sensor):
    value, warning, critical = (sensor[name] for name in ("temperature_c", "warning_c", "critical_c"))
    if critical is not None and value >= critical:
        return "temperature_alarm"
    return "temperature_warning" if warning is not None and value >= warning else None


def _poe_rules(row):
    if row.get("status", "NORMAL") != "NORMAL":
        yield "poe_status_abnormal"
    available, used, threshold = (row.get(name) for name in (
        "available_watts", "consumption_watts", "usage_threshold_percent"))
    if available and used is not None and threshold is not None and 100 * used >= threshold * available:
        yield "poe_power_usage_high"


def findings_for(query, records):
    """The rules that the records of one table meet, each once."""
    if query == "khi_performance_cpu":
        rules = ["sustained_cpu_utilization_high" for row in records if row.get("average_5_minutes_percent", 0) >= 90]
    elif query == "khi_performance_memory":
        rules = ["memory_utilization_high" for row in records if row.get("current_percent", 0) >= 90]
    elif query in {"sys_info_power", "sys_info_fan"}:
        rules = ["hardware_alarm" for row in records if row["status"] != ("UP" if query == "sys_info_power" else "OK")]
    elif query == "temperature":
        rules = [rule for row in records if (rule := _temperature_rule(row))]
    elif query == "poe_main":
        rules = [rule for row in records for rule in _poe_rules(row)]
    else:
        rules = []
    return [{"query": query, "rule": rule} for rule in dict.fromkeys(rules)]


def _log(answer):
    """The newest lines as quoted device text (the switch prints the last ones first); their layout is not interpreted."""
    lines = _nonblank_lines(answer["text"])
    return {"query": "log_messages", "lines": len(lines), "untrusted_device_output": "\n".join(lines[:LOG_LINES])}


def _facts(query, records, applicable):
    if query == "poe_main":
        return {"applicable": applicable, **(records[0] if records else {})}
    if query == "port_errors_all":
        return {"ports": len(records), "with_counts": [
            row for row in records if any(value for name, value in row.items() if name != "port")]}
    return records


def run(read, clock, *, normalization):
    """`read` answers as `page_fabric_engine.fabric_engine_session`; "version" also has `identity` and
    `firmware_support`."""
    captured_at = _utc(clock())
    fields, sources, missing, findings, coverage = {}, [], [], [], {}
    identity, support, unverified = None, {}, {}

    def source(query, answer, complete=True):
        state = answer["read_state"]
        status = state if state == "not_applicable" else "ok" if complete else "incomplete"
        sources.append(normalization.source_record(query, answer["text"], status))

    version = read("version")
    if version.get("ok"):
        identity, support = version["identity"], version["firmware_support"]
        source("version", version, identity is not None)
        if identity is None:
            missing.append({"step": "version", "reason": "unparsed"})
            _keep_unparsed(coverage, "version", _nonblank_lines(version["text"]))
    else:
        missing.append(missing_read("version", version))
    ports = None
    for query in ("software", "account", *FABRIC_ENGINE_HEALTH_QUERIES) if identity is not None else ():
        answer = read(query)
        if not answer.get("ok"):
            missing.append(missing_read(query, answer))
            continue
        if query == "account":
            if "warnings" in answer:
                unverified = {"warnings": answer["warnings"], "vantage": answer["vantage"]("triage_health")}
            continue
        reason, unparsed, lines = "unparsed", [], answer["text"].splitlines()
        if query == "software":
            complete = answer["read_state"] == "ok" and identity["build"] is not None
        elif query == "log_messages":
            complete = answer["status"] == "ok"
            fields[query] = _log(answer)
        elif query == "port_state":
            complete = answer["status"] == "ok"
            unparsed = [lines[item["line"] - 1] for item in answer["unknown"]]
            if complete:
                ports = [row["name"] for row in answer["rows"]]
        else:
            records, unknown, found = fabric_engine_health_tables.table(
                query, answer["read_state"], answer["text"], ports if query == "port_errors_all" else None)
            complete = found["complete"] or not found["applicable"]
            if not found["scope_verified"]:
                reason = "port_list_unverified"
            if records or not found["applicable"]:
                fields[query] = _facts(query, records, found["applicable"])
                findings += findings_for(query, records)
            unparsed = [lines[item["line"] - 1] for item in unknown] if records else (
                [] if complete else _nonblank_lines(answer["text"]))
        _keep_unparsed(coverage, query, unparsed)
        source(query, answer, complete)
        if not complete:
            missing.append({"step": query, "reason": reason})
    if identity is not None:
        # Every NTP command is refused to a read-only account, so this is no failed step of the check.
        fields["ntp"] = {"synchronized": None, "reason": "not_readable_with_read_only_account"}
    return {"ok": identity is not None, "captured_at": captured_at, "identity": identity, **fields, **support,
            **unverified, "sources": sources, "missing": missing, "coverage": coverage, "complete": not missing,
            "findings": findings,
            "verdict": "incomplete" if missing else "fault_found" if findings else "no_fault_in_checked_data"}
