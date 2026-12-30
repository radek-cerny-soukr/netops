"""Log history of EXOS / Switch Engine (moved from triage_health)."""

from __future__ import annotations

from datetime import datetime
import re

from ..disclosure.sanitize_exos import EXOS_LOG_EMPTY, EXOS_LOG_ENTRY, EXOS_LOG_TOTAL
from .query_catalog.extreme import LOG_SEVERITIES as EXOS_LOG_SEVERITIES


FABRIC_LOG_COMMAND = r"\bUser ran:[ \t]*(?P<voss>[^\r\n]*)"
UNPARSED_LINES_COVERAGE = {("exos", "log_history"): "log_history"}


def log_queries(messages):
    return {
        "exos": messages | {"log_warnings", "log_configuration"},
        "fabric_engine": {"log_messages"},
    }


_EXOS_LOG_LEVELS = dict(zip(("Crit", "Erro", "Warn", "Noti", "Info", "Summ", "Verb", "Data"), EXOS_LOG_SEVERITIES))
_EXOS_LOG_PORT = re.compile(r"(?i)\bport[ \t]+([0-9]+(?:(?::[0-9]+){1,2}|/[0-9]+)?)(?![\w:/.-])")


def exos_log_clock(text):
    times = re.findall(r"(?m)^Current Time:[ \t]*(.*)$", text)
    if len(times) != 1:
        return None
    try:
        return datetime.strptime(times[0].strip(), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None


def exos_log_oldest(text):
    """Require a complete unfiltered listing before using its oldest timestamp."""
    records, declared, _ = _exos_log_records(text)
    if not declared or not records or int(declared[1]) != len(records):
        return None
    stamps = []
    for entry, _ in records:
        if entry is None:
            return None
        stamp = entry["stamp"]
        try:
            stamps.append(datetime.strptime(stamp, "%m/%d/%Y %H:%M:%S.%f" if "." in stamp
                                           else "%m/%d/%Y %H:%M:%S"))
        except ValueError:
            return None
    return min(stamps)


def _exos_log_records(text):
    lines = [line for line in text.splitlines(keepends=True) if line.strip()]
    declared = EXOS_LOG_TOTAL.fullmatch(lines[-1].strip()) if lines else None
    empty = not lines or (len(lines) == 1 and lines[0].strip() == EXOS_LOG_EMPTY)
    records = []
    if empty:
        return records, declared, empty
    for row in lines[:-1] if declared else lines:
        entry = EXOS_LOG_ENTRY.fullmatch(row.strip())
        if entry is None and row.startswith((" ", "\t")) and records and records[-1][0] is not None:
            records[-1][1].append(row)
        else:
            records.append((entry, [row]))
    return records, declared, empty


def exos_log_history(text, parameters, capture_state, *, clock, oldest):
    """Project redacted records and check both ends of the requested window."""
    records, declared, empty = _exos_log_records(text)
    selected, unreadable, selected_messages = [], 0, 0
    unparsed_lines_text: list[str] = []
    by_severity = dict.fromkeys(EXOS_LOG_SEVERITIES, 0)
    interface = parameters.get("interface")
    for entry, rows in records:
        if entry is None:
            unreadable += 1
            if interface:
                unparsed_lines_text.extend(rows)
            else:
                selected.extend(rows)
            continue
        if interface and not any(interface in _EXOS_LOG_PORT.findall(line) for line in (entry["body"], *rows[1:])):
            continue
        selected.extend(rows)
        selected_messages += 1
        if level := _EXOS_LOG_LEVELS.get(entry["level"]):
            by_severity[level] += 1
    count_matches = bool(declared and int(declared[1]) == len(records))
    begin = datetime.fromisoformat(parameters["begin_date"] + "T" + parameters["begin_time"])
    end = datetime.fromisoformat(parameters["end_date"] + "T" + parameters["end_time"])
    reasons = []
    if capture_state not in {"ok", "empty"} or not (empty or count_matches) or unreadable:
        reasons.append("log_capture_incomplete")
    if clock is None:
        reasons.append("device_clock_unavailable")
    elif end > clock:
        reasons.append("window_end_after_device_clock")
    if oldest is None:
        reasons.append("buffer_bounds_unavailable")
    elif oldest >= begin:
        reasons.append("window_start_not_retained")
    complete = not reasons
    return "".join(selected), {
        "status": ("ok" if selected else "empty") if complete else "incomplete",
        "complete": complete, "source": parameters["source"], "coverage": "retained_device_log",
        "archive_correlation": "external_archive_unavailable", "time_basis": "device_local_time",
        "interface_match": "explicit_local_port_reference" if interface else None,
        "device_messages": int(declared[1]) if declared else 0 if empty else None,
        "selected_messages": selected_messages, "unreadable_lines": unreadable,
        "unparsed_lines_text": unparsed_lines_text,
        "dropped_messages": 0, "by_severity": by_severity,
        "incomplete_reasons": reasons,
    }
