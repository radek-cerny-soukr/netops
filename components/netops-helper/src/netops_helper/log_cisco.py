"""Log history of Cisco IOS/IOS XE and NX-OS and of Arista EOS (moved from triage_health)."""

from __future__ import annotations

from datetime import datetime, timedelta
import re


# --- EOS log history and health summaries ------------------------------------------------------------
# Measured on cEOS 4.36.1F. These single catalogue reads include structured fields and redacted device output.
EOS_SEVERITIES = ("emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational",
                  "debugging")
_EOS_LOG_LINE = re.compile(r"([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^\s:]+): (.*)")
_EOS_LOG_TAG = re.compile(r"%([A-Z0-9_]+)-([0-7])-([A-Z0-9_]+): ?(.*)")
_EOS_LOG_INTERFACE = (
    r"((?:Ethernet|Port-Channel|Management|Recirc-Channel)\d+(?:/\d+){0,2}(?:\.\d+)?"
    r"|(?:Vlan|Loopback|Vxlan|Tunnel)\d+)(?![\w/-]|\.\d)")
# Match local interface fields in the EOS message formats, keeping neighbor-supplied text out of the captures.
_EOS_LOG_LOCAL_FIELDS = {
    "ETH": re.compile(r"Failed to (?:poll link status|set pause parameters) on interface " + _EOS_LOG_INTERFACE),
    "LAG": re.compile(r"Interface " + _EOS_LOG_INTERFACE + r" has (?:joined|left) " + _EOS_LOG_INTERFACE),
    "LINEPROTO": re.compile(r"Line protocol on Interface " + _EOS_LOG_INTERFACE),
    "LLDP": re.compile(r'LLDP neighbor with chassisId \S+ and portId "(?:[^"\\]|\\.)*" '
                       r"(?:added|timed out) on interface " + _EOS_LOG_INTERFACE),
    "SPANTREE": re.compile(r"(?:Interface |MSTP region border detected on )" + _EOS_LOG_INTERFACE),
}
_HELPER_NOTE = re.compile(r"\[netops-helper: [^\]]*\]")


_XE_CLOCK_DATE = re.compile(
    r"(?m)^[*.]?(\d\d:\d\d:\d\d(?:\.\d+)?) \S+ [A-Z][a-z]{2} ([A-Z][a-z]{2})\s+(\d+) (\d{4})[ \t]*$"
)
_XE_LOG_BUFFER = re.compile(r"(?m)^Log Buffer \(\d+ bytes\):[ \t]*$")
_XE_LOG_ENTRY = re.compile(
    r"(?:\d+: )?[*.]?(?:(?P<leading_year>[0-9]{4}) )?(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?(leading_year)|(?:(?P<trailing_year>[0-9]{4}) )?)"
    r"(?P<time>\d\d:\d\d:\d\d(?:\.\d{1,6})?)(?: [A-Za-z][A-Za-z0-9+_-]*)?:\s*"
    r"%(?P<facility>[A-Z0-9_]+)-(?P<severity>[0-7])-(?P<event>[A-Z0-9_]+):\s*(?P<body>.*)"
)
_IOS_LOG_SEVERITY = re.compile(r"(?:^|:[ \t]+)%[A-Z0-9_]+-([0-7])-[A-Z0-9_]+:")
# A new buffered event starts at column 0 with an optional sequence number and a
# timestamp that ends with a colon: "*Nov 19 22:00:01.500 UTC:", "*Nov 19 2026
# 22:00:01.500 UTC:" (service timestamps ... year), "2026 Nov 19 ...", ISO time or
# uptime ("00:01:23:", "2d03h:"). Indented or colon-less rows such as "2d ago" or
# "22:00:01 retry" continue the previous event.
_IOS_LOG_TIMESTAMP = re.compile(
    r"^(?:\d+:[ \t]+)?[*.]?(?:(?:\d{4}[ -])?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"[ \t]+\d{1,2}[ \t]+(?:\d{4}[ \t]+)?|\d{4}-\d{2}-\d{2}[T ])?"
    r"(?:\d{1,2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?(?:[ \t]+[A-Z][A-Z0-9+_-]*)?"
    r"|(?:\d+[ywdhm])+):(?=[ \t]|$)"
)
_IOS_LOG_PAGER = re.compile(r"--More--", re.I)
_XE_LOG_INTERFACE = {
    ("LINK", "UPDOWN"): re.compile(r"Interface ([\w./-]+), changed state to "),
    ("LINK", "CHANGED"): re.compile(r"Interface ([\w./-]+), changed state to "),
    ("LINEPROTO", "UPDOWN"): re.compile(r"Line protocol on Interface ([\w./-]+), changed state to "),
}
_XE_MONTHS = {name: number for number, name in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def ios_log_warnings(text):
    """Select buffered IOS events at severity 0–4, keeping their full text."""
    marker = _XE_LOG_BUFFER.search(text)
    selected = []
    keep = False
    for row in text[marker.end() if marker else 0:].splitlines(keepends=True):
        row, pagers = _IOS_LOG_PAGER.subn("", row)
        if pagers and not row.strip():
            continue
        if level := _IOS_LOG_SEVERITY.search(row):
            keep = int(level[1]) <= 4
        elif _IOS_LOG_TIMESTAMP.match(row):
            keep = False
        if keep:
            selected.append(row)
    return "".join(selected)


def _xe_log_clock(clock):
    if clock.get("ok") and (found := _XE_CLOCK_DATE.search(clock["text"])):
        try:
            return datetime.fromisoformat(f"{found[4]}-{_XE_MONTHS[found[2]]:02d}-{int(found[3]):02d}T{found[1]}")
        except (KeyError, ValueError):
            pass
    return None


def _xe_log_stamp(entry, anchor):
    year = entry["leading_year"] or entry["trailing_year"]
    month = entry["month"]
    if not (year or anchor) or month not in _XE_MONTHS:
        return None
    month, day = _XE_MONTHS[month], int(entry["day"])
    if not year:
        # The clock and buffer can use different zones. A single day of grace at
        # the year boundary prevents December/January UTC records shifting a year.
        boundary = anchor + timedelta(days=1)
        year = boundary.year - ((month, day) > (boundary.month, boundary.day))
    try:
        return datetime.fromisoformat(f"{int(year):04d}-{month:02d}-{day:02d}T{entry['time']}")
    except ValueError:
        return None


def xe_log_history(text, parameters, clock, capture_state, *, profile="cisco_xe"):
    from .query_catalog.cisco import xe_log_window
    from .family_cisco_slots import _canonical_cisco_ios_interface, _canonical_cisco_xe_interface

    start, end = xe_log_window(parameters)
    anchor = _xe_log_clock(clock)
    interface = parameters.get("interface")
    canonical_interface = (_canonical_cisco_ios_interface if profile == "cisco_ios"
                           else _canonical_cisco_xe_interface)
    scoped_interface = canonical_interface(interface, False) if interface else None
    severity = EOS_SEVERITIES.index(parameters.get("severity", "debugging"))
    selected, stamps, unparsed_text = [], [], []
    scanned = unreadable = selected_count = continuations = 0
    by_severity = dict.fromkeys(EOS_SEVERITIES, 0)
    marker = _XE_LOG_BUFFER.search(text)
    # State of the last event row: "selected", "filtered" or "unparsed" (None before the first row).
    previous = None
    if marker is not None:
        for line in text[marker.end():].splitlines():
            if not line.strip():
                continue
            scanned += 1
            entry = _XE_LOG_ENTRY.fullmatch(line)
            stamp = _xe_log_stamp(entry, anchor) if entry else None
            if stamp is None:
                if previous in {"selected", "filtered"} and not _IOS_LOG_TIMESTAMP.match(line):
                    # A row without a timestamp continues the previous event (as in ios_log_warnings).
                    continuations += 1
                    if previous == "selected":
                        selected.append(line)
                    continue
                # An unreadable event row and the rows that continue it stay visible in the coverage.
                unreadable += 1
                unparsed_text.append(line)
                previous = "unparsed"
                continue
            stamps.append(stamp)
            previous = "filtered"
            level = int(entry["severity"])
            if not start <= stamp < end or level > severity:
                continue
            if scoped_interface:
                pattern = _XE_LOG_INTERFACE.get((entry["facility"], entry["event"]))
                port = pattern.match(entry["body"]) if pattern else None
                if not port or canonical_interface(port[1], False) != scoped_interface:
                    continue
            previous = "selected"
            selected_count += 1
            by_severity[EOS_SEVERITIES[level]] += 1
            selected.append(line)
    oldest = min(stamps, default=None)
    newest = max(stamps, default=None)
    starts_after_buffer = oldest is not None and oldest < start
    complete = bool(marker and capture_state == "ok" and not unreadable
                    and starts_after_buffer and anchor is not None and end <= anchor)
    coverage = {
        "status": ("ok" if selected_count else "empty") if complete else "incomplete",
        "complete": complete, "source": "device_log_buffer", "archive_correlation": "external_archive_unavailable",
        "time_basis": "device_log_timestamp_as_printed", "clock_reason": None if anchor else clock.get("reason", "unparsed"),
        "interface_match": "local_link_or_line_protocol" if interface else None,
        "buffer_start": oldest.isoformat() if oldest else None, "buffer_end": newest.isoformat() if newest else None,
        "requested_start_covered": starts_after_buffer, "scanned_lines": scanned,
        "unreadable_lines": unreadable, "unparsed_lines_text": unparsed_text, "continuation_lines": continuations,
        "selected_messages": selected_count, "dropped_messages": 0, "by_severity": by_severity,
    }
    return "".join(line + "\n" for line in selected), coverage


def _eos_log_local_interfaces(tag):
    pattern = _EOS_LOG_LOCAL_FIELDS.get(tag[1]) if tag else None
    match = pattern.match(tag[4]) if pattern else None
    return match.groups() if match else ()


class EosUnreadableLines(int):
    """The count of unreadable EOS log lines that also carries their (already redacted) text.

    `eos_filter_log_interface` keeps its `(text, count)` result for `engine.py`; the lines reach
    `eos_log_summary` through the same count, so they appear only in the coverage (`unparsed_lines_text`).
    """

    lines: tuple[str, ...]

    def __new__(cls, lines):
        count = super().__new__(cls, len(lines))
        count.lines = tuple(lines)
        return count


def eos_filter_log_interface(text, interface):
    """Select complete messages whose local interface fields identify the requested interface.

    Returns the selected text and the count of unreadable lines; the count is an `EosUnreadableLines`
    carrying those lines, which the filter removes from the text.
    """
    selected, unreadable = [], []
    for raw in text.splitlines(keepends=True):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        found = _EOS_LOG_LINE.fullmatch(line)
        if not found:
            unreadable.append(line)
            continue
        tag = _EOS_LOG_TAG.fullmatch(found[4])
        if interface in _eos_log_local_interfaces(tag):
            selected.append(raw)
    return "".join(selected), EosUnreadableLines(unreadable)


def eos_log_summary(text, start, end, parameters=None, *, dropped_lines=0, unreadable=0):
    """Summarize `show logging last|time-range ... threshold <severity>` (cEOS 4.36.1F).

    One message per line `<Mon dd hh:mm:ss> <host> <process>: %<FACILITY>-<severity>-<MNEMONIC>: <text>`, oldest
    first, no header. Counts cover all selected lines across pages. Entries are those whose line
    starts in [start, end) of the page. Truncation and unrecognized lines make the state incomplete. A timestamped
    line without a %FACILITY-n-MNEMONIC tag is kept with severity null. Empty output is a valid empty selection.
    `unparsed_lines_text` lists the unreadable lines that the interface filter removed from the text; unreadable
    lines of the text itself stay in the text and are only counted.
    """
    unparsed_text = list(getattr(unreadable, "lines", ()))
    unreadable = int(unreadable)
    total, untagged, position = 0, 0, 0
    by_severity = {name: 0 for name in EOS_SEVERITIES}
    by_interface, entries = {}, []
    first = last = None
    for raw in text.splitlines(keepends=True):
        line_start, position = position, position + len(raw.encode("utf-8"))
        line = raw.rstrip("\r\n")
        if not line.strip() or _HELPER_NOTE.fullmatch(line.strip()):
            continue
        found = _EOS_LOG_LINE.fullmatch(line)
        if not found:
            unreadable += 1
            continue
        total += 1
        first = first or found[1]
        last = found[1]
        tag = _EOS_LOG_TAG.fullmatch(found[4])
        severity = int(tag[2]) if tag else None
        if tag:
            by_severity[EOS_SEVERITIES[severity]] += 1
        else:
            untagged += 1
        message = tag[4] if tag else found[4]
        interfaces = sorted(set(_eos_log_local_interfaces(tag)))
        for name in interfaces:
            item = by_interface.setdefault(name, {"interface": name, "messages": 0, "first_time": found[1],
                                                  "last_time": None, "most_severe": None})
            item["messages"] += 1
            item["last_time"] = found[1]
            if severity is not None and (item["most_severe"] is None
                                         or severity < EOS_SEVERITIES.index(item["most_severe"])):
                item["most_severe"] = EOS_SEVERITIES[severity]
        if start <= line_start < end:
            entries.append({"time": found[1], "host": found[2], "process": found[3],
                            "facility": tag[1] if tag else None, "severity": EOS_SEVERITIES[severity] if tag else None,
                            "mnemonic": tag[3] if tag else None, "interfaces": interfaces, "text": message})
    state = "incomplete" if unreadable or dropped_lines else "ok" if total else "empty"
    window = {key: value for key, value in (parameters or {}).items()
              if key in ("minutes", "severity", "begin_date", "begin_time", "end_date", "end_time", "interface")}
    return {"state": state, "window": window, "total_messages": total, "unreadable_lines": unreadable,
            "unparsed_lines_text": unparsed_text, "dropped_lines": dropped_lines,
            "messages_without_severity": untagged, "first_time": first, "last_time": last,
            "by_severity": by_severity,
            "by_interface": sorted(by_interface.values(), key=lambda item: (-item["messages"], item["interface"])),
            "entries": entries,
            "time_note": "Times are the EOS device clock as printed, without a year; the window was applied by the "
                         "switch in its own clock and time zone."}


_NXOS_LOG_ENTRY = re.compile(
    r"(?P<time>\d{4} [A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d(?:\.\d{1,6})?)\s+"
    r"(?:\S+\s+)?%(?P<facility>[A-Z\d_]+)-(?P<severity>[0-7])-(?P<event>[A-Z\d_]+):(?P<body>.*)"
)
_NXOS_LOG_IFACE = re.compile(r"(?<![\w/])(?P<kind>Ethernet|Eth|Port-channel|Po|Vlan|Vl|mgmt|Loopback|Lo|Tunnel|Tu)"
                            r"(?P<slot>\d+(?:/\d+)*(?:\.\d+)?)(?![\w/.-])", re.I)
_NXOS_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def nxos_log_history(text, parameters, capture_state, *, latest=False):
    from .query_catalog.cisco import nxos_log_window
    from .read_policy import LOG_SEVERITIES

    window = nxos_log_window(parameters)
    limit = int(parameters["count"])
    threshold = LOG_SEVERITIES.index(parameters["severity"]) if "severity" in parameters else 7
    aliases = {"eth": "ethernet", "po": "port-channel", "lo": "loopback", "vl": "vlan", "tu": "tunnel"}
    interface = parameters.get("interface", "").lower()
    selected, timestamps, unparsed_text = [], [], []
    unparsed = 0
    for raw in text.splitlines(keepends=True):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        match = _NXOS_LOG_ENTRY.fullmatch(line)
        if not match:
            unparsed += 1
            unparsed_text.append(line)
            continue
        try:
            year, month, day, time = match["time"].split()
            iso = f"{year}-{_NXOS_MONTHS.index(month) + 1:02d}-{int(day):02d}T{time}"
            timestamp = datetime.fromisoformat(iso)
        except ValueError:
            unparsed += 1
            unparsed_text.append(line)
            continue
        timestamps.append(timestamp)
        body = match["body"]
        ports = {aliases.get(kind.lower(), kind.lower()) + slot for kind, slot in _NXOS_LOG_IFACE.findall(body)}
        if (int(match["severity"]) > threshold or (interface and interface not in ports)
                or (window and not window[0] <= timestamp < window[1])):
            continue
        selected.append(raw)
    ordered = timestamps == sorted(timestamps)
    covered = (bool(timestamps) and timestamps[0] <= window[0] and timestamps[-1] >= window[1]
               if window else latest or len(timestamps) < limit)
    ended_at_line_boundary = not text.strip() or text.endswith("\n")
    complete = (capture_state in {"ok", "empty"} and ended_at_line_boundary
                and (latest or (not unparsed and ordered and covered)))
    filtering = bool(window or interface or "severity" in parameters)
    filtered = "".join(selected) if filtering else text
    return (filtered if text.strip() else text), {
        "source": "local_logfile", "requested_lines": limit, "scanned_events": len(timestamps),
        "matched_events": len(selected), "unparsed_lines": unparsed,
        # Without a filter the whole text is returned, unparsed lines included; a filter keeps them here.
        "unparsed_lines_text": unparsed_text if filtering else [], "complete": complete,
        "oldest": timestamps[0].isoformat() if timestamps else None,
        "newest": timestamps[-1].isoformat() if timestamps else None,
        "status": ("ok" if filtered.strip() else "empty") if complete else "incomplete",
    }


def nxos_logging_info(text, capture_state):
    state = re.search(r"(?mi)^Logging server:[ \t]+(enabled|disabled)\.?[ \t]*$", text)
    enabled = state[1].lower() == "enabled" if state else None
    targets, target = [], None
    unparsed = 0
    if enabled:
        for line in map(str.strip, text[state.end():].splitlines()):
            if not line:
                continue
            if line.startswith(("Logging ", "Facility")):
                break
            if match := re.fullmatch(r"\{([\w.:%-]+)\}", line):
                target = {"destination": match[1]}
                targets.append(target)
            elif target is not None and (row := re.fullmatch(
                    r"server (status|severity|facility|vrf|port|transport|forwarding):\s*(.+)", line, re.I)):
                target[row[1].lower()] = row[2]
            elif target is not None and line == "This server is temporarily unreachable":
                target["notice"] = line
            else:
                unparsed += 1
    complete = capture_state == "ok" and not unparsed and (
        enabled is False or (bool(targets) and all({"severity", "facility", "vrf", "port"} <= row.keys()
                                                  for row in targets)))
    return {"enabled": enabled, "destinations": targets, "complete": complete,
            "status": "ok" if complete else "incomplete"}
