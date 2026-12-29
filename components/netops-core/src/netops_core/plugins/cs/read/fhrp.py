"""FHRP (HSRP/VRRP), object tracking and IP SLA detail of IOS/IOS XE and NX-OS (moved from triage_health)."""

from __future__ import annotations

import re


_XE_GROUP = re.compile(r"(\S+) - Group (\d+)(?: \(v(?:ersion )?(\d+)\))?(?: - Address-Family (IPv[46]))?")
_XE_TRACK_OBJECT = re.compile(r"Track object (\d+) state (\S+)(?: decrement (\d+)| shutdown)?", re.I)
_XE_TRACK_PORT = re.compile(r"Track interface (\S+) state (\S+)(?: decrement (\d+))?", re.I)
_XE_CHANGES = re.compile(r"(\d+) (?:state )?changes?, last (?:state )?change (.+)", re.I)
_XE_FHRP_LABELS = {
    "state": r"State is (.+)", "virtual_ip": r"Virtual IP address is (\S+)(?: .+)?",
    "advertisement_interval": r"Advertisement interval is (.+)",
    "peer_advertisement_interval": r"Master Advertisement interval is (.+)",
    "master_down_interval": r"Master Down interval is (.+)",
    "state_duration": r"State duration (.+)", "state_change_reason": r"State change reason is (.+)",
    "active_router": r"Active router is (.+)", "standby_router": r"Standby router is (.+)",
    "master_router": r"Master Router is (.+)",
    "priority": r"Priority(?: is)? (\d+)(?: \((?:configured|default) \d+\))?",
}
_XE_FHRP_OTHER = re.compile(
    r"(?:Authentication\b|Auth(?:entication)?\s+digest\b|(?:Active |Local )?Virtual MAC address\b"
    r"|MAC address is |Next hello sent in |Preemption\b|min delay is |Group name is |BFD enabled|FLAGS:"
    r"|Tloc preference configured)", re.I
)


_FHRP_AUTH_VALUE = r"""(?P<value>"[^"\r\n]*"|(?:(?!--More--)[^\s,;"])+)"""
_FHRP_AUTH = re.compile(r"(?im)^[ \t]*auth(?:entication)?[ \t]+(?:text|string)[ \t]+" + _FHRP_AUTH_VALUE)
_FHRP_AFTER_AUTH = re.compile(
    r"(?im)^[ \t]*(?:auth(?:entication)?[ \t]+MD5,[ \t]*)?key-string[ \t]+" + _FHRP_AUTH_VALUE
)


def _mask_log_values(text, *patterns):
    """The log value masking of the role from the same Core rules: this output is masked before any table is loaded."""
    from netops_core.disclosure.sanitize_rules import _log_value_edit
    from netops_core.disclosure.tracked_spans import edits

    for pattern in patterns:
        text = edits(text, [_log_value_edit(match, match.lastgroup) for match in pattern.finditer(text)])
    return text


def xe_redact_fhrp(text):
    """Mask authentication values while preserving methods, key chains and continuation lines."""
    from netops_core.disclosure.sanitize_rules import strip_terminal_controls

    return _mask_log_values(strip_terminal_controls(text), _FHRP_AUTH, _FHRP_AFTER_AUTH)


def _xe_blocks(text, header, new, consume, required, title=None):
    records, current = [], None
    unparsed_lines_text: list[str] = []
    lines = [line for line in text.splitlines() if line.strip()]
    if title is not None:
        if not lines or lines[0].strip() != title:
            return {"status": "unparsed", "complete": False, "records": [], "unparsed_lines": len(lines),
                    "unparsed_lines_text": lines}
        lines = lines[1:]
    for raw in lines:
        line = raw.strip()
        if match := header.fullmatch(line):
            current = new(match)
            records.append(current)
        elif current is None or not consume(current, line):
            unparsed_lines_text.append(raw)
    complete = not unparsed_lines_text and all(required <= record.keys() for record in records)
    status = ("ok" if records else "empty") if complete else ("incomplete" if records else "unparsed")
    return {"status": status, "complete": complete, "records": records,
            "unparsed_lines": len(unparsed_lines_text), "unparsed_lines_text": unparsed_lines_text}


def xe_gateway_detail(query, text):
    def start(match):
        return {"interface": match[1], "group": int(match[2]), "version": match[3],
                "address_family": match[4], "tracked_objects": [], "tracked_interfaces": []}

    def consume(group, line):
        if match := re.fullmatch(r"Hello time (.+?), hold time (.+)", line):
            group.update(hello_time=match[1], hold_time=match[2])
        elif match := _XE_TRACK_OBJECT.fullmatch(line):
            group["tracked_objects"].append({"id": int(match[1]), "state": match[2],
                                             "decrement": int(match[3]) if match[3] else None,
                                             "shutdown": line.lower().endswith(" shutdown")})
        elif match := _XE_TRACK_PORT.fullmatch(line):
            group["tracked_interfaces"].append({"interface": match[1], "state": match[2],
                                                 "decrement": int(match[3]) if match[3] else None})
        elif match := _XE_CHANGES.fullmatch(line):
            group.update(state_changes=int(match[1]), last_state_change=match[2])
        else:
            for field, pattern in _XE_FHRP_LABELS.items():
                if match := re.fullmatch(pattern, line, re.I):
                    group[field] = int(match[1]) if field == "priority" else match[1]
                    return True
            return bool(_XE_FHRP_OTHER.match(line))
        return True

    required = {"state", "virtual_ip", "priority"}
    required |= {"hello_time", "hold_time", "active_router", "standby_router"} if query == "hsrp_detail" else {
        "advertisement_interval", "master_down_interval", "master_router"}
    return _xe_blocks(text, _XE_GROUP, start, consume, required)


_XE_TRACK_HEADER = re.compile(r"Track (\d+)")
_XE_TRACK_TYPE = re.compile(r"(?:IP SLA \d+ (?:state|reachability)|Interface .+|IP route .+|List .+|Stub-object.*)", re.I)
_XE_TRACK_STATE = re.compile(r"(?:State|Reachability|Line protocol|IP routing|Boolean (?:AND|OR)|Threshold) is (\S+)(?: .+)?", re.I)
_XE_TRACK_CONSUMER = re.compile(r"(?:HSRP|VRRP(?:v3)?|Static IP Routing|Track List|EEM|GLBP).+", re.I)


def xe_tracking(text):
    def consume(item, line):
        if match := _XE_TRACK_STATE.fullmatch(line):
            item["state"] = match[1]
        elif _XE_TRACK_TYPE.fullmatch(line):
            item["type"] = line
            sla = re.match(r"IP SLA (\d+)", line, re.I)
            item["ip_sla_id"] = int(sla[1]) if sla else None
        elif match := _XE_CHANGES.fullmatch(line):
            item.update(state_changes=int(match[1]), last_state_change=match[2])
        elif match := re.fullmatch(r"Latest operation return code: (.+)", line):
            item["latest_return_code"] = match[1]
        elif match := re.fullmatch(r"Latest RTT \(millisecs\) (\d+)", line):
            item["latest_rtt_ms"] = int(match[1])
        elif line == "Tracked by:":
            item["tracked_by"] = []
        elif "tracked_by" in item and _XE_TRACK_CONSUMER.fullmatch(line):
            item["tracked_by"].append(line)
        elif not re.fullmatch(r"(?:Delay up \d+(?: secs)?(?:,? down \d+(?: secs)?)?|Delay down \d+(?: secs)?"
                              r"|object \d+ (?:Up|Down)(?: .+)?)", line, re.I):
            return False
        return True

    return _xe_blocks(text, _XE_TRACK_HEADER, lambda match: {"id": int(match[1])}, consume, {"type", "state"})


_XE_SLA_FIELDS = {
    "Latest RTT": "latest_rtt", "Latest operation start time": "last_started",
    "Latest operation return code": "return_code", "Number of successes": "successes",
    "Number of failures": "failures", "Operation time to live": "time_to_live",
}


def xe_ip_sla(text):
    def consume(item, line):
        label, separator, value = line.partition(": ")
        field = _XE_SLA_FIELDS.get(label)
        if not separator or field is None or not value or field in item:
            return False
        if field in {"successes", "failures"}:
            if not re.fullmatch(r"\d+", value):
                return False
            item[field] = int(value)
        else:
            item[field] = value
        if field == "latest_rtt":
            match = re.fullmatch(r"(\d+) milliseconds", value)
            item["latest_rtt_ms"] = int(match[1]) if match else None
        return True

    return _xe_blocks(text, re.compile(r"IPSLA operation id: (\d+)"),
                      lambda match: {"id": int(match[1])}, consume, set(_XE_SLA_FIELDS.values()),
                      title="IPSLAs Latest Operation Statistics")


XE_DETAIL_KEYS = {"hsrp_detail": "hsrp", "vrrp_detail": "vrrp",
                  "object_tracking": "object_tracking", "ip_sla_statistics": "ip_sla"}


def xe_detail(query, text, capture_state):
    if query == "ip_sla_statistics":
        summary = xe_ip_sla(text)
    elif query == "object_tracking":
        summary = xe_tracking(text)
    else:
        summary = xe_gateway_detail(query, text)
    if capture_state not in {"ok", "empty"}:
        summary.update(status=capture_state or "incomplete", complete=False)
    # ssh_read also returns the redacted CLI text.
    summary["unparsed_lines_text"] = []
    return {XE_DETAIL_KEYS[query]: summary, "complete": summary["complete"], "status": summary["status"]}


NXOS_GATEWAY_QUERIES = frozenset({"hsrp_detail", "vrrp_detail", "vrrpv3_detail", "object_tracking"})
_NXOS_HSRP_GROUP = re.compile(r"(\S+) - Group (\d+) \(HSRP-V(\d+)\) \((IPv[46])\)")
_NXOS_VRRP_GROUP = re.compile(r"(\S+) - Group (\d+)(?: - Address-Family (IPv[46])| \((IPV[46])\))?")
_NXOS_HSRP_HISTORY = re.compile(r"(\(\d+\)-\d+:\d+:\d+)\s+(\S+)\s+(\S+)\s+(.+)")
_NXOS_VRRP_TRANSITION = re.compile(r"(Init|Master|Backup) to (init|master|backup): (\d+)(?: \(Last change (.+)\))?")
_NXOS_GATEWAY_IGNORED = re.compile(
    r"(?:Auth(?:entication)?\b|Virtual (?:MAC|mac) address|Description is |Next hello |"
    r"Forwarding threshold|Preemption |IP redundancy name|VRRPv[23] Advertisements:|Group Discarded Packets:|"
    r"VRRPv2 incompatibility:|IP Address Owner conflicts:|Invalid address count:|"
    r"IP address configuration mismatch\s*:|Invalid Advert Interval:|Adverts received in Init state:|"
    r"Invalid group other reason:|Group State transition:|----- Detailed information -----|State History|"
    r"Time\s+Prev State\s+State\s+Event|-{3,})", re.I,
)


def nxos_gateway_detail(query, text, capture_state):
    def consume(record, line):
        if match := re.fullmatch(r"Local state is (\w+), priority (\d+)(?: .+)?", line):
            record.update(state=match[1], priority=int(match[2]))
        elif match := re.fullmatch(r"Priority (\d+), Configured (\d+)", line):
            record.update(priority=int(match[1]), configured_priority=int(match[2]))
        elif match := re.fullmatch(r"Advertisement interval (\d+)", line):
            record["advertisement_interval"] = match[1]
        elif match := re.fullmatch(r"Hellotime (.+), holdtime (.+)", line):
            record.update(hello_time=match[1], hold_time=match[2])
        elif match := _XE_CHANGES.fullmatch(line):
            record.update(state_changes=int(match[1]), last_state_change=match[2])
        elif match := _NXOS_HSRP_HISTORY.fullmatch(line):
            record.setdefault("history", []).append(dict(zip(("time", "previous", "current", "event"), match.groups())))
        elif match := _NXOS_VRRP_TRANSITION.fullmatch(line):
            record.setdefault("transitions", []).append(
                {"previous": match[1].lower(), "current": match[2], "count": int(match[3]), "last_change": match[4]})
        elif match := _XE_TRACK_OBJECT.fullmatch(line):
            record.setdefault("tracked_objects", []).append(
                {"id": int(match[1]), "state": match[2], "decrement": int(match[3]) if match[3] else None})
        elif match := _XE_TRACK_PORT.fullmatch(line):
            record.setdefault("tracked_interfaces", []).append(
                {"interface": match[1], "state": match[2], "decrement": int(match[3]) if match[3] else None})
        elif line == "Virtual secondary IP addresses:":
            record["secondary_addresses"] = []
        else:
            for label, pattern in _XE_FHRP_LABELS.items():
                if match := re.fullmatch(pattern, line, re.I):
                    record[label] = int(match[1]) if label == "priority" else match[1]
                    return True
            if "secondary_addresses" in record and re.fullmatch(r"[0-9a-f:.]+(?:/\d+)?", line, re.I):
                record["secondary_addresses"].append(line)
            else:
                return bool(_NXOS_GATEWAY_IGNORED.match(line))
        return True

    if query == "object_tracking":
        summary = xe_tracking(text)
    elif query == "hsrp_detail":
        summary = _xe_blocks(text, _NXOS_HSRP_GROUP,
                             lambda m: {"interface": m[1], "id": int(m[2]), "version": int(m[3]), "family": m[4]},
                             consume, {"state", "priority", "hello_time", "hold_time", "virtual_ip",
                                       "active_router", "standby_router"})
    else:
        summary = _xe_blocks(text, _NXOS_VRRP_GROUP,
                             lambda m: {"interface": m[1], "id": int(m[2]), "family": (m[3] or m[4] or "").lower() or None,
                                        "version": 3 if query == "vrrpv3_detail" else 2},
                             consume, {"state", "priority", "advertisement_interval", "virtual_ip", "master_router"})
    if capture_state not in {"ok", "empty"}:
        summary.update(status="incomplete" if capture_state == "truncated" else capture_state, complete=False)
    summary["unparsed_lines_text"] = []  # ssh_read returns the redacted CLI text on its pages.
    return summary
