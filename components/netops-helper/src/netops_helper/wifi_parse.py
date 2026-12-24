"""Normalised records for the FortiOS wireless-controller reads measured on FortiGate-80F 8.0.2 build0251.

Every parser returns {"records": [...], "unparsed": [line numbers]}: a line the parser does not
recognise is reported, never guessed. Device text is untrusted data; values are only matched and
converted, never evaluated.
"""

from __future__ import annotations

from datetime import datetime  # noqa: F401  (read by _local_time of the Core; test_core_shared_names)
from functools import cache
import re
from types import SimpleNamespace
from typing import Any, Callable

from netops_core import c9800 as _c9800
from netops_core.api import UndatedEvent as UndatedEvent
from netops_core.read.wifi import summarize as _summarize
from netops_core.read.wifi import (  # noqa: F401  (the same code of the Core, under the names this module has always had)
    MAX_UNPARSED_REPORTED, _MAC, _MAC_RE, _int, _lines, _local_time, _none_if, _result, _split, _yes_no,
    classify_logdesc,
)


_NO_HOST = SimpleNamespace(host=None)


@cache
def _wifi_rule(name):
    """Resolve the FortiOS grammar on first use, outside module and host initialization."""
    from . import plugin_host
    return plugin_host.capability("wifi." + name, "fortios", services=_NO_HOST)


def __getattr__(name):
    if name in {"_WTP_HEADER", "_WTP_WITHOUT_ENDPOINT", "_AP_KEYS", "_LLDP_KEYS", "_RADIO_INTS", "_RADIO_KEYS",
                "_RADIO_UNAVAILABLE_WITHOUT_ENDPOINT", "_VAP_KEYS", "_SCAN_ROW", "_PEAK", "_STATISTICS_KEYS",
                "_RF_ROW", "_RF_CONTROLLER", "_RF_CONTROLLER_ROW", "_KV", "_EVENT_LINE", "_NA"}:
        return _wifi_rule(name[1:])
    raise AttributeError(name)


def fortios_wtp_count(output: str, vdom: str | None = None) -> int | None:
    return _wifi_rule("fortios_wtp_count")(output, vdom)


def fortios_station_signal(lines, requested_mac, vdom_index, unparsed):
    return _wifi_rule("fortios_station_signal")(lines, requested_mac, vdom_index, unparsed)


def _new_radio(number: int, mode: str) -> dict[str, Any]:
    return _wifi_rule("new_radio")(number, mode)


def _radio_value(radio: dict[str, Any], key: str, value: str) -> None:
    _wifi_rule("radio_value")(radio, key, value)


def parse_wtp_status(text: str) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    ap: dict[str, Any] | None = None
    section = "ap"
    radio: dict[str, Any] | None = None
    for number, line in enumerate(_lines(text), 1):
        if not line.strip():
            continue
        head = _wifi_rule("WTP_HEADER").fullmatch(line)
        if match := head or _wifi_rule("WTP_WITHOUT_ENDPOINT").fullmatch(line):
            ap = {"serial": match[1], "wtp_id": None, "name": None, "ip": head[3] if head else None,
                  "capwap_port": int(head[4]) if head else None,
                  "state": None, "version": None, "board_mac": None, "join_time": None, "join_time_note": "SSH wall clock has no timezone; use wifi_aps_live for UTC join time", "uptime_s": None,
                  "last_failure": None, "vdom": None, "lldp": None, "radios": []}
            records.append(ap)
            section, radio = "ap", None
            continue
        pair = _split(line)
        if ap is None or pair is None:
            unparsed.append(number)
            continue
        indent, key, value = pair
        try:
            if indent == 2:
                if key == "LLDP":
                    section = "lldp"
                    ap["lldp"] = {"enabled": value.startswith("enabled")}
                elif key == "SNMP":
                    section = "snmp"
                elif key == "Temperature in Celsius":
                    section = "temperature"
                elif key == "wtp-wanlan-mode":
                    section = "ap"
                elif re.fullmatch(r"Radio [1-9]", key):
                    section = "radio"
                    radio = _new_radio(int(key[-1]), value)
                    ap["radios"].append(radio)
                else:
                    raise ValueError(key)
            elif indent == 4 and section == "ap":
                if key not in _wifi_rule("AP_KEYS"):
                    raise ValueError(key)
                if key == "wtp-id":
                    ap["wtp_id"] = value
                elif key == "name":
                    ap["name"] = _none_if(value, "")
                elif key == "local-ip-addr":
                    ap["ip"] = _none_if(value, "", "WRONG IP46 TYPE: 0") if ap["capwap_port"] is None else value
                elif key == "connection-state":
                    ap["state"] = value
                elif key == "software-version":
                    ap["version"] = _none_if(value, "")
                elif key == "board-mac":
                    ap["board_mac"] = (_none_if(value.lower(), "", "00:00:00:00:00:00")
                                       if ap["capwap_port"] is None else value.lower())
                elif key == "join-time":
                    if ap["capwap_port"] is not None or value != "N/A":
                        _local_time(value)  # validate wall clock; do not invent its timezone
                elif key == "last-failure":
                    ap["last_failure"] = _none_if(value, "0 -- N/A")
                elif key == "vdom":
                    ap["vdom"] = value
            elif indent == 4 and section == "lldp":
                if key not in _wifi_rule("LLDP_KEYS"):
                    raise ValueError(key)
                names = {"local port": "local_port", "chassis id": "chassis_id", "sys name": "system_name",
                         "port id": "port_id", "ip": "ip"}
                if key in names:
                    ap["lldp"][names[key]] = value
            elif indent == 4 and section == "radio" and radio is not None and radio["exists"]:
                if key not in _wifi_rule("RADIO_KEYS"):
                    raise ValueError(key)
                if not (ap["capwap_port"] is None and value == "N/A" and key in _wifi_rule("RADIO_UNAVAILABLE_WITHOUT_ENDPOINT")):
                    _radio_value(radio, key, value)
            else:
                raise ValueError(key)
        except ValueError:
            unparsed.append(number)
    for item in records:
        if item["wtp_id"] is not None and item["wtp_id"] != item["serial"]:
            unparsed.append(0)
    return _result(records, unparsed)


def parse_vap_status(text: str) -> dict[str, Any]:
    return _wifi_rule("parse_vap_status")(text)


def parse_scan(text: str) -> dict[str, Any]:
    return _wifi_rule("parse_scan")(text)


def _peaks(value: str) -> list[dict[str, int]]:
    return _wifi_rule("peaks")(value)


def parse_controller_status(text: str) -> dict[str, Any]:
    return _wifi_rule("parse_controller_status")(text)


def parse_controller_statistics(text: str) -> dict[str, Any]:
    return _wifi_rule("parse_controller_statistics")(text)


def parse_rf_analysis(text: str) -> dict[str, Any]:
    return _wifi_rule("parse_rf_analysis")(text)


def _event_time(fields: dict[str, str]) -> str:
    return _wifi_rule("event_time")(fields)


def _field_int(fields: dict[str, str], key: str) -> int | None:
    return _wifi_rule("field_int")(fields, key)


def _event_fields(body: str) -> dict[str, str]:
    return _wifi_rule("event_fields")(body)


def _mac(fields: dict[str, str], key: str) -> str | None:
    return _wifi_rule("mac")(fields, key)


def event_record(fields: dict, index: int) -> dict:
    """Common dated wireless event shape for SSH and REST."""
    if fields.get("subtype") != "wireless" or fields.get("type") != "event":
        raise ValueError("not a wireless event")
    fields = {k: str(v) for k, v in fields.items() if v is not None}
    logdesc = fields.get("logdesc", "")
    unavailable = _wifi_rule("NA")
    reason = _none_if(fields.get("reason", ""), *unavailable)
    classification = classify_logdesc(logdesc, reason or "", fields.get("status", fields.get("authstatus", "")), fields.get("action", ""))
    auth_text = " ".join((logdesc, reason or "", fields.get("action", ""))).lower()
    # Independent of disconnect classification: reason text/codes can describe
    # an authentication failure even when logdesc only says deauthenticated.
    # These reason interpretations are heuristics, not a measured bad-PSK fixture.
    auth_context = any(word in re.sub(r"deauthenticat\w*|disassociat\w*", "", auth_text)
                       for word in ("auth", "associat", "handshake", "sae", "eap"))
    auth_error = any(word in auth_text for word in ("fail", "reject", "denied", "timeout", "invalid", "no longer valid", "unable", "error"))
    authentication_failure = (
        (auth_context and (auth_error or fields.get("status", fields.get("authstatus", "")).lower() in {"failed", "failure", "deny"}))
        or (reason or "").strip() in {"2", "15", "16", "23"})
    from .wifi_common import phy_band
    band = phy_band(fields.get("radioband", "").upper())
    band_source = "radioband" if band else None
    channel = _field_int(fields, "channel")
    # Primary channel numbers shared by 2.4/5 and 6 GHz remain ambiguous.
    # The measured client logs omit radioband, but channels 6, 116, 124 are unambiguous.
    if band is None and channel in {3, 4, 6, 7, 8, 10, 11, 12, 14}:
        band, band_source = "24ghz", "unambiguous_primary_channel"
    elif band is None and channel in {*range(36, 65, 4), *range(100, 145, 4)}:
        band, band_source = "5ghz", "unambiguous_primary_channel"
    return {
                "authentication_failure": authentication_failure, "band": band, "band_source": band_source,
                "index": index, "time": _event_time(fields), "logid": fields.get("logid"),
                "level": fields.get("level"), "logdesc": logdesc,
                "timeline_type": classification.removeprefix("client_"),
                "class": classification,
                "status": fields.get("status", fields.get("authstatus")), "action": _none_if(fields.get("action", ""), *unavailable), "client_mac": (_mac(fields, "stamac") or _mac(fields, "mac")),
                "client_ip": _none_if(fields.get("srcip", ""), *unavailable), "bssid": _mac(fields, "bssid"),
                "ssid": _none_if(fields.get("ssid", ""), *unavailable), "vap": _none_if(fields.get("vap", ""), *unavailable),
                "ap": _none_if(fields.get("ap", fields.get("sndetected", "")), *unavailable),
                "radio": _field_int(fields, "radioid"), "channel": _field_int(fields, "channel"),
                "signal_dbm": _field_int(fields, "signal"), "snr": _field_int(fields, "snr"),
                "reason": reason, "message": fields.get("msg", "")[:200] or None,
                "security": _none_if(fields.get("security", ""), *unavailable),
            }


def parse_events(text: str) -> dict[str, Any]:
    from . import plugin_host
    return plugin_host.triage_call("wifi.parse_events", dict(text=text, event_record=event_record), services=_NO_HOST)


def filter_events_by_mac(text: str, mac: str) -> tuple[str, dict[str, Any]]:
    return _wifi_rule("filter_events_by_mac")(text, mac)


PARSERS: dict[str, Callable[[str], dict[str, Any]]] = {
    "wifi_ap_status": parse_wtp_status,
    "wifi_vap_status": parse_vap_status,
    "wifi_neighbors": parse_scan,
    "wifi_controller_status": parse_controller_status,
    "wifi_controller_statistics": parse_controller_statistics,
    "wifi_rf_analysis": parse_rf_analysis,
    "wifi_events": parse_events,
}


def summarize(query: str, text: str) -> dict[str, Any]:
    return _summarize(query, text, PARSERS)


# Catalyst 9800 operational reads (wireless controller).
_XE_MAC = _c9800.MAC
_XE_SEPARATOR = re.compile(r"-+(?:\s+-+)*")
_XE_AP_EXTENDED_HEADER = (
    r"AP Name\s+Slots\s+AP Model\s+Ethernet MAC\s+Radio MAC\s+Location\s+Country\s+IP Address\s+State"
)
_XE_AP_EXTENDED_ROW = (
    rf"(?P<name>\S+)\s+(?P<slots>\d+)\s+(?P<model>\S+)\s+(?P<ethernet_mac>{_XE_MAC})\s+"
    rf"(?P<radio_mac>{_XE_MAC})\s+(?P<location>.+?)\s+(?P<country>\S+)\s+(?P<ip>\S+)\s+"
    r"(?P<state>Not Registered|\S+)"
)
_XE_AP_JOIN_HEADER = r"Base MAC\s+Ethernet MAC\s+AP Name\s+IP Address\s+Status\s+Last Failure Phase\s+Last Disconnect Reason"
_XE_AP_JOIN_SPLIT = (
    r"Base MAC\s+Ethernet MAC\s+AP Name\s+IP Address\s+Status\s+Last\s+Last",
    r"Failure Phase\s+Disconnect Reason",
)
_XE_AP_JOIN_MAC = rf"(?:{_XE_MAC}|[0-9a-f]{{4}}\.xxxx\.xxxx)"
_XE_TABLES = {
    "c9800_aps": (
        r"AP Name\s+(?:Slots\s+)?AP Model\s+Ethernet MAC\s+Radio MAC\s+State(?:\s+IP Address\s+Location)?",
        rf"(?P<name>\S+)\s+(?:(?P<slots>\d+)\s+)?(?P<model>\S+)\s+(?P<ethernet_mac>{_XE_MAC})\s+"
        rf"(?P<radio_mac>{_XE_MAC})\s+(?P<state>Not Registered|\S+)(?:\s+(?P<ip>\S+)(?:\s+(?P<location>.+))?)?",
        r"Number of APs:\s*(\d+)", r"Global AP (?:Dot1x )?User Name:\s*.*",
    ),
    "c9800_ap_joins": (
        _XE_AP_JOIN_HEADER,
        rf"(?P<radio_mac>{_XE_AP_JOIN_MAC})\s+(?P<ethernet_mac>{_XE_AP_JOIN_MAC})\s+"
        r"(?P<name>\S+)\s+(?P<ip>\S+)\s+(?P<state>Not Joined|Joined)\s+"
        r"(?P<last_failure_phase>\S+)\s+(?P<last_disconnect_reason>.+)",
        r"Number of APs:\s*(\d+)", None,
    ),
    "c9800_radio_24": (
        r"AP Name\s+Mac Address\s+Slot\s+Admin State\s+Oper State\s+Width\s+Txpwr\s+Channel",
        rf"(?P<ap_name>\S+)\s+(?P<mac>{_XE_MAC})\s+(?P<slot>\d+)\s+(?P<admin_state>\S+)\s+"
        r"(?P<oper_state>\S+)\s+(?P<width>\d+|N/A|NA)\s+(?P<tx_power>\S+(?:\s+\(\d+ dBm\))?)\s+"
        r"(?P<channel>\([\d, ]+\)\*?|\((?:Sensor|Monitor)\)|N/A|NA|\d+\*?)",
        None, None,
    ),
    "c9800_radio_5": (
        r"AP Name\s+MAC Address\s+Admin State\s+Operation State\s+Channel\s+TxPower",
        rf"(?P<ap_name>\S+)\s+(?P<mac>{_XE_MAC})\s+(?P<admin_state>\S+)\s+(?P<oper_state>\S+)\s+"
        r"(?P<channel>\d+\*?)\s+(?P<tx_power>\d+\([ *]\))",
        None, None,
    ),
    "c9800_wlans": (
        r"WLAN\s+Profile Name\s+SSID(?:\s+VLAN)?\s+Status",
        r"(?P<wlan_id>\d+)\s+(?P<profile>\S+)\s+(?P<ssid>.+?)(?:\s+(?P<vlan_id>\d+))?\s+(?P<status>UP|DOWN)",
        r"Number of WLANs:\s*(\d+)", None,
    ),
    "c9800_ap_tags": (
        r"AP Name\s+AP Mac\s+Site Tag Name\s+Policy Tag Name\s+RF Tag Name\s+Misconfigured\s+Tag Source",
        rf"(?P<ap_name>\S+)\s+(?P<mac>{_XE_MAC})\s+(?P<site_tag>\S+)\s+(?P<policy_tag>\S+)\s+"
        r"(?P<rf_tag>\S+)\s+(?P<misconfigured>Yes|No)\s+(?P<source>\S+)",
        r"Number of APs:\s*(\d+)", None,
    ),
    "c9800_policy_profiles": (
        r"Policy Profile Name\s+Description\s+Status",
        None, r"Number of Policy Profiles:\s*(\d+)", None,
    ),
    "c9800_exclusions": (
        r" *(?P<mac>MAC Address) +(?P<description>Description) +(?P<reason>Exclusion Reason) +(?P<time>Time Remaining)",
        None, None, r" *Excluded Clients",
    ),
    "c9800_rogue_aps": (
        r"MAC Address\s+Classification\s+State\s+#APs\s+#Clients\s+Last Heard\s+Highest-RSSI-Det-AP\s+RSSI\s+Channel\s+Ch\.Width\s+GHz",
        rf"(?P<mac>{_XE_MAC})\s+(?P<classification>\S+)\s+(?P<state>.+?)\s+(?P<ap_count>\d+)\s+"
        rf"(?P<client_count>\d+)\s+(?P<last_heard>\S+\s+\S+)\s+(?P<detector_mac>{_XE_MAC})\s+"
        r"(?P<rssi>-?\d+)\s+(?P<channel>\d+)\s+(?P<width>\d+)\s+(?P<band>2\.4|5|6)",
        r"Total Number of Rogue APs\s*:\s*(\d+)",
        r"(?:Rogue (?:Location Discovery Protocol|Security Level|on wire Auto-Contain|using our SSID Auto-Contain|AP timeout|init timer)"
        r"|Validate rogue APs against AAA|Valid client on rogue AP Auto-Contain)\s*:\s*.+",
    ),
    "c9800_chassis_rmi": (
        r"Chassis#\s+Role\s+Mac Address\s+Priority\s+Version\s+State\s+IP\s+RMI-IP",
        rf"(?P<local>\*?)(?P<slot>\d+)\s+(?P<role>Active|Standby)\s+(?P<mac>{_XE_MAC})\s+"
        r"(?P<priority>\d+)\s+(?P<hardware_version>\S+)\s+(?P<state>\S+)\s+(?P<ip>\S+)\s+(?P<rmi_ip>\S+)",
        None, rf"Chassis/Stack Mac Address\s*:\s*{_XE_MAC} - Local Mac Address|Mac persistency wait time:\s*\S+|H/W\s+Current",
    ),
}


def _c9800_policy_profile_row(line):
    fields = line.rsplit(maxsplit=1)
    if len(fields) != 2 or not re.fullmatch(r"ENABLED|DISABLED", fields[1], re.I):
        return None
    name_and_description, status = fields
    profile, *description = name_and_description.split(maxsplit=1)
    result = {"profile": profile, "status": status}
    if description:
        result["description"] = description[0]
    return result


def _c9800_exclusion_row(line, columns):
    mac_start, description_start, reason_start, time_start = columns
    if (len(line) <= time_start or "\t" in line or line[:mac_start].strip(" ")
            or any(line[start - 1] != " " for start in columns[1:])):
        return None
    mac = line[mac_start:description_start].rstrip(" ")
    description = line[description_start:reason_start].rstrip(" ")
    reason = line[reason_start:time_start].rstrip(" ")
    remaining = line[time_start:].lstrip(" ")
    if (not re.fullmatch(_XE_MAC, mac, re.I) or description.startswith(" ")
            or not reason or reason.startswith(" ") or not re.fullmatch(r"[0-9]+", remaining)):
        return None
    return {"mac": mac, "description": description, "reason": reason, "remaining_seconds": remaining}


def _c9800_rows(query, lines):
    header, row, count, preamble = _XE_TABLES[query]
    if query == "c9800_radio_5" and any("Oper State" in line for line in lines):
        header, row, _, _ = _XE_TABLES["c9800_radio_24"]
    elif query == "c9800_radio_24" and any("Operation State" in line for line in lines):
        header, row, _, _ = _XE_TABLES["c9800_radio_5"]
    declared = None
    index = 0
    while index < len(lines):
        match = re.fullmatch(count, lines[index]) if count else None
        if match and declared is None:
            declared = int(match[1])
        elif not (preamble and re.fullmatch(preamble, lines[index], re.I)):
            break
        index += 1
    if declared == 0 and index == len(lines):
        return [], True, declared
    if index < len(lines) and query == "c9800_aps" and re.fullmatch(_XE_AP_EXTENDED_HEADER, lines[index], re.I):
        header, row = _XE_AP_EXTENDED_HEADER, _XE_AP_EXTENDED_ROW
    if (query == "c9800_ap_joins" and index + 1 < len(lines)
            and all(re.fullmatch(heading, line) for heading, line in zip(_XE_AP_JOIN_SPLIT, lines[index:index + 2]))):
        header = _XE_AP_JOIN_SPLIT[1]
        index += 1
    if index + 1 >= len(lines):
        return [], False, declared
    heading = re.fullmatch(header, lines[index], re.I)
    if not heading or not _XE_SEPARATOR.fullmatch(lines[index + 1].strip()):
        return [], False, declared
    if query == "c9800_wlans" and " VLAN " not in lines[index]:
        row = row.replace(r"(?:\s+(?P<vlan_id>\d+))?", "")
    columns = (tuple(heading.start(name) for name in ("mac", "description", "reason", "time"))
               if query == "c9800_exclusions" else ())
    records = []
    missing_mac = False
    for line in lines[index + 2:]:
        if columns:
            row_fields = _c9800_exclusion_row(line, columns)
        elif query == "c9800_policy_profiles":
            row_fields = _c9800_policy_profile_row(line)
        else:
            match = re.fullmatch(row, line, re.I)
            row_fields = match.groupdict() if match else None
        if row_fields is None:
            continue
        fields = {name: value for name, value in row_fields.items() if value is not None}
        for field, value in fields.items():
            if field == "mac" or field.endswith("_mac"):
                if not re.fullmatch(_XE_MAC, value, re.I):
                    fields[field] = None
                    missing_mac = True
                else:
                    fields[field] = _c9800.colon_mac(value)
            elif field in {"slots", "slot", "priority", "wlan_id", "vlan_id", "remaining_seconds",
                           "ap_count", "client_count", "rssi"}:
                fields[field] = int(value)
            elif field == "local":
                fields[field] = bool(value)
        records.append(fields)
    complete = (not missing_mac and len(records) == len(lines) - index - 2
                and (count is None or declared == len(records)))
    return records, complete, declared


def _c9800_client_detail(lines):
    fields = {
        "Client MAC Address": "mac", "Client IPv4 Address": "ip", "AP MAC Address": "ap_mac",
        "AP Name": "ap_name", "AP slot": "slot", "Client State": "state", "Policy Profile": "policy_profile",
        "Wireless LAN Id": "wlan_id", "Wireless LAN Name": "wlan", "Wireless LAN Network Name (SSID)": "ssid",
        "Authentication Algorithm": "authentication", "Authentication Method": "authentication_method",
        "WLAN Profile Name": "wlan", "Authentication Key Management": "key_management",
        "FlexConnect Data Switching": "data_switching", "Authorized": "authorized",
        "VLAN": "vlan", "RSSI": "rssi", "Radio Signal Strength Indicator": "rssi",
        "Channel": "channel", "Protocol": "protocol",
    }
    record = {}
    duplicates = set()
    policies = None
    for line in lines:
        if line in {"Local Policies:", "Server Policies:", "Resultant Policies:"}:
            policies = line
            continue
        if line == "Client Statistics:":
            policies = None
            continue
        label, separator, value = line.partition(":")
        key = fields.get(label.strip()) if separator else None
        if not key or not value.strip() or (key == "vlan" and policies in {"Local Policies:", "Server Policies:"}):
            continue
        value = value.strip()
        if key in {"mac", "ap_mac"}:
            if not re.fullmatch(_XE_MAC, value, re.I):
                continue
            value = _c9800.colon_mac(value)
        elif key in {"wlan_id", "slot", "rssi"}:
            match = re.fullmatch(r"(-?\d+)(?: dBm)?" if key == "rssi" else r"(\d+)", value)
            if not match:
                continue
            value = int(match[1])
        if key in record and record[key] != value:
            duplicates.add(key)
        record[key] = value
    for key in duplicates:
        del record[key]
    required = {"mac", "ap_mac", "ap_name", "state", "authentication", "wlan_id", "vlan", "rssi"}
    # Additional IOS XE detail sections and IPv6 continuation lines are reported verbatim by ssh_read.
    # A recognized client remains useful even when a documented excerpt omits RF or VLAN fields.
    incomplete_line = any(line in {".", "...", "[...]", "[…]"} or line.startswith("%") for line in lines)
    return [record] if "mac" in record else [], required <= record.keys() and not incomplete_line, None


def _c9800_load(lines):
    if (len(lines) < 3 or not re.fullmatch(r"WTP-Mac\s+AP-Name\s+Tot-Slots\s+Tot-Clients(?:\s+Slot\d+)+", lines[0])
            or not re.fullmatch(r"(?:Clients\s+Utilisation\(%\)\s*)+", lines[1])
            or not _XE_SEPARATOR.fullmatch(lines[2])):
        return [], False, None
    slots = [int(slot) for slot in re.findall(r"Slot(\d+)", lines[0])]
    records = []
    for line in lines[3:]:
        parts = line.split()
        if len(parts) != 4 + 2 * len(slots) or not re.fullmatch(_XE_MAC, parts[0], re.I):
            continue
        name, total_slots, total_clients = parts[1:4]
        if not (total_slots.isdecimal() and total_clients.isdecimal()
                and all(value.isdecimal() or value == "NA" for value in parts[4:])):
            continue
        radios = [{"slot": slot, "clients": int(clients), "utilization_percent": int(usage)}
                  for slot, clients, usage in zip(slots, parts[4::2], parts[5::2])
                  if clients.isdecimal() and usage.isdecimal() and 0 <= int(usage) <= 100]
        records.append(dict(mac=_c9800.colon_mac(parts[0]), ap_name=name, total_slots=int(total_slots),
                            total_clients=int(total_clients), radios=radios))
    complete = len(records) == len(lines) - 3 and all(
        row["total_slots"] == len(row["radios"]) and row["total_clients"] == sum(r["clients"] for r in row["radios"])
        for row in records)
    return records, complete, None


_C9800_PSK_COUNTER = re.compile(
    r"(?m)^([ \t]*)(Wrong PSK|EasyPSK PSK mismatch error|PSK failure|PSK mode failure)([ \t]*:[ \t]*[0-9]+[ \t]*\r?)$"
)


def c9800_preserve_numeric_counters(output):
    """Keep these documented numeric counter labels distinct from any credential fields."""
    return _C9800_PSK_COUNTER.sub(lambda match: match[1] + match[2].replace(" ", "_") + match[3], output)


def _c9800_counters(query, lines):
    details = query == "c9800_client_stats"
    heading = r"Total Number of Clients\s*:\s*(\d+)" if details else r"Total client delete reasons"
    match = re.fullmatch(heading, lines[0], re.I) if lines else None
    if match is None:
        return [], False, None
    total = int(match[1]) if details else None
    records = []
    section = None
    unknown = False
    for line in lines[1:]:
        if _XE_SEPARATOR.fullmatch(line) or re.fullmatch(r"Protocol\s+Client Count", line):
            continue
        if not details and line == "PC Analytics stats:":
            section = None
            continue
        if line in {"Protocol Statistics", "Controller deletes", "AP Deletes", "Informational Delete Reason",
                    "Client initiate delete"} or (not details and re.fullmatch(r"Report Type\s+(?:Processed|Dropped) Reports", line)):
            section = line
            continue
        name, _, count = line.partition(":")
        count = count.strip()
        if not name or not count.isdecimal() or section is None:
            unknown = True
            continue
        records.append(dict(section=section, name=name.rstrip(), count=int(count)))
    if details:
        complete = bool(records) and total == sum(row["count"] for row in records if row["section"] == "Protocol Statistics")
    else:
        complete = {"Controller deletes", "AP Deletes"} <= {row["section"] for row in records}
    return records, complete and not unknown, total


def _c9800_redundancy(lines):
    system, active, peer = {}, {}, {}
    sections = {"Redundant System Information :": system, "Current Processor Information :": active,
                "Peer Processor Information :": peer}
    destination = None
    for line in lines:
        if line in sections:
            destination = sections[line]
        elif destination is not None and " = " in line:
            key, value = line.split(" = ", 1)
            destination[key.strip()] = value.strip()
    if not system:
        return [], False, None
    mode = {key: system.get(label) for key, label in (
        ("hardware_mode", "Hardware Mode"), ("configured_mode", "Configured Redundancy Mode"),
        ("operating_mode", "Operating Redundancy Mode"), ("communications", "Communications"))}
    processors = []
    for role, values, location in (("active", active, "Active Location"), ("standby", peer, "Standby Location")):
        slot = re.fullmatch(r"slot (\d+)", values.get(location, ""))
        image = re.search(r", Version ([^, ]+)", values.get("Image Version", ""))
        if slot and image and values.get("Current Software state"):
            processors.append(dict(role=role, slot=int(slot[1]), version=image[1], state=values["Current Software state"]))
    return [{**mode, "processors": processors}], all(mode.values()) and len(processors) == 2, None


def _c9800_tag_detail(lines):
    tags = {}
    bindings = []
    section = None
    unknown = False
    for line in lines:
        if _XE_SEPARATOR.fullmatch(line):
            continue
        if line in {"Policy tag mapping", "Site tag mapping", "RF tag mapping"}:
            section = line
            continue
        if (re.fullmatch(r"Tag Type\s+Tag Name", line) or
                re.fullmatch(r"WLAN Profile Name\s+Policy Name\s+VLAN\s+Central Switching\s+IPv4 ACL\s+IPv6 ACL", line)):
            continue
        identity = re.fullmatch(r"(AP Name|AP Mac)\s*:\s*(\S+)", line)
        tag = re.fullmatch(r"(Policy Tag|RF Tag|Site Tag)\s+(\S+)", line)
        if identity:
            tags[identity[1]] = identity[2]
        elif tag and section is None:
            tags[tag[1]] = tag[2]
        elif section == "Policy tag mapping":
            mapping = re.fullmatch(r"(\S+)\s+(\S+)\s+(\S+)\s+(ENABLED|DISABLED)\s+"
                                   r"(Not Configured|\S+)\s+(Not Configured|\S+)", line)
            if mapping:
                wlan, profile, vlan, switching, _, _ = mapping.groups()
                bindings.append(dict(wlan=wlan, policy_profile=profile, vlan=vlan,
                                     central_switching=switching == "ENABLED"))
            else:
                unknown = True
        elif section in {"Site tag mapping", "RF tag mapping"} and ":" in line:
            label, _, value = line.partition(":")
            tags[label.strip()] = value.strip()
        else:
            unknown = True
    if "AP Name" not in tags or not re.fullmatch(_XE_MAC, tags.get("AP Mac", ""), re.I):
        return [], False, None
    record = {"name": tags.pop("AP Name"), "mac": _c9800.colon_mac(tags.pop("AP Mac")),
              "tags": tags, "bindings": bindings}
    complete = {"Policy Tag", "Site Tag", "RF Tag"} <= tags.keys() and section == "RF tag mapping"
    return [record], complete and not unknown, None


def summarize_c9800(query, output, *, status="ok"):
    """Normalize the supported displays without treating unrecognized output as an empty inventory."""
    if query == "c9800_exclusions":
        # Preserve horizontal offsets so malformed rows cannot merge the two text columns.
        lines = [line.rstrip(" ") for line in output.splitlines() if line.strip()]
    else:
        lines = [line.strip() for line in output.splitlines() if line.strip()]
    if query == "c9800_clients":
        count, rows, complete = _c9800.client_summary(output)
    elif query in _XE_TABLES:
        rows, complete, count = _c9800_rows(query, lines)
    elif query == "c9800_client_detail":
        rows, complete, count = _c9800_client_detail(lines)
    elif query == "c9800_ap_tag_detail":
        rows, complete, count = _c9800_tag_detail(lines)
    elif query == "c9800_ap_load":
        rows, complete, count = _c9800_load(lines)
    elif query in {"c9800_client_stats", "c9800_client_deletes"}:
        rows, complete, count = _c9800_counters(query, lines)
    else:
        rows, complete, count = _c9800_redundancy(lines)
    complete = bool(complete and status == "ok" and not _c9800.PAGER.search(output))
    return {"records": rows, "reported_count": count, "complete": complete,
            "status": "ok" if complete else "incomplete"}


def c9800_ap(client, aps):
    """Use the controller AP name and cross-check the radio MAC whenever the client detail reports it."""
    matches = [ap for ap in aps if ap["name"] == client.get("ap_name")
               and (client.get("ap_mac") is None or ap["radio_mac"] == client["ap_mac"])]
    return matches[0] if len(matches) == 1 else None
