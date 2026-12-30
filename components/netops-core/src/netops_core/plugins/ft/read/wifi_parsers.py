"""FortiOS wireless-controller parsers behind the Helper reads: the access point status, the event record and the table of
the parsers by query.

The grammar and the other parsers are in `wifi`. The role passes what it shares with the other wireless systems: its line
split, the band of a PHY mode and its own table of the parsers."""

from __future__ import annotations

import re
from types import SimpleNamespace
from typing import Any, Callable

from netops_core.read.wifi import _lines, _local_time, _none_if, _result, _split
from netops_core.read.wifi import summarize as _summarize

# The rest of the wireless parsers, so that the role finds all of them in one module.
from .wifi import (  # noqa: F401
    _AP_KEYS, _LLDP_KEYS, _NA, _RADIO_KEYS, _RADIO_UNAVAILABLE_WITHOUT_ENDPOINT, _WTP_HEADER, _WTP_WITHOUT_ENDPOINT,
    _event_fields, _event_time, _field_int, _mac, _new_radio, _peaks, _radio_value, filter_events_by_mac,
    fortios_station_signal, fortios_wtp_count, parse_controller_statistics, parse_controller_status,
    parse_rf_analysis, parse_scan, parse_vap_status,
)


def parse_wtp_status(text: str, *, _split=_split, check_uplink=False) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    ap: dict[str, Any] | None = None
    section = "ap"
    radio: dict[str, Any] | None = None
    for number, line in enumerate(_lines(text), 1):
        if not line.strip():
            continue
        head = _WTP_HEADER.fullmatch(line)
        if match := head or _WTP_WITHOUT_ENDPOINT.fullmatch(line):
            ap = {"serial": match[1], "wtp_id": None, "name": None, "ip": head[3] if head else None,
                  "capwap_port": int(head[4]) if head else None,
                  "state": None, "version": None, "board_mac": None, "join_time": None, "join_time_note": "SSH wall clock has no timezone; use wifi_aps_live for UTC join time", "uptime_s": None,
                  "last_failure": None, "vdom": None, "lldp": None, "radios": []}
            seen = set()
            records.append(ap)
            section, radio = "ap", None
            continue
        pair = _split(line)
        if ap is None or pair is None:
            unparsed.append(number)
            continue
        indent, key, value = pair
        # Ambiguity invalidates only the optional uplink, never the existing WTP display or RF data.
        if check_uplink:
            identity = indent == 4 and section == "ap" and key in {
                "wtp-id", "local-ip-addr", "board-mac", "connection-state"}
            if identity or (indent == 4 and section == "lldp") or (indent == 2 and key == "LLDP"):
                if (key in seen or (key == "LLDP" and value != "enabled (total 1)")
                        or (key == "local-ip-addr" and ap["ip"] and value != ap["ip"])):
                    ap["_ambiguous_uplink"] = True
                seen.add(key)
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
                if key not in _AP_KEYS:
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
                if key not in _LLDP_KEYS:
                    raise ValueError(key)
                names = {"local port": "local_port", "chassis id": "chassis_id", "sys name": "system_name",
                         "port id": "port_id", "ip": "ip"}
                if key in names:
                    ap["lldp"][names[key]] = value
            elif indent == 4 and section == "radio" and radio is not None and radio["exists"]:
                if key not in _RADIO_KEYS:
                    raise ValueError(key)
                if not (ap["capwap_port"] is None and value == "N/A" and key in _RADIO_UNAVAILABLE_WITHOUT_ENDPOINT):
                    _radio_value(radio, key, value)
            else:
                raise ValueError(key)
        except ValueError:
            unparsed.append(number)
    for item in records:
        if item["wtp_id"] is not None and item["wtp_id"] != item["serial"]:
            unparsed.append(0)
    return _result(records, unparsed)


def classify_logdesc(logdesc: str, reason: str = "", status: str = "", action: str = "") -> str:
    """Event class from the log description; only descriptions measured on the device are certain."""
    text = " ".join((logdesc, reason, status, action)).lower()
    if text.startswith("rogue ap") or "rogue" in text:
        return "rogue_ap"
    error = any(word in text for word in ("fail", "reject", "denied", "timeout", "no server response", "invalid", "unable", "error")) or status.lower() in {"failed", "failure", "deny"}
    if "dhcp" in text:
        return "client_error" if error or re.search(r"\bnak\b", text) else "client_dhcp"
    if not any(word in text for word in ("client", "station", "auth", "handshake")):
        return "other"
    if any(word in text for word in ("disassociat", "deauthenticat", "disconnect", "left", "removed", "deleted")):
        return "client_disconnect"
    if error:
        return "client_error"
    if "roam" in text:
        return "client_roam"
    if any(word in text for word in ("associat", "authenticat", "connected", "joined", "ip address", "added", "handshake succeeded", "handshake successful", "handshake completed")):
        return "client_connect"
    return "client_other"


def event_record(fields: dict, index: int, *, phy_band) -> dict:
    """Common dated wireless event shape for SSH and REST."""
    if fields.get("subtype") != "wireless" or fields.get("type") != "event":
        raise ValueError("not a wireless event")
    fields = {k: str(v) for k, v in fields.items() if v is not None}
    logdesc = fields.get("logdesc", "")
    unavailable = _NA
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


def parse_events(text: str, *, plugin_host, event_record) -> dict[str, Any]:
    return plugin_host.triage_call("wifi.parse_events", dict(text=text, event_record=event_record),
                                   services=SimpleNamespace(host=None))


# The parser of every query; the role composes its table from its functions of the same names.
PARSERS: dict[str, Callable[[str], dict[str, Any]]] = {
    "wifi_ap_status": parse_wtp_status,
    "wifi_vap_status": parse_vap_status,
    "wifi_neighbors": parse_scan,
    "wifi_controller_status": parse_controller_status,
    "wifi_controller_statistics": parse_controller_statistics,
    "wifi_rf_analysis": parse_rf_analysis,
    "wifi_events": parse_events,
}


def summarize(query: str, text: str, *, parsers) -> dict[str, Any]:
    return _summarize(query, text, parsers)
