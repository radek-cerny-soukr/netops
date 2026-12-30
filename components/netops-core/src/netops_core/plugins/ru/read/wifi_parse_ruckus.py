"""Normalised records of the Ruckus Unleashed `show` reads.

Every parser returns {"records": [...], "unparsed": [line numbers]}: a line the parser does not
recognise is reported, never guessed. Device text is untrusted data; values are only matched and
converted, never evaluated.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
import re
from typing import Any, Callable

from netops_core.read.wifi import _MAC, _MAC_RE, _lines, _result

from ..disclosure.sanitize_ruckus import RUCKUS_CONFIG_SECTIONS


# --- Ruckus Unleashed `show` reads, measured on R610 on Ruckus Unleashed 200.15.6.212.27 ----------
#
# The output is an indented tree of `Section:` lines and `Key= value` (or `Key = value`) lines. A line that is
# neither (outside an event message) is reported as unparsed. Only listed fields are copied into records, so a
# configuration value such as a WLAN passphrase never reaches a record even when the device printed it.

# The tested R610 firmware in the five-part spelling Ruckus uses (release and build; `show sysinfo` prints them as
# `Version= <release> build <build>`).
RUCKUS_R610_RELEASE, RUCKUS_R610_BUILD = "200.15.6.212.27".rsplit(".", 1)
RUCKUS_NOT_FOUND = re.compile(r"(?m)^[ \t]*The entry '[^'\r\n]*' could not be found\. Please check the spelling, and then try again\.[ \t]*$")
_RUCKUS_EVENTS = "Last 300 Events/Activities"
_RUCKUS_REDACTED = re.compile(r"<REDACTED>|\[REDACTED\]|<REDACTED:credential#[1-9][0-9]*>|<PRIVATE-KEY-REDACTED>")
_RUCKUS_COUNT = re.compile(r"(\d+) pkts(?: / (\d+) bytes)?")


def _ruckus_items(text: str) -> list[tuple[int, int, str, str | None]]:
    """(line number, indent, key or text, value; None for a section heading, "" marker for free text)."""
    items: list[tuple[int, int, str, str | None]] = []
    for number, line in enumerate(_lines(text), 1):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if not items and body.startswith("show "):
            continue  # the device echo of the command
        key, separator, value = body.partition("=")
        if separator and key.strip():
            items.append((number, indent, key.strip(), value.strip()))
        elif body.endswith(":"):
            items.append((number, indent, body[:-1].strip(), None))
        elif _RUCKUS_REDACTED.search(body):
            # A secret line the redaction rewrote without its `=` (e.g. `Secret= x` -> `[REDACTED]`): a hidden
            # value, not unreadable text; parsers ignore it like any other unlisted field.
            items.append((number, indent, body, "<REDACTED>"))
        else:
            items.append((number, indent, body, "\0"))
    return items


def _ruckus_walk(text: str):
    """Yield (line number, section path, key, value) with the enclosing section headings of every line."""
    stack: list[tuple[int, str]] = []
    for number, indent, key, value in _ruckus_items(text):
        while stack and stack[-1][0] >= indent:
            stack.pop()
        path = tuple(name for _, name in stack)
        if value is None:
            stack.append((indent, key))
        yield number, path, key, value


def _r_int(value: str | None) -> int | str | None:
    if value in (None, ""):
        return None
    return int(value) if re.fullmatch(r"\d{1,12}", value) else value


def _r_text(value: str | None) -> str | None:
    return value if value else None


def _r_mac(value: str | None) -> str | None:
    if not value:
        return None
    if _MAC_RE.fullmatch(value) is None:
        raise ValueError(value)
    return value.lower()


def _r_bool(value: str | None) -> bool | None:
    lowered = (value or "").lower()
    if lowered in ("yes", "enabled", "true"):
        return True
    if lowered in ("no", "disabled", "false"):
        return False
    return None


def _r_time(value: str | None) -> str | None:
    if not value:
        return None
    return datetime.strptime(value, "%Y/%m/%d %H:%M:%S").isoformat()


def _r_band(radio: str) -> str | None:
    """`Radio a/n` (also a/n/ac) is the 5 GHz radio, `Radio b/g/n` the 2.4 GHz radio of the AP listing."""
    if radio.startswith("a/") or radio == "a":
        return "5g"
    if radio.startswith("b/g"):
        return "2.4g"
    return None


_RUCKUS_EVENT_FIELDS = {"Date/Time": ("time", _r_time), "Severity": ("severity", _r_text), "User": ("user", _r_text)}
_RUCKUS_EVENT_LABEL = re.compile(r"(" + "|".join(_RUCKUS_EVENT_FIELDS) + r")(?=[: \t]|$)")


def _ruckus_events(walk_items: list[tuple[int, tuple[str, ...], str, str | None]],
                   lines: list[str]) -> tuple[list[dict[str, Any]], list[int]]:
    """Events of a `Last 300 Events/Activities` block: one per `Activity:` directly under the block.

    Inside an activity the leading `Date/Time`, `Severity` and `User` lines are fields (each once, before the
    message). A malformed field delimiter in the header is reported without starting the message. Other
    lines are message text as printed, including when they contain `=` or end with a colon. A line outside
    an activity or a field the parser cannot read is
    reported as unparsed.
    """
    events: list[dict[str, Any]] = []
    seen: set[str] = set()
    unparsed: list[int] = []
    start = None

    def finish_event():
        if start is None:
            return
        event = events[-1]
        if re.fullmatch(r"Activities\s*=", event["message"] or ""):
            event["message"] = None
        if not event["message"] or seen != _RUCKUS_EVENT_FIELDS.keys():
            unparsed.append(start)

    for number, path, key, value in walk_items:
        if not path and value is None and key == _RUCKUS_EVENTS:
            continue  # the block heading itself (client detail passes it along)
        if value is None and key in {"Activity", "Activitiy"} and path == (_RUCKUS_EVENTS,):
            finish_event()
            events.append({"time": None, "severity": None, "user": None, "message": None})
            seen = set()
            start = number
            continue
        if not events or len(path) < 2:
            unparsed.append(number)
            continue
        event = events[-1]
        if value not in (None, "\0") and key in _RUCKUS_EVENT_FIELDS and key not in seen and event["message"] is None:
            seen.add(key)
            name, convert = _RUCKUS_EVENT_FIELDS[key]
            try:
                event[name] = convert(value)
                if key != "User" and event[name] is None:
                    unparsed.append(number)
            except ValueError:
                unparsed.append(number)
            continue
        text = lines[number - 1].strip()
        label = _RUCKUS_EVENT_LABEL.match(text)
        if event["message"] is None and label and label[1] not in seen:
            seen.add(label[1])
            unparsed.append(number)
            continue
        event["message"] = text if event["message"] is None else event["message"] + " " + text
    finish_event()
    return events, unparsed


_CLIENT_FIELDS = {
    "Mac Address": ("mac", _r_mac), "OS/Type": ("os_type", _r_text), "Host Name": ("hostname", _r_text),
    "User/IP": ("ip", _r_text), "Role": ("role", _r_text), "Access Point": ("ap_mac", _r_mac),
    "BSSID": ("bssid", _r_mac), "Connect Since": ("connected_since", _r_time), "Auth Method": ("auth_method", _r_text),
    "WLAN": ("wlan", _r_text), "VLAN": ("vlan_id", _r_int), "Channel": ("channel", _r_int),
    "Radio": ("radio", _r_text), "Signal": ("signal", _r_int), "Status": ("status", _r_text),
}
_CLIENT_COUNTERS = {
    "Received from client": ("rx_packets", "rx_bytes"), "Transmitted to client": ("tx_packets", "tx_bytes"),
    "Tx. drops due to retry failure": ("tx_retry_fail_drops", None),
}


def _new_client() -> dict[str, Any]:
    record: dict[str, Any] = {name: None for name, _ in _CLIENT_FIELDS.values()}
    for packets, octets in _CLIENT_COUNTERS.values():
        record[packets] = None
        if octets:
            record[octets] = None
    return record


def parse_ruckus_clients(text: str) -> dict[str, Any]:
    """`show current-active-clients all|mac <mac>`: one record per client and the events listed after them."""
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    event_items = []
    headings = 0
    for number, path, key, value in _ruckus_walk(text):
        if path[:1] == (_RUCKUS_EVENTS,) or (not path and key == _RUCKUS_EVENTS):
            event_items.append((number, path, key, value))
            continue
        if value is None:
            if key == "Clients":
                records.append(_new_client())
            elif key == "Current Active Clients" and not path:
                headings += 1
            else:
                unparsed.append(number)
            continue
        if not records or "Clients" not in path or value == "\0":
            unparsed.append(number)
            continue
        try:
            if key in _CLIENT_FIELDS:
                name, convert = _CLIENT_FIELDS[key]
                records[-1][name] = convert(value)
            elif key in _CLIENT_COUNTERS:
                found = _RUCKUS_COUNT.fullmatch(value)
                if found is None:
                    raise ValueError(value)
                packets, octets = _CLIENT_COUNTERS[key]
                records[-1][packets] = int(found.group(1))
                if octets:
                    records[-1][octets] = int(found.group(2)) if found.group(2) else None
        except ValueError:
            unparsed.append(number)
    events, event_unparsed = _ruckus_events(event_items, _lines(text))
    per_ap: dict[str, int] = {}
    per_wlan: dict[str, int] = {}
    for record in records:
        if record["ap_mac"]:
            per_ap[record["ap_mac"]] = per_ap.get(record["ap_mac"], 0) + 1
        if record["wlan"]:
            per_wlan[record["wlan"]] = per_wlan.get(record["wlan"], 0) + 1
    return _result(records, sorted(unparsed + event_unparsed), client_count=len(records),
                   clients_per_ap=per_ap, clients_per_wlan=per_wlan, events=events,
                   incomplete=headings != 1 or any(not row["mac"] for row in records))


def client_snapshot(text: str) -> dict[str, Any]:
    """Keep the original fields and expose the snapshot aliases for the AP and SSID."""
    parsed = parse_ruckus_clients(text)
    rows = [{**row, "ap": row["ap_mac"], "ssid": row["wlan"]} for row in parsed["records"]]
    complete = not parsed["incomplete"] and not parsed["unparsed_count"]
    status = ("ok" if rows else "empty") if complete else "incomplete"
    return {"ok": complete, "status": status, "records": rows}


def parse_ruckus_access_points(text: str, *, allow_empty: bool = False, keep_unparsed: bool = False) -> dict[str, Any]:
    """`show ap all|mac <mac>|devname <name>`: identity, radios (channel, width, power) and LAN ports per AP."""
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    headings = []
    for number, path, key, value in _ruckus_walk(text):
        if value is None:
            headings.append((path, key))
            if path == ("AP", "ID") and key.isdigit():
                records.append({"mac": None, "name": None, "model": None, "role": None, "approved": None,
                                "location": None, "ip": None, "gateway": None, "mesh": None,
                                "netmask": None, "ip_mode": None, "protocol_mode": None, "lldp_status": None,
                                "radios": [], "lan_ports": []})
            elif records and key.startswith("Radio ") and len(path) == 3:
                radio = key[len("Radio "):]
                records[-1]["radios"].append({"radio": radio, "band": _r_band(radio), "channel": None,
                                              "width_mhz": None, "tx_power": None, "wlan_enabled": None})
            elif records and path[3:] == ("LAN Port",) and key.isdigit():
                records[-1]["lan_ports"].append({"port": int(key), "interface": None, "logical_link": None,
                                                 "physical_link": None, "label": None, "dot1x": None})
            elif not path[:2] == ("AP", "ID") and key not in ("AP", "ID"):
                unparsed.append(number)
            continue
        if not records or value == "\0" or len(path) < 3:
            unparsed.append(number)
            continue
        ap, section = records[-1], path[3:]
        try:
            if not section:
                field = {"MAC Address": "mac", "Device Name": "name", "Model": "model", "Device Role": "role",
                         "Location": "location"}.get(key)
                if field == "mac":
                    ap["mac"] = _r_mac(value)
                elif field:
                    ap[field] = _r_text(value)
                elif key == "Approved":
                    ap["approved"] = _r_bool(value)
                elif key == "PoE Mode":
                    ap["poe_mode"] = _r_text(value)
            elif section[0].startswith("Radio ") and ap["radios"]:
                radio = ap["radios"][-1]
                if key == "Channel":
                    radio["channel"] = _r_int(value)
                elif key == "Channelization":
                    radio["width_mhz"] = _r_int(value)
                elif key == "Tx. Power":
                    radio["tx_power"] = _r_text(value)
                elif key == "WLAN Services enabled":
                    radio["wlan_enabled"] = _r_bool(value)
            elif section == ("Network Setting",):
                # wireless path: management values as the AP prints them; no management VLAN is printed here.
                field = {"IP Address": "ip", "Gateway": "gateway", "Netmask": "netmask",
                         "Device IP Settings": "ip_mode", "Protocol mode": "protocol_mode"}.get(key)
                if field:
                    ap[field] = _r_text(value)
            elif section == ("Mesh",) and key == "Status":
                ap["mesh"] = _r_text(value)
            elif section == ("LLDP",) and key == "Status":
                ap["lldp_status"] = _r_text(value)
            elif section[0] == "LAN Port" and len(section) == 2 and ap["lan_ports"]:
                port = ap["lan_ports"][-1]
                field = {"Interface": "interface", "LogicalLink": "logical_link", "PhysicalLink": "physical_link",
                         "Label": "label", "Dot1x": "dot1x"}.get(key)
                if field:
                    port[field] = " ".join(value.split()) or None
        except ValueError:
            unparsed.append(number)
    empty_listing = allow_empty and (
        not headings or headings == [((), "AP"), (("AP",), "ID")])
    return _result(records, unparsed, ap_count=len(records), source=text if keep_unparsed else None,
                   incomplete=(not records and not empty_listing) or any(not row["mac"] for row in records))


def _ruckus_ap_inventory(text: str, *, keep_unparsed: bool = False) -> dict[str, Any]:
    return parse_ruckus_access_points(text, allow_empty=True, keep_unparsed=keep_unparsed)


def parse_ruckus_ethinfo(text: str, *, keep_unparsed: bool = False) -> dict[str, Any]:
    """`show ethinfo`: the Ethernet ports of the device the CLI runs on (the master AP).

    One record per `Port N:` with interface, MAC, physical link and speed as printed. The output names no VLAN,
    tagging or LLDP neighbour, so none is stated.
    """
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    for number, path, key, value in _ruckus_walk(text):
        if value is None:
            found = re.fullmatch(r"Port +(\d+)", key)
            if found and path == ("System Ethernet Overview",):
                records.append({"port": int(found.group(1)), "interface": None, "mac": None, "physical_link": None,
                                "speed": None})
            elif not (key == "System Ethernet Overview" and not path):
                unparsed.append(number)
            continue
        if not records or value == "\0" or len(path) != 2:
            unparsed.append(number)
            continue
        try:
            field = {"Interface": "interface", "Physical Link": "physical_link", "Speed": "speed"}.get(key)
            if key == "MAC Address":
                records[-1]["mac"] = _r_mac(value)
            elif field:
                records[-1][field] = _r_text(value)
            else:
                unparsed.append(number)
        except ValueError:
            unparsed.append(number)
    # `partial_ports`: ports printed without interface name or physical link state. On its own the read stays
    # incomplete then; wifi_triage judges only the AP uplink port (an unused LAN port may print no link).
    partial = [row["interface"] or "port %d" % row["port"] for row in records
               if not (row["interface"] and row["physical_link"])]
    return _result(records, unparsed, port_count=len(records), partial_ports=partial,
                   source=text if keep_unparsed else None,
                   incomplete=not records or bool(partial))


_WLAN_FIELDS = {
    "NAME": "name", "SSID": "ssid", "Description": "description", "Type": "type", "Authentication": "authentication",
    "Encryption": "encryption", "Wlan Bind": "band", "L2/MAC": "l2_mac_acl",
}


def parse_ruckus_wlans(text: str) -> dict[str, Any]:
    """`show wlan all|name <name>`: the operational summary of every WLAN (SSID, VLAN, band, service state)."""
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    for number, path, key, value in _ruckus_walk(text):
        if value is None:
            if path == ("WLAN Service", "ID") and key.isdigit():
                records.append({"id": int(key), **{name: None for name in _WLAN_FIELDS.values()},
                                "vlan_id": None, "dynamic_vlan": None, "service_enabled": None, "hidden": None,
                                "max_clients": None, "dhcp_relay_enabled": None})
            elif not path[:2] == ("WLAN Service", "ID") and key not in ("WLAN Service", "ID"):
                unparsed.append(number)
            continue
        if not records or value == "\0" or len(path) < 3:
            unparsed.append(number)
            continue
        if len(path) != 3:
            continue
        wlan = records[-1]
        if key == "Wlan Bind":
            wlan["band"] = {"2g": "2.4g", "5g": "5g"}.get(value, _r_text(value))
        elif key in _WLAN_FIELDS:
            wlan[_WLAN_FIELDS[key]] = _r_text(value)
        elif key == "VLAN-ID":
            wlan["vlan_id"] = _r_int(value)
        elif key == "DHCP relay":
            wlan["dhcp_relay_enabled"] = _r_bool(value)
            if wlan["dhcp_relay_enabled"] is None:
                unparsed.append(number)
        elif key == "Dynamic VLAN":
            wlan["dynamic_vlan"] = _r_bool(value)
        elif key == "Service":
            wlan["service_enabled"] = _r_bool(value)
        elif key == "Closed System":
            wlan["hidden"] = _r_bool(value)
        elif key == "Max. Clients":
            wlan["max_clients"] = _r_int(value)
    return _result(records, unparsed, wlan_count=len(records))


_PERFORMANCE_FIELDS = {
    "Estimated Capacity": "estimated_capacity", "Downlink": "downlink", "Uplink": "uplink",
    "RF pollution": "rf_pollution", "Authorized clients": "authorized_clients", "Other APs": "other_aps",
}
_STATION_FIELDS = ("estimated_capacity", "downlink", "uplink")


def parse_ruckus_performance(text: str) -> dict[str, Any]:
    """`show performance ap-radio2-4|ap-radio5|station mac <mac>`: the counters the device prints, unconverted.

    Units of capacity/downlink/uplink are not printed by the device and are therefore not stated here. On Ruckus
    Unleashed 200.15.6.212.27 the AP radio reads sometimes answer with the header and MAC only (measured 2026-11-17,
    a repeat seconds later had the counters): such a record keeps its counters None, `counters_reported` False and
    the result `incomplete` True, so an empty answer is never read as zero traffic.
    """
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    for number, path, key, value in _ruckus_walk(text):
        if value is None:
            if key.startswith("Radio ") and path[:1] == ("AP performance",):
                radio = key[len("Radio "):]
                records.append({"mac": None, "radio": radio, "band": _r_band(radio),
                                **{name: None for name in _PERFORMANCE_FIELDS.values()}})
            elif key == "Station performance":
                records.append({"mac": None, "radio": None, "band": None,
                                **{name: None for name in _PERFORMANCE_FIELDS.values() if name in _STATION_FIELDS}})
            elif not (key == "AP performance" or (path == ("AP performance",) and key.isdigit())):
                unparsed.append(number)
            continue
        if not records or value == "\0":
            unparsed.append(number)
            continue
        try:
            if key == "MAC Address":
                records[-1]["mac"] = _r_mac(value)
            elif key in _PERFORMANCE_FIELDS and _PERFORMANCE_FIELDS[key] in records[-1]:
                records[-1][_PERFORMANCE_FIELDS[key]] = _r_int(value)
            else:
                unparsed.append(number)
        except ValueError:
            unparsed.append(number)
    for record in records:
        record["counters_reported"] = any(record[name] is not None for name in _PERFORMANCE_FIELDS.values()
                                          if name in record)
    return _result(records, unparsed, incomplete=not records or not all(item["counters_reported"] for item in records))


_ROGUE_FIELDS = {
    "Mac Address": ("mac", _r_mac), "Channel": ("channel", _r_int), "Radio": ("radio", _r_text),
    "Type": ("type", _r_text), "Encryption": ("encryption", _r_text), "SSID": ("ssid", _r_text),
    "Last Detected": ("last_detected", _r_time),
}
_ROGUE_LISTS = {"Current Active Rogue Devices": "active", "Known/Recognized Rogue Devices": "known",
                "User Blocked Rogue Devices": "blocked"}


def parse_ruckus_rogues(text: str) -> dict[str, Any]:
    """`show rogue-devices`: rogue APs per list (active, known/recognized, user blocked)."""
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    headings: list[str] = []
    seen: set[str] = set()
    sizes = dict.fromkeys(_ROGUE_LISTS.values(), 0)
    incomplete = False
    for number, path, key, value in _ruckus_walk(text):
        if value is None:
            if key in _ROGUE_LISTS and not path:
                headings.append(key)
            elif key == "Rogue Devices" and len(path) == 1 and path[0] in _ROGUE_LISTS:
                incomplete |= bool(records) and seen != _ROGUE_FIELDS.keys()
                bucket = _ROGUE_LISTS[path[0]]
                records.append({"list": bucket, **{name: None for name, _ in _ROGUE_FIELDS.values()}})
                sizes[bucket] += 1
                seen = set()
            else:
                unparsed.append(number)
            continue
        if (not records or len(path) != 2 or path[-1] != "Rogue Devices" or path[0] not in _ROGUE_LISTS
                or value == "\0" or key not in _ROGUE_FIELDS or key in seen):
            unparsed.append(number)
            continue
        seen.add(key)
        name, convert = _ROGUE_FIELDS[key]
        try:
            records[-1][name] = convert(value)
        except ValueError:
            unparsed.append(number)
    incomplete |= headings != list(_ROGUE_LISTS) or (bool(records) and seen != _ROGUE_FIELDS.keys())
    incomplete |= any(not item["mac"] for item in records)
    return _result(records, unparsed, active_count=sizes["active"], known_count=sizes["known"],
                   blocked_count=sizes["blocked"], incomplete=incomplete)


def parse_ruckus_events(text: str, *, keep_unparsed: bool = False) -> dict[str, Any]:
    """`show events` and `show events-activities`: retained records, newest first."""
    items = list(_ruckus_walk(text))
    headings = sum(not path and value is None and key == _RUCKUS_EVENTS for _, path, key, value in items)
    unparsed = [number for number, path, key, value in items
                if not path and not (value is None and key == _RUCKUS_EVENTS)]
    events, event_unparsed = _ruckus_events([item for item in items if item[1]], _lines(text))
    return _result(events, sorted(set(unparsed + event_unparsed)), source=text if keep_unparsed else None,
                   incomplete=headings != 1 or len(events) > 300)


_MESH_HEADER = re.compile(r"Mesh Topology\([^()]+\):")
_MESH_MEMBER = re.compile(rf"(Root|Mesh) Access Points\s*=\s*({_MAC})")
_MESH_SIGNAL = re.compile(r"Signal \(dB\) Downlink\s*=\s*(-?\d+)?\s*/\s*Uplink\s*=\s*(-?\d+)?")


def parse_ruckus_mesh(text: str, *, keep_unparsed: bool = False) -> dict[str, Any]:
    """Current members and signal according to the documented Unleashed mesh topology read."""
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    headers = 0
    seen: set[str] = set()
    incomplete = False
    for number, line in enumerate(_lines(text), 1):
        body = line.strip()
        if not body or body == "show mesh topology":
            continue
        if _MESH_HEADER.fullmatch(body):
            headers += 1
            continue
        member = _MESH_MEMBER.fullmatch(body)
        if member:
            incomplete |= bool(records) and seen != {"signal", "channel", "ip"}
            records.append({"role": member[1].lower(), "mac": member[2].lower(),
                            "downlink_db": None, "uplink_db": None, "channel": None, "ip": None})
            seen = set()
            continue
        if not records:
            unparsed.append(number)
            continue
        key, equals, value = body.partition("=")
        signal = _MESH_SIGNAL.fullmatch(body)
        if signal and "signal" not in seen:
            records[-1].update(downlink_db=int(signal[1]) if signal[1] else None,
                               uplink_db=int(signal[2]) if signal[2] else None)
            seen.add("signal")
        elif equals and key.strip() == "Description":
            continue
        elif equals and key.strip() in {"Channel", "IP Address"} and value.strip():
            field = "channel" if key.strip() == "Channel" else "ip"
            if field in seen:
                unparsed.append(number)
            else:
                records[-1][field] = value.strip()
                seen.add(field)
        else:
            unparsed.append(number)
    incomplete |= bool(records) and seen != {"signal", "channel", "ip"}
    return _result(records, unparsed, incomplete=incomplete or headers != 1, source=text if keep_unparsed else None)


_PING_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_PING_HEADER = re.compile(rf"PING (\S+) \(({_PING_IPV4})\):? (\d+)(?: data bytes|\(\d+\) bytes of data\.)")
_PING_REPLY = re.compile(
    rf"(\d+) bytes from ({_PING_IPV4}): (?:icmp_)?seq=(\d+) ttl=(\d+) time=(\d+(?:\.\d+)?) ms")
_PING_ERROR = re.compile(
    rf"From (?:{_PING_IPV4}|\S+ \({_PING_IPV4}\)):? icmp_seq=(\d{{1,9}}) "
    r"Destination (?:Host|Net|Protocol|Port) Unreachable")
_PING_TOTALS = re.compile(
    r"(\d{1,9}) packets transmitted, (\d{1,9}) (?:packets )?received,(?: \+?\d+ duplicates,)?(?: \+(\d{1,9}) errors,)? "
    r"(\d{1,3}(?:\.\d{1,9})?)% packet loss(?:, time \d+ms)?")
_PING_RTT = re.compile(
    r"(?:round-trip min/avg/max|rtt min/avg/max/mdev) = "
    r"(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)(?:/\d+(?:\.\d+)?)? ms")


def parse_ruckus_ping(text: str) -> dict[str, Any]:
    """`ping <ip>` (wireless path, R02): an echo probe sent from the Unleashed master AP.

    One record with the target, every reply (seq, ttl, time) and the device's own totals. Without the totals line
    the answer is `incomplete` (an interrupted or cut read is never read as loss). The source is the master AP
    management plane, not a client data path.
    """
    record: dict[str, Any] = {"target": None, "data_bytes": None, "replies": [], "transmitted": None,
                              "received": None, "loss_percent": None, "rtt_min_ms": None, "rtt_avg_ms": None,
                              "rtt_max_ms": None}
    unparsed: list[int] = []
    statistics_target = None
    error_seqs: list[int] = []
    reported_errors = 0
    for number, line in enumerate(_lines(text), 1):
        body = line.strip()
        if not body or (number == 1 and body.startswith("ping ")):
            continue
        header, reply = _PING_HEADER.fullmatch(body), _PING_REPLY.fullmatch(body)
        error = _PING_ERROR.fullmatch(body)
        totals, rtt = _PING_TOTALS.fullmatch(body), _PING_RTT.fullmatch(body)
        statistics = re.fullmatch(r"--- (\S+) ping statistics ---", body)
        if header and record["target"] is None:
            record["target"], record["data_bytes"] = header.group(2), int(header.group(3))
        elif reply and record["target"] is not None:
            record["replies"].append({"from": reply.group(2), "seq": int(reply.group(3)), "ttl": int(reply.group(4)),
                                      "time_ms": float(reply.group(5))})
        elif error and record["target"] is not None and statistics_target is None:
            error_seqs.append(int(error.group(1)))
        elif statistics and statistics_target is None:
            statistics_target = statistics.group(1)
        elif totals and statistics_target is not None and record["transmitted"] is None:
            record["transmitted"], record["received"] = int(totals.group(1)), int(totals.group(2))
            reported_errors = int(totals.group(3) or "0")
            loss = totals.group(4)
            record["loss_percent"] = float(loss) if "." in loss else int(loss)
        elif rtt and record["rtt_min_ms"] is None:
            record["rtt_min_ms"], record["rtt_avg_ms"], record["rtt_max_ms"] = (float(value) for value in rtt.groups())
        else:
            unparsed.append(number)
    warnings = _ping_warnings(record, unparsed, statistics_target, error_seqs, reported_errors)
    complete = not warnings
    return _result([record] if record["target"] is not None else [], unparsed, incomplete=not complete,
                   reachable=(record["received"] > 0) if complete else None, warnings=warnings,
                   vantage="master AP management plane (not a client data path)")


def _ping_warning(code: str, detail: str) -> dict[str, str]:
    return {"code": code, "detail": detail}


def _ping_warnings(record: dict[str, Any], unparsed: list[int], statistics_target: str | None,
                   error_seqs: list[int], reported_errors: int) -> list[dict[str, str]]:
    """Why a ping answer is not complete: readable causes instead of a silent `complete: false`."""
    warnings = []
    transmitted, received, replies = record["transmitted"], record["received"], record["replies"]
    if unparsed:
        warnings.append(_ping_warning("ping_unparsed_lines", "%d line(s) of the answer were not recognised" % len(unparsed)))
    if record["target"] is None:
        warnings.append(_ping_warning("ping_header_missing", "no PING header line names the target"))
    if transmitted is None:
        warnings.append(_ping_warning("ping_totals_missing", "no statistics totals for the target: the run was "
                                      "interrupted or the output is cut; this is not packet loss"))
        return warnings
    inconsistencies = []
    if statistics_target != record["target"]:
        inconsistencies.append("the statistics name another address than the header")
    if transmitted < 3:
        warnings.append(_ping_warning("ping_packet_count_untested", "the device reports fewer than three requests; "
                                      "the bounded probe may have been interrupted"))
    reply_seqs = {item["seq"] for item in replies}
    seqs = reply_seqs.union(error_seqs)
    if seqs and not (0 <= min(seqs) and max(seqs) < transmitted or
                     1 <= min(seqs) and max(seqs) <= transmitted):
        warnings.append(_ping_warning("ping_sequence_untested", "observed sequence numbers do not fit a zero-based "
                                      "or one-based run of %d requests" % transmitted))
    # Allow either whole-percent rounding convention.
    if (not 0 <= received <= transmitted or not 0 <= record["loss_percent"] <= 100
            or received != len(replies) or len(replies) != len(reply_seqs)
            or any(item["from"] != record["target"] for item in replies)
            or (transmitted and abs(transmitted * record["loss_percent"] - 100 * (transmitted - received)) >= transmitted)):
        inconsistencies.append("the totals (%d transmitted, %d received, %g%% loss) do not match %d listed replies "
                               "from the target" % (transmitted, received, record["loss_percent"], len(replies)))
    if reported_errors != len(error_seqs):
        inconsistencies.append("the reported %d ICMP errors do not match %d listed" % (reported_errors, len(error_seqs)))
    if inconsistencies:
        warnings.append(_ping_warning("ping_totals_inconsistent", ". ".join(inconsistencies)))
    return warnings


_RADIUS_BRANCHES = ("Primary RADIUS", "Secondary RADIUS", "Primary RADIUS Accounting", "Secondary RADIUS Accounting")
_L3_RULE_FIELDS = {"Description", "Type", "Source Address", "Source Port", "Destination Address",
                   "Destination Port", "Protocol"}


def _ruckus_record(identity: int | None = None) -> dict[str, Any]:
    return {"id": identity, "name": None, "settings": {}, "lists": {}}


def _ruckus_object_list(text: str, root: str, *, named: bool) -> dict[str, Any]:
    """Read the Root / ID / <number> tree and the documented substructures of each object."""
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    headings: list[tuple[tuple[str, ...], str]] = []
    for number, path, key, value in _ruckus_walk(text):
        if value is None:
            headings.append((path, key))
            if path == (root, "ID") and key.isdigit():
                records.append(_ruckus_record(int(key)))
            elif records and len(path) == 3 and path[:2] == (root, "ID") and path[2].isdigit():
                if (root, key) in {("L2/MAC ACL", "Stations"), ("L3/L4/IP ACL", "Rules")}:
                    records[-1]["lists"][key] = []
                elif root == "AAA" and key in _RADIUS_BRANCHES:
                    records[-1]["lists"][key] = {}
                else:
                    unparsed.append(number)
            elif (path, key) not in (((), root), ((root,), "ID")):
                unparsed.append(number)
            continue
        if not records or value == "\0" or path[:2] != (root, "ID") or not 3 <= len(path) <= 4 or not path[2].isdigit():
            unparsed.append(number)
            continue
        record = records[-1]
        if len(path) == 3:
            if root == "DHCP servers for DHCP relay agent" and key == "IP Address":
                addresses = record["settings"].setdefault(key, [])
                if value:
                    addresses.append(value)
            else:
                record["settings"][key] = value
                if key == "Name":
                    record["name"] = _r_text(value)
            continue

        branch = record["lists"].get(path[3])
        if root == "AAA" and isinstance(branch, dict):
            branch[key] = value
        elif root == "L2/MAC ACL" and branch is not None and key == "MAC Address" and value:
            try:
                branch.append(_r_mac(value))
            except ValueError:
                unparsed.append(number)
        elif root == "L3/L4/IP ACL" and branch is not None and key == "Order" and value.isdigit():
            branch.append({key: value})
        elif root == "L3/L4/IP ACL" and branch and key in _L3_RULE_FIELDS and key not in branch[-1]:
            branch[-1][key] = value
        else:
            unparsed.append(number)
    empty_listing = not headings or headings in ([((), root)], [((), root), ((root,), "ID")])
    incomplete_rules = any(not rule.get("Type") for r in records for rule in r["lists"].get("Rules", ()))
    return _result(records, unparsed, count=len(records),
                   incomplete=(not records and not empty_listing) or incomplete_rules
                   or (named and any(not r["name"] for r in records)))


def _ruckus_flat_list(text: str, root: str, first: str, fields: set[str]) -> dict[str, Any]:
    """Management ACLs and routes in the flat Unleashed 200.6 layout, or the later ID tree."""
    items = _ruckus_items(text)
    if len(items) < 2 or items[0][2:] != (root, None) or items[1][3] is None:
        return _ruckus_object_list(text, root, named=False)

    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    for number, _, key, value in items[1:]:
        if value in (None, "\0"):
            unparsed.append(number)
        elif key == first and value and (first != "ID" or value.isdigit()):
            record = _ruckus_record(int(value) if first == "ID" else None)
            records.append(record)
            if first == "Name":
                record["name"] = value
                record["settings"][key] = value
        elif records and key in fields and key not in records[-1]["settings"]:
            records[-1]["settings"][key] = value
            if key == "Name":
                records[-1]["name"] = _r_text(value)
        else:
            unparsed.append(number)

    def complete(record):
        settings = record["settings"]
        if root == "Static Route":
            return all(settings.get(key) for key in fields)
        restriction = {"range": "IP range", "single": "IP address"}.get(settings.get("Restriction Type"))
        return restriction is not None and bool(settings.get(restriction))

    return _result(records, unparsed, count=len(records), incomplete=any(not complete(r) for r in records))


def parse_ruckus_l2acls(text: str) -> dict[str, Any]:
    # The Unleashed CLI guide uses a colon here, while the R610 emits an equals sign.
    text = re.sub(r"(?m)^([ \t]*Restriction)[ \t]*:(?=[ \t]*\S)", r"\1=", text)
    return _ruckus_object_list(text, "L2/MAC ACL", named=True)


def parse_ruckus_mgmt_acls(text: str) -> dict[str, Any]:
    return _ruckus_flat_list(text, "Management ACL", "Name", {"Restriction Type", "IP range", "IP address"})


def parse_ruckus_l3acls(text: str) -> dict[str, Any]:
    return _ruckus_object_list(text, "L3/L4/IP ACL", named=True)


def parse_ruckus_aaa(text: str) -> dict[str, Any]:
    return _ruckus_object_list(text, "AAA", named=True)


def parse_ruckus_dhcp_relays(text: str) -> dict[str, Any]:
    return _ruckus_object_list(text, "DHCP servers for DHCP relay agent", named=False)


def parse_ruckus_static_routes(text: str) -> dict[str, Any]:
    return _ruckus_flat_list(text, "Static Route", "ID", {"Name", "IP subnet", "IP gateway"})


def parse_ruckus_config(text: str) -> dict[str, Any]:
    """The redacted `show config` with one record per section and its settings.

    A settings path is the nested headings and the label joined by ` / `; repeated labels (station lists) are
    collected in order. The result is `incomplete` when a required R610 section is missing, including either
    of the two complete SNMP Trap blocks.
    """
    records: list[dict[str, Any]] = []
    unparsed: list[int] = []
    for number, path, key, value in _ruckus_walk(text):
        if value is None and not path:
            records.append({"section": key, "settings": {}})
            continue
        if not path and value not in (None, "\0"):
            if not records or records[-1]["section"] != "(global)":
                records.append({"section": "(global)", "settings": {}})
            records[-1]["settings"][key] = value
            continue
        if not records or value is None or value == "\0":
            if value is None and records:
                continue  # nested heading
            unparsed.append(number)
            continue
        name = " / ".join(path[1:] + (key,))
        existing = records[-1]["settings"].get(name)
        records[-1]["settings"][name] = value if existing is None else (
            existing + [value] if isinstance(existing, list) else [existing, value])
    seen = Counter(record["section"] for record in records)
    # The R610 omits the Static Route section when no routes are configured. It prints separate
    # SNMP Trap blocks before and after the SNMPv3 agent even when the agents are disabled.
    missing = [name for name in RUCKUS_CONFIG_SECTIONS
               if name != "Static Route" and seen[name] < (2 if name == "SNMP Trap" else 1)]
    if "SNMP Trap" not in missing and any(
            not all(record["settings"].get(field) for field in ("Format", "Status"))
            for record in records if record["section"] == "SNMP Trap"):
        missing.append("SNMP Trap")
    return _result(records, unparsed, section_count=len(records), withheld_sections=0, missing_sections=missing,
                   incomplete=bool(missing))


def ruckus_identity(text: str) -> tuple[str | None, str | None]:
    """(model, version) from `show sysinfo` (`Model= r610`, `Version= <release> build <build>`); None when not printed."""
    found: dict[str, str] = {}
    for _, path, key, value in _ruckus_walk(text):
        if path == ("System Overview",) and key in ("Model", "Version") and value and value != "\0":
            found.setdefault(key, " ".join(value.split()))
    return found.get("Model"), found.get("Version")


RUCKUS_PARSERS: dict[str, Callable[[str], dict[str, Any]]] = {
    "clients": parse_ruckus_clients,
    "client_detail": parse_ruckus_clients,
    "access_points": _ruckus_ap_inventory,
    "access_point": parse_ruckus_access_points,
    "access_point_by_name": parse_ruckus_access_points,
    "wlans": parse_ruckus_wlans,
    "wlan": parse_ruckus_wlans,
    "radio_performance_24": parse_ruckus_performance,
    "radio_performance_5": parse_ruckus_performance,
    "client_performance": parse_ruckus_performance,
    "rogue_devices": parse_ruckus_rogues,
    "events": parse_ruckus_events,
    "events_activities": parse_ruckus_events,
    "mesh_topology": parse_ruckus_mesh,
    "ping": parse_ruckus_ping,
    "ethernet_info": parse_ruckus_ethinfo,
    "l2_acls": parse_ruckus_l2acls,
    "mgmt_acls": parse_ruckus_mgmt_acls,
    "l3_acls": parse_ruckus_l3acls,
    "aaa_servers": parse_ruckus_aaa,
    "dhcp_relays": parse_ruckus_dhcp_relays,
    "static_routes": parse_ruckus_static_routes,
    "config_settings": parse_ruckus_config,
}


def summarize_ruckus(query: str, text: str) -> dict[str, Any]:
    return RUCKUS_PARSERS[query](text)
