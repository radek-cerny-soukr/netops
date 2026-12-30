"""Catalyst 9800 wireless observations and Cisco endpoint correlation steps."""

from __future__ import annotations

from functools import cache, partial
import re

from netops_core.read.locate import profile_of
from netops_core.read.normalization import IdentityError


def bind_normalization(normalization):
    """Share the host's stateless identity parser with the controller triage entry points."""
    global _normalization
    _normalization = normalization


@cache
def _patterns():
    """Defer the controller identity grammar until a wireless table is requested."""
    from ..identity import c9800 as _c9800

    class Patterns:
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

    return Patterns


def __getattr__(name):
    if name.startswith("wifi_parse___XE_"):
        return getattr(_patterns(), name.removeprefix("wifi_parse__"))
    raise AttributeError(name)


def wifi_parse___c9800_policy_profile_row(line):
    fields = line.rsplit(maxsplit=1)
    if len(fields) != 2 or not re.fullmatch(r"ENABLED|DISABLED", fields[1], re.I):
        return None
    name_and_description, status = fields
    profile, *description = name_and_description.split(maxsplit=1)
    result = {"profile": profile, "status": status}
    if description:
        result["description"] = description[0]
    return result


def wifi_parse___c9800_exclusion_row(line, columns):
    mac_start, description_start, reason_start, time_start = columns
    if (len(line) <= time_start or "\t" in line or line[:mac_start].strip(" ")
            or any(line[start - 1] != " " for start in columns[1:])):
        return None
    mac = line[mac_start:description_start].rstrip(" ")
    description = line[description_start:reason_start].rstrip(" ")
    reason = line[reason_start:time_start].rstrip(" ")
    remaining = line[time_start:].lstrip(" ")
    if (not re.fullmatch(_patterns()._XE_MAC, mac, re.I) or description.startswith(" ")
            or not reason or reason.startswith(" ") or not re.fullmatch(r"[0-9]+", remaining)):
        return None
    return {"mac": mac, "description": description, "reason": reason, "remaining_seconds": remaining}


def wifi_parse___c9800_rows(query, lines):
    from ..identity import c9800 as _c9800

    header, row, count, preamble = _patterns()._XE_TABLES[query]
    if query == "c9800_radio_5" and any("Oper State" in line for line in lines):
        header, row, _, _ = _patterns()._XE_TABLES["c9800_radio_24"]
    elif query == "c9800_radio_24" and any("Operation State" in line for line in lines):
        header, row, _, _ = _patterns()._XE_TABLES["c9800_radio_5"]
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
    if index < len(lines) and query == "c9800_aps" and re.fullmatch(_patterns()._XE_AP_EXTENDED_HEADER, lines[index], re.I):
        header, row = _patterns()._XE_AP_EXTENDED_HEADER, _patterns()._XE_AP_EXTENDED_ROW
    if (query == "c9800_ap_joins" and index + 1 < len(lines)
            and all(re.fullmatch(heading, line) for heading, line in zip(_patterns()._XE_AP_JOIN_SPLIT, lines[index:index + 2]))):
        header = _patterns()._XE_AP_JOIN_SPLIT[1]
        index += 1
    if index + 1 >= len(lines):
        return [], False, declared
    heading = re.fullmatch(header, lines[index], re.I)
    if not heading or not _patterns()._XE_SEPARATOR.fullmatch(lines[index + 1].strip()):
        return [], False, declared
    if query == "c9800_wlans" and " VLAN " not in lines[index]:
        row = row.replace(r"(?:\s+(?P<vlan_id>\d+))?", "")
    columns = (tuple(heading.start(name) for name in ("mac", "description", "reason", "time"))
               if query == "c9800_exclusions" else ())
    records = []
    missing_mac = False
    for line in lines[index + 2:]:
        if columns:
            row_fields = wifi_parse___c9800_exclusion_row(line, columns)
        elif query == "c9800_policy_profiles":
            row_fields = wifi_parse___c9800_policy_profile_row(line)
        else:
            match = re.fullmatch(row, line, re.I)
            row_fields = match.groupdict() if match else None
        if row_fields is None:
            continue
        fields = {name: value for name, value in row_fields.items() if value is not None}
        for field, value in fields.items():
            if field == "mac" or field.endswith("_mac"):
                if not re.fullmatch(_patterns()._XE_MAC, value, re.I):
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


def wifi_parse___c9800_client_detail(lines):
    from ..identity import c9800 as _c9800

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
            if not re.fullmatch(_patterns()._XE_MAC, value, re.I):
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


def wifi_parse___c9800_load(lines):
    from ..identity import c9800 as _c9800

    if (len(lines) < 3 or not re.fullmatch(r"WTP-Mac\s+AP-Name\s+Tot-Slots\s+Tot-Clients(?:\s+Slot\d+)+", lines[0])
            or not re.fullmatch(r"(?:Clients\s+Utilisation\(%\)\s*)+", lines[1])
            or not _patterns()._XE_SEPARATOR.fullmatch(lines[2])):
        return [], False, None
    slots = [int(slot) for slot in re.findall(r"Slot(\d+)", lines[0])]
    records = []
    for line in lines[3:]:
        parts = line.split()
        if len(parts) != 4 + 2 * len(slots) or not re.fullmatch(_patterns()._XE_MAC, parts[0], re.I):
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


wifi_parse___C9800_PSK_COUNTER = re.compile(
    r"(?m)^([ \t]*)(Wrong PSK|EasyPSK PSK mismatch error|PSK failure|PSK mode failure)([ \t]*:[ \t]*[0-9]+[ \t]*\r?)$"
)


def wifi_parse__c9800_preserve_numeric_counters(output):
    """Keep these documented numeric counter labels distinct from any credential fields."""
    return wifi_parse___C9800_PSK_COUNTER.sub(lambda match: match[1] + match[2].replace(" ", "_") + match[3], output)


def wifi_parse___c9800_counters(query, lines):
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
        if _patterns()._XE_SEPARATOR.fullmatch(line) or re.fullmatch(r"Protocol\s+Client Count", line):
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


def wifi_parse___c9800_redundancy(lines):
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


def wifi_parse___c9800_tag_detail(lines):
    from ..identity import c9800 as _c9800

    tags = {}
    bindings = []
    section = None
    unknown = False
    for line in lines:
        if _patterns()._XE_SEPARATOR.fullmatch(line):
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
    if "AP Name" not in tags or not re.fullmatch(_patterns()._XE_MAC, tags.get("AP Mac", ""), re.I):
        return [], False, None
    record = {"name": tags.pop("AP Name"), "mac": _c9800.colon_mac(tags.pop("AP Mac")),
              "tags": tags, "bindings": bindings}
    complete = {"Policy Tag", "Site Tag", "RF Tag"} <= tags.keys() and section == "RF tag mapping"
    return [record], complete and not unknown, None


def wifi_parse__summarize_c9800(query, output, *, status="ok"):
    """Normalize the supported displays without treating unrecognized output as an empty inventory."""
    from ..identity import c9800 as _c9800

    if query == "c9800_exclusions":
        # Preserve horizontal offsets so malformed rows cannot merge the two text columns.
        lines = [line.rstrip(" ") for line in output.splitlines() if line.strip()]
    else:
        lines = [line.strip() for line in output.splitlines() if line.strip()]
    if query == "c9800_clients":
        count, rows, complete = _c9800.client_summary(output)
    elif query in _patterns()._XE_TABLES:
        rows, complete, count = wifi_parse___c9800_rows(query, lines)
    elif query == "c9800_client_detail":
        rows, complete, count = wifi_parse___c9800_client_detail(lines)
    elif query == "c9800_ap_tag_detail":
        rows, complete, count = wifi_parse___c9800_tag_detail(lines)
    elif query == "c9800_ap_load":
        rows, complete, count = wifi_parse___c9800_load(lines)
    elif query in {"c9800_client_stats", "c9800_client_deletes"}:
        rows, complete, count = wifi_parse___c9800_counters(query, lines)
    else:
        rows, complete, count = wifi_parse___c9800_redundancy(lines)
    complete = bool(complete and status == "ok" and not _c9800.PAGER.search(output))
    return {"records": rows, "reported_count": count, "complete": complete,
            "status": "ok" if complete else "incomplete"}


def wifi_parse__c9800_ap(client, aps):
    """Use the controller AP name and cross-check the radio MAC whenever the client detail reports it."""
    matches = [ap for ap in aps if ap["name"] == client.get("ap_name")
               and (client.get("ap_mac") is None or ap["radio_mac"] == client["ap_mac"])]
    return matches[0] if len(matches) == 1 else None


def triage_wifi__c9800_read(read, query, parameters=None):
    response = read(query, parameters)
    if not response.get("ok"):
        return {"complete": False, "records": [],
                "reason": response.get("reason") or response.get("error_code", "device_cli_error")}
    parsed = wifi_parse__summarize_c9800(query, response["text"])
    if response.get("content_sha256"):
        parsed["source"] = {"query": query, "content_sha256": response["content_sha256"]}
    return parsed


def triage_wifi__c9800_identity(read, function):
    from netops_core import tested
    from ..identity import c9800

    response = read("version", None)
    version = response.get("text", "")
    if not (response.get("ok") and c9800.CONTROLLER_IMAGE.search(version)):
        return None
    try:
        identity = _normalization.parse_identity("cisco_xe", version)
    except IdentityError:
        return None
    support = tested.support("IOS XE", identity["os_version"], c9800.DOCUMENTED_RELEASES,
                             model=identity["model"], function=function)
    return {"identity": identity, "firmware_support": support,
            "source": {"query": "version", "content_sha256": response.get("content_sha256")}}


def triage_wifi__run_c9800(read, mac, alias, *, summary=False):
    result = {"ok": False, "target": alias, "verdict": "incomplete", "missing": [], "sources": []}
    identity = triage_wifi__c9800_identity(read, "wifi_triage for Catalyst 9800")
    if identity is None:
        result["missing"].append({"step": "version", "reason": "identity_unverified"})
        return result
    result["sources"].append(identity.pop("source"))
    result.update(ok=True, **identity)
    detail = triage_wifi__c9800_read(read, "c9800_client_detail", {"mac": mac})
    stats = triage_wifi__c9800_read(read, "c9800_client_stats")
    aps = triage_wifi__c9800_read(read, "c9800_aps")
    for query, item in (("c9800_client_detail", detail), ("c9800_client_stats", stats), ("c9800_aps", aps)):
        if item.get("source"):
            result["sources"].append(item["source"])
        if not item["complete"]:
            result["missing"].append({"step": query, "reason": item.get("reason", "incomplete")})
    client = next((row for row in detail["records"] if row["mac"] == mac), None)
    ap = wifi_parse__c9800_ap(client, aps["records"]) if client else None
    if ap is None:
        result["missing"].append({"step": "c9800_aps", "reason": "ap_join_unverified"})
    result.update(client=client, ap=ap, verdict="incomplete" if result["missing"] else "associated")
    if not summary:
        result["controller_statistics"] = stats["records"]
    if client:
        result["next_steps"] = [{"tool": "locate_endpoint",
                                 "arguments": {"targets": [alias], "endpoint": mac}}]
    return result


def triage_wifi__c9800_ha(read, os_version):
    from .hdiag import triage_health__C9800_HA_QUERIES as C9800_HA_QUERIES

    result = {"missing": [], "sources": []}
    redundancy, chassis = (triage_wifi__c9800_read(lambda query, _: read(query), query) for query in C9800_HA_QUERIES)
    for query, item in zip(C9800_HA_QUERIES, (redundancy, chassis)):
        if item.get("source"):
            result["sources"].append(item["source"])
        if not item["complete"]:
            result["missing"].append({"step": query, "reason": item.get("reason", "incomplete")})
    system = next(iter(redundancy["records"]), {})
    processors = {row["role"]: row for row in system.get("processors", ())}
    roles = {row["role"].lower(): row for row in chassis["records"]}
    if len(chassis["records"]) != 2 or roles.keys() != processors.keys() or roles.keys() != {"active", "standby"}:
        result["missing"].append({"step": "ha", "reason": "pair_unverified"})
    result["ha"] = {"state": "incomplete", "redundancy": system, "chassis": chassis["records"]}
    if not result["missing"]:
        local, peer = processors["active"], processors["standby"]
        # IOS XE's show version may zero-pad the minor release, unlike Image Version.
        version = lambda value: re.sub(r"(?<=\.)0(?=\d)", "", value)
        same_slots = all(roles[role]["slot"] == processors[role]["slot"] for role in roles)
        comparable = same_slots and roles["active"]["local"] and not roles["standby"]["local"]
        if not comparable:
            result["missing"].append({"step": "ha", "reason": "chassis_role_mismatch"})
        else:
            synchronized = (
                local["state"] == "ACTIVE" and peer["state"] == "STANDBY HOT"
                and version(local["version"]) == version(peer["version"]) == version(os_version)
                and system["configured_mode"].casefold() == system["operating_mode"].casefold() == "sso"
                and system["communications"] == "Up" and all(row["state"] == "Ready" for row in roles.values())
            )
            result["ha"]["state"] = "synchronized" if synchronized else "degraded"
    return result


# IOS and IOS XE list their own interface addresses in the ARP cache (age "-"); a complete ARP
# read of these profiles without such an entry rules the target out as the owner.
locate__ARP_LISTS_OWN = ('cisco_ios', 'cisco_xe')


def locate__family(platform):
    """Catalyst controllers share the XE catalogue profile."""
    return platform == 'cisco_xe'


def locate__c9800_reader(target):
    return locate__family(profile_of(target)) and 'c9800_clients' in target.enabled_queries


def locate__run__may_own(auth):
    return profile_of(auth) not in locate__ARP_LISTS_OWN


def locate__run__enrolled_peer(other):
    return locate__c9800_reader(other)


def locate__run(auth):
    """An untyped wireless controller participates through the wireless lookup."""
    return not locate__c9800_reader(auth)


def engine_locate___locate_endpoint_correlate(engine, serialized, device, verified, auths, locate_endpoint_read,
                                             *, host, LimitReached):
    from . import family_cisco_locate

    client = family_cisco_locate.client_reader(engine, serialized, device, verified,
                                               host=host, LimitReached=LimitReached)
    port = family_cisco_locate.port_reader(engine, auths, locate_endpoint_read, host=host, LimitReached=LimitReached)
    return client, port


def locate_wifi__run(auths, c9800):
    return [a for a in auths if c9800 is not None and locate__c9800_reader(a)]


def controller_sources(auths, reader, port_reader, bind):
    options = partial(ap_options, port_reader=port_reader)
    return [bind(a, reader, ap_options=options) for a in locate_wifi__run(auths, reader)]


def ap_options(found, *, port_reader):
    """Only an explicit local association warrants a client VLAN check."""
    return dict(locally_switched=bool(found.get('locally_switched')), port_health=port_reader)


def locate_wifi___locate_cli_ap(edge, wireless, miss, *, port_health):
    if port_health is not None:
        health = port_health(edge)
        wireless['ap_port']['diagnostics'] = health
        for table, observation in health.items():
            if not observation['complete']:
                miss(edge['vantage'], table, observation['status'], port=edge['port'])
