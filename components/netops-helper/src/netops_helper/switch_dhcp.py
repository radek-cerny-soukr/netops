from __future__ import annotations

import ipaddress
import re
from typing import Any


from . import plugin_host


def _fortinet():
    """The Fortinet layer, loaded on first use: importing the module loads no plugin."""
    return plugin_host.family_layer("fortinet", "read.dhcp_fortinet")


_IPV4 = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"


def exos_leases(text, command):
    return plugin_host.xt_layer("read.dhcp_exos").exos_leases(text, command)


def summarize(text: str, start: int, end: int) -> dict[str, Any]:
    return _fortinet().summarize(text, start, end, _ipv4=_ipv4)


def _ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


_SNOOPING_BINDING_HEADER = re.compile(r"MacAddress\s+IpAddress\s+Lease(?:\(Sec\)|Sec)\s+Type\s+(?:BD|VLAN)\s+Interface", re.I)
_SNOOPING_BINDING_TOTAL = re.compile(r"Total (?:number of )?(?:(?:DHCP snooping )?bindings|entries):\s*(\d+)", re.I)


def nxos_bindings(text, normalize_port):
    return _snooping_bindings(text, normalize_port, require_total=False, platform="NX-OS")


def ios_snooping_bindings(text, normalize_port):
    return _snooping_bindings(text, normalize_port, require_total=True, platform="IOS")


def _snooping_bindings(text, normalize_port, *, require_total, platform):
    from .normalization import normalize_mac

    rows, unknown = [], []
    header = None
    total = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or re.fullmatch(r"[- ]+", line):
            continue
        if _SNOOPING_BINDING_HEADER.fullmatch(line):
            header = number
            continue
        count = _SNOOPING_BINDING_TOTAL.fullmatch(line)
        if count:
            if require_total and total is not None:
                unknown.append({"line": number, "text": raw})
            total = int(count[1])
            continue
        try:
            mac, ip, lease, kind, vlan, interface = line.split()
            static = kind.lower() == "static"
            infinite = static and lease.lower() == "infinite"
            if header is None or not ((lease.isdecimal() or infinite) and vlan.isdecimal() and 1 <= int(vlan) <= 4094):
                raise ValueError
            row = {"mac": normalize_mac(mac), "ip": str(ipaddress.IPv4Address(ip)), "type": kind,
                   "vlan_id": int(vlan), "lease_seconds": None if infinite else int(lease),
                   "interface": normalize_port(interface)}
            if static:
                row["static"] = True
            rows.append(row)
        except ValueError:
            unknown.append({"line": number, "text": raw})
    if header is None or require_total and total is None or total is not None and total != len(rows):
        unknown.append({"line": 1, "text": f"{platform} binding header or row total could not be verified"})
    return rows, unknown


def nxos_snooping(text):
    patterns = {
        "enabled": r"^Switch DHCP snooping is (enabled|disabled)$",
        "configured_vlans": r"^DHCP snooping is configured on the following VLANs:\n([0-9,-]+|none)$",
        "operational_vlans": r"^DHCP snooping is operational on the following VLANs:\n([0-9,-]+|none)$",
        "option_82": r"^Insertion of Option 82 is (enabled|disabled)$",
        "verify_mac": r"^Verification of MAC address is (enabled|disabled)$",
    }
    clean = "\n".join(line.strip() for line in text.splitlines())
    fields = {}
    for name, pattern in patterns.items():
        match = re.search(pattern, clean, re.M)
        if match:
            value = match[1]
            fields[name] = value == "enabled" if name in {"enabled", "option_82", "verify_mac"} else value
    header = re.search(r"(?m)^Interface\s+Trusted$", clean)
    trusted = []
    if header:
        for line in clean[header.end():].splitlines():
            if not line or re.fullmatch(r"[- ]+", line):
                continue
            match = re.fullmatch(r"(\S+)\s+(Yes|No)", line)
            if not match:
                return fields | {"trusted_interfaces": trusted}, False
            if match[2] == "Yes":
                trusted.append(match[1])
    return fields | {"trusted_interfaces": trusted}, bool(header and len(fields) == len(patterns))


def nxos_relay(text):
    enabled = re.search(r"(?m)^DHCP relay service is (enabled|disabled)\s*$", text)
    header = re.search(r"(?m)^[ \t]*Interface[ \t]+Relay Address[ \t]+VRF Name[ \t]*$", text)
    fields = {"enabled": enabled[1] == "enabled" if enabled else None, "helpers": []}
    if not enabled or not header:
        return fields, False
    for raw in text[header.end():].splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r"[- ]+", line):
            continue
        match = re.fullmatch(rf"(\S+)\s+({_IPV4})(?:\s+(\S+))?", line)
        if not match or not _ipv4(match[2]):
            return fields, False
        fields["helpers"].append({"interface": match[1], "address": match[2], "vrf": match[3]})
    return fields, True


_NXOS_DHCP_MESSAGES = {"Discover", "Offer", "Request", "Ack", "Release", "Decline", "Inform", "Nack"}
_NXOS_DHCP_SECTIONS = {"DHCP L2 Forwarding:", "DHCP L3 FWD:", "Non DHCP:", "DROP:"}
_NXOS_DHCP_TOTALS = {"Total Packets Received", "Total Packets Forwarded", "Total Packets Dropped"}
_NXOS_SNOOPING_DROPS = {"Received on untrusted port", "Source mac validation failed",
                        "Binding entry validation Failed", "Packet Malformed"}
_NXOS_RELAY_DROPS = {"DHCP Relay not enabled", "Interface error", "Tx failure towards server",
                     "Tx failure towards client", "Packet Malformed", "Relay Trusted port not configured"}


def nxos_dhcp_counters(text, *, relay):
    messages, sections = {}, {}
    section = None
    complete = True
    matrix = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r"-+", line) or line in {
            "receives DHCP request packet with destination ip as broadcast",
            "address. If request is unicast it will be HW switched",
        } or line.startswith("*  -  These counters will show correct value"):
            continue
        if re.fullmatch(r"Message Type\s+Rx\s+Tx\s+Drops", line):
            matrix = True
            continue
        if line in _NXOS_DHCP_SECTIONS and line not in sections:
            section = line
            sections[section] = {}
            continue
        message = re.fullmatch(r"([A-Za-z]+)(?:\(\*?\))?\s+(\d+)\s+(\d+)\s+(\d+)", line)
        if section is None and matrix and message and message[1] not in messages and (
            message[1] in _NXOS_DHCP_MESSAGES or message[1] == "Total"
        ):
            messages[message[1]] = dict(zip(("received", "forwarded", "dropped"), map(int, message.groups()[1:])))
            continue
        label, separator, count = line.partition(":")
        label, count = label.rstrip(), count.strip()
        if (section is not None and separator and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 /()-]*", label)
                and re.fullmatch(r"[0-9]{1,20}", count) and label not in sections[section]):
            sections[section][label] = int(count)
        else:
            complete = False
    total = messages.pop("Total", None)
    complete = (
        complete and set(messages) == _NXOS_DHCP_MESSAGES and total is not None
        and all(sum(row[key] for row in messages.values()) == value for key, value in total.items())
        and _NXOS_DHCP_TOTALS <= sections.get("DHCP L3 FWD:" if relay else "DHCP L2 Forwarding:", {}).keys()
        and _NXOS_DHCP_TOTALS <= sections.get("Non DHCP:", {}).keys()
        and (_NXOS_RELAY_DROPS if relay else _NXOS_SNOOPING_DROPS) <= sections.get("DROP:", {}).keys()
    )
    return {"messages": messages, "total": total, "forwarding": sections.get("DHCP L3 FWD:" if relay else "DHCP L2 Forwarding:", {}),
            "non_dhcp": sections.get("Non DHCP:", {}), "drop_reasons": sections.get("DROP:", {})}, complete


_NXOS_DAI_REQUIRED = {
    "ARP Req Forwarded", "ARP Res Forwarded", "ARP Req Dropped", "ARP Res Dropped", "DHCP Drops", "DHCP Permits",
    "SMAC Fails-ARP Req", "SMAC Fails-ARP Res", "DMAC Fails-ARP Res", "IP Fails-ARP Req", "IP Fails-ARP Res",
}


def nxos_dai(text, vlan_id):
    rows = {}
    counters = None
    complete = True
    for raw in text.splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r"-+", line):
            continue
        header = re.fullmatch(r"Vlan\s*:\s*(\d+)", line)
        if header:
            vlan = int(header[1])
            if not 1 <= vlan <= 4094 or vlan in rows or vlan_id is not None and vlan != int(vlan_id):
                complete = False
                counters = None
            else:
                counters = rows[vlan] = {}
            continue
        label, separator, count = line.partition("=")
        label, count = label.rstrip(), count.strip()
        if (counters is not None and separator and re.fullmatch(r"[A-Za-z][A-Za-z -]*", label)
                and re.fullmatch(r"[0-9]{1,20}", count) and label not in counters):
            counters[label] = int(count)
        else:
            complete = False
    result = [{"vlan_id": vlan, "counters": counters} for vlan, counters in rows.items()]
    return result, complete and bool(rows) and all(_NXOS_DAI_REQUIRED <= row.keys() for row in rows.values())


def fortios_leases(text: str, start: int, end: int) -> dict[str, Any]:
    return _fortinet().fortios_leases(text, start, end, plugin_host=plugin_host, _lease=_lease)


def _lease(interface, row, leading_width) -> dict[str, Any] | None:
    return _fortinet()._lease(interface, row, leading_width, _ipv4=_ipv4)
