"""DHCP of Fortinet: the snooping bindings of a FortiSwitch and one lease of the FortiOS lease list.

The role passes its IPv4 check (`_ipv4`), its plugin host and the lease decoder bound to that check."""
from __future__ import annotations

import re
from typing import Any

DHCP_BINDINGS_QUERY = "switch_dhcp_bindings"

_SECTION = re.compile(r"(Client db|Server db|Client6 db|Server6 db):[ \t]*")
_HEADER = re.compile(r"[ \t]*Flags[ \t]+MAC Address[ \t]+VLAN[ \t]+Client IP\b.*")
_LEGEND = re.compile(r"Flags: S \(Static\), A \(ARP Monitor\), D \(DHCP Monitor\)[ \t]*")
_IPV4 = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
_TIME = r"[0-9]{1,5}:[0-9]{1,2}:[0-9]{1,2}:[0-9]{1,2}"
_ROW = re.compile(
    r"[ \t]*(?:([SAD]{1,3})[ \t]+)?([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})[ \t]+([0-9]{1,4})[ \t]+(" + _IPV4 + r")"
    r"[ \t]+(" + _TIME + r")[ \t]+(" + _TIME + r")[ \t]+([A-Za-z0-9_][A-Za-z0-9_.-]{0,34})"
    r"(?:[ \t]+\S+)*?[ \t]+(" + _IPV4 + r")[ \t]*"
)


def summarize(text: str, start: int, end: int, *, _ipv4) -> dict[str, Any]:
    section = None
    seen: list[str] = []
    header = legend = ipv6 = False
    total = unreadable = 0
    bindings: list[dict[str, Any]] = []
    position = 0
    for raw in text.splitlines(keepends=True):
        line_start, position = position, position + len(raw.encode("utf-8"))
        line = raw.rstrip("\r\n")
        heading = _SECTION.fullmatch(line)
        if heading:
            section = heading.group(1)
            seen.append(section)
            continue
        if _LEGEND.fullmatch(line):
            legend = True
            section = None
            continue
        if not line.strip() or section is None:
            continue
        if section == "Client6 db":
            ipv6 = True
            continue
        if section != "Client db":
            continue
        if not header and _HEADER.fullmatch(line):
            header = True
            continue
        binding = _binding(line, _ipv4=_ipv4)
        if binding is None:
            unreadable += 1
            continue
        total += 1
        if start <= line_start < end:
            bindings.append(binding)
    complete = legend and (header or not total + unreadable) and seen[:2] == ["Client db", "Server db"]
    state = "incomplete" if not complete or unreadable else "ok" if total else "empty"
    return {"state": state, "total_bindings": total, "unreadable_rows": unreadable,
            "ipv6_rows_present": ipv6, "bindings": bindings}


def _binding(line: str, *, _ipv4) -> dict[str, Any] | None:
    row = _ROW.fullmatch(line)
    if row is None:
        return None
    flags, mac, vlan, ip, lease, expiry, port, server = row.groups()
    if not 1 <= int(vlan) <= 4094 or not _ipv4(ip) or not _ipv4(server):
        return None
    return {"flags": flags or "", "mac": mac.lower(), "vlan": int(vlan), "ip": ip,
            "lease": lease, "expiry": expiry, "port": port, "server_ip": server}


# dhcp dns: `execute dhcp lease-list` without an interface prints every lease, one section per DHCP server
# interface. Measured on FortiGate-60F 7.6.8 build3744 (tests/fixtures/real/fortinet/fortigate60f_7.6.8_g20): the
# section name is the interface, then the header `IP MAC-Address Hostname VCI SSID AP SERVER-ID Expiry`, then one row
# per lease. The IP and MAC are separated by tabs. FortiOS 7.6.8 uses 20-character cells. The 8.0.2 capture
# uses 30-character Hostname and VCI cells, with the same 20-character cells for SSID, AP and SERVER-ID.
FORTIOS_LEASES_QUERY = "dhcp_leases_all"
_LEASE_COLUMNS = ("hostname", "vci", "ssid", "ap", "server_id")
_LEASE_WIDTH = 20
_LEASE_EXPIRY = re.compile(r"[A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4}")


def fortios_leases(text: str, start: int, end: int, *, plugin_host, _lease) -> dict[str, Any]:
    """Normalize the all-interface FortiOS lease list; a line of another shape makes the state incomplete.

    Only leases whose row starts inside [start, end) of the UTF-8 output (the ssh_read page) are returned; the
    counts cover the whole output. An empty output is a legitimate empty lease table, not an error. The lease list
    is the plugin's (its sections, header and row shapes); the role decodes one row (`_lease`).
    """
    return plugin_host.plugin_call("clients.fortios_leases", "fortinet",
                                   dict(text=text, start=start, end=end, decode_lease=_lease))


def _lease(interface, row, leading_width, *, _ipv4) -> dict[str, Any] | None:
    ip, mac, rest = row.groups()
    if not _ipv4(ip):
        return None
    # The header defines the cell widths. A full cell has no trailing padding.
    cells, offset = [], 0
    for width in (leading_width, leading_width, _LEASE_WIDTH, _LEASE_WIDTH, _LEASE_WIDTH):
        cells.append(rest[offset:offset + width])
        offset += width
    # An overflowing cell shifts the weekday away from the fixed expiry offset.
    expiry = rest[offset:].rstrip()
    if not _LEASE_EXPIRY.fullmatch(expiry):
        return None
    values = {name: cell.strip() or None for name, cell in zip(_LEASE_COLUMNS, cells)}
    if values["server_id"] is None or not values["server_id"].isdecimal():
        return None
    return {"interface": interface, "ip": ip, "mac": mac.lower(), "hostname": values["hostname"],
            "vci": values["vci"], "ssid": values["ssid"], "ap": values["ap"],
            "server_id": int(values["server_id"]), "expiry": expiry}
