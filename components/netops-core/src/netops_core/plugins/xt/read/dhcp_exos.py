"""The leases of the DHCP server of Switch Engine (EXOS)."""
from __future__ import annotations

import ipaddress
import re

_IPV4 = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
_EXOS_LEASE_HEADER = re.compile(r"IP\s+MAC\s+State\s+Lease Time Left")
_EXOS_POOL = re.compile(rf"DHCP Address Range\s*:\s*(?:{_IPV4}\s*->\s*{_IPV4}|Not configured)")
_EXOS_PORTS = re.compile(r"Ports DHCP Enabled\s*:\s*(?:[\d,: -]+|No ports enabled)")
_EXOS_LEASE = re.compile(
    rf"({_IPV4})\s+([0-9a-fA-F]{{2}}(?::[0-9a-fA-F]{{2}}){{5}})\s+"
    r"(Assigned|Offered|Declined|Expired)\s+(\d{1,7}):([0-5]\d):([0-5]\d)"
)


def exos_leases(text, command):
    """Read assigned IPv4 leases from one verified EXOS DHCP server VLAN."""
    selector = re.fullmatch(r"show dhcp-server vlan (\S+)", command or "")
    lines = [(number, line.strip()) for number, line in enumerate(text.splitlines(), 1) if line.strip()]
    error = {"line": 1, "text": "DHCP reply does not identify the selected VLAN and its pool"}
    if not selector or not lines or lines[0][1] != f'VLAN "{selector[1]}":':
        return [], [error]

    rows, unparsed = [], []
    pool = ports = header = False
    for number, line in lines[1:]:
        if re.fullmatch(r"=+", line):
            continue
        if not header and not pool and _EXOS_POOL.fullmatch(line):
            pool = True
            continue
        if not header and not ports and _EXOS_PORTS.fullmatch(line):
            ports = True
            continue
        if not header and re.fullmatch(r"(?:Netlogin Lease Timer|DHCP Lease Timer|DHCP Option Code\s+\d+)\s*:\s*.+", line):
            continue
        if not header and _EXOS_LEASE_HEADER.fullmatch(line):
            header = True
            continue
        match = _EXOS_LEASE.fullmatch(line) if header else None
        if match:
            try:
                address = str(ipaddress.IPv4Address(match[1]))
            except ValueError:
                match = None
            else:
                if match[3] == "Assigned":
                    hours, minutes, seconds = map(int, match.groups()[3:])
                    rows.append({"ip": address, "mac": match[2].lower(), "interface": selector[1],
                                 "lease_seconds": hours * 3600 + minutes * 60 + seconds, "type": "dynamic"})
        if match is None:
            unparsed.append({"line": number, "text": "Unrecognized Switch Engine DHCP reply line"})
    return (rows, unparsed) if pool and ports else ([], [error])
