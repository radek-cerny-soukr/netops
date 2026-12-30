"""Cisco discovery details used by IOS, IOS XE and NX-OS maintenance."""

import ipaddress
import re

from netops_core.domain import Role
from netops_core.host import current_host


INCOMPLETE = re.compile(r"--more--|cmd exec error", re.I)
MAC = re.compile(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|[0-9a-f]{12}", re.I)
CDP_CAPABILITY_LINE = re.compile(r"(?im)^Platform:[ \t]*(.*?),[ \t]*Capabilities:[ \t]*(.*)$")
CDP_AP = re.compile(r"(?:Cisco[ \t]+)?(?:AIR-(?:AP|CAP|LAP)\d[\w-]*|(?:C|CW)91\d{2}[\w-]*)", re.I)
CDP_SWITCH_ROLES = {"switch", "bridge", "trans-bridge", "phone", "host", "igmp", "filtering", "supports-stp-dispute"}
CDP_ROLES = {
    "router": "router", "r": "router", "switch": "switch", "s": "switch", "bridge": "bridge", "b": "bridge",
    "source-route-bridge": "bridge", "source route bridge": "bridge", "trans-bridge": "trans-bridge",
    "trans bridge": "trans-bridge", "t": "trans-bridge", "phone": "phone", "p": "phone",
    "voip-phone": "phone", "voip phone": "phone", "v": "phone",
    "host": "host", "igmp": "igmp", "repeater": "repeater", "remote": "remote",
    "remotely managed device": "remote", "cvta phone port": "cvta phone port",
    "two-port mac relay": "two-port mac relay", "filtering": "filtering",
    "supports-stp-dispute": "supports-stp-dispute",
}
CDP_WORDS = "|".join(re.escape(name) for name in sorted(CDP_ROLES, key=len, reverse=True))
CDP_WORD_LIST = re.compile(rf"(?:{CDP_WORDS})(?:(?: *, *| +)(?:{CDP_WORDS}))*")


def cdp_switch(roles):
    return "switch" in roles and roles <= CDP_SWITCH_ROLES


def _cdp_capabilities(block):
    fields = CDP_CAPABILITY_LINE.findall(block)
    if len(fields) != 1:
        return None
    platform, value = fields[0]
    words = " ".join(value.casefold().split())
    if not platform.strip() or not CDP_WORD_LIST.fullmatch(words):
        return None
    roles = {CDP_ROLES[name] for name in re.findall(CDP_WORDS, words)}
    if current_host(Role.ADMIN).endpoint_neighbors.cdp_switch(roles) or (not roles & {"router", "switch"} and (
        "phone" in roles or ("bridge" not in roles and "trans-bridge" in roles
                             and CDP_AP.fullmatch(platform.strip()) is not None))):
        return sorted(roles)


def _peer_mac(block, *labels):
    for label in labels:
        values = re.findall(rf"(?im)^{label}:[ \t]*(\S+)[ \t]*\r?$", block)
        if values:
            if len(values) != 1 or not MAC.fullmatch(values[0]):
                return None
            address = re.sub(r"[:.\-]", "", values[0]).lower()
            if int(address[:2], 16) & 1 or int(address, 16) == 0:
                return None
            return address
    return None


def _cdp_peer_mac(block, *, phone_fallback):
    if re.search(r"(?im)^(?:Peer Source MAC|Remote Interface MAC):", block):
        return _peer_mac(block, "Peer Source MAC", "Remote Interface MAC")
    if not phone_fallback:
        return None
    # Cisco IP phones can use SEP followed by their MAC as the Device ID.
    match = re.search(r"(?im)^Device ID:[ \t]*SEP([\da-f]{12})[ \t]*\r?$", block)
    return _peer_mac("MAC: " + match[1], "MAC") if match else None


def _peer_location(address, port, name):
    if address and port and name:
        try:
            return ipaddress.ip_address(address), port.casefold(), name.casefold()
        except ValueError:
            return None


def cisco_lldp(text, port, count, normalize, *, nxos=False):
    """Read Cisco LLDP detail, checking totals and the target's enabled TLVs."""
    neighbors = current_host(Role.ADMIN).endpoint_neighbors
    total = re.findall(r"(?im)^Total entries displayed:[ \t]*(\d+)[ \t]*\r?$", text)
    if len(total) != 1 or INCOMPLETE.search(text):
        return None
    blocks = re.split(r"(?im)(?=^Chassis id:)" if nxos else r"(?m)^-{10,}[ \t]*\r?$", text)
    entries = [block for block in blocks if re.search(r"(?im)^Chassis id:", block)]
    if len(entries) != int(total[0]):
        return None
    endpoints = []
    for block in entries:
        local = re.findall(r"(?im)^Local (?:Intf|Port id):[ \t]*(\S+(?:[ \t]+\d[\d/.]*)?)[ \t]*\r?$", block)
        if len(local) != 1:
            return None
        if normalize(local[0]) == port:
            identity = neighbors.lldp_identity(block, codes=True)
            if identity is None:
                return None
            location = _peer_location(neighbors.field(block, "Management Address"), neighbors.field(block, "Port id"),
                                      identity["system_name"])
            endpoints.append((identity, _peer_mac(block, "Peer Source MAC", "Chassis id"), location))
    return endpoints if len(endpoints) == count else None


def cisco_cdp(text, port, count, normalize):
    """Read CDP detail and match its endpoint records to the summary."""
    neighbors = current_host(Role.ADMIN).endpoint_neighbors
    if INCOMPLETE.search(text):
        return None
    blocks = re.split(r"(?im)(?=^Device ID:)", text)[1:]
    totals = re.findall(r"(?im)^Total cdp entries displayed[ \t]*:[ \t]*(\d+)[ \t]*\r?$", text)
    if totals and totals != [str(len(blocks))]:
        return None
    endpoints = []
    for block in blocks:
        ports = re.findall(r"(?im)^Interface:[ \t]*([^,\r\n]+),[ \t]*Port ID \(outgoing port\):[ \t]*([^\r\n]*)", block)
        if len(ports) != 1:
            return None
        local, remote = ports[0]
        if normalize(local) == port:
            capabilities = _cdp_capabilities(block)
            device_id = neighbors.field(block, "Device ID")
            if not capabilities or not device_id:
                return None
            mac = _cdp_peer_mac(block, phone_fallback="switch" not in capabilities)
            if "switch" in capabilities and mac is None:
                return None
            name = neighbors.field(block, "System Name") or device_id
            location = _peer_location(neighbors.field(block, "IP address"), remote.strip(), name)
            endpoints.append((neighbors.identity("cdp", mac or device_id, name, capabilities), mac, location))
    return endpoints if len(endpoints) == count else None


def cisco_endpoints(read, key, lldp_count, cdp_count, normalize, *, trunk=False, nxos=False):
    """Count a shared peer only when both observations identify each other uniquely."""
    read_confirmed = current_host(Role.ADMIN).endpoint_neighbors.read_confirmed
    port = normalize(key)
    lldp = read_confirmed(
        read, "show lldp neighbors detail", lambda text: cisco_lldp(text, port, lldp_count, normalize, nxos=nxos),
        key, "port_uplink" if trunk else "port_lldp_neighbor") if lldp_count else []
    cdp_code = "port_uplink" if trunk else "port_cdp_neighbor" if nxos else "port_lldp_neighbor"
    cdp = read_confirmed(
        read, "show cdp neighbors detail", lambda text: cisco_cdp(text, port, cdp_count, normalize),
        key, cdp_code) if cdp_count else []
    matches = [(i, j) for i, (_, lldp_mac, lldp_location) in enumerate(lldp)
               for j, (_, cdp_mac, cdp_location) in enumerate(cdp)
               if (lldp_mac is not None and lldp_mac == cdp_mac)
               or (lldp_location is not None and lldp_location == cdp_location)]
    lldp_matches = [0] * len(lldp)
    cdp_matches = [0] * len(cdp)
    for i, j in matches:
        lldp_matches[i] += 1
        cdp_matches[j] += 1
    shared = sum(lldp_matches[i] == cdp_matches[j] == 1 for i, j in matches)
    neighbors = [identity for identity, _, _ in lldp + cdp]
    return len(neighbors) - shared, neighbors
