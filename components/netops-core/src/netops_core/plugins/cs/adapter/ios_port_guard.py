"""Facts of the port check (port_guard) for a one-shot port action on Cisco IOS and IOS XE (NetOps 1.0.19).

A port bounce or PoE cycle in ``admin_gate=enforce`` on a port without a discovery neighbor needs the management path
of the Admin session and the spanning-tree role of the port (port_guard rule c). The port mode, the LAG membership,
the routed state and the learned MAC addresses come from what the existing prechecks of exec_ios already read (the
running configuration, ``show interfaces N switchport``, ``show mac address-table interface N``); this module reads
only the management path and the spanning-tree root ports, and only when the rule needs them (no new command for an
access point, a phone or a station identified on the port, and none in ``warn``).

Management path (port_guard rule g), per established SSH session of
``show tcp brief`` (IOS does not name the user of a TCP session, so every SSH session counts as a session of Admin):

1. the VRF of the interface that holds the local address of the session (``vrf forwarding`` in the configuration);
2. ``show ip route [vrf V] <peer>``: the descriptor blocks (``* 192.0.2.1, from ..., via Vlan10``, ``* directly
   connected, via Vlan99``); a descriptor without ``via`` (a static route to a next hop) is resolved by the route of
   that next hop. ``% Network not in table`` / ``% Subnet not in table``: IOS prints it for an address that only the
   default route covers (measured on IOSvL2 15.2 and IOL-L2 XE 17.18.2 with ``ip route 0.0.0.0 0.0.0.0 GW``), so
   ``show ip route [vrf V] 0.0.0.0`` gives the default gateway. A switch without ``ip routing`` answers every lookup
   with ``Default gateway is A.B.C.D`` (measured on both images with ``no ip routing``): that names the gateway, not
   the path to the peer. A peer inside a subnet of the interface of the session (``ip address`` of the running
   configuration) is reached directly, so its own ARP and FDB entries are followed; only a peer outside these subnets
   goes through the gateway, whose ARP entry gives the egress interface;
3. an egress interface that is a physical port or a port-channel (also an out-of-band port in a management VRF) is
   not the switch port of the action (a routed port or a LAG member is refused before): elsewhere, no further read;
   an egress SVI ``VlanN`` continues; any other egress (a tunnel, a loopback, Null0) is unreadable;
4. ``show ip arp [vrf V] <next hop>``: the hardware address of the next hop (the peer itself when connected);
5. ``show mac address-table address <mac> vlan <N>``: the port that learned it. The port of the action: this-port;
   another port (also a port-channel): elsewhere.

While the session runs, its next hop is in the ARP table and learned in the FDB; a missing entry, a refused command or
an answer that is not recognised is a failed reading (port_management_path_unreadable), never "elsewhere".

Spanning tree: ``show spanning-tree root`` lists the root port of every VLAN or MST instance (column ``Root Port``,
empty on the root bridge); ``No spanning tree instance exists.`` (IOL XE 17.18.2) or ``No spanning tree instances
exist.`` (IOSv 15.9) means no root port. The measured layouts are in tests/fixtures/port_guard/ios.
"""
from __future__ import annotations

import ipaddress
import re

from netops_core.domain import Role
from netops_core.host import current_host

from netops_core.plugins.cs.identity.ksys import IOS_PORT_NAMES
import netops_core.plugins.cs.plan.ios as ios

MAX_RECURSION = 3
NOT_IN_TABLE = re.compile(r"^%[ \t]*(?:Network|Subnet) not in table[ \t]*$", re.M)
DEFAULT_GATEWAY = re.compile(r"^Default gateway is ([0-9]+(?:\.[0-9]+){3})\b", re.M)
ROUTING_ENTRY = re.compile(r"^Routing entry for ([0-9.]+/[0-9]+)", re.M)
DESCRIPTOR = re.compile(r"^[ \t]*(?:\*[ \t]*)?(?:directly connected, via (\S+)|([0-9]+(?:\.[0-9]+){3})\b(.*))$")
VIA = re.compile(r",[ \t]*via[ \t]+(\S+)")
ARP_ROW = re.compile(r"^Internet[ \t]+([0-9.]+)[ \t]+\S+[ \t]+(\S+)[ \t]+\S+[ \t]+(\S+)[ \t]*$", re.M)
HARDWARE = re.compile(r"[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}")
FDB_HEADER = re.compile(r"Vlan[ \t]+Mac Address[ \t]+Type[ \t]+Ports")
FDB_ROW = re.compile(r"^[ \t]*([0-9]+)[ \t]+([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})[ \t]+\S+[ \t]+(\S+)[ \t]*$")
PORT = re.compile(r"[A-Za-z][A-Za-z-]*[0-9]+(?:/[0-9]+){0,3}")
NO_STP = re.compile(r"^No spanning tree instances? exists?\.$")
STP_ROW = re.compile(r"^(?:VLAN[0-9]{4}|MST[0-9]+)\b")
PHYSICAL = tuple(long for long, _ in IOS_PORT_NAMES if long not in ("Vlan", "Loopback", "Serial"))


def identity_capabilities(protocol, capabilities):
    """Translate confirmed CDP roles to enabled capabilities for the port check."""
    if protocol != "cdp":
        return capabilities
    roles = set(capabilities)
    enabled = set()
    if roles & {"switch", "bridge"}:
        enabled.add("bridge")
    if "router" in roles:
        enabled.add("router")
    if enabled:
        return enabled
    if "phone" in roles:
        return {"telephone"}
    if "trans-bridge" in roles:
        # Discovery already confirmed the AP platform for a standalone Trans-Bridge.
        return {"wlan ap"}
    if "host" in roles:
        return {"station"}
    return enabled


class Unreadable(Exception):
    """A step of the reading failed; the text names the step and the reason."""


def _read(query, command):
    """One read of the write account. An empty answer is kept (IOS prints nothing for an absent ARP entry); a refused
    command or a cut answer is unreadable."""
    try:
        text = query(command)
    except Exception as exc:  # a failed or timed-out read is a failed reading, never a skipped fact
        raise Unreadable("%s: the read failed (%s)" % (command, type(exc).__name__)) from None
    if not isinstance(text, str) or "--More--" in text or "\x08" in text:
        raise Unreadable("%s: the answer is incomplete" % command)
    text = text.replace("\r", "")
    if ios.refused(text) or "% IP routing table" in text or text.lstrip().startswith("Translating "):
        line = next((line.strip() for line in text.split("\n") if line.strip().startswith("%")), "refused")
        raise Unreadable("%s: %s" % (command, line))
    return text


def route_paths(text, target):
    """(kind, [(next hop or None, egress or None)]) of one ``show ip route <target>`` answer. kind "none": the target
    is not in the table; "gateway": ``Default gateway is A`` of a switch without ip routing (next hop A, egress from its
    ARP entry); "route": the descriptor blocks (a next hop without an egress is resolved by its own route)."""
    if NOT_IN_TABLE.search(text):
        return "none", []
    entry = ROUTING_ENTRY.search(text)
    gateway = DEFAULT_GATEWAY.search(text)
    if gateway and entry is None:
        return "gateway", [(gateway.group(1), None)]
    if entry is None or "Routing Descriptor Blocks:" not in text:
        raise Unreadable("show ip route %s: the answer is not recognised" % target)
    try:
        if ipaddress.IPv4Address(target) not in ipaddress.IPv4Network(entry.group(1), strict=False):
            raise Unreadable("show ip route %s: the answer names another route (%s)" % (target, entry.group(1)))
    except ValueError:
        raise Unreadable("show ip route %s: the answer is not recognised" % target) from None
    paths = []
    for line in text.split("Routing Descriptor Blocks:", 1)[1].split("\n"):
        match = DESCRIPTOR.match(line)
        if match is None:
            continue
        if match.group(1):
            paths.append((None, match.group(1).rstrip(",")))
        else:
            via = VIA.search(match.group(3) or "")
            paths.append((match.group(2), via.group(1).rstrip(",") if via else None))
    if not paths:
        raise Unreadable("show ip route %s: no descriptor block" % target)
    return "route", paths


def arp_entry(text, address):
    """(hardware address, interface) of the ARP entry of address, None when the answer has no entry."""
    rows = [row for row in ARP_ROW.findall(text) if row[0] == address]
    if not rows:
        if text.strip() and "Protocol" not in text:
            raise Unreadable("show ip arp %s: the answer is not recognised" % address)
        return None
    _, hardware, interface = rows[0]
    if not HARDWARE.fullmatch(hardware):
        raise Unreadable("show ip arp %s: no hardware address (%s)" % (address, hardware))
    return hardware, interface


def fdb_ports(text, mac, vlan):
    """The ports that learned mac in vlan (show mac address-table address M vlan N)."""
    header = FDB_HEADER.search(text)
    if "Mac Address Table" not in text or header is None:
        raise Unreadable("show mac address-table address %s vlan %s: the answer is not recognised" % (mac, vlan))
    ports = []
    for line in text[header.end():].split("\n"):
        if not line.strip() or re.fullmatch(r"[- \t]+", line) or line.strip().startswith("Total Mac Addresses"):
            continue
        row = FDB_ROW.match(line)
        if row is None or not PORT.fullmatch(row.group(3)):
            raise Unreadable("show mac address-table address %s vlan %s: a row is not recognised"
                             % (mac, vlan))
        if row.group(1) == str(vlan) and row.group(2) == mac:
            ports.append(ios.clear_interface(row.group(3)))
    return ports


def root_ports(text):
    """The root ports (long names) of show spanning-tree root; an empty set without any spanning-tree instance."""
    lines = [line.rstrip() for line in text.split("\n") if line.strip()]
    if len(lines) == 1 and NO_STP.match(lines[0].strip()):
        return set()
    if not any(line.split()[-2:] == ["Root", "Port"] for line in lines):
        raise Unreadable("show spanning-tree root: the answer is not recognised")
    ports = set()
    for line in lines:
        if not STP_ROW.match(line):
            continue
        words = line.split()
        if len(words) == 8 and PORT.fullmatch(words[7]):
            ports.add(ios.clear_interface(words[7]))
        elif len(words) != 7:
            raise Unreadable("show spanning-tree root: a row is not recognised")
    return ports


def _scope(vrf):
    return " vrf %s" % vrf if vrf else ""


def subnets(snapshot, name):
    """The IPv4 subnets (primary and secondary) of interface name in the running configuration."""
    found = []
    for line in snapshot.interface_lines(name):
        words = line.split()
        if words[:2] == ["ip", "address"] and len(words) >= 4:
            try:
                found.append(ipaddress.IPv4Network("%s/%s" % (words[2], words[3]), strict=False))
            except ValueError:
                continue
    return found


def _egress(query, vrf, address, local, depth=0):
    """[(next hop, egress interface or None)] for address: the route lookup, the default route when the address is
    not in the table, and the route of a next hop without an interface (a static route to a next hop). local is
    (interface, subnets) of the session: without ip routing a peer in these subnets is its own next hop."""
    command = "show ip route%s %s" % (_scope(vrf), address)
    kind, paths = route_paths(_read(query, command), address)
    if kind == "none" and depth == 0:
        command = "show ip route%s 0.0.0.0" % _scope(vrf)
        kind, paths = route_paths(_read(query, command), "0.0.0.0")
    if kind == "none":
        raise Unreadable("%s: %% Network not in table (no route to the SSH peer)" % command)
    if kind == "gateway":
        name, networks = local
        if not networks:
            raise Unreadable("%s: no ip routing, and the subnet of %s is not in the running configuration"
                             % (command, name))
        if any(ipaddress.IPv4Address(address) in network for network in networks):
            return [(address, name)]  # a directly connected peer: its own ARP and FDB entries
        return paths
    resolved = []
    for hop, egress in paths:
        if egress is not None:
            resolved.append((hop or address, egress))
        elif depth + 1 >= MAX_RECURSION:
            raise Unreadable("show ip route%s %s: the next hop %s is not resolved" % (_scope(vrf), address, hop))
        else:
            resolved.extend(_egress(query, vrf, hop, local, depth + 1))
    return resolved


def _path(query, key, vrf, peer, local):
    """THIS_PORT or ELSEWHERE for one SSH peer, with the detail of the decision."""
    port_guard = current_host(Role.ADMIN).port_guard
    for hop, egress in _egress(query, vrf, peer, local):
        if egress is not None:
            egress = ios.clear_interface(egress)
            if egress == key:
                return port_guard.THIS_PORT, "peer %s, egress %s" % (peer, egress)
            if egress.startswith(PHYSICAL):
                continue  # a routed port, a routed port-channel or an out-of-band port: not the switch port
            if not re.fullmatch(r"Vlan[0-9]+", egress):
                raise Unreadable("the egress %s of the route to the SSH peer %s is not followed" % (egress, peer))
        command = "show ip arp%s %s" % (_scope(vrf), hop)
        entry = arp_entry(_read(query, command), hop)
        if entry is None:
            raise Unreadable("%s: no ARP entry for the next hop of the SSH peer %s" % (command, peer))
        mac, interface = entry
        interface = ios.clear_interface(interface)
        egress = egress or interface
        if egress != interface:
            raise Unreadable("%s: the ARP entry is on %s, the route on %s" % (command, interface, egress))
        vlan = re.fullmatch(r"Vlan([0-9]+)", egress)
        if vlan is None:
            if egress == key:
                return port_guard.THIS_PORT, "peer %s, next hop %s on %s" % (peer, hop, egress)
            if egress.startswith(PHYSICAL):
                continue
            raise Unreadable("the egress %s of the default gateway %s is not followed" % (egress, hop))
        command = "show mac address-table address %s vlan %s" % (mac, vlan.group(1))
        ports = fdb_ports(_read(query, command), mac, vlan.group(1))
        if not ports:
            raise Unreadable("%s: the next hop %s of the SSH peer %s is not learned" % (command, hop, peer))
        if key in ports:
            return port_guard.THIS_PORT, ("peer %s, next hop %s %s learned on %s in VLAN %s"
                                          % (peer, hop, mac, key, vlan.group(1)))
    return port_guard.ELSEWHERE, None


def observe(query, snapshot, key, tcp_text, interfaces, *, stp=True):
    """Read and report the management path (port_guard.observe_management) and, with stp (a port without a discovery
    neighbor), the spanning-tree root ports (port_guard.observe_port stp_root) of port key. tcp_text and interfaces
    (local address -> interface) are the answers that exec_ios._management already read."""
    port_guard = current_host(Role.ADMIN).port_guard
    try:
        pairs = sorted(ios.session_pairs(tcp_text))
        if not pairs:
            raise Unreadable("show tcp brief: no established SSH session")
        details = []
        result = port_guard.ELSEWHERE
        for local, peer in pairs:
            name = interfaces.get(local)
            if name is None:
                raise Unreadable("show tcp brief: the local address %s is on no known interface" % local)
            vrf = ios.vrf_of(snapshot, name)
            if vrf is not None and not ios.VRF_NAME.fullmatch(vrf):
                raise Unreadable("the VRF of %s is not recognised" % name)
            found, detail = _path(query, key, vrf, peer, (name, subnets(snapshot, name)))
            if found == port_guard.THIS_PORT:
                result = found
                details.append(detail)
                break
        port_guard.observe_management(result, "; ".join(details) or None)
    except Unreadable as exc:
        port_guard.observe_management(None, str(exc))
    except Exception as exc:  # a reading that fails in any other way is a failed reading
        port_guard.observe_management(None, "the management path reading failed (%s)" % type(exc).__name__)
    if not stp:
        return
    try:
        port_guard.observe_port(stp_root=key in root_ports(_read(query, "show spanning-tree root")))
    except Unreadable as exc:
        port_guard.observe_port_unreadable("stp_root", str(exc))
    except Exception as exc:
        port_guard.observe_port_unreadable("stp_root", "show spanning-tree root failed (%s)" % type(exc).__name__)
