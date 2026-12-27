"""Linux Admin planning (first family: netplan on Ubuntu 24.04 with systemd-networkd).

Admin writes only its own drop-in files (OWN_FILES). Each file holds a model that only Admin writes; the file is
rendered from the model and read back by parsing it and rendering it again, so any foreign edit is refused instead of
being merged. The netplan drop-in is JSON (valid YAML flow style) after one comment line: netplan merges its mappings
with the definitions of the administrator files and appends its addresses and routes (netplan 1.1.2 on
Ubuntu 24.04.5, netplan get --root-dir). Planning is pure: it reads the device facts gathered by adapter.reads and
returns the new file content, the protections it checked and the state the check account must read afterwards.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field

from netops_core.api import Rejected

from ..identity.system import os_release, os_version  # noqa: F401

NETPLAN_FILE = "/etc/netplan/90-netops.yaml"
TIMESYNCD_FILE = "/etc/systemd/timesyncd.conf.d/netops.conf"
RSYSLOG_FILE = "/etc/rsyslog.d/90-netops.conf"
OWN_FILES = {"netplan": NETPLAN_FILE, "timesyncd": TIMESYNCD_FILE, "rsyslog": RSYSLOG_FILE}
# file mode of each drop-in: netplan warns about (and Ubuntu 24.04 ships) 0600 files; the others are world-readable
FILE_MODES = {"netplan": "600", "timesyncd": "644", "rsyslog": "644", "networkmanager": "600"}
HEADER = {"netplan": "# NetOps Admin drop-in: written only by NetOps Admin; edits are refused, not merged",
          "timesyncd": "# NetOps Admin drop-in: written only by NetOps Admin; edits are refused, not merged",
          "rsyslog": "# NetOps Admin drop-in: written only by NetOps Admin; edits are refused, not merged"}

ADDRESS, VLAN, ROUTE, NTP, SYSLOG = "ip-address", "vlan", "static-route", "ntp-server", "syslog-host"
TABLES = (ADDRESS, VLAN, ROUTE, NTP, SYSLOG)
FAMILY = {ADDRESS: "netplan", VLAN: "netplan", ROUTE: "netplan", NTP: "timesyncd", SYSLOG: "rsyslog"}
INVERSE = {"create": "delete", "delete": "create"}

IFNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
VLAN_NAME = re.compile(r"([A-Za-z0-9][A-Za-z0-9_-]{0,9})\.([0-9]{1,4})")


def refuse(code, message):
    return Rejected([message], reason_codes=[code])


def sha256(data) -> str | None:
    if data is None:
        return None
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8")).hexdigest()


@dataclass
class Facts:
    """What the write account (and, for its own session, the check account) read before a plan."""
    os_release: dict
    sessions: tuple            # (client, server) address pairs of the write and the check SSH session
    management: dict           # client address -> {"dev": ..., "gateway": ...} from ip -j route get
    status: dict               # netplan status --all --format json
    links: list                # ip -j -d link show
    addresses: list            # ip -j addr show
    routes: list               # ip -j route show
    services: dict             # unit -> is-active answer, plus "pve"
    ifupdown: frozenset        # interface names an ifupdown file names
    files: dict                # own file path -> bytes or None (absent)
    guards: list               # systemctl list-timers rows of netops-guard-* timers
    staged: tuple = ()         # leftover /var/lib/netops-admin/<id> directories
    ntp_servers: tuple = ()    # timedatectl show-timesync -p SystemNTPServers
    extra: dict = field(default_factory=dict)

    @property
    def version(self) -> str | None:
        return os_version(self.os_release)


def _service(family):
    """The module of the drop-in family; it imports this module, so the import runs on the call."""
    from . import netplan, ntp, syslog

    return {"netplan": netplan, "timesyncd": ntp, "rsyslog": syslog}[family]


# --- own files ---------------------------------------------------------------------------------------------------

def empty_model(family):
    return _service(family).empty_model()


def empty_entries():
    """The empty model of a drop-in that is a list of entries (timesyncd, rsyslog)."""
    return []


def render(family, model) -> bytes | None:
    """The file content of a model; an empty model is the absent file (the state before any Admin change)."""
    if not model:
        return None
    return _service(family).render(model)


def parse_own(family, data: bytes | None):
    """The model of an own file; content that Admin would not render exactly is a foreign edit."""
    if data is None:
        return empty_model(family)
    try:
        text = data.decode("ascii")
        header, rest = text.split("\n", 1)
        if header != HEADER[family]:
            raise ValueError
        model = _service(family).parse_model(rest)
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError):
        raise refuse("linux_dropin_foreign", "the NetOps drop-in %s was changed outside NetOps Admin"
                     % OWN_FILES[family]) from None
    if render(family, model) != data:
        raise refuse("linux_dropin_foreign", "the NetOps drop-in %s was changed outside NetOps Admin"
                     % OWN_FILES[family])
    return model


# --- keys and values ---------------------------------------------------------------------------------------------

def _ipv4_interface(text):
    try:
        value = ipaddress.IPv4Interface(text)
    except ValueError:
        raise refuse("linux_request_invalid", "an IPv4 address with its prefix length is required") from None
    if str(value) != text or value.network.prefixlen == 0:
        raise refuse("linux_request_invalid", "the address must be written as ADDRESS/PREFIX in canonical form")
    if value.ip in (value.network.network_address, value.network.broadcast_address) and value.network.prefixlen < 31:
        raise refuse("linux_request_invalid", "the address is the network or broadcast address of its prefix")
    if (value.ip.is_loopback or value.ip.is_multicast or value.ip.is_unspecified or value.ip.is_link_local
            or value.ip.is_reserved):
        raise refuse("linux_request_invalid", "the address must be a usable unicast address")
    return value


def _ipv4_address(text, label):
    try:
        value = ipaddress.IPv4Address(text)
    except ValueError:
        raise refuse("linux_request_invalid", "%s must be an IPv4 address" % label) from None
    if str(value) != text or value.is_loopback or value.is_multicast or value.is_unspecified:
        raise refuse("linux_request_invalid", "%s must be a canonical unicast IPv4 address" % label)
    return value


def _ipv4_network(text):
    try:
        value = ipaddress.IPv4Network(text)
    except ValueError:
        raise refuse("linux_request_invalid", "the destination must be an IPv4 prefix without host bits") from None
    if str(value) != text:
        raise refuse("linux_request_invalid", "the destination must be written in canonical form")
    return value


def parse_key(table, key):
    if table not in TABLES:
        raise refuse("linux_request_invalid", "no Linux profile for table %s" % table)
    return _service(FAMILY[table]).parse_key(table, key)


def route_changes(changes):
    unknown = set(changes) - {"via", "interface"}
    if unknown or set(changes) != {"via", "interface"}:
        raise refuse("linux_request_invalid", "static-route create needs exactly via and interface")
    if not isinstance(changes["interface"], str) or not IFNAME.fullmatch(changes["interface"]):
        raise refuse("linux_request_invalid", "interface must be an interface name")
    if not isinstance(changes["via"], str):
        raise refuse("linux_request_invalid", "via must be an IPv4 address")
    return {"via": _ipv4_address(changes["via"], "via"), "interface": changes["interface"]}


# --- device facts ------------------------------------------------------------------------------------------------

def management(facts):
    """Interfaces, addresses and collector addresses of the write and check SSH sessions (3.5)."""
    interfaces, servers, clients = set(), set(), set()
    for client, server in facts.sessions:
        clients.add(ipaddress.ip_address(client))
        servers.add(ipaddress.ip_address(server))
        route = facts.management.get(client)
        if not route or not route.get("dev"):
            raise refuse("linux_management_unknown", "the interface of the management session cannot be read")
        interfaces.add(route["dev"])
    for link in facts.addresses:
        for item in link.get("addr_info", ()):
            try:
                if ipaddress.ip_address(item.get("local", "")) in servers:
                    interfaces.add(link["ifname"])
            except ValueError:
                continue
    return interfaces, servers, clients


def default_devices(routes):
    """The interfaces of every default route in routes (reads.all_routes: every table), each next hop of a route with
    more gateways included; the rule of every network manager."""
    found = set()
    for row in routes:
        if row.get("dst") != "default" or row.get("type") in ("blackhole", "prohibit", "throw", "unreachable"):
            continue  # a route that only rejects packets needs no interface
        devices = {hop.get("dev") for hop in row.get("nexthops") or (row,)}
        if not all(isinstance(name, str) and name for name in devices):
            raise refuse("linux_management_unknown", "the default route interface cannot be determined")
        found |= devices
    return found


def connected_interfaces(links, names):
    """names with every interface joined to them by master or link in the kernel (ip -j -d link): a VLAN's lower link
    and a bridge or bond and its ports can carry the management path without holding its address. With link_netnsid
    (0 as well) the link is an interface of another network namespace, such as the container end of a veth port, and
    link_index is no index of this host. A VRF is joined to its interfaces, but it does not join them to each other:
    it only chooses their routing table."""
    vrfs = {row.get("ifname") for row in links if (row.get("linkinfo") or {}).get("info_kind") == "vrf"}
    by_index = {row.get("ifindex"): row.get("ifname") for row in links if row.get("ifindex") is not None}
    edges = [(row["ifname"], peer) for row in links if isinstance(row.get("ifname"), str)
             for peer in (row.get("master"), *(() if row.get("link_netnsid") is not None else (
                 row.get("link"), by_index.get(row.get("link_index"))))) if peer]
    found, previous = set(names), None
    while previous != found:
        previous = set(found)
        for first, second in edges:
            if first in found or second in found and second not in vrfs:
                found.update((first, second))
    return found


def _kernel_addresses(facts, name):
    for link in facts.addresses:
        if link.get("ifname") == name:
            return [ipaddress.ip_interface("%s/%s" % (item["local"], item["prefixlen"]))
                    for item in link.get("addr_info", ()) if item.get("family") == "inet"]
    return None


def connected_addresses(planned, kernel=()):
    """IPv4 addresses of one interface, including those its owned file will install on reload."""
    return set(kernel or ()) | {_ipv4_interface(text) for text in planned}


def gateway_reachable(gateway, addresses):
    """A wider prefix cannot turn a local IP or a subnet boundary into a peer."""
    connected = False
    for address in addresses:
        subnet = address.network
        if gateway == address.ip or (subnet.prefixlen <= 30 and
                                     gateway in (subnet.network_address, subnet.broadcast_address)):
            return False
        if gateway in subnet:
            connected = True
    return connected


def _gateway_connected(gateway, addresses):
    return any(gateway in address.network for address in addresses)


def require_gateway(facts, gateway, addresses, *, restoring=False):
    """Only an approved inverse may restore a legacy gateway on a still connected network."""
    if restoring and _gateway_connected(gateway, addresses):
        return
    if not gateway_reachable(gateway, addresses) or any(
            item.get("family") == "inet" and item.get("local") == str(gateway)
            for link in facts.addresses for item in link.get("addr_info", ())):
        raise refuse("linux_gateway_unreachable", "the gateway is not a usable neighbor of the interface")


def reject_gateway_address(address, gateways):
    """A local IP on any interface would also be local to a route on another interface."""
    if str(address.ip) in gateways:
        raise refuse("linux_gateway_unreachable", "the address is a gateway of a NetOps static route")


def require_route_gateways(addresses, removed, gateways, code="linux_address_in_use"):
    """Protect the last connected subnet even for legacy gateways that are no longer usable peers."""
    remaining = addresses - {removed}
    for via in gateways:
        gateway = _ipv4_address(via, "via")
        if _gateway_connected(gateway, addresses) and not _gateway_connected(gateway, remaining):
            raise refuse(code, "an owned route still needs the connected address")


def _kernel_link(facts, name):
    return next((link for link in facts.links if link.get("ifname") == name), None)


def vlan_in_use(facts, name):
    """Whether something still uses the VLAN interface in the kernel; the rule of netplan, networkd and ifupdown2: a
    bridge, bond or another interface on it, an address beyond the link (IPv4 or IPv6, also one from a router
    advertisement) or a route the kernel did not add by itself, in any table. A link-local address is no use."""
    return (any(row.get("master") for row in facts.links if row.get("ifname") == name)
            or any(name in (row.get("link"), row.get("master")) for row in facts.links)
            or any(item.get("scope") != "link" for row in facts.addresses if row.get("ifname") == name
                   for item in row.get("addr_info", ()))
            or any(row.get("protocol") != "kernel" and name in (
                row.get("dev"), *(hop.get("dev") for hop in row.get("nexthops") or ()))
                   for row in facts.extra["all_routes"]))


def _kernel_route(facts, network, via=None, dev=None):
    for route in facts.routes:
        dst = route.get("dst")
        dst = "0.0.0.0/0" if dst == "default" else (dst if "/" in str(dst) else "%s/32" % dst)
        if dst != str(network):
            continue
        if via is not None and (route.get("gateway") != str(via) or route.get("dev") != dev):
            continue
        return route
    return None


def _protected(device, table, key, interfaces=()):
    protected = device.protected if isinstance(getattr(device, "protected", None), dict) else {}
    names = set(protected.get("interface", ())) & set(interfaces)
    if key in protected.get(table, ()) or names:
        raise refuse("linux_protected", "the inventory protects %s" % (", ".join(sorted(names)) or key))


# --- planning ----------------------------------------------------------------------------------------------------

@dataclass
class Change:
    family: str
    path: str
    before: bytes | None
    after: bytes | None
    expect: dict             # what the check account reads after the change
    restore: dict            # what the check account reads after a return to the state before
    inverse: dict            # the undo request (table, op, key, changes)
    checks: list
    reload: tuple
    endpoint_impact: bool = False
    links_created: tuple = ()  # virtual links (VLANs) the change creates: the return deletes them (ip link delete)
    links_removed: tuple = ()  # virtual links the change removes: deleted after the reload
    extra_files: dict = field(default_factory=dict)  # path -> (before, after)
    restore_reload: tuple = ()


# --- verification ------------------------------------------------------------------------------------------------

def observed(expect, reads) -> bool:
    """Whether the check account's fresh reads show the expected object state (present or absent)."""
    family = {"address": "netplan", "vlan": "netplan", "route": "netplan", "ntp": "timesyncd"}.get(
        expect["kind"], "rsyslog")
    return _service(family).observed(expect, reads)


def preview_text(before, after) -> list:
    """The lines of the drop-in before and after. Every line is shown: the plan of each family refuses an own file with
    content Admin does not write (linux_dropin_foreign, linux_nm_connection_foreign), so it holds no secret."""
    return {"before": None if before is None else before.decode("ascii").splitlines(),
            "after": None if after is None else after.decode("ascii").splitlines()}
