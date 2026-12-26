"""Scoped FortiADC management settings and management-path checks."""
from ipaddress import ip_address, ip_interface, ip_network
import re

from netops_core.api import ANSWER_UNREADABLE, Rejected, VALUE_INVALID

INTERFACE = "system interface"
DNS = "system dns"
NTP = "system time ntp"
SYSLOG = "log setting global_remote"
ROUTE = "router static"
SNMP = "system snmp user"
SINGLETONS = {DNS: "dns", NTP: "ntp"}
NTP_SERVERS = "ntp-server"
NTP_SLOT = "1"
FIELDS = {
    INTERFACE: ("status", "allowaccess"),
    DNS: ("primary", "secondary"),
    NTP: ("ntpserver",),
    SYSLOG: ("server", "port", "status"),
    ROUTE: ("destination", "gateway", "distance"),
    SNMP: ("status",),
}
ACCESS_ORDER = ("https", "ping", "ssh", "snmp")


def canonical_access(value, code=VALUE_INVALID):
    values = value.split()
    if len(set(values)) != len(values) or set(values) - set(ACCESS_ORDER):
        raise Rejected(["unsupported or duplicate FortiADC administrative access service"], reason_codes=[code])
    return " ".join(name for name in ACCESS_ORDER if name in values)


def _networks(interfaces):
    networks = {}
    for name, attributes in interfaces.items():
        value = attributes.get("ip")
        if value is not None:
            try:
                entry = ip_interface(value)
            except ValueError:
                raise Rejected(["FortiADC interface address could not be verified"],
                               reason_codes=[ANSWER_UNREADABLE]) from None
            if int(entry.ip):
                networks[name] = entry
    return networks


def _management_paths(access, device, networks):
    targets = set()
    for address in (device.address, device.check_address or device.address):
        targets.update(ip_address(item) for item in access.resolve_addresses(address))
    ports = {name for name, entry in networks.items() if entry.ip in targets}
    if not targets or targets - {networks[port].ip for port in ports}:
        raise Rejected(["FortiADC management interfaces could not be identified"],
                       reason_codes=["fortiadc_management_path_unverified"])
    return ports


def _ssh_sources(access):
    from . import fortiadc

    if fortiadc.HOSTNAME_LINE.search(access.check_query("get system status")) is None:
        raise Rejected(["FortiADC check account could not verify the device identity"],
                       reason_codes=["fortiadc_management_path_unverified"])
    text = access.query("diagnose system ps")
    rows = re.findall(r"(?m)^\s*[1-9][0-9]*\s+\S+\s+\S+\s+\S+\s+cli (\S+) [^\n]*?\bSSH\(([^)]+)\)", text)
    try:
        sources = {ip_address(value) for _, value in rows}
    except ValueError:
        sources = set()
    own = set(access.fortiadc_session_logins())
    if not sources or not own <= {login for login, _ in rows}:
        raise Rejected(["FortiADC SSH source addresses could not be verified"],
                       reason_codes=["fortiadc_management_path_unverified"])
    return sources


def prechecks(snapshot, table, key, before, after):
    if table == SNMP and snapshot.blocks[SNMP][key].get("security-level") != "authpriv":
        return ["only existing SNMPv3 authPriv users can be updated"]
    if table == NTP and (before.get("ntpsync") != "enable" or not before.get("ntpserver")):
        return ["NTP synchronization and an unauthenticated server in slot 1 are required"]
    if table == ROUTE:
        state = after or before
        # The device omits the default destination from show.
        if not state.get("destination") or ip_network(state["destination"]).prefixlen == 0:
            return ["the default route is protected"]
        gateway = ip_address(state["gateway"])
        if gateway.is_unspecified or gateway.is_multicast or gateway.is_loopback:
            return ["the route requires a unicast gateway"]
    return []


def live_prechecks(access, device, snapshot, plan, protect, require_impact):
    table, key = plan["table"], plan["key"]
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    if table in (DNS, NTP, SYSLOG):
        target = {DNS: "primary", NTP: "ntpserver", SYSLOG: "server"}[table]
        if before and before.get(target) and (not after or not after.get(target)
                                             or after.get("status", after.get("ntpsync")) == "disable"):
            require_impact(plan)
    if table == INTERFACE:
        if {field for field in ("status", "allowaccess") if before.get(field) != after.get(field)}:
            networks = _networks(snapshot.blocks[INTERFACE])
            paths = _management_paths(access, device, networks)
            if key in paths:
                raise Rejected(["the management interface access and link status are protected"],
                               reason_codes=["port_protected"])
            require_impact(plan)
    if table == ROUTE:
        state = after or before
        destination, gateway = ip_network(state["destination"]), ip_address(state["gateway"])
        sources = _ssh_sources(access)
        if any(ip in destination for ip in sources if ip.version == destination.version):
            raise Rejected(["the static route covers a current administrator SSH source"],
                           reason_codes=["fortiadc_management_path_protected"])
        interfaces = _networks(snapshot.blocks[INTERFACE])
        next_hops = {name for name, entry in interfaces.items() if gateway in entry.network}
        if len(next_hops) != 1:
            raise Rejected(["the static route next-hop interface could not be verified"],
                           reason_codes=["fortiadc_management_path_unverified"])
        protect("static route", key, next_hops)
        require_impact(plan)


def render_ntp(assign):
    return ["config " + NTP_SERVERS, "edit " + NTP_SLOT, 'set server "%s"' % assign["ntpserver"],
            "next", "end"]
