"""Scoped IOS and IOS XE PAT and route-based IPsec configuration."""
from __future__ import annotations

import ipaddress
import re

from . import cisco_acl_objects, cisco_ios_rib, cisco_vrf_profiles
from .cisco_routing import (
    INTERFACE, IP, NAME, Row, Scope, connected_interface, flag, interface_networks,
    ipv4, paths, prefix, protected_interfaces, read_operational, refuse, render, row,
)

NAT_INTERFACE = "nat-interface"
PAT = "nat-pat"
TUNNEL = "ipsec-tunnel"
ROUTE = "ipsec-tunnel-route"
TABLES = (NAT_INTERFACE, PAT, TUNNEL, ROUTE)
NAT_STATS = "show ip nat statistics"
NAT_VFR = "ip virtual-reassembly in"
NAT_VFR_FIELD = "ios_nat_vfr"
NAT_TOTAL = r"^Total active translations:[ \t]*(\d+)\b"
NAT_TOTAL_LINE = NAT_TOTAL + r"(?:[ \t]+\(\d+ static, \d+ dynamic; \d+ extended\))?[ \t]*"
NAT_MAPPING = (rf"\[Id: \d+\][ \t]+access-list[ \t]+({NAME}|\d+)[ \t]+"
               rf"interface[ \t]+{INTERFACE}[ \t]+(?:overload|refcount[ \t]+\d+)")
NAT_FOOTER_COUNTER = r"(?:Total doors|Appl doors|Normal doors|Queued Packets):[ \t]+\d+"
TUNNEL_NAME = r"Tunnel(?:0|[1-9][0-9]{0,8})"


def ios_nat_vfr(platform, table, firmware, key):
    return ((platform, table, firmware) == ("ios", NAT_INTERFACE, "15.9(3)M12")
            and re.fullmatch(r"GigabitEthernet\d+/\d+", key) is not None)


def nat_vfr_state(snapshot, key, after, undo_plan):
    present = NAT_VFR in snapshot.interface_lines(key)
    original = (undo_plan or {}).get(NAT_VFR_FIELD)
    if original is not None and present != original["after"]:
        raise refuse("the original IOS NAT virtual reassembly state changed", "undo_identity_mismatch")
    target = original["before"] if original is not None else present or bool(after.get("role"))
    return {"before": present, "after": target}


def nat_vfr_commands(commands, destination, target):
    # IOS adds the line with a role and removes it with the role. Reconcile only the selected interface.
    if bool(destination.get("role")) == target:
        return commands
    command = NAT_VFR if target else "no " + NAT_VFR
    return [*commands[:-1], command, commands[-1]]


def scope(platform, snapshot, table, key):
    if table == NAT_INTERFACE:
        port = ("interface " + key,)
        return Scope((row(port, "ip nat", "role", "inside|outside"),), (),
                     presence=port, interfaces=(key,))
    if table == PAT:
        stem = "ip nat inside source list " + key
        binding = Row((), re.escape(stem), re.escape(stem) + rf" interface ({INTERFACE}) overload",
                      stem + " interface {outside-interface} overload", ("outside-interface",))
        return Scope((binding,), ())
    if table == TUNNEL:
        port = ("interface " + key,)
        return Scope((row(port, "ip address", "ipv4-address", rf"{IP} {IP}"),
                      flag(port, "tunnel mode ipsec ipv4", "ipsec"),
                      row(port, "tunnel source", "source-interface", INTERFACE),
                      row(port, "tunnel destination", "peer", IP),
                      row(port, "tunnel protection ipsec profile", "ipsec-profile", NAME)),
                     (), root=port, drop="no " + port[0])
    network = prefix(key)
    stem = f"ip route {network.network_address} {network.netmask}"
    return Scope((row((), stem, "tunnel", TUNNEL_NAME),), ())


def _nat_roles(snapshot):
    roles = {}
    for name in snapshot.interfaces:
        lines = [line for line in snapshot.interface_lines(name) if line.startswith("ip nat ")]
        if lines:
            if lines not in (["ip nat inside"], ["ip nat outside"]):
                raise refuse("an interface has an unsupported NAT role")
            roles[name] = lines[0].split()[-1]
    return roles


def _global_nat(snapshot):
    return [path[0] for path in paths(snapshot) if len(path) == 1 and path[0].startswith("ip nat ")]


def _require_acl(snapshot, name, protected):
    config = list(paths(snapshot))
    acls = [path for path in config if len(path) == 1 and path[0] in
            ("ip access-list standard " + name, "ip access-list extended " + name)]
    if len(acls) != 1:
        raise refuse("configure a named IPv4 NAT ACL before installing its PAT rule")
    rows = [path[-1] for path in config if path[:-1] == acls[0]]
    if not any(re.match(r"(?:\d+ )?permit ", line) for line in rows):
        raise refuse("the NAT ACL needs at least one permit rule")
    for group in {group for line in rows for group in re.findall(rf"\bobject-group ({NAME})(?: |$)", line)}:
        candidates = [stem + group for stem in cisco_acl_objects.HEAD[False].values()]
        found = [candidate for candidate in candidates if (candidate,) in config]
        if len(found) != 1 or not any(len(path) == 2 and path[0] == found[0] for path in config):
            raise refuse("create populated ACL object groups before using the ACL for PAT")
    if protected and name.casefold() in {item.casefold() for item in protected.get("ip-access-list", ())}:
        raise refuse("the NAT ACL is protected", "port_protected")


def _block(snapshot, header):
    return [path[-1] for path in paths(snapshot) if path[:-1] == (header,)]


def _vpn_slot(snapshot, name, peer):
    ipsec = _block(snapshot, "crypto ipsec profile " + name)
    profiles = [line.split()[-1] for line in ipsec if re.fullmatch(rf"set ikev2-profile {NAME}", line)]
    if len(profiles) != 1 or not any(line.startswith("set transform-set ") for line in ipsec):
        raise refuse("IPsec requires a preconfigured IKEv2 IPsec profile")
    ike = _block(snapshot, "crypto ikev2 profile " + profiles[0])
    matches = [line for line in ike if line.startswith("match ")]
    remote = []
    for line in matches:
        if line in ("match fvrf any", "match vrf any"):
            continue
        found = re.fullmatch(rf"match identity remote address ({IP})(?: ({IP}))?", line)
        if found is None:
            raise refuse("the IKEv2 profile has a match condition that cannot be verified for this peer")
        try:
            address, mask = found.groups()
            network = ipaddress.IPv4Network((address, mask or 32), strict=False)
            if mask and mask != str(network.netmask):
                raise ValueError
            remote.append(network)
        except ValueError:
            raise refuse("the IKEv2 profile has an invalid remote IPv4 match") from None
    if not any(ipv4(peer) in network for network in remote):
        raise refuse("the IKEv2 profile needs a remote IPv4 identity match for this peer")
    rings = [line.split()[-1] for line in ike if re.fullmatch(rf"keyring local {NAME}", line)]
    if len(rings) != 1 or not {"authentication local pre-share", "authentication remote pre-share"} <= set(ike):
        raise refuse("IPsec requires a provisioned IKEv2 keyring slot with local and remote PSK authentication")
    root = ("crypto ikev2 keyring " + rings[0],)
    slots = [path for path in paths(snapshot) if len(path) == 2 and path[:-1] == root and path[-1].startswith("peer ")]
    matching = []
    for slot in slots:
        rows = [path[-1] for path in paths(snapshot) if path[:-1] == slot]
        if "address " + peer in rows or "address " + peer + " 255.255.255.255" in rows:
            matching.append(rows)
    if len(matching) != 1:
        raise refuse("the IPsec keyring needs one exact remote IPv4 address slot")
    flags = set()
    for line in matching[0]:
        fields = line.split()
        if not fields or fields[0] != "pre-shared-key":
            continue
        direction = fields[1] if len(fields) > 1 and fields[1] in ("local", "remote") else "both"
        payload = fields[1 if direction == "both" else 2:]
        if len(payload) == 1 and payload[0] not in ("0", "6", "7") or (
                len(payload) == 2 and payload[0] in ("0", "6", "7")):
            flags.add(direction)
    if flags not in ({"both"}, {"local", "remote"}):
        raise refuse("the IPsec keyring slot does not show both required PSK directions")


def affected(platform, snapshot, table, key, before, after):
    states = [state for state in (before, after) if state]
    if table == NAT_INTERFACE:
        return set()
    if table == PAT:
        return set(_nat_roles(snapshot)) | {state["outside-interface"] for state in states}
    if table == TUNNEL:
        interfaces = {state["source-interface"] for state in states}
        interfaces.update(connected_interface(snapshot, ipv4(state["peer"])) for state in states)
        return interfaces | ({key} if key in snapshot.interfaces else set())
    return {state["tunnel"] for state in states}


def protect(platform, snapshot, table, key, before, after, protected, short_name):
    if table == TUNNEL:
        protected_interfaces(snapshot, protected, {key}, short_name)
    if table == PAT:
        _require_acl(snapshot, key, protected)


def validate(platform, snapshot, table, key, before, after):
    for name in affected(platform, snapshot, table, key, before, after) | ({key} if table == NAT_INTERFACE else set()):
        if cisco_vrf_profiles.vrf_of(platform, snapshot, name):
            raise refuse("this edge profile requires the default IPv4 routing table")
    if table == NAT_INTERFACE:
        if _global_nat(snapshot):
            raise refuse("detach NAT rules before changing an interface role")
        if not list(interface_networks(snapshot, key)):
            raise refuse("the NAT interface must have a static IPv4 address")
    elif table == PAT:
        _require_acl(snapshot, key, None)
        stem = "ip nat inside source list " + key + " interface "
        if any(not command.startswith(stem) for command in _global_nat(snapshot)):
            raise refuse("other NAT rules make the PAT selection ambiguous")
        roles = _nat_roles(snapshot)
        for state in (before, after):
            if state and ({name for name, role in roles.items() if role == "outside"} != {state["outside-interface"]}
                          or "inside" not in roles.values()):
                raise refuse("configure at least one inside and exactly one selected outside NAT interface first")
    elif table == TUNNEL:
        if before is not None and after is None and cisco_vrf_profiles.referenced(snapshot, key, "interface " + key):
            raise refuse("detach routes and other consumers before deleting the tunnel")
        for state in (before, after):
            if state is not None:
                _vpn_slot(snapshot, state["ipsec-profile"], state["peer"])
        if after is not None:
            if connected_interface(snapshot, ipv4(after["peer"])) != after["source-interface"]:
                raise refuse("the tunnel peer must be directly connected through the selected source")
            if after["source-interface"] == key:
                raise refuse("the tunnel cannot be its own underlay")
            net = ipaddress.IPv4Interface(after["ipv4-address"].replace(" ", "/")).network
            if any(net.overlaps(address.network) for name in snapshot.interfaces if name != key
                   and cisco_vrf_profiles.vrf_match(platform, snapshot, name, None)
                   for address in interface_networks(snapshot, name)):
                raise refuse("the tunnel IPv4 network overlaps another default-VRF interface")
            if any(name != key and "tunnel destination " + after["peer"] in snapshot.interface_lines(name)
                   and "tunnel source " + after["source-interface"] in snapshot.interface_lines(name)
                   for name in snapshot.interfaces):
                raise refuse("the tunnel endpoint pair is already configured")
    else:
        network = prefix(key)
        if network.prefixlen == 0:
            raise refuse("the IPsec route cannot replace the default route")
        if any(ipv4(line.split()[-1]) in network for name in snapshot.interfaces
               for line in snapshot.interface_lines(name) if re.fullmatch(rf"tunnel destination {IP}", line)):
            raise refuse("the IPsec route overlaps a tunnel's outer peer")
        for state in (before, after):
            if state and "tunnel mode ipsec ipv4" not in snapshot.interface_lines(state["tunnel"]):
                raise refuse("create the static IPsec tunnel before installing its route")


def impact_required(snapshot, table, key):
    return table == TUNNEL


def render_change(platform, table, scope, before, after):
    commands = render(platform, scope, before, after)
    if table == TUNNEL and before is None:
        # IOS XE requires the tunnel to be shut before adding tunnel protection.
        return [*commands[:2], "shutdown", *commands[2:-1], "no shutdown", "end"]
    if table == NAT_INTERFACE and before and after:
        # Remove the old direction before installing the new one on the interface.
        (role,) = scope.rows
        return [*commands[:2], "no " + role.line(before), *commands[2:]]
    return commands


def require_idle_pat(access, plan):
    if plan["table"] != PAT or plan["predicted"]["before"] is None:
        return
    answer = read_operational(access.check_query_status, NAT_STATS, NAT_TOTAL)
    active = re.findall(NAT_TOTAL, answer, re.M | re.I)
    if active != ["0"]:
        raise refuse("let PAT translations expire before removing the mapping")


def _nat_matches(read, snapshot, table, key, state):
    # Some IOS images have no operational NAT table before any role or rule is configured.
    # Accept a successful blank reply only when the configuration confirms that state.
    from . import ios

    shown = read_operational(read, NAT_STATS, NAT_TOTAL, missing=r"[ \t\r\n]*")
    if shown is None:
        return not state and not any(path[-1].startswith("ip nat ") for path in paths(snapshot))
    if table == NAT_INTERFACE:
        roles = []
        for role in ("inside", "outside"):
            sections = re.findall(rf"^{role} interfaces:([^\r\n]*(?:\r?\n[ \t]+[^\r\n]+)*)",
                                  shown, re.I | re.M)
            if len(sections) != 1:
                return False
            names = re.split(r"[,\s]+", sections[0].strip()) if sections[0].strip() else []
            if any(not re.fullmatch(INTERFACE, name) for name in names):
                return False
            if key in [ios.clear_interface(name) for name in names]:
                roles.append(role)
        return roles == ([state["role"]] if "role" in state else [])

    sections = re.split(r"^Dynamic mappings:[ \t]*\r?$", shown, flags=re.M | re.I)
    if len(sections) != 2:
        return False
    mappings = sections[1]
    if "outside-interface" not in state:
        counts = re.findall(r"^Total active translations:[^\r\n]*", sections[0], re.M | re.I)
        if len(counts) != 1 or not re.fullmatch(NAT_TOTAL_LINE, counts[0], re.I):
            return False
        inside_source = False
        for line in mappings.splitlines():
            line = line.strip()
            if not line:
                continue
            if line == "-- Inside Source" and not inside_source:
                inside_source = True
                continue
            if re.fullmatch(NAT_FOOTER_COUNTER, line):
                inside_source = False
                continue
            mapping = re.fullmatch(NAT_MAPPING, line)
            if not inside_source or not mapping or mapping[1] == key:
                return False
        return True

    target = rf"^.*\baccess-list[ \t]+{re.escape(key)}(?=[ \t]|$).*$"
    active = list(re.finditer(target, mappings, re.M))
    if len(active) != 1:
        return False
    labels = re.findall(r"^-- ([^\r\n]+)", mappings[:active[0].start()], re.M)
    matched = re.fullmatch(rf"\s*(?:\[Id: \d+\] )?access-list {re.escape(key)} "
                           rf"interface ({INTERFACE}) refcount \d+\s*", active[0][0])
    return bool(labels and labels[-1].strip() == "Inside Source" and matched
                and ios.clear_interface(matched[1]) == state["outside-interface"])


def _tunnel_matches(read, snapshot, key, state):
    from . import ios

    if not state:
        shown = read_operational(read, "show ip interface brief", r"^Interface\s+IP-Address\s+OK\?")
        lines = shown.strip().splitlines()
        rows = [re.fullmatch(rf"({INTERFACE})\s+(?:{IP}|unassigned)\s+(?:YES|NO)\s+\S+"
                             r"\s+(?:up|down|administratively down|deleted|reset)\s+(?:up|down)", line.strip())
                for line in lines[1:] if line.strip()]
        names = {key.casefold(), "tu" + key.removeprefix("Tunnel")}
        return bool(rows) and all(row and row[1].casefold() not in names for row in rows)

    shown = read_operational(read, "show interfaces " + key, rf"^{re.escape(key)} is [^,]+, line protocol is ")
    source = state["source-interface"]
    sources = re.findall(rf"^\s*Tunnel source ({IP})(?: \(({INTERFACE})\))?, destination ({IP})(?:[ ,\r]|$)",
                         shown, re.M)
    if len(sources) != 1:
        return False
    ip, interface, peer = sources[0]
    addresses = {str(address.ip) for address in interface_networks(snapshot, source)}
    tunnel_address = str(ipaddress.IPv4Interface(state["ipv4-address"].replace(" ", "/")))
    profiles = re.findall(r'^\s*Tunnel protection via IPsec \(profile "([^"]+)"\)\s*$', shown, re.I | re.M)
    return (ip in addresses and (not interface or ios.clear_interface(interface) == source)
            and peer == state["peer"]
            and re.findall(rf"^\s+Internet address is ({IP}/\d+)\s*$", shown, re.M) == [tunnel_address]
            and re.search(r"^\s*Tunnel protocol/transport ipsec/ip\b", shown, re.I | re.M)
            and profiles == [state["ipsec-profile"]])


def _route_matches(read, key, state):
    network = prefix(key)
    target = f"{network.network_address} {network.netmask}"
    route = cisco_ios_rib.lookup(read, target)
    if route is not None:
        if route.network != network:
            return False
        if route.protocol == "static":
            return "tunnel" in state and route.paths == ((None, state["tunnel"]),)

    # A down VTI can leave the route in the static process RIB without installing it.
    shown = read_operational(read, "show ip static route " + target, r"^Codes in (?:\[\]|\(\)):",
                             missing=r"% Network not in table")
    if shown is None:
        return "tunnel" not in state
    sections = re.split(r"^Static local RIB for default[ \t]*\r?$", shown, flags=re.M)
    if len(sections) > 2 or any(
            not re.match(r"(?:Codes(?::| in )|[ \t]+[A-Za-z0-9]+[ \t]+- )", line)
            for line in sections[0].splitlines() if line.strip()):
        return False
    rows = sections[1].split() if len(sections) == 2 else []
    if not rows:
        return "tunnel" not in state
    return "tunnel" in state and rows == ["M", key, "[1/0]", "via", state["tunnel"], "[N]"]


def verify_operational(access, snapshot, table, key, state):
    read = access.check_query_status
    state = state or {}
    if table == TUNNEL:
        matches = _tunnel_matches(read, snapshot, key, state)
    elif table == ROUTE:
        matches = _route_matches(read, key, state)
    else:
        matches = _nat_matches(read, snapshot, table, key, state)
    if not matches:
        command = {"command": NAT_STATS} if table in (NAT_INTERFACE, PAT) else {}
        raise refuse("the operational edge state does not match the configured object", "cisco_routing_read_unreadable",
                     **command)
