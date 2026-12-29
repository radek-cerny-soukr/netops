"""Shared fail-closed protection for Cisco forwarding and monitoring writes."""
import ipaddress
import re

from netops_core.api import Rejected, without_own_code
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.port_protection import port_protected

from ..plan import cisco_routing as routing


def config_port(platform, snapshot, key, *, routed=False, access_only=False, monitor=False):
    from ..plan import cisco_port_settings as ports, ios, nxos

    model = nxos if platform == "nxos" else ios
    if key not in snapshot.interfaces or not model.ETHERNET.fullmatch(key):
        raise ports.reject("an existing physical Ethernet interface is required", "port_unsupported_interface")
    lines = snapshot.interface_lines(key)
    if any(line.startswith(("switchport mode trunk", "switchport mode dynamic", "channel-group ",
                            "vpc ", "vrf ", "ip vrf ", "stackwise-virtual ", "service instance ",
                            "spanning-tree port type network", "spanning-tree portfast network",
                            "switchport private-vlan", "switchport voice vlan ")) for line in lines):
        raise ports.reject("the interface has a trunk, uplink, VRF or specialized switching role", "port_uplink")
    if any(name.startswith(key + ".") for name in snapshot.interfaces):
        raise ports.reject("the link serves a subinterface", "port_uplink")
    if not monitor and "switchport monitor" in lines:
        raise ports.reject("the interface is already a monitor destination", "port_uplink")
    is_routed = any(line.startswith(("no switchport", "ip address ", "ipv6 address ", "ip unnumbered ")) for line in lines)
    if (access_only and is_routed) or (routed and not is_routed):
        raise ports.reject("the interface does not have the required forwarding mode", "port_routed")


def _ios_management(read, snapshot):
    from ..plan import cisco_port_settings as ports, ios
    from . import exec_ios

    tcp = read(exec_ios.QUERY_TCP)
    pairs = ios.session_pairs(tcp)
    users = read(exec_ios.QUERY_USERS)
    rows = [line.split() for line in users.splitlines() if re.match(r"^\*\s*\d+\s+vty\b", line)]
    if len(rows) != 1 or rows[0][-1] not in {peer for _, peer in pairs}:
        raise ports.reject("cannot match the current CLI session to an IPv4 SSH peer")
    addresses = dict(snapshot.addresses())
    addresses.update(ios.ip_interfaces(read(exec_ios.QUERY_ADDRESSES)))
    if not pairs or any(local not in addresses for local, _ in pairs):
        raise ports.reject("cannot identify all SSH session addresses")
    guarded = set()
    for local, peer in sorted(pairs):
        interface = addresses[local]
        vrf = ios.vrf_of(snapshot, interface)
        if vrf and not ios.VRF_NAME.fullmatch(vrf):
            raise ports.reject("cannot identify the SSH session VRF")
        prefix = " vrf " + vrf if vrf else ""
        command = "show ip cef%s %s detail" % (prefix, peer)
        answer = read(command)
        # A PTY echoes the command before the CEF prefix. Strip only that exact echo.
        first, _, body = answer.lstrip("\r\n").partition("\n")
        egress = ios.cef_egress(body if first.strip() == command else answer, peer)
        if not egress <= snapshot.interfaces.keys():
            raise ports.reject("cannot identify all SSH egress interfaces")
        guarded.update({interface, *egress})
    return guarded, {peer for _, peer in pairs}


def _nxos_management(access, snapshot):
    from ..plan import cisco_port_settings as ports, nxos
    from . import exec_nxos

    def inspect(query):
        def read(command):
            return ports._read(query, "nxos", command)

        peer = nxos.unmap_ipv4(nxos.ssh_session_peer(read(exec_nxos.QUERY_USERS)))
        sessions = _nxos_management_sockets(read("show sockets connection tcp | no-more"))
        own_vrfs = {vrf for vrf, (_, local_port), (remote, _) in sessions if local_port == 22 and remote == peer}
        if (own_vrfs != {"management"} or nxos._interface_vrf(snapshot, "mgmt0") != "management"
                or any(name != "mgmt0" and nxos._interface_vrf(snapshot, name) == "management"
                       for name in snapshot.interfaces)):
            raise ports.reject("cannot prove separation from the management VRF", "port_management_interface")
        addresses = nxos.interface_addresses(snapshot)
        peers = {str(remote) for _, _, (remote, _) in sessions}
        guarded = set()
        for vrf, local, remote in sorted({(vrf, local, remote) for vrf, (local, _), (remote, _) in sessions},
                                         key=lambda row: (row[0], str(row[1]), str(row[2]))):
            endpoints = {name for name, context, address in addresses
                         if (context or "default") == vrf and address.ip == local}
            if len(endpoints) != 1 or remote.version != 4:
                raise ports.reject("cannot identify the interface or IPv4 egress for a management socket")
            egress = _nxos_egress(read, remote, vrf, snapshot)
            if vrf == "management" and endpoints | egress != {"mgmt0"}:
                raise ports.reject("cannot prove the route to the SSH client uses mgmt0", "port_management_interface")
            guarded.update(endpoints | egress)
        return guarded, peers

    try:
        return access.with_interactive_reader(exec_nxos.prompt_spec(snapshot.hostname), inspect)
    except (TimeoutError, current_host(Role.ADMIN).access.AccessError) as exc:
        raise ports._read_error("nxos", exc) from None
    except ValueError:
        raise ports.reject("cannot interpret the management route") from None


def _nxos_management_sockets(text):
    from ..plan import cisco_port_settings as ports, nxos

    def unreadable():
        return ports.reject("cannot identify all NX-OS SSH and TACACS+ sockets")

    def endpoint(address, port):
        return nxos.unmap_ipv4(ipaddress.ip_address(address.strip("[]"))), int(port)

    netstack, marker, kernel = text.partition("Kernel Socket Connection:")
    lines = [line.strip() for line in netstack.splitlines() if line.strip()]
    count = re.fullmatch(r"Total number of netstack tcp sockets: (\d+)", lines[0]) if lines else None
    if (not marker or not count or len(lines) != 4 + 2 * int(count[1]) or
            lines[1] != "Active connections (including servers)" or
            lines[2].split() != ["Protocol", "State/", "Recv-Q/", "Local", "Address(port)/"] or
            lines[3].split() != ["Context", "Send-Q", "Remote", "Address(port)"]):
        raise unreadable()
    sessions = set()
    try:
        for row, context in zip(lines[4::2], lines[5::2]):
            local = re.fullmatch(r"(?:\[[^\]]+\]:\s+)?tcp(?:6|\(4/6\))?\s+(\S+)\s+\d+\s+(\S+)\((\d+|\*)\)", row)
            remote = re.fullmatch(r"(\S+)\s+\d+\s+([^()]*)\((\d+|\*)?\)", context)
            if local is None or remote is None:
                raise unreadable()
            if local[1] != "ESTABLISHED" or (local[3] != "22" and remote[3] != "49"):
                continue
            if not nxos.VRF.fullmatch(remote[1]) or remote[1] == "Wildcard":
                raise unreadable()
            sessions.add((remote[1], endpoint(local[2], local[3]), endpoint(remote[2], remote[3])))

        lines = [line.split() for line in kernel.splitlines() if line.strip()]
        if not lines or lines[0] != ["State", "Recv-Q", "Send-Q", "Local", "Address:Port", "Peer", "Address:Port"]:
            raise unreadable()
        for row in lines[1:]:
            if len(row) != 5:
                raise unreadable()
            local, remote = (field.rsplit(":", 1) for field in row[3:])
            if row[0] in {"ESTAB", "ESTABLISHED"} and (local[-1] == "22" or remote[-1] == "49"):
                pair = (endpoint(*local), endpoint(*remote))
                if not any((source, peer) == pair for _, source, peer in sessions):
                    # The kernel table has no VRF column. Require a matching netstack socket.
                    raise unreadable()
    except (TypeError, ValueError):
        raise unreadable() from None
    return sessions


def _nxos_egress(read, address, vrf, snapshot, seen=frozenset()):
    from ..plan import cisco_port_settings as ports, nxos

    def unverified():
        return ports.reject("cannot prove the egress for a management socket", "port_management_interface")

    if address in seen or len(seen) >= 4:
        raise unverified()
    text = read("show ip route %s vrf %s" % (address, vrf))
    routes = re.findall(r"^\s*([0-9.]+/\d+)\s*,\s*ubest/mbest:\s*(\d+)/\d+[^\n]*$", text, re.M | re.I)
    next_hops = re.findall(r"^[ \t]*\*via\s+([^\n]+)$", text, re.M | re.I)
    if (len(routes) != 1 or address not in ipaddress.IPv4Network(routes[0][0])
            or int(routes[0][1]) != len(next_hops) or not 1 <= len(next_hops) <= 8):
        raise unverified()
    interfaces = set()
    for row in next_hops:
        match = re.match(r"([0-9.]+),(?:\s*([a-z][A-Za-z0-9./-]*),)?\s*\[\d+/\d+\]", row, re.I)
        if not match:
            raise unverified()
        if match[2] is None:
            interfaces.update(_nxos_egress(read, ipaddress.IPv4Address(match[1]), vrf, snapshot, seen | {address}))
            continue
        names = {name for name in snapshot.interfaces if match[2].casefold() in
                 {name.casefold(), nxos.short_name(name).casefold()}}
        if len(names) != 1:
            raise unverified()
        interface = names.pop()
        if (nxos._interface_vrf(snapshot, interface) or "default") != vrf:
            raise unverified()
        interfaces.add(interface)
    return interfaces


def management(access, device, platform, snapshot):
    from ..plan import cisco_port_settings as ports

    if platform == "nxos":
        interfaces, peers = _nxos_management(access, snapshot)
    else:
        from . import exec_ios

        def inspect(query):
            return _ios_management(lambda command: ports._read(query, platform, command), snapshot)

        try:
            interfaces, peers = access.with_interactive_reader(exec_ios.prompt_spec(snapshot.hostname), inspect)
        except (current_host(Role.ADMIN).access.AccessError, TimeoutError) as exc:
            raise ports._read_error(platform, exc) from None
    parents = {name.split(".", 1)[0] for name in interfaces}
    vlans = ports._management_vlans(device, snapshot, interfaces)
    for name in interfaces:
        for line in snapshot.interface_lines(name):
            if match := re.match(r"encapsulation dot1[qQ] (\d+)(?: |$)", line):
                vlans.add(match[1])
    protected = device.protected or {}
    policy = getattr(device, "audit_policy", None) or {}
    names = tuple(name for group, values in protected.items() if group != "vlan" for name in values)
    names += tuple(policy.get("protected_ports", ()))
    isolated = frozenset(getattr(device, "isolated_diagnostic_ports", ()))
    return parents | interfaces, vlans, peers, names, isolated


def port(access, platform, snapshot, key, management_state, *, routed=False, exclusive=False, monitor=False,
         isolated_routed=False):
    from ..plan import cisco_port_settings as ports, ios, nxos

    config_port(platform, snapshot, key, monitor=monitor)
    interfaces, protected_vlans, _, protected_ports, isolated = management_state
    if key in interfaces:
        raise ports.reject("the interface carries management traffic", "port_management_interface")
    if (port_protected(platform, key, protected_ports)
            or key.casefold() in {name.casefold() for name in protected_ports}):
        raise ports.reject("the interface is protected by inventory or policy", "port_protected")

    def read(command, **options):
        return ports._read(access.query, platform, command, **options)

    if platform == "nxos":
        row = nxos.status_row(read("show interface %s status" % key), key)
        if row is None:
            raise ports.reject("cannot identify the NX-OS interface status")
        status = row["status"]
        if monitor:
            if row["vlan"].lower() != "monitor":
                raise ports.reject("cannot verify the existing SPAN destination role")
            # The prior access VLAN is still in running-config while monitor mode is active.
            tags = [line.split()[-1] for line in snapshot.interface_lines(key)
                    if line.startswith("switchport access vlan ")]
            mode, vlans = "access", set(tags or ["1"])
        else:
            mode, vlans = ports._nxos_mode(read, snapshot, key, row)
    else:
        mode, vlans = ports._ios_mode(read, key, routed=routed, snapshot=snapshot)
        if mode == "routed":
            status = ports._interface_status(read("show interfaces " + key), key)
        else:
            status = ios.status_row(read("show interfaces %s status" % key), key)
    if mode == "trunk" or routed and mode != "routed":
        raise ports.reject("the interface has an incompatible or uplink port mode", "port_uplink")
    vlans = {value for value in vlans if value not in (None, "none")}
    if vlans & protected_vlans:
        raise ports.reject("the interface carries a management or protected VLAN", "port_management_vlan")
    if status not in {"connected", "notconnect", "notconnec", "disabled", "monitoring"}:
        raise ports.reject("cannot identify the interface link state")
    if ports._neighbors(read, platform, key):
        raise ports.reject("the interface has a discovery neighbor and could be an uplink", "port_lldp_neighbor")
    if mode == "routed":
        if exclusive or status == "connected" and not (isolated_routed and key in isolated):
            raise ports.reject("an active or unclassified routed link could be an uplink", "port_uplink")
    else:
        command = "show mac address-table interface " + key
        macs = (nxos.learned_macs(read(command)) if platform == "nxos"
                else ios.learned_macs(read(command), key, require_complete=True))
        if exclusive and macs:
            raise ports.reject("the SPAN destination has a MAC address-table entry", "port_learned_mac")
        if not exclusive and (macs > 1 or status == "connected" and macs != 1):
            raise ports.reject("the port could carry more than one access endpoint", "port_uplink")
    return mode, vlans


def vlan(access, platform, snapshot, key, management_state):
    from ..plan import cisco_port_settings as ports, ios, nxos

    interfaces, reserved, _, protected_ports, _ = management_state
    model = nxos if platform == "nxos" else ios
    tag = int(key)
    if key in reserved or tag in {int(vlan) for vlan in model.RESERVED_VLANS}:
        raise ports.reject("the VLAN is reserved or carries management", "port_management_vlan")
    text = ports._read(access.query, platform, "show vlan id " + key)
    if not model.vlan_exists(text, key):
        raise ports.reject("the VLAN is missing", "vlan_missing")
    if platform == "iosxe":
        switchports = ports._read(access.query, platform, "show interfaces switchport")
        for name in sorted(_iosxe_vlan_ports(snapshot, key, text, switchports)):
            mode, observed_vlans = port(access, platform, snapshot, name, management_state)
            if mode != "access" or key not in observed_vlans:
                raise ports.reject("configured and operational VLAN membership differ")
        return
    for name in snapshot.interfaces:
        lines = snapshot.interface_lines(name)
        if (name.lower().startswith(("mgmt", "loopback", "vlan")) or
                any(line.startswith(("no switchport", "ip address ", "ipv6 address ")) for line in lines)):
            continue
        access_tags = {line.split()[-1] for line in lines
                       if line.startswith(("switchport access vlan ", "switchport voice vlan "))}
        if "switchport mode access" in lines or platform == "nxos" and "switchport" in lines and not any(
                line.startswith("switchport mode ") for line in lines):
            if key not in access_tags:
                continue
            if name in interfaces or port_protected(platform, name, protected_ports):
                raise ports.reject("a protected access port carries this VLAN", "port_protected")
            mode, observed_vlans = port(access, platform, snapshot, name, management_state)
            if mode != "access" or key not in observed_vlans:
                raise ports.reject("configured and operational VLAN membership differ")
        else:
            allowed = [line.removeprefix("switchport trunk allowed vlan ") for line in lines
                       if line.startswith("switchport trunk allowed vlan ")]
            # With no usable explicit exclusion a trunk or dynamic port may carry this VLAN.
            if (len(allowed) != 1 or not re.fullmatch(r"[0-9,-]+", allowed[0])
                    or tag in ios.vlan_numbers(allowed[0])
                    or "switchport trunk native vlan " + key in lines):
                raise ports.reject("a trunk or negotiating port may carry this VLAN", "port_uplink")


def _iosxe_vlan_ports(snapshot, key, vlan_text, switchports):
    """Verify the VLAN membership against a complete IOS XE switchport inventory."""
    from ..plan import cisco_port_settings as ports, ios

    inventory = {name for name in snapshot.interfaces
                 if ios.ETHERNET.fullmatch(name) or re.fullmatch(r"Port-channel\d+", name)}
    aliases = {alias: name for name in inventory for alias in (name, ios.short_name(name))}
    listed = _iosxe_vlan_list(vlan_text, key, aliases)
    access = set()
    seen = set()
    head, *blocks = re.split(r"(?m)(?=^Name: )", switchports.replace("\r", ""))
    if head.strip() or not blocks:
        raise ports.reject("the IOS XE switchport inventory is unreadable")
    for block in blocks:
        name = aliases.get(block.splitlines()[0].removeprefix("Name: ").strip())
        if name is None or name in seen:
            raise ports.reject("the IOS XE switchport inventory has an unknown or duplicate interface")
        seen.add(name)
        configured = snapshot.interface_lines(name)
        switchport = ios.switchport(block, name)
        if switchport is None:
            raise ports.reject("cannot verify the switchport mode")
        admin = switchport["mode"]
        if admin == "routed":
            if any(line == "switchport" or line.startswith("switchport ") for line in configured):
                raise ports.reject("configured and operational IOS XE interface modes differ")
            continue
        if "no switchport" in configured:
            raise ports.reject("configured and operational IOS XE interface modes differ")
        membership = ios.switchport_membership(block, name)
        modes = ios.OPERATIONAL_MODE.findall(block)
        mode = modes[0].strip() if len(modes) == 1 else ""
        if mode not in {"down", "static access", "trunk"} and not re.fullmatch(
            r"(?:static access|trunk) \(member of bundle Po\d+\)", mode
        ):
            raise ports.reject("cannot verify the IOS XE operational switchport mode")
        if admin == "trunk" or mode.startswith("trunk") or any(
            line.startswith("switchport mode dynamic ") for line in configured
        ):
            if key == membership["native-vlan"] or int(key) in ios.vlan_numbers(membership["allowed-vlans"]):
                raise ports.reject("a trunk or negotiating port may carry this VLAN", "port_uplink")
            continue
        configured_vlan = next((line.split()[-1] for line in configured
                                if line.startswith("switchport access vlan ")), "1")
        if ("switchport mode access" in configured and admin != "static access"
                or configured_vlan != membership["access-vlan"]):
            raise ports.reject("configured and operational access VLAN membership differ")
        if key in {membership["access-vlan"], membership["voice-vlan"]}:
            if admin != "static access":
                raise ports.reject("a negotiating port carries this VLAN", "port_uplink")
            access.add(name)
    expected = {name for name in inventory if "no switchport" not in snapshot.interface_lines(name)}
    if not expected <= seen or listed != access:
        raise ports.reject("the IOS XE VLAN and switchport inventories differ")
    return access


def _iosxe_vlan_list(text, key, aliases):
    from ..plan import cisco_port_settings as ports

    lines = text.strip().splitlines()
    if (len(lines) < 3 or lines[0].split() != ["VLAN", "Name", "Status", "Ports"]
            or not re.fullmatch(r"-+(?:\s+-+){3}", lines[1])):
        raise ports.reject("the IOS XE VLAN membership table is unreadable")
    row = lines[2].split(maxsplit=3)
    if len(row) < 3 or row[0] != key or row[2] != "active":
        raise ports.reject("the IOS XE VLAN membership does not identify the active VLAN")
    members = row[3:]
    for line in lines[3:]:
        if not line.strip():
            break
        if line[:lines[0].index("Ports")].strip():
            raise ports.reject("the IOS XE VLAN membership table has an unexpected row")
        members.append(line.strip())
    names = re.split(r"[,\s]+", " ".join(members)) if members else []
    if any(name not in aliases for name in names) or len({aliases[name] for name in names}) != len(names):
        raise ports.reject("the IOS XE VLAN lists unknown or duplicate interfaces")
    return {aliases[name] for name in names}


def prechecks(access, device, snapshot, plan):
    from ..plan import cisco_port_settings as ports

    platform, table, key = plan["platform"], plan["table"], plan["key"]
    module = routing.registry()[table]
    try:
        state = management(access, device, platform, snapshot)
        if table == "static-arp" and key in state[2]:
            raise ports.reject("the ARP target is a management peer", "port_management_interface")
        module.live(access, platform, snapshot, plan, state)
        routing.operational(access, platform, snapshot, table, key, plan["predicted"]["before"])
    except Rejected as exc:
        if not without_own_code(exc):
            raise
        raise ports.reject("a Cisco forwarding preflight answer could not be verified") from None
    plan["prechecks"].append("Verified the management egress and Cisco forwarding scope")
    return []
