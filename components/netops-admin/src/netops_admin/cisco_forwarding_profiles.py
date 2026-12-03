"""Per-VLAN IPv4 multicast and static L2/L3 forwarding entries."""
import re

from netops_admin import cisco_routing as routing

IGMP = "igmp-snooping"
ARP = "static-arp"
MAC = "static-mac"
TABLES = dict.fromkeys((IGMP, ARP, MAC), routing.PLATFORMS)
DOTTED_MAC = r"[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}"


def _vlan(key):
    if not key.isdecimal() or not 2 <= int(key) <= 4094:
        raise routing.refuse("select a non-default VLAN", "vlan_reserved")
    return key


def _mac(mac):
    raw = mac.replace(".", "")
    if not re.fullmatch(DOTTED_MAC, mac) or int(raw, 16) == 0 or int(raw[:2], 16) & 1:
        raise routing.refuse("select a unicast MAC in Cisco dotted notation")
    return mac


def _arp_interface(snapshot, key):
    address = routing.ipv4(key)
    if address.is_multicast or address.is_loopback or address.is_unspecified:
        raise routing.refuse("select a unicast connected IPv4 neighbor")
    return routing.connected_interface(snapshot, address)


def _igmp_scope(platform, snapshot, vlan):
    nx = platform == "nxos"
    context = ("vlan configuration " + vlan,) if nx else ()
    base = "ip igmp snooping" if nx else "ip igmp snooping vlan " + vlan
    querier = base + " querier"
    # The enabled snooping default is omitted from the running configuration.
    disabled = routing.Row(context, re.escape("no " + base) + "$", re.escape("no " + base), "no " + base,
                           ("snooping-disabled",), base, enabled=True)
    address = routing.row(context, querier if nx else querier + " address", "querier-address", routing.IP,
                          remove="no " + (querier if nx else querier + " address"))
    rows = (disabled, address) if nx else (disabled, routing.Row(
        context, re.escape(querier) + "$", re.escape(querier), querier, ("querier",), enabled=True), address)
    return routing.Scope(rows, (("show ip igmp snooping vlan " + vlan, r"\bIGMP\b"),),
                         context, "no " + context[0] if nx else "",
                         extra_claims=((context, re.escape(base) + "$"),))


def scope(platform, snapshot, table, key):
    if table == IGMP:
        return _igmp_scope(platform, snapshot, _vlan(key))
    if table == ARP:
        interface = _arp_interface(snapshot, key)
        nx = platform == "nxos"
        context = ("interface " + interface,) if nx else ()
        stem = ("ip arp " if nx else "arp ") + key
        binding = routing.row(context, stem, "mac", DOTTED_MAC, suffix="" if nx else " arpa")
        return routing.Scope((binding,), (("show ip arp", r"\b(?:Address|ARP)\b"),), interfaces=(interface,))
    vlan, mac = key.split(":")
    stem = "mac address-table static " + _mac(mac) + " vlan " + _vlan(vlan)
    binding = routing.Row((), re.escape(stem), re.escape(stem + " interface ") + "(" + routing.INTERFACE + ")",
                          stem + " interface {interface}", ("interface",))
    return routing.Scope((binding,), (("show mac address-table static", r"Mac Address\s+Type"),))


def affected(platform, snapshot, table, key, before, after):
    return {state["interface"] for state in (before, after) if state and "interface" in state} if table == MAC else set()


def validate(platform, snapshot, table, key, before, after):
    from netops_admin import cisco_forwarding_guard as guard

    states = [state for state in (before, after) if state is not None]
    if table == ARP:
        guard.config_port(platform, snapshot, _arp_interface(snapshot, key), routed=True)
        for state in states:
            _mac(state["mac"])
    elif table == MAC:
        for state in states:
            guard.config_port(platform, snapshot, state["interface"], access_only=True)
    elif table == IGMP:
        if "no ip igmp snooping" in snapshot.lines:
            raise routing.refuse("IGMP snooping is disabled globally")
        svi = snapshot.interface_lines("Vlan" + key)
        if any(line.startswith(("ip pim ", "ip igmp ")) for line in svi):
            raise routing.refuse("a multicast routing feature owns the VLAN interface")
        for state in states:
            if not state or ("snooping-disabled" in state and len(state) > 1):
                raise routing.refuse("select snooping disable or a querier, and delete the override to restore defaults")
            if platform != "nxos" and "querier-address" in state and "querier" not in state:
                raise routing.refuse("an IOS querier address requires the querier to be enabled")
            if "querier-address" in state:
                address = routing.ipv4(state["querier-address"])
                if address.is_multicast or address.is_loopback or address.is_unspecified:
                    raise routing.refuse("select a unicast IPv4 querier address")


def live(access, platform, snapshot, plan, management):
    from netops_admin import cisco_forwarding_guard as guard

    table, key = plan["table"], plan["key"]
    if table == ARP:
        guard.port(access, platform, snapshot, _arp_interface(snapshot, key), management, routed=True,
                   isolated_routed=True)
    else:
        vlan = key.split(":")[0]
        if table == MAC:
            before, after = (plan["predicted"][side] for side in ("before", "after"))
            for interface in sorted(affected(platform, snapshot, table, key, before, after)):
                mode, vlans = guard.port(access, platform, snapshot, interface, management)
                if mode != "access" or vlan not in vlans or len(vlans) != 1:
                    raise routing.refuse("the static MAC requires a port in the selected access VLAN")
        if platform == "nxos":
            from netops_admin import cisco_port_settings as ports, nxos, nxos_vlan_usage

            if vlan in management[1] or int(vlan) in nxos.RESERVED_VLANS:
                raise ports.reject("the VLAN is reserved or carries management", "port_management_vlan")

            def read(command):
                return ports._read(access.query, platform, command)

            members = nxos_vlan_usage.access_members(read, snapshot, vlan)
            for interface in members:
                mode, vlans = guard.port(access, platform, snapshot, interface, management)
                if mode != "access" or vlan not in vlans:
                    raise ports.reject("configured and operational VLAN membership differ")
        else:
            guard.vlan(access, platform, snapshot, vlan, management)
