"""Isolated Fabric Engine VRFs, IPv4 VLAN interfaces and static routes."""

from __future__ import annotations

import ipaddress
import re

from netops_core.fabric_engine_config import Context, Snapshot

from .fabric_engine_l2 import (
    Confirmation, Observation, Plan, Protection, Refused, change, checked_vlan, clean_word, config_key,
    decimal, exact_values, object_rows, observe, read_output, standard_vlan,
)

ADMIN_LIVE_OPERATIONS = {}
ADMIN_PROFILES = frozenset({"vrf", "ip-interface", "static-route", "bgp-neighbor", "ospf-interface"})


VRF = re.compile(r"[a-z][a-z0-9_-]{0,15}", re.ASCII)
VRF_DELETE_QUESTION = "Are you sure you want to delete this VRF? (y/n) ?"
PROTECTED_VRFS = frozenset({"globalrouter", "global", "default", "mgmt", "management", "oob", "clip"})
OSPF_ENABLE = "ip ospf enable"
OSPF_DISABLE = "no ip ospf enable"
OSPF_CONFIRMATION = Confirmation(OSPF_ENABLE, "Do you wish to continue with this configuration? (y/n) ?")
BGP_PATH = (Context("router", "bgp"),)
BGP_QUERY = "show ip bgp summary | no-more"


def ipv4(value):
    if not isinstance(value, str):
        raise Refused("invalid_address")
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise Refused("invalid_address") from None
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        raise Refused("invalid_address")
    if address == ipaddress.IPv4Address("255.255.255.255"):
        raise Refused("invalid_address")
    return str(address)


def vrf_key(key):
    clean_word(key, VRF)
    if key in PROTECTED_VRFS:
        raise Refused("protected_resource")
    return key


def vrf_snapshot(config, key):
    vrf_key(key)
    owned, rows = object_rows(config, Context("vrf", key))
    if not rows:
        return observe(config, owned, None)
    if (len(rows) != 1 or rows[0].verb != "ip vrf" or len(rows[0].arguments) != 3
            or rows[0].arguments[:2] != (key, "vrfid")):
        raise Refused("unsupported_vrf")
    return observe(config, owned, {"id": decimal(rows[0].arguments[2], 1, 512)})


def vrf_plan(config, key, op, values, protection):
    vrf_key(key)
    protection.require(("vrf", key))
    before = vrf_snapshot(config, key)
    # Deletion can cascade on this platform. A known reference is a refusal
    # even when the caller supplied an isolation record.
    if any(entry.path[:1] != (Context("vrf", key),)
           and any(token.strip('"').casefold() == key for token in entry.arguments)
           for entry in config.entries):
        raise Refused("resource_referenced")
    delete = f"no ip vrf {key}"
    confirmation = Confirmation(delete, VRF_DELETE_QUESTION)
    if op == "create" and before.values is None:
        exact_values(values, "id")
        identifier = decimal(values["id"], 1, 512)
        if any(entry.verb == "ip vrf" and entry.arguments[-2:] == ("vrfid", identifier)
               for entry in config.entries):
            raise Refused("vrf_id_in_use")
        return change("vrf", key, before, values, (f"ip vrf {key} vrfid {identifier}",), (delete,),
                      confirmation=confirmation)
    if op == "delete" and before.values is not None:
        exact_values(values)
        identifier = dict(before.values)["id"]
        return change("vrf", key, before, None, (delete,), (f"ip vrf {key} vrfid {identifier}",),
                      confirmation=confirmation)
    raise Refused("unsupported_operation")


def ip_interface(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", value, re.ASCII):
        raise Refused("invalid_address")
    try:
        interface = ipaddress.IPv4Interface(value)
    except ValueError:
        raise Refused("invalid_address") from None
    ipv4(str(interface.ip))
    if (str(interface) != value or not 1 <= interface.network.prefixlen <= 30
            or interface.ip in (interface.network.network_address, interface.network.broadcast_address)):
        raise Refused("invalid_address")
    return interface


def svi_snapshot(config, key):
    decimal(key, 2, 4059)
    _, rows = object_rows(config, Context("vlan", key))
    objects = [row for row in rows if row.verb != "vlan create"]
    vlan = [row for row in rows if row.verb == "vlan create"]
    if len(vlan) != 1:
        raise Refused("vlan_unverified")
    standard_vlan(vlan[0], key)
    if not objects:
        return observe(config, [False] * len(config.entries), None)
    if (len(objects) != 2 or objects[0].kind != "context" or objects[0].verb != "interface vlan"
            or objects[1].verb != "ip address" or len(objects[1].arguments) != 3):
        raise Refused("unsupported_svi")
    address, mask, offset = objects[1].arguments
    try:
        interface = ipaddress.IPv4Interface(f"{address}/{mask}")
    except ValueError:
        raise Refused("unsupported_svi") from None
    ip_interface(str(interface))
    decimal(offset, 1, 511)
    return observe(config, [entry in objects for entry in config.entries],
                   {"address": str(interface), "mac-offset": offset})


def svi_plan(config, key, op, values, protection, impact):
    checked_vlan(key, protection)
    before = svi_snapshot(config, key)
    enter = "interface vlan " + key
    if op == "create" and before.values is None:
        exact_values(values, "address", "mac-offset")
        desired = values
    elif op == "delete" and before.values is not None:
        exact_values(values)
        if impact is not True:
            raise Refused("endpoint_impact_required")
        desired = dict(before.values)
    else:
        raise Refused("unsupported_operation")
    interface = ip_interface(desired["address"])
    require_outside_management(interface.network, protection)
    offset = decimal(desired["mac-offset"], 1, 511)
    for entry in config.entries:
        if entry.path == (Context("vlan", key),):
            continue
        if entry.verb == "ip address" and len(entry.arguments) >= 2:
            try:
                other = ipaddress.IPv4Interface("/".join(entry.arguments[:2]))
            except ValueError:
                raise Refused("address_dependencies_unverified") from None
            if interface.network.overlaps(other.network):
                raise Refused("address_overlap")
        if entry.verb == "ip route":
            destination, next_hops = route_destination(entry.arguments)
            if destination.prefixlen and interface.network.overlaps(destination):
                raise Refused("route_dependency")
            for word in next_hops:
                try:
                    next_hop = ipaddress.IPv4Address(word)
                except ValueError:
                    continue
                if next_hop in interface.network:
                    raise Refused("route_dependency")
    add = (enter, f"ip address {interface.ip} {interface.netmask} {offset}", "exit")
    drop = (enter, f"no ip address {interface.ip}", "exit")
    if op == "create":
        return change("ip-interface", key, before, desired, add, drop)
    return change("ip-interface", key, before, None, drop, add)


def network_key(key):
    if not isinstance(key, str) or not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", key, re.ASCII):
        raise Refused("invalid_key")
    try:
        network = ipaddress.IPv4Network(key)
    except ValueError:
        raise Refused("invalid_key") from None
    if str(network) != key or network.prefixlen < 8:
        raise Refused("protected_resource")
    ipv4(str(network.network_address))
    return network


def route_destination(arguments):
    try:
        if "/" in arguments[0]:
            return ipaddress.IPv4Network(arguments[0]), arguments[1:]
        return ipaddress.IPv4Network("/".join(arguments[:2])), arguments[2:]
    except (ValueError, IndexError):
        raise Refused("address_dependencies_unverified") from None


def require_outside_management(network, protection):
    addresses = [address for kind, address in protection.protected if kind == "management-address"]
    if not addresses:
        raise Refused("address_dependencies_unverified")
    try:
        management = [ipaddress.IPv4Network(address, strict=False) for address in addresses]
    except ValueError:
        raise Refused("address_dependencies_unverified") from None
    if any(network.overlaps(address) for address in management):
        raise Refused("protected_resource")


def route_snapshot(config, key):
    network = network_key(key)
    config_key(config)
    mask = [
        not row.path and row.verb in ("ip route", "no ip route", "default ip route")
        and bool(row.arguments) and (
            row.arguments[0] == key or row.arguments[:2] == (str(network.network_address), str(network.netmask))
        )
        for row in config.entries
    ]
    rows = [row for row, owned in zip(config.entries, mask, strict=True) if owned]
    if not rows:
        return observe(config, mask, None)
    if len(rows) != 1 or rows[0].verb != "ip route":
        raise Refused("unsupported_static_route")
    args = rows[0].arguments[1 if rows[0].arguments[0] == key else 2:]
    if len(args) != 3 or args[1] != "weight":
        raise Refused("unsupported_static_route")
    return observe(config, mask, {"next-hop": ipv4(args[0]), "weight": decimal(args[2], 1, 65535)})


def route_plan(config, key, op, values, protection, impact):
    before = route_snapshot(config, key)
    if op == "create" and before.values is None:
        exact_values(values, "next-hop", "weight")
        desired = values
    elif op == "delete" and before.values is not None:
        exact_values(values)
        if impact is not True:
            raise Refused("endpoint_impact_required")
        desired = dict(before.values)
    else:
        raise Refused("unsupported_operation")
    hop = ipv4(desired["next-hop"])
    weight = decimal(desired["weight"], 1, 65535)
    protection.require(("static-route", key), ("next-hop", hop))
    destination = network_key(key)
    require_outside_management(destination, protection)
    if ipaddress.IPv4Address(hop) in destination:
        raise Refused("recursive_next_hop")
    add, drop = f"ip route {key} {hop} weight {weight}", f"no ip route {key} {hop}"
    if op == "create":
        return change("static-route", key, before, desired, (add,), (drop,))
    return change("static-route", key, before, None, (drop,), (add,))


def ospf_snapshot(config, key):
    decimal(key, 2, 4059)
    target = Context("vlan", key)
    _, rows = object_rows(config, target)
    vlan = [row for row in rows if row.verb == "vlan create"]
    if len(vlan) != 1:
        raise Refused("vlan_unverified")
    standard_vlan(vlan[0], key)
    interface = [row for row in rows if row.path == (target,) and row.verb == "ip address"]
    contexts = [row for row in rows if row.kind == "context" and row.verb == "interface vlan"]
    if len(contexts) != 1 or len(interface) != 1 or len(interface[0].arguments) != 3:
        raise Refused("unsupported_ospf_interface")
    if any(row not in vlan and row not in contexts and row not in interface
           and row.verb not in {"vlan i-sid", "ip ospf"} for row in rows):
        raise Refused("unsupported_ospf_interface")
    try:
        address = str(ipaddress.IPv4Interface("/".join(interface[0].arguments[:2])))
    except ValueError:
        raise Refused("unsupported_ospf_interface") from None
    ip_interface(address)
    decimal(interface[0].arguments[2], 1, 511)
    if sum(not row.path and row.verb == "router ospf" and row.arguments == ("enable",)
           for row in config.entries) != 1:
        raise Refused("ospf_disabled")
    ospf = [row for row in rows if row.verb in {"ip ospf", "no ip ospf", "default ip ospf", "ip ospf apply"}]
    if any(row.verb != "ip ospf" or row.arguments not in
           (("enable",), ("network", "p2p"), ("area", "0.0.0.0")) for row in ospf):
        raise Refused("unsupported_ospf_interface")
    if (len({row.arguments[0] for row in ospf}) != len(ospf)
            or not any(row.arguments == ("network", "p2p") for row in ospf)):
        raise Refused("unsupported_ospf_interface")
    commands = [row for row in ospf if row.arguments == ("enable",)]
    return observe(config, [row in commands for row in config.entries], {"enabled": "yes" if commands else "no"})


def ospf_plan(config, key, op, values, protection, impact):
    checked_vlan(key, protection)
    protection.require(("ospf-interface", key), ("ospf-area", "0.0.0.0"))
    if op != "update":
        raise Refused("unsupported_operation")
    exact_values(values, "enabled")
    desired = values["enabled"]
    if desired not in ("yes", "no"):
        raise Refused("invalid_value")
    if impact is not True:
        raise Refused("endpoint_impact_required")
    before = ospf_snapshot(config, key)
    prefix = f"interface vlan {key}"
    command, inverse = (OSPF_ENABLE, OSPF_DISABLE) if desired == "yes" else (OSPF_DISABLE, OSPF_ENABLE)
    return change("ospf-interface", key, before, values, (prefix, command, "exit"), (prefix, inverse, "exit"),
                  confirmation=OSPF_CONFIRMATION)


def bgp_peer_rows(result):
    reason = "bgp_neighbor_unverified"
    output = read_output(result, reason)
    tables = re.findall(r"(?ms)^BGP NEIGHBOR INFO[ \t]*:[ \t\r]*$\n(.*?)"
                        r"^Total bgp neighbors:[ \t]*([0-9]+)[ \t\r]*$", output)
    if "BGP Summary - GlobalRouter" not in output or len(tables) != 1:
        raise Refused(reason)
    body, count = tables[0]
    neighbors = {}
    for line in body.splitlines():
        words = line.split()
        if not words or words[:3] == ["NEIGHBOR", "RMTAS", "STATE"] or re.fullmatch(r"-{3,}", words[0]):
            continue
        if len(words) < 11 or words[0] in neighbors:
            raise Refused(reason)
        neighbors[words[0]] = (words[1], words[2])
    if str(len(neighbors)) != count:
        raise Refused(reason)
    return neighbors


def bgp_snapshot(config, key, operational):
    ipv4(key)
    config_key(config)
    processes = [row.arguments[0] for row in config.entries
                 if not row.path and row.verb == "router bgp" and len(row.arguments) == 2
                 and row.arguments[1] == "enable" and re.fullmatch(r"[1-9][0-9]{0,4}", row.arguments[0], re.ASCII)]
    if len(processes) != 1 or int(processes[0]) > 65535:
        raise Refused("bgp_disabled")
    owned = [
        row.verb in {"neighbor", "no neighbor", "default neighbor", "ip bgp", "no ip bgp", "default ip bgp"}
        and key in row.arguments
        for row in config.entries
    ]
    rows = [row for row, selected in zip(config.entries, owned, strict=True) if selected]
    context_rows = [row for row in config.entries if row.path == BGP_PATH and row.kind == "context"]
    if len(context_rows) > 1 or rows and not context_rows:
        raise Refused("unsupported_bgp_neighbor")
    if not any(row.path == BGP_PATH and row.kind != "context" and not selected
               for row, selected in zip(config.entries, owned, strict=True)):
        owned = [selected or row in context_rows for row, selected in zip(config.entries, owned, strict=True)]
    operational_peer = bgp_peer_rows(operational).get(key)
    if not rows:
        if operational_peer is not None:
            raise Refused("bgp_neighbor_unverified")
        return observe(config, owned, None)
    state = {"enabled": "no"}
    seen = set()
    for row in rows:
        if row.path != BGP_PATH or row.verb != "neighbor" or row.arguments[:1] != (key,):
            raise Refused("unsupported_bgp_neighbor")
        tail = row.arguments[1:]
        field = tail[:1]
        if field in seen:
            raise Refused("unsupported_bgp_neighbor")
        seen.add(field)
        if not tail:
            continue
        if len(tail) == 2 and tail[0] == "remote-as":
            state["remote-as"] = decimal(tail[1], 1, 65535)
        elif tail == ("enable",):
            state["enabled"] = "yes"
        else:
            raise Refused("unsupported_bgp_neighbor")
    if "remote-as" not in state:
        raise Refused("unsupported_bgp_neighbor")
    if (operational_peer is None or operational_peer[0] != state["remote-as"]
            or state["enabled"] == "no" and operational_peer[1] != "Idle"):
        raise Refused("bgp_neighbor_unverified")
    return observe(config, owned, state)


def bgp_commands(key, values):
    neighbor = f"neighbor {key}"
    asn = decimal(values["remote-as"], 1, 65535)
    enabled = values["enabled"]
    if enabled not in ("yes", "no"):
        raise Refused("invalid_value")
    activation = (neighbor + " enable",) if enabled == "yes" else ()
    return ("router bgp", neighbor, f"{neighbor} remote-as {asn}", *activation, "exit")


def bgp_plan(config, key, op, values, protection, impact, operational):
    ipv4(key)
    protection.require(("bgp-neighbor", key))
    require_outside_management(ipaddress.IPv4Network(key), protection)
    before = bgp_snapshot(config, key, operational)
    drop = ("router bgp", f"no neighbor {key}", "exit")
    if op == "create" and before.values is None:
        exact_values(values, "remote-as", "enabled")
        commands = bgp_commands(key, values)
        if values["enabled"] == "yes" and impact is not True:
            raise Refused("endpoint_impact_required")
        return change("bgp-neighbor", key, before, values, commands, drop,
                      operational_readback=BGP_QUERY)
    if before.values is None:
        raise Refused("unsupported_operation")
    current = dict(before.values)
    if current["enabled"] == "yes" and impact is not True:
        raise Refused("endpoint_impact_required")
    if op == "delete":
        exact_values(values)
        return change("bgp-neighbor", key, before, None, drop, bgp_commands(key, current),
                      operational_readback=BGP_QUERY)
    if op == "update":
        exact_values(values, "enabled")
        desired = values["enabled"]
        if desired not in ("yes", "no"):
            raise Refused("invalid_value")
        if desired == "yes" and impact is not True:
            raise Refused("endpoint_impact_required")
        enable = f"neighbor {key} enable"
        disable = "no " + enable
        command, inverse = (enable, disable) if desired == "yes" else (disable, enable)
        return change("bgp-neighbor", key, before, {**current, "enabled": desired},
                      ("router bgp", command, "exit"), ("router bgp", inverse, "exit"),
                      operational_readback=BGP_QUERY)
    raise Refused("unsupported_operation")


def snapshot(config: Snapshot, table: str, key: str, *, operational=None) -> Observation:
    if table == "vrf":
        return vrf_snapshot(config, key)
    if table == "ip-interface":
        return svi_snapshot(config, key)
    if table == "static-route":
        return route_snapshot(config, key)
    if table == "ospf-interface":
        return ospf_snapshot(config, key)
    if table == "bgp-neighbor":
        return bgp_snapshot(config, key, operational)
    raise Refused("profile_closed")


def plan(config: Snapshot, table: str, key: str, op: str, values: dict[str, str | None],
         *, protection: Protection, endpoint_impact: bool = False, operational=None) -> Plan:
    if table == "vrf":
        return vrf_plan(config, key, op, values, protection)
    if table == "ip-interface":
        return svi_plan(config, key, op, values, protection, endpoint_impact)
    if table == "static-route":
        return route_plan(config, key, op, values, protection, endpoint_impact)
    if table == "ospf-interface":
        return ospf_plan(config, key, op, values, protection, endpoint_impact)
    if table == "bgp-neighbor":
        return bgp_plan(config, key, op, values, protection, endpoint_impact, operational)
    raise Refused("profile_closed")
