"""The netplan drop-in: interface addresses, VLANs and static routes of definitions rendered by systemd-networkd."""

from __future__ import annotations

import ipaddress
import json
from functools import partial

from netops_core.api import Rejected

from ..audit.checks_linux import _address as _parse_address
from . import common, linux_network
from .common import (ADDRESS, HEADER, IFNAME, ROUTE, VLAN, VLAN_NAME, _ipv4_interface, _ipv4_network,
                     _kernel_addresses, _kernel_link, _kernel_route, _protected, refuse, route_changes)

SECTIONS = {"ethernet": "ethernets", "vlan": "vlans", "bridge": "bridges", "bond": "bonds"}
FAMILY = "netplan"
VLAN_KEY_ERROR = ("Use PARENT.ID for a Linux VLAN (at most 15 characters total). "
                  "PARENT must be 1 to 10 characters long. ID must be 1 to 4094 without leading zeros.")
# Debian installs netplan in /usr/sbin, outside the PATH of an account: every command names it with its path
RELOAD = ("/usr/sbin/netplan generate", "/usr/sbin/netplan apply")
# the networkd file netplan generated for an interface
GENERATED = "/run/systemd/network/10-netplan-"
# Ubuntu 22.04 is refused: its netplan status --diff-only prints the whole state instead of the differences
SUPPORTED = {
    ("ubuntu", "26.04", "netplan"): {table: ("create", "delete") for table in (ADDRESS, VLAN, ROUTE)},
    ("ubuntu", "24.04", "netplan"): {table: ("create", "delete") for table in (ADDRESS, VLAN, ROUTE)},
    ("ubuntu", "22.04", "netplan"): {},
    ("debian", "13", "netplan"): {table: ("create", "delete") for table in (ADDRESS, VLAN, ROUTE)},
}


def empty_model():
    return {}


def render(model) -> bytes:
    body = json.dumps({"network": {"version": 2, **model}}, sort_keys=True, ensure_ascii=True,
                      separators=(", ", ": "))
    return (HEADER["netplan"] + "\n" + body + "\n").encode("ascii")


def parse_model(rest):
    """The model of the text after the header; any error of the content is the caller's foreign edit."""
    document = json.loads(rest)
    network = document["network"]
    model = {name: value for name, value in network.items() if name != "version"}
    if network.get("version") != 2 or set(document) != {"network"}:
        raise ValueError
    # Admin writes only these attributes; any other one (a Wi-Fi password, a tunnel key) is a foreign edit
    # and so is any other type where Admin writes a mapping (renderer: networkd, a list of names)
    for entries in model.values():
        if not isinstance(entries, dict):
            raise ValueError
        for entry in entries.values():
            if not isinstance(entry, dict) or set(entry) - {"addresses", "routes", "id", "link"}:
                raise ValueError
            if any(not isinstance(route, dict) for route in entry.get("routes", ())):
                raise ValueError
    return model


def parse_key(table, key):
    if table == ADDRESS:
        name, _, address = key.partition(":")
        if not IFNAME.fullmatch(name):
            raise refuse("linux_request_invalid", "ip-address key is INTERFACE:ADDRESS/PREFIX")
        return {"interface": name, "address": _ipv4_interface(address)}
    if table == VLAN:
        found = VLAN_NAME.fullmatch(key)
        if found is None or not 1 <= int(found.group(2)) <= 4094 or found.group(2) != str(int(found.group(2))):
            raise refuse("linux_request_invalid", VLAN_KEY_ERROR)
        return {"name": key, "link": found.group(1), "id": int(found.group(2))}
    return {"to": _ipv4_network(key)}


def check_services(facts):
    if facts.services.get("systemd-networkd") != "active":
        raise refuse("linux_family_unsupported", "systemd-networkd is not active")
    if facts.services.get("NetworkManager") not in {"inactive", "failed", "unknown"}:
        raise refuse("linux_mixed_ownership", "NetworkManager may also manage the requested interface")


def virtual_links(model):
    return set(model.get("vlans", {}))


def _owner(facts, name):
    """The netplan definition of an interface: (section, id); refused when another configuration owns it."""
    if name in facts.ifupdown:
        raise refuse("linux_mixed_ownership", "interface %s is also named by ifupdown; Admin refuses mixed ownership"
                     % name)
    entry = facts.status.get(name)
    if not isinstance(entry, dict):
        raise refuse("linux_interface_unknown", "interface %s does not exist" % name)
    backend, definition = entry.get("backend"), entry.get("id")
    if backend is None or definition is None:
        raise refuse("linux_interface_not_netplan", "interface %s is not defined by netplan" % name)
    if backend != "networkd":
        raise refuse("linux_mixed_ownership", "interface %s is rendered by %s, not systemd-networkd" % (name, backend))
    section = SECTIONS.get(entry.get("type"))
    if section is None:
        raise refuse("linux_interface_not_netplan", "interface %s has netplan type %s" % (name, entry.get("type")))
    return section, definition


def _members(facts, definition, name=None):
    """The interfaces netplan status attributes to a definition ID."""
    return sorted({ifname for ifname, entry in facts.status.items()
                   if isinstance(entry, dict) and entry.get("id") == definition} | ({name} if name else set()))


def _shared(definition, members):
    return refuse("linux_definition_shared", "netplan definition %s configures %s" % (definition, ", ".join(members)))


def _definition(facts, name):
    """The netplan definition of one interface; a definition that configures more interfaces (match, set-name) is
    refused: a drop-in under its ID would change all of them, including ones the protections never checked."""
    section, definition = _owner(facts, name)
    members = _members(facts, definition, name)
    if len(members) > 1:
        raise _shared(definition, members)
    return section, definition


def _section_of(facts, model, name):
    if name in model.get("vlans", {}):
        return "vlans", name
    return _definition(facts, name)


def _address(device, facts, model, op, key, parsed, changes, interfaces, servers, clients, checks, *, restoring):
    name, address = parsed["interface"], parsed["address"]
    if changes:
        raise refuse("linux_request_invalid", "ip-address takes no changes")
    _protected(device, ADDRESS, key, (name,))
    if name in interfaces:
        raise refuse("linux_management_interface", "interface %s carries the management session or a default route" % name)
    if address.ip in servers or any(client in address.network for client in clients):
        raise refuse("linux_management_path", "the address would take over the path to the management client")
    section, definition = _section_of(facts, model, name)
    entry = model.setdefault(section, {}).setdefault(definition, {})
    listed = entry.setdefault("addresses", [])
    kernel = _kernel_addresses(facts, name)
    if kernel is None and section != "vlans":
        raise refuse("linux_interface_unknown", "interface %s does not exist" % name)
    if op == "create":
        if str(address) in listed or address in (kernel or ()):
            raise refuse("linux_object_exists", "address %s already exists on %s" % (address, name))
        for other in facts.addresses:
            for item in other.get("addr_info", ()):
                if item.get("family") == "inet" and item.get("local") == str(address.ip):
                    raise refuse("linux_object_exists", "address %s is already used on %s" % (address.ip,
                                                                                             other["ifname"]))
        if not restoring:
            gateways = (route.get("via") for entries in model.values() for owner in entries.values()
                        for route in owner.get("routes", ()))
            common.reject_gateway_address(address, gateways)
        listed.append(str(address))
    else:
        if str(address) not in listed:
            raise refuse("linux_not_owned", "address %s on %s was not created by NetOps Admin" % (address, name))
        common.require_route_gateways(common.connected_addresses(listed, kernel), address,
                                      (route.get("via") for route in entry.get("routes", ())))
        listed.remove(str(address))
        _prune(model, section, definition, "addresses")
    checks.append("interface %s: netplan %s %s, rendered by systemd-networkd" % (name, section, definition))
    present = {"kind": "address", "interface": name, "address": str(address)}
    after_present = op == "create"
    # removing an address the kernel holds can cut off endpoints that use it (kontrolní seznam 20b)
    impact = op == "delete" and address in (kernel or ())
    return ({**present, "present": after_present}, {**present, "present": not after_present}, {}, impact)


def _prune(model, section, definition, item):
    entry = model[section][definition]
    if not entry.get(item):
        entry.pop(item, None)
    if not entry and section != "vlans":
        model[section].pop(definition)
    if not model[section]:
        model.pop(section)


def _vlan(device, facts, model, op, key, parsed, changes, interfaces, servers, clients, checks):
    name, link, number = parsed["name"], parsed["link"], parsed["id"]
    if changes:
        raise refuse("linux_request_invalid", "vlan takes no changes: the key names the parent and the VLAN ID")
    _protected(device, VLAN, key, (name, link))
    if link in interfaces or name in interfaces:
        raise refuse("linux_management_interface", "interface %s carries the management session or a default route" % link)
    vlans = model.setdefault("vlans", {})
    if op == "create":
        if _kernel_link(facts, name) is not None or name in facts.status or name in vlans:
            raise refuse("linux_object_exists", "interface %s already exists" % name)
        if any(entry.get("link") == link and entry.get("id") == number for entry in vlans.values()) or any(
                (item.get("linkinfo") or {}).get("info_kind") == "vlan" and item.get("link") == link
                and ((item.get("linkinfo") or {}).get("info_data") or {}).get("id") == number
                for item in facts.links):
            raise refuse("linux_object_exists", "VLAN %d already exists on %s" % (number, link))
        section, definition = _definition(facts, link)
        if definition != link:
            raise refuse("linux_interface_not_netplan", "parent %s is netplan definition %s; name the definition"
                         % (link, definition))
        vlans[name] = {"id": number, "link": link}
        checks.append("parent %s: netplan %s, rendered by systemd-networkd" % (link, section))
    else:
        entry = vlans.get(name)
        if entry is None:
            raise refuse("linux_not_owned", "VLAN interface %s was not created by NetOps Admin" % name)
        if set(entry) != {"id", "link"}:
            raise refuse("linux_vlan_in_use", "VLAN interface %s still has NetOps addresses or routes" % name)
        if common.vlan_in_use(facts, name):
            raise refuse("linux_vlan_in_use", "VLAN interface %s still has addresses, routes or dependent interfaces"
                         % name)
        vlans.pop(name)
    if not vlans:
        model.pop("vlans")
    present = {"kind": "vlan", "name": name, "link": link, "id": number}
    return ({**present, "present": op == "create"}, {**present, "present": op != "create"}, {}, False)


def _route(device, facts, model, op, key, parsed, changes, interfaces, servers, clients, checks, *, restoring):
    network = parsed["to"]
    _protected(device, ROUTE, key)
    if network.prefixlen == 0:
        raise refuse("linux_default_route", "Admin never changes the default route")
    if any(client in network for client in clients):
        raise refuse("linux_management_path", "the route covers the management client")
    owned = [(section, definition, route) for section, entries in model.items() for definition, entry in entries.items()
             for route in entry.get("routes", ()) if route["to"] == str(network)]
    if op == "create":
        values = route_changes(changes)
        name, via = values["interface"], values["via"]
        _protected(device, ROUTE, key, (name,))
        if name in interfaces:
            raise refuse("linux_management_interface", "interface %s carries the management session or a default route" % name)
        if owned or _kernel_route(facts, network) is not None:
            raise refuse("linux_object_exists", "a route to %s already exists" % network)
        kernel = _kernel_addresses(facts, name)
        if kernel is None and name not in model.get("vlans", {}):
            raise refuse("linux_interface_unknown", "interface %s does not exist" % name)
        section, definition = _section_of(facts, model, name)
        entry = model.setdefault(section, {}).setdefault(definition, {})
        addresses = common.connected_addresses(entry.get("addresses", ()), kernel)
        common.require_gateway(facts, via, addresses, restoring=restoring)
        entry.setdefault("routes", []).append({"to": str(network), "via": str(via)})
        inverse = {}
        checks.append("route %s via %s on %s: netplan %s %s" % (network, via, name, section, definition))
    else:
        if not owned:
            raise refuse("linux_not_owned", "the route to %s was not created by NetOps Admin" % network)
        section, definition, route = owned[0]
        name = definition
        if section != "vlans":
            # the definition may configure more interfaces since the route was created: all of them are protected
            # the same way, so a shared definition is refused like on create
            members = _members(facts, definition)
            if len(members) > 1:
                raise _shared(definition, members)
            if members:
                name = members[0]
                _definition(facts, name)
        via = ipaddress.IPv4Address(route["via"])
        _protected(device, ROUTE, key, (name,))
        if name in interfaces:
            raise refuse("linux_management_interface", "interface %s carries the management session or a default route" % name)
        model[section][definition]["routes"].remove(route)
        _prune(model, section, definition, "routes")
        inverse = {"via": str(via), "interface": name}
    present = {"kind": "route", "to": str(network), "via": str(via), "dev": name}
    # removing a route the kernel uses changes the path of its traffic (kontrolní seznam 20b)
    impact = op == "delete" and _kernel_route(facts, network, via, name) is not None
    return ({**present, "present": op == "create"}, {**present, "present": op != "create"}, inverse, impact)


def _valid_address(item):
    if not isinstance(item, dict):
        return False
    local, prefix = item.get("local"), item.get("prefixlen")
    if not isinstance(local, str) or type(prefix) is not int:
        return False
    address = _parse_address(local)
    if address is None:
        return False
    family = "inet" if address.version == 4 else "inet6"
    return item.get("family") == family and 0 <= prefix <= address.max_prefixlen


def _read_addresses(rows, interface):
    """Only an explicit list on one matching interface can prove absence."""
    if not isinstance(rows, list) or not all(
            isinstance(row, dict) and isinstance(row.get("ifname"), str) for row in rows):
        raise refuse("linux_read_incomplete", "the kernel interface list is incomplete")
    matches = [row for row in rows if row["ifname"] == interface]
    if len(matches) != 1:
        raise refuse("linux_read_incomplete", "the kernel address read must identify the interface exactly once")
    items = matches[0].get("addr_info")
    if not isinstance(items, list) or not all(_valid_address(item) for item in items):
        raise refuse("linux_read_incomplete", "the kernel address list is incomplete")
    return items


def _empty_main_table(rows):
    """ip omits the main table ID by default. An empty second dump proves nothing."""
    return isinstance(rows, list) and bool(rows) and all(
        isinstance(row, dict) and isinstance(row.get("dst"), str) and row["dst"]
        and isinstance(row.get("table"), (str, int)) and not isinstance(row["table"], bool)
        and row["table"] not in ("", "main", "254", 254) for row in rows)


def observed(expect, reads) -> bool:
    kind = expect["kind"]
    if kind == "address":
        addresses = _read_addresses(reads.get("addresses"), expect["interface"])
        found = any(f"{item['local']}/{item['prefixlen']}" == expect["address"]
                    for item in addresses if item["family"] == "inet")
    elif kind == "vlan":
        links = reads.get("links")
        if (not isinstance(links, list) or not all(isinstance(row, dict) and isinstance(row.get("ifname"), str)
                                                   and row["ifname"] for row in links)
                or not any(row["ifname"] == expect["link"] for row in links)):
            raise refuse("linux_read_incomplete", "the kernel link read must include the VLAN parent")
        link = next((item for item in links if item["ifname"] == expect["name"]), None)
        info = (link or {}).get("linkinfo") or {}
        found = link is not None
        if found and (info.get("info_kind") != "vlan" or (info.get("info_data") or {}).get("id") != expect["id"]
                      or link.get("link") != expect["link"]):
            return False
    else:
        routes = reads.get("routes")
        if (not isinstance(routes, list) or not all(isinstance(row, dict) and isinstance(row.get("dst"), str)
                                                    and row["dst"] for row in routes)
                or (not routes and not expect["present"]
                    and not _empty_main_table(reads.get("all_routes")))):
            raise refuse("linux_read_incomplete", "the kernel route read is incomplete")
        found = any(route.get("dst") == (expect["to"] if not expect["to"].endswith("/32") else expect["to"][:-3])
                    and route.get("gateway") == expect["via"] and route.get("dev") == expect["dev"]
                    for route in routes)
    return found == expect["present"]


def _family_check(facts):
    """The network services of the host; support.require already decided about its system."""
    if facts.services.get("pve") == "yes":
        raise refuse("linux_family_unsupported", "the host is Proxmox VE (ifupdown2 owns its network configuration)")
    check_services(facts)


def _generated_owner(facts, name):
    """The target must run on the file netplan generated, and netplan status must name its definition."""
    path = facts.extra.get("network_files", {}).get(name) or ""
    entry = facts.status.get(name)
    if (not path.startswith(GENERATED) or not isinstance(entry, dict) or not entry.get("id")
            or not entry.get("backend")):
        raise refuse("linux_mixed_ownership", "interface %s does not run on a file netplan generated" % name)


def plan(device, facts, table, op, key, changes, endpoint_impact=None, *, undo=False):
    planner = {ADDRESS: partial(_address, restoring=undo), VLAN: _vlan,
               ROUTE: partial(_route, restoring=undo)}.get(table)
    if planner is None:
        raise refuse("linux_request_invalid", "no Linux network profile for table %s" % table)
    if op not in ("create", "delete"):
        raise refuse("linux_request_invalid", "Linux %s has no operation %s" % (table, op))
    _family_check(facts)
    if facts.guards or facts.staged:
        raise refuse("linux_guard_pending", "another NetOps safeguard (netops-guard-*) is pending on the device")
    path = common.NETPLAN_FILE
    before = facts.files.get(path)
    model = common.parse_own(FAMILY, before)
    parsed = parse_key(table, key)
    if op == "delete" and changes:
        raise refuse("linux_request_invalid", "delete takes no changes")
    interfaces, _servers, _clients = common.management(facts)
    # the lower link of a VLAN, a bridge or bond and its ports carry the session or the default route without its
    # address: the rule of the native network families
    blocked, servers, clients = linux_network.protected_interfaces(facts, FAMILY)
    links_before = virtual_links(model)
    checks = ["management session interfaces: %s" % ", ".join(sorted(interfaces)),
              "own drop-in %s: %s" % (path, "absent" if before is None else "sha256 " + common.sha256(before))]
    expect, restore, inverse, impact = planner(device, facts, model, op, key, parsed, changes, blocked, servers,
                                               clients, checks)
    targets = {ADDRESS: ("interface",), VLAN: ("link",) if op == "create" else ("link", "name"), ROUTE: ("dev",)}
    for field in targets[table]:
        _generated_owner(facts, expect[field])
    if impact and endpoint_impact != key:
        raise Rejected(["removing %s %s affects its users; endpoint_impact must name it" % (table, key)],
                       reason_codes=["endpoint_impact_required"])
    after = common.render(FAMILY, model)
    if after == before:
        raise refuse("linux_no_change", "the change leaves the drop-in unchanged")
    links_after = virtual_links(model)
    return common.Change(FAMILY, path, before, after, expect, restore,
                         {"table": table, "op": common.INVERSE[op], "key": key, "changes": inverse},
                         checks, RELOAD, impact, tuple(sorted(links_after - links_before)),
                         tuple(sorted(links_before - links_after)))
