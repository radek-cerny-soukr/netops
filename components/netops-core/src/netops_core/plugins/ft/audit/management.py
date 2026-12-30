from __future__ import annotations

import ipaddress
import re

from netops_core.audit_shared import hit as _hit

from .fortios_rules import FORTIOS_PREFIX as FORTIOS_PREFIX, PLATFORM, declarations, management_checks

check, checks = declarations()

RULES = {
    "fortios": {
        "address-unused": ("info", "firewall address"),
        "address-policy": ("medium", "firewall address"),
        "group-empty": ("medium", "firewall addrgrp"),
        "group-dangling": ("high", "firewall addrgrp"),
        "group-cycle": ("high", "firewall addrgrp"),
        "dhcp-conflict": ("high", "system dhcp server"),
        "dhcp-subnet": ("high", "system dhcp server"),
    },
}

POLICY_FIELD = {"address-policy": "address_networks"}
SCOPE_REASON = "fortios.scope.vdom-unsupported"
FACTORY_ADDRESSES = {"all": ipaddress.IPv4Network("0.0.0.0/0"), "none": ipaddress.IPv4Network("0.0.0.0/32")}


UNNAMED_PARTS = ("password", "passwd", "passphrase", "pwd", "secret", "psk", "key", "community", "token",
                 "comment", "description")
UNNAMED_ATTRIBUTES = {("system snmp community",): ("name",)}


def catalog_checks(engine) -> dict:
    entries = ((rule.id, rule) for rule in engine.load_catalog(PLATFORM))
    return management_checks(entries, lambda rule: engine.checks[rule.check])


def rule_names(checks) -> dict:
    return {PLATFORM: tuple(checks)}


def handles(platform) -> bool:
    return platform == PLATFORM


def named_values(node):
    for name, attr in node.attrs.items():
        folded = name.casefold()
        if any(part in folded for part in UNNAMED_PARTS) or name in UNNAMED_ATTRIBUTES.get(node.path[:1], ()):
            continue
        yield from attr.values


def entries(tree, name):
    section = tree.section(name)
    return {} if section is None else section.entries


def walk(tree):
    stack = [tree]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(node.sub.values())
        stack.extend(node.entries.values())


def _network(value):
    parts = value.split()
    return ipaddress.IPv4Network("/".join(parts), strict=False)



def _cyclic_edges(graph):
    edges = {key: members & graph.keys() for key, members in graph.items()}
    reverse = {key: set() for key in graph}
    for key, members in edges.items():
        for member in members:
            reverse[member].add(key)
    seen, order = set(), []
    for key in edges:
        if key in seen:
            continue
        stack = [(key, False)]
        while stack:
            node, finishing = stack.pop()
            if finishing:
                order.append(node)
            elif node not in seen:
                seen.add(node)
                stack.append((node, True))
                stack.extend((child, False) for child in edges[node] if child not in seen)
    components = {}
    for key in reversed(order):
        if key in components:
            continue
        pending = [key]
        while pending:
            node = pending.pop()
            if node in components:
                continue
            components[node] = key
            pending.extend(child for child in reverse[node] if child not in components)
    return {(key, member) for key, members in edges.items() for member in members
            if components[key] == components[member]}


def _fortios(name, tree, policy):
    addresses = entries(tree, "firewall address")
    groups = entries(tree, "firewall addrgrp")
    if name == "address-unused":
        owners = {}
        for other in walk(tree):
            for value in named_values(other):
                seen = owners.setdefault(value, set())
                if len(seen) < 2:
                    seen.add(other.path[:2])
        for key, node in addresses.items():
            if key in ("all", "none"):
                continue
            if not owners.get(key, set()) - {("firewall address", key)}:
                yield _hit("firewall address/" + key, "firewall address", node.line, "no-visible-reference")
    elif name == "address-policy":
        allowed = [ipaddress.ip_network(n) for n in policy.get("address_networks", [])]
        for key, node in addresses.items():
            if node.value("type", "ipmask") != "ipmask" or not allowed:
                continue
            try:
                network = _network(node.value("subnet", "0.0.0.0 0.0.0.0"))
            except ValueError:
                yield _hit("firewall address/" + key, "firewall address", node.line, "invalid-subnet")
                continue
            if FACTORY_ADDRESSES.get(key) == network:
                continue
            if not any(network.subnet_of(n) for n in allowed):
                yield _hit("firewall address/" + key, "firewall address", node.line, "outside-address-policy")
    elif name.startswith("group-"):
        graph = {key: set(node.values("member")) for key, node in groups.items()
                 if node.value("type", "default") == "default"}
        cyclic_edges = _cyclic_edges(graph) if name == "group-cycle" else set()
        known = set(addresses) | set(groups) | {"all"} if name == "group-dangling" else set()
        for key, node in groups.items():
            if key not in graph:
                continue
            members = graph[key]
            prefix = "firewall addrgrp/" + key
            if name == "group-empty" and not members:
                yield _hit(prefix, "firewall addrgrp", node.line, "empty-static-group")
            if name == "group-dangling":
                for member in sorted(members - known):
                    yield _hit(prefix + "/member/" + member, "firewall addrgrp", node.line, "missing-member")
            if name == "group-cycle":
                for member in sorted(members):
                    if (key, member) in cyclic_edges:
                        yield _hit(prefix + "/member/" + member, "firewall addrgrp", node.line, "membership-cycle")
    elif name.startswith("dhcp-"):
        for sid, server in entries(tree, "system dhcp server").items():
            if server.value("status", "enable") == "disable":
                continue
            reservations = entries(server, "reserved-address")
            active = [(key, node) for key, node in reservations.items()
                      if node.value("action", "reserved") == "reserved"
                      and node.value("type", "mac") == "mac"]
            macs = [re.sub("[:-]", "", node.value("mac", "")).lower() for _key, node in active]
            by_ip, by_mac = {}, {}
            if name == "dhcp-conflict":
                for position, (_key, node) in enumerate(active):
                    if node.value("ip"):
                        by_ip.setdefault(node.value("ip"), []).append(position)
                    if macs[position]:
                        by_mac.setdefault(macs[position], []).append(position)
            for position, (key, node) in enumerate(active):
                prefix = "system dhcp server/" + sid + "/reserved-address/" + key
                if name == "dhcp-conflict":
                    others = set(by_ip.get(node.value("ip"), ()) if node.value("ip") else ()) | set(by_mac.get(macs[position], ()))
                    for other_key, other in (active[index] for index in sorted(others)):
                        if key >= other_key:
                            continue
                        yield _hit(prefix + "/conflict/" + other_key, "system dhcp server", node.line,
                                   "reservation-conflict")
                else:
                    try:
                        address = ipaddress.IPv4Address(node.value("ip", ""))
                        networks = policy.get("dhcp_networks", {}).get(sid)
                        subnet = _network(server.value("default-gateway", "") + " " +
                                          server.value("netmask", ""))
                        allowed = [ipaddress.IPv4Network(n) for n in networks] if networks else [subnet]
                        valid = (address in subnet and address not in (subnet.network_address, subnet.broadcast_address)
                                 and any(address in net for net in allowed))
                        valid = valid and str(address) != server.value("default-gateway")
                    except ValueError:
                        yield _hit(prefix, "system dhcp server", node.line, "subnet-not-evaluable")
                        continue
                    if not valid:
                        yield _hit(prefix, "system dhcp server", node.line, "reservation-outside-subnet")


def _fortios_status(name, tree, policy) -> tuple:
    from netops_core.rules import EVALUATED, NOT_EVALUATED, POLICY_NOT_CONFIGURED, UNSUPPORTED

    if "vdom" in tree.sub or "global" in tree.sub:
        return UNSUPPORTED, SCOPE_REASON
    if POLICY_FIELD.get(name) and POLICY_FIELD[name] not in policy:
        return NOT_EVALUATED, POLICY_NOT_CONFIGURED
    return EVALUATED, ""


def _register(platform, name):
    def evaluate(tree, policy=None):
        yield from _fortios(name, tree, policy or {})

    def status(tree, policy=None):
        return _fortios_status(name, tree, policy or {})
    evaluate.__name__ = "management_" + platform + "_" + name.replace("-", "_")
    check(evaluate.__name__, contextual=True, status=status)(evaluate)
    globals()[evaluate.__name__] = evaluate


for _platform, _rules in RULES.items():
    for _name in _rules:
        _register(_platform, _name)
