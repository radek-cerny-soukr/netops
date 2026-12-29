"""Scoped IPv4 routing configuration shared by the Cisco Admin adapters."""
from __future__ import annotations

import hashlib
from functools import lru_cache
import ipaddress
import re
from dataclasses import dataclass

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

PLATFORMS = ("ios", "iosxe", "nxos")
NAME = r"[A-Za-z][A-Za-z0-9_-]{0,31}"
NUMBER = r"[1-9][0-9]*"
IP = r"[0-9.]{7,15}"
INTERFACE = (r"(?:[A-Za-z][A-Za-z-]*[0-9]+(?:/[0-9]+){0,3}(?:\.[0-9]+)?)")
READ_ERROR = re.compile(r"--\s*more\s*--|\x08|^\s*(?:%|error:|invalid command|authorization failed|"
                        r"permission denied|command authorization|line has invalid autocommand)", re.I | re.M)


def refuse(message, code="cisco_routing_scope", *, command=None):
    details = [{"code": code, "command": command}] if command is not None else []
    return Rejected([message], reason_codes=[code], reason_details=details)


def ipv4(value):
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        raise refuse("the profile requires a canonical IPv4 address") from None


def prefix(value):
    try:
        network = ipaddress.IPv4Network(value)
        if str(network) != value:
            raise ValueError
        return network
    except ValueError:
        raise refuse("the profile requires a canonical IPv4 prefix") from None


@dataclass(frozen=True)
class Row:
    context: tuple
    claims: str
    pattern: str
    template: str
    fields: tuple
    remove: str = "no {line}"
    enabled: bool = False
    replaces: bool = False

    def owns(self, line):
        return re.match(self.claims + r"(?:\s|$)", line) is not None

    def read(self, line):
        match = re.fullmatch(self.pattern, line)
        if match is None:
            raise refuse("the target has a command outside the supported routing profile")
        return dict(zip(self.fields, ("enabled",) if self.enabled else match.groups(), strict=True))

    def line(self, state):
        supplied = set(self.fields) & state.keys()
        if supplied and supplied != set(self.fields):
            raise refuse("attributes on the same CLI statement must be supplied together")
        return self.template.format_map(state) if supplied else None

    def shown_line(self, command):
        return command

    def merge(self, attrs, values):
        if attrs.keys() & values.keys():
            raise refuse("the target has duplicate routing attributes")
        attrs.update(values)

    def lines(self, state):
        line = self.line(state)
        return (line,) if line is not None else ()

    def remove_line(self, line, state):
        return self.remove.format(line=line, **state)

    def same_line(self, configured, rendered):
        return configured == rendered


def row(context, stem, field, value, *, remove=None, suffix=""):
    return Row(context, re.escape(stem), re.escape(stem + " ") + f"({value})" + re.escape(suffix),
               stem + " {" + field + "}" + suffix, (field,), remove or "no {line}", replaces=True)


def flag(context, command, field, *, remove=None):
    pattern = re.escape(command)
    return Row(context, pattern, pattern, command, (field,), remove or "no {line}", enabled=True)


@dataclass(frozen=True)
class Scope:
    rows: tuple
    reads: tuple
    root: tuple = ()
    drop: str = ""
    extra_claims: tuple = ()
    interfaces: tuple = ()
    feature: str = ""
    presence: tuple = ()
    implicit: bool = False
    allow_unmanaged: bool = False

    def owns(self, path):
        return any(path[:-1] == item.context and item.owns(path[-1]) for item in self.rows)

    def state(self, paths):
        attrs = {}
        present = False
        for path in paths:
            if path == self.root or path == self.presence:
                present = True
            if any(path[:-1] == context and re.match(pattern + r"(?:\s|$)", path[-1])
                   for context, pattern in self.extra_claims):
                raise refuse("the target has a conflicting or unsupported routing command")
            if self.root and path[:len(self.root)] == self.root and not self.allow_unmanaged:
                known_context = any(path == item.context for item in self.rows)
                if path != self.root and not known_context and not self.owns(path):
                    raise refuse("the target routing stanza contains unmanaged configuration")
            for item in self.rows:
                if path[:-1] != item.context or not item.owns(path[-1]):
                    continue
                values = item.read(path[-1])
                item.merge(attrs, values)
        return attrs if present or attrs or self.implicit else None


def paths(snapshot, skip=()):
    for block in snapshot.blocks:
        if block.header in skip:
            continue
        parents = [(-1, block.header)]
        yield (block.header,)
        for raw in block.children:
            command = raw.strip()
            if not command or command.startswith("!") or command == "exit-address-family":
                continue
            indent = len(raw) - len(raw.lstrip())
            while len(parents) > 1 and parents[-1][0] >= indent:
                parents.pop()
            yield (*[head for _, head in parents], command)
            parents.append((indent, command))


def get_scope(platform, snapshot, table, key):
    return registry()[table].scope(platform, snapshot, table, key)


def entry(platform, snapshot, table, key, factory):
    scope = get_scope(platform, snapshot, table, key)
    try:
        current = scope.state(paths(snapshot))
    except Rejected as exc:
        result = factory(key)
        result.unsupported.extend(exc.reasons)
        return result
    if current is None:
        return None
    result = factory(key)
    result.attributes.update(current)
    return result


def entries(platform, snapshot, table, key, factory):
    current = entry(platform, snapshot, table, key, factory)
    return {} if current is None else {key: current}


def digest(platform, snapshot, table, key, skip=(), *, omit_path=()):
    scope = get_scope(platform, snapshot, table, key)
    kept = []
    kept.extend(line for line in snapshot.lines if line.startswith("! netops-"))
    for path in paths(snapshot, skip):
        owns_root = scope.root and path[:len(scope.root)] == scope.root
        if path == omit_path or scope.owns(path) or owns_root and (path == scope.root or not scope.allow_unmanaged):
            continue
        # The operation owns the whole peer or object, but no sibling statements.
        kept.append(repr(path))
    return hashlib.sha256("\n".join(kept).encode()).hexdigest()


def move_to(commands, platform, current, target):
    common = 0
    while common < min(len(current), len(target)) and current[common] == target[common]:
        common += 1
    for context in reversed(current[common:]):
        commands.append("exit-address-family" if platform != "nxos" and context.startswith("address-family ") else "exit")
    commands.extend(target[common:])
    return target


def render(platform, scope, before, after):
    commands = ["configure terminal"]
    context = ()
    if scope.root and before is None:
        context = move_to(commands, platform, context, scope.root)
    drop_root = scope.root and after is None
    ordered = reversed(scope.rows) if after is None else scope.rows
    for item in ordered:
        if drop_root and item.context[:len(scope.root)] == scope.root:
            continue
        old, new = item.lines(before or {}), item.lines(after or {})
        removed = [line for line in old if line not in new]
        added = [line for line in new if line not in old]
        if not (removed or added):
            continue
        context = move_to(commands, platform, context, item.context)
        if not (added and item.replaces):
            commands.extend(item.remove_line(line, before or {}) for line in removed)
        for line in added:
            commands.append(line)
            if any(other.context == (*context, line) for other in scope.rows):
                context = (*context, line)
    if drop_root:
        move_to(commands, platform, context, scope.root[:-1])
        commands.append(scope.drop)
    return [*commands, "end"] if len(commands) > 1 else []


def affected(platform, snapshot, table, key, before, after):
    scope = get_scope(platform, snapshot, table, key)
    return set(scope.interfaces) | registry()[table].affected(platform, snapshot, table, key, before, after)


def protected_interfaces(snapshot, protected, interfaces, short_name):
    excluded = {str(name).casefold() for name in (*protected.get("interface", ()), *protected.get("ports", ()))}
    vlans = {str(vlan) for vlan in protected.get("vlan", ())}
    for interface in interfaces:
        names = {interface, interface.split(".", 1)[0]}
        lines = snapshot.interface_lines(interface)
        for line in lines:
            if match := re.match(r"encapsulation dot1[qQ] (\d+)(?: |$)", line):
                if match[1] in vlans:
                    raise refuse("the subinterface carries a protected VLAN", "port_protected")
            if match := re.fullmatch(r"channel-group (\d+)(?: .+)?", line):
                names.update({f"Port-channel{match[1]}", f"port-channel{match[1]}"})
        vlan = re.fullmatch(r"Vlan(\d+)", interface, re.I)
        if (excluded & {name.casefold() for name in names | {short_name(name) for name in names}}
                or vlan and vlan[1] in vlans):
            raise refuse("a routing interface, its parent or its VLAN is protected", "port_protected")


def default_interface(snapshot, interface):
    lines = snapshot.interface_lines(interface)
    if interface not in snapshot.interfaces or re.match(r"(?:mgmt|management)", interface, re.I):
        raise refuse("use an existing non-management routed interface")
    if any(line.startswith(("vrf ", "ip vrf ", "switchport")) for line in lines):
        raise refuse("the interface must be routed in the default VRF")
    return lines


def interface_networks(snapshot, interface):
    for line in snapshot.interface_lines(interface):
        if match := re.fullmatch(r"ip address (\S+)(?: (\d+\.\d+\.\d+\.\d+))?(?: secondary)?", line):
            try:
                yield ipaddress.IPv4Interface(match[1] + ("/" + match[2] if match[2] else ""))
            except ValueError:
                raise refuse("an interface has an unreadable IPv4 address") from None


def connected_interface(snapshot, address):
    interfaces = set()
    for interface in snapshot.interfaces:
        if any(line.startswith(("vrf ", "ip vrf ")) for line in snapshot.interface_lines(interface)):
            continue
        for configured in interface_networks(snapshot, interface):
            if (address != configured.ip and address in configured.network and
                    (configured.network.prefixlen >= 31 or
                     address not in (configured.network.network_address, configured.network.broadcast_address))):
                interfaces.add(interface)
    if len(interfaces) != 1:
        raise refuse("the target needs one directly connected default-VRF IPv4 interface")
    interface = interfaces.pop()
    default_interface(snapshot, interface)
    return interface


def plan(platform, snapshot, table, key, before, after, protected, impact, short_name):
    module = registry()[table]
    scope = get_scope(platform, snapshot, table, key)
    contextual = table in contextual_tables()
    forwarding = forwarding_profile(platform, table)
    if scope.feature and "feature " + scope.feature not in snapshot.lines:
        code = "nxos_feature_disabled" if platform == "nxos" else "cisco_routing_scope"
        raise refuse("enable the Cisco feature " + scope.feature + " before managing this object", code)
    interfaces = affected(platform, snapshot, table, key, before, after)
    if contextual:
        from . import cisco_vrf_profiles

        cisco_vrf_profiles.protect_targets(platform, snapshot, interfaces, protected or {})
    elif not forwarding:
        for interface in interfaces:
            default_interface(snapshot, interface)
    protected_interfaces(snapshot, protected or {}, interfaces, short_name)
    if impact is not None and impact != key:
        raise refuse("endpoint_impact must name the exact routing object", "endpoint_impact_required")
    impact_required = (interfaces or table in {"bgp-network", "igmp-snooping"} or
                       getattr(module, "impact_required", no_impact)(snapshot, table, key))
    if impact_required and impact != key:
        raise refuse("this routing change requires endpoint_impact naming the object", "endpoint_impact_required")
    protection = getattr(module, "check_protected", None)
    if protection is not None:
        protection(platform, snapshot, table, key, before, after, protected or {}, impact)
    if contextual:
        cisco_vrf_profiles.protect_vrfs(platform, table, key, before, after, protected or {})
    module.validate(platform, snapshot, table, key, before, after)
    if contextual:
        if callable(protect := getattr(module, "protect", None)):
            protect(platform, snapshot, table, key, before, after, protected or {}, short_name)
    if custom := getattr(module, "commands", None):
        return custom(platform, snapshot, table, key, before, after)
    renderer = getattr(module, "render_change", None)
    if renderer:
        return renderer(platform, table, scope, before, after), renderer(platform, table, scope, after, before)
    render_scope = getattr(module, "render", render) if forwarding else render
    return render_scope(platform, scope, before, after), render_scope(platform, scope, after, before)


def no_impact(snapshot, table, key):
    return False


def snapshot_after(snapshot, plan):
    """Project the managed statements and keep the original surrounding configuration."""
    platform, table, key = plan["platform"], plan["table"], plan["key"]
    if custom := getattr(registry()[table], "predict", None):
        projected = custom(snapshot, plan)
        if projected is not None:
            return projected
    scope = get_scope(platform, snapshot, table, key)
    before, after = (plan["predicted"][side] for side in ("before", "after"))
    lines = list(getattr(snapshot, "source_lines", snapshot.lines))
    indexed = {}
    cursor = 0
    for path in paths(snapshot):
        while cursor < len(lines) and lines[cursor].strip() != path[-1]:
            cursor += 1
        if cursor == len(lines):
            raise refuse("a Cisco configuration statement could not be located for prediction")
        indexed.setdefault(path, []).append(cursor)
        cursor += 1

    removed = set()
    added = {}
    if scope.root and after is None:
        removed.update(i for path, number in indexed.items() if path[:len(scope.root)] == scope.root for i in number)

    def add(path, old_path=None):
        if old_path and old_path in indexed:
            index = indexed[old_path][0]
        elif not path[:-1]:
            index = next((i for i, line in enumerate(lines) if line.rstrip() == "end"), len(lines))
        elif path[:-1] in indexed:
            children = {parent: number for parent, number in indexed.items() if parent[:len(path) - 1] == path[:-1]}
            index = max(number[-1] for number in children.values()) + 1
            if platform != "nxos" and len(path) == 2 and path[0].startswith("router bgp "):
                families = [number[0] for child, number in children.items()
                            if len(child) == 2 and child[1].startswith("address-family ")]
                if families:
                    index = min(families)
        else:
            index = add(path[:-1])
        indentation = "  " if platform == "nxos" else " "
        added.setdefault(index, {})[path] = indentation * (len(path) - 1) + path[-1]
        return index

    if after is not None and scope.root and scope.root not in indexed:
        add(scope.root)
    for item in scope.rows:
        old, new = item.lines(before or {}), item.lines(after or {})
        old_only = [line for line in old if line not in new]
        for line in old_only:
            removed.update(index for path, indexes in indexed.items() if path[:-1] == item.context
                           and item.owns(path[-1]) and item.same_line(path[-1], line) for index in indexes)
        old_path = (*item.context, old_only[0]) if item.replaces and old_only else None
        for line in new:
            if line not in old and (shown := item.shown_line(line)):
                add((*item.context, shown), old_path)
    if "ios_nat_vfr" in plan:
        from .cisco_edge_gateway import NAT_VFR, NAT_VFR_FIELD

        statement = ("interface " + key, NAT_VFR)
        if plan[NAT_VFR_FIELD]["after"]:
            if statement not in indexed:
                add(statement)
        else:
            removed.update(indexed.get(statement, ()))
    projected = []
    for index in range(len(lines) + 1):
        for path, line in added.get(index, {}).items():
            if len(path) == 1 and platform != "nxos":
                projected.append("!")
            projected.append(line)
        if index < len(lines) and index not in removed:
            projected.append(lines[index])
    return "\n".join(projected) + "\n"


def operational(access, platform, snapshot, table, key, state):
    module = registry().get(table)
    if module is None:
        return
    scope = module.scope(platform, snapshot, table, key)
    for command, evidence in scope.reads:
        read_operational(access.check_query_status, command, evidence)
    if verify := getattr(module, "verify_operational", None):
        verify(access, snapshot, table, key, state)


def read_operational(read, command, evidence=None, *, missing=None):
    try:
        status, text = read(command)
    except (current_host(Role.ADMIN).access.AccessError, TimeoutError) as exc:
        code = ("cisco_routing_read_timeout" if isinstance(exc, TimeoutError)
                or re.search(r"timeout|timed out|within", str(exc), re.I) else "cisco_routing_read_unreadable")
        raise refuse("Cisco routing state could not be read", code, command=command) from None
    if status == 0 and missing and re.fullmatch(missing, text.strip(), re.I):
        return None
    if status != 0 or READ_ERROR.search(text) or (evidence and not re.search(evidence, text, re.I | re.M)):
        raise refuse("Cisco did not return recognizable routing output", "cisco_routing_read_unreadable",
                     command=command)
    return text


def observe(access, plan, loader, factory):
    # The check account has operational privileges. Configured values and absence are proved
    # separately by the write-account snapshot, never inferred from an empty operational table.
    platform, table, key = plan["platform"], plan["table"], plan["key"]
    snapshot = loader(access.snapshot(), plan["firmware"])
    if platform == "iosxe":
        snapshot.platform = platform
    current = entry(platform, snapshot, table, key, factory)
    if current is not None and current.unsupported:
        raise refuse("the Cisco routing target has unsupported configuration", "cisco_routing_read_unreadable")
    state = None if current is None else current.attributes
    if forwarding_profile(platform, table):
        observer = getattr(registry()[table], "observe", None)
        if observer is not None:
            observer(access, platform, snapshot, plan, state)
        return state
    operational(access, platform, snapshot, table, key, state)
    if table in contextual_tables():
        module = registry()[table]
        if hasattr(module, "verify_live"):
            module.verify_live(access, platform, snapshot, plan)
    if check := getattr(registry()[table], "live_checks", None):
        observed = check(access, None, plan, observe=True)
        if observed is not None and observed != state:
            raise refuse("operational readback disagrees with Cisco configuration", "cisco_read_unreadable")
    return state


def live_prechecks(access, device, plan, snapshot):
    table, key = plan["table"], plan["key"]
    operational(access, device.platform, snapshot, table, key, plan["predicted"]["before"])
    check = getattr(registry()[table], "live_checks", None)
    return check(access, device, plan) if check is not None else []


@lru_cache(maxsize=1)
def registry():
    from . import cisco_bgp_profiles, cisco_igp_profiles, cisco_route_policy, cisco_tracking_profiles
    from ..adapter import cisco_maintenance
    from . import ios_ap_profile, iosxe_wlc_profiles

    return {name: module for module in (cisco_igp_profiles, cisco_bgp_profiles, cisco_route_policy,
                                        cisco_tracking_profiles, cisco_maintenance, ios_ap_profile, iosxe_wlc_profiles,
                                        *contextual_modules(), *forwarding_modules())
            for name in module.TABLES}


def contextual_modules():
    from . import cisco_acl_objects, cisco_edge_gateway, cisco_vrf_profiles, nxos_overlay_profiles

    return cisco_vrf_profiles, cisco_acl_objects, cisco_edge_gateway, nxos_overlay_profiles


@lru_cache(maxsize=1)
def contextual_tables():
    return frozenset(table for module in contextual_modules() for table in module.TABLES)


def forwarding_modules():
    from . import cisco_bfd_profiles, cisco_capture_profiles, cisco_forwarding_profiles, cisco_qos_profiles

    return cisco_qos_profiles, cisco_forwarding_profiles, cisco_bfd_profiles, cisco_capture_profiles


@lru_cache(maxsize=1)
def forwarding_keys():
    return {(platform, table) for module in forwarding_modules() for table, platforms in module.TABLES.items()
            for platform in platforms}


def forwarding_profile(platform, table):
    return (platform, table) in forwarding_keys()


@lru_cache(maxsize=1)
def profile_keys():
    from . import cisco_edge_gateway
    from ..adapter import cisco_maintenance
    from . import ios_ap_profile, iosxe_wlc_profiles, nxos_overlay_profiles

    ios_only = {"ip-sla", "ip-sla-track", "tracked-static-route"}
    platforms = {**dict.fromkeys((*ios_only, *cisco_edge_gateway.TABLES), ("ios", "iosxe")),
                 **dict.fromkeys((*nxos_overlay_profiles.TABLES, cisco_maintenance.FEATURE), ("nxos",)),
                 **dict.fromkeys(ios_ap_profile.TABLES, ("ios",)),
                 **dict.fromkeys(iosxe_wlc_profiles.TABLES, ("iosxe",))}
    forwarding = {table for module in forwarding_modules() for table in module.TABLES}
    return forwarding_keys() | {(platform, table) for table in registry().keys() - forwarding
                                for platform in platforms.get(table, PLATFORMS)}


def registered(platform, table):
    return isinstance(platform, str) and isinstance(table, str) and (platform, table) in profile_keys()
