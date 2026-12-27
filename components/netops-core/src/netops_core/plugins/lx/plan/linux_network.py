"""Plan changes for Debian systemd-networkd and Proxmox ifupdown2."""

from __future__ import annotations

import ipaddress
import re
import shlex

from . import common, linux_network_files as files
from .common import ADDRESS, ROUTE, VLAN, Change, refuse

TABLES = (ADDRESS, VLAN, ROUTE)
SUPPORTED = {key: {table: ("create", "delete") for table in TABLES}
             for key in (("debian", "13", files.NETWORKD), ("debian", "12", files.NETWORKD),
                         ("proxmox-ve", "9", files.IFUPDOWN2))}
# The syntax check of ifupdown2 before its reload (in the write and in the return of the safeguard). ifupdown2 exits 1
# for a warning too: on a default Proxmox VE (9.3.1, ifupdown2 3.3.0-1+pmx14, measured) the installer's "bridge-fd 0"
# of vmbr0 gives 'warning: vmbr0: bridge-fd: value of out range "0": valid attribute range: 2-255' and exit status 1,
# which stopped every write and return. ifupdown2 also reports invalid values as warnings, so only the warnings the
# check reported before the change pass (the baseline: read with the preview, part of the plan); they go to stderr
# with the prefix netops-reload- (the write journals them). A new warning, an error or a failure without output stops
# the reload.
def ifupdown_syntax(tolerated=()):
    script = 'o=$(ifreload -a -s 2>&1) && exit 0; '
    if tolerated:
        script += (
            'n=$(printf "%s\\n" "$o" | grep -v "^$" | grep -vxF ' + " ".join(
                "-e " + shlex.quote(line) for line in sorted(set(tolerated))) + '); '
            '[ -z "$n" ] && printf "%s\\n" "$o" | grep -q . || { printf "%s\\n" "$o" >&2; exit 1; }; '
            'printf "%s\\n" "$o" | grep -v "^$" | sed "s/^/netops-reload-/" >&2; exit 0')
    else:
        script += 'printf "%s\\n" "$o" >&2; exit 1'
    return "/bin/sh -c " + shlex.quote(script)


SYNTAX_CHECK = "/bin/sh -c 'o=$(ifreload -a -s 2>&1)"
TOLERATED = "ifupdown2 syntax check warning before the change (tolerated): "
# ifupdown2 quotes values of the whole installed configuration in its warnings, also of interfaces that Admin does not
# manage (a Wi-Fi password or a key, which can also be a number); only a number of an attribute measured in this form
# is shown
PUBLIC_WARNING = re.compile(
    r'bridge-fd: value of out range "[0-9]{1,10}": valid attribute range: [0-9]{1,10}-[0-9]{1,10}')


def public_warning(line):
    found = re.fullmatch(r"(warning: [A-Za-z0-9_.-]+: )([a-z0-9-]+: )(.*)", line)
    if found is None:
        return "warning: <REDACTED>"
    return line if PUBLIC_WARNING.fullmatch(found[2] + found[3]) else found[1] + found[2] + "<REDACTED>"


def public_command(command):
    """A command of a stored change without the values of the tolerated warnings of its syntax check. The journal keeps
    the exact command, which the return needs."""
    if not command.startswith(SYNTAX_CHECK) or command == ifupdown_syntax():
        return command
    try:
        words = shlex.split(shlex.split(command)[2])
    except (ValueError, IndexError):
        return "<REDACTED>"
    warnings = [line for flag, line in zip(words, words[1:]) if flag == "-e"]
    warnings[-1:] = [line.removesuffix(");") for line in warnings[-1:]]
    if ifupdown_syntax(warnings) != command:
        return "<REDACTED>"
    return ifupdown_syntax([public_warning(line) for line in warnings])


def public_plan(plan):
    """The plan of a preview without the values of the tolerated ifupdown2 warnings. plan_sha256 stays the hash of
    the exact plan, which the apply computes again."""
    warnings = [line.removeprefix(TOLERATED) for line in plan["prechecks"] if line.startswith(TOLERATED)]
    if not warnings:
        return plan
    exact, shown = ifupdown_syntax(warnings), ifupdown_syntax([public_warning(line) for line in warnings])
    return {**plan, "prechecks": [TOLERATED + public_warning(line.removeprefix(TOLERATED))
                                  if line.startswith(TOLERATED) else line for line in plan["prechecks"]],
            **{name: [shown if command == exact else command for command in plan[name]]
               for name in ("reload", "restore_reload") if name in plan}}


def networkd_base(facts, name):
    rows = facts.extra["networkd"]
    row = rows.get(name, {})
    path = row.get("NetworkFile") or ""
    found = files.NETWORK_FILE.fullmatch(path)
    if row.get("AdministrativeState") != "configured" or not found or path.startswith("/run/"):
        raise refuse("linux_mixed_ownership", "the interface has no stable, configured systemd-networkd owner")
    if name in facts.ifupdown or any(
            other != name and entry.get("NetworkFile") == path for other, entry in rows.items()):
        raise refuse("linux_mixed_ownership", "the interface has mixed ownership or shares its networkd definition")
    return path, found.group(1)


def check_owner(facts, backend, name):
    if backend == files.NETWORKD:
        return networkd_base(facts, name)
    rows = facts.extra["ifquery"].get(name, [])
    if (not rows or not any(row.get("auto") is True for row in rows)
            or facts.extra["networkd"].get(name, {}).get("AdministrativeState") not in (None, "unmanaged")):
        raise refuse("linux_mixed_ownership", "the interface has no exclusive automatic ifupdown2 definition")
    if not all(row.get("addr_method") in (None, "static", "manual") for row in rows):
        raise refuse("linux_mixed_ownership", "the interface needs a manual or static ifupdown2 definition")
    return None


def protected_interfaces(facts, backend):
    interfaces, servers, clients = common.management(facts)
    blocked = (interfaces | facts.extra["management_devices"]
               | common.default_devices(facts.extra["all_routes"]))
    if backend == files.IFUPDOWN2:
        blocked.update(facts.extra["corosync"])
        blocked.update(row["ifname"] for row in facts.links
                       if (row.get("linkinfo") or {}).get("info_kind") in {"bridge", "openvswitch"})
        for name, rows in facts.extra["ifquery"].items():
            if any(set(row["config"]) & {"bridge-ports", "bridge-vlan-aware", "ovs_type", "ovs_ports"} for row in rows):
                blocked.add(name)
            for row in rows:
                for key in ("bridge-ports", "ovs_ports", "bond-slaves"):
                    value = row["config"].get(key)
                    if value is None:
                        continue
                    if not isinstance(value, str) or any(
                            port in {"glob", "regex", "all"} or not files.IFNAME.fullmatch(port)
                            for port in value.split()):
                        raise refuse("linux_pve_protection", "a configured bridge or bond port set cannot be determined")
                    if key != "bond-slaves":
                        blocked.update(port for port in value.split() if port != "none")
    # A VLAN's lower link or a bridge/bond member can carry management without holding its address.
    return common.connected_interfaces(facts.links, blocked), servers, clients


def _networkd_routes(facts, read_file, *, skip=None):
    """Read each interface's own drop-in, skipping the one already parsed by the address planner."""
    for name, row in facts.extra["networkd"].items():
        path = files.NETWORK_FILE.fullmatch(row.get("NetworkFile") or "")
        if name == skip or not path or not files.IFNAME.fullmatch(name):
            continue
        own = files.network_overlay(path.group(1), name)
        model = files.parse(files.NETWORKD, read_file(own), interface=name)
        yield name, model.get(ROUTE, {})


def route_interface(facts, backend, key, op, changes, read_file):
    if op == "create":
        return common.route_changes(changes)["interface"]
    if backend == files.IFUPDOWN2:
        model = files.parse(backend, read_file(files.INTERFACES_FILE))
        found = model.get(ROUTE, {}).get(key)
        if found is not None:
            return found["interface"]
    else:
        owners = [name for name, routes in _networkd_routes(facts, read_file) if key in routes]
        if len(owners) == 1:
            return owners[0]
        if owners:
            raise refuse("linux_mixed_ownership", "more than one NetOps drop-in defines the route")
    raise refuse("linux_not_owned", "the route was not created by NetOps Admin")


def drop_vlan(name, parent, number):
    # networkd reload does not remove a netdev. Verify the running identity before deleting it; a VLAN another
    # .netdev file still defines is never deleted (the step fails and the change returns).
    own = files.vlan_files(name)[0]
    script = (
        f'for f in /etc/systemd/network/*.netdev /run/systemd/network/*.netdev /usr/lib/systemd/network/*.netdev; do '
        f'[ -f "$f" ] && [ "$f" != {own} ] || continue; '
        f'! grep -Eq "^[[:space:]]*Name[[:space:]]*=[[:space:]]*{re.escape(name)}[[:space:]]*$" "$f" || exit 1; done; '
        f'link=$(ip -d -o link show dev {name} 2>/dev/null) || '
        f'{{ [ ! -e /sys/class/net/{name} ] && exit 0; exit 1; }}; '
        f'case "$link" in *" {name}@{parent}: "*" vlan protocol 802.1Q id {number} "*) '
        f'ip link delete dev {name};; *) exit 1;; esac')
    return "/bin/sh -c " + shlex.quote(script)


def remove_ifupdown(kind, key, values):
    remove = files.ifupdown_command(kind, key, values, "del")
    if kind == "address":
        name, _, address = key.partition(":")
        query = f"ip -4 -o address show dev {name}"
        return "/bin/sh -c " + shlex.quote(
            f'{remove} || {{ result=$({query}) && case "$result" in *" inet {address} "*) exit 1;; *) exit 0;; esac; }}')
    else:
        query = (f"ip -4 -o route show exact {key} via {values['via']} "
                 f"dev {values['interface']} proto static")
    return "/bin/sh -c " + shlex.quote(f'{remove} || {{ result=$({query}) && [ -z "$result" ]; }}')


def reloads(backend, interfaces, table, op, parsed, key, values, tolerated=()):
    if backend == files.NETWORKD:
        # After file restoration reconfigure listeners only; the VLAN may need explicit cleanup.
        name = parsed.get("name")
        affected = tuple(sorted(interfaces - ({name} if name else set())))
        baseline = ("networkctl reload", *(f"networkctl reconfigure {item}" for item in affected))
        if table == VLAN:
            deletion = drop_vlan(name, parsed["link"], parsed["id"])
            return ((*baseline, deletion), baseline) if op == "delete" else (baseline, (*baseline, deletion))
        return baseline, baseline
    # ifreload otherwise invokes ifup for every automatic interface, including foreign hooks.
    target = "|".join(re.escape(name) for name in sorted(interfaces))
    exclude = shlex.quote("^(?!(?:" + target + ")$)")
    baseline = (ifupdown_syntax(tolerated), "ifreload -a -X " + exclude)
    if table == VLAN:
        return baseline, baseline
    deletion = remove_ifupdown("address" if table == ADDRESS else "route", key, values)
    return ((*baseline, deletion), baseline) if op == "delete" else (baseline, (*baseline, deletion))



def inspect_hooks(facts, model, interfaces):
    for name in interfaces:
        own = {files.ifupdown_route_hook(key, values)
               for key, values in model.get(ROUTE, {}).items() if values["interface"] == name}
        hooks = []
        for row in facts.extra["ifquery"].get(name, ()):
            for kind, value in row["config"].items():
                if kind in {"pre-up", "up", "post-up", "pre-down", "down", "post-down"}:
                    if kind != "post-up":
                        raise refuse("linux_pve_protection", "the target has foreign ifupdown2 hooks")
                    hooks.extend(value if isinstance(value, list) else [value])
        if not all(isinstance(hook, str) and hook in own for hook in hooks) or len(hooks) != len(own):
            raise refuse("linux_pve_protection", "the target has foreign or unproven ifupdown2 hooks")


def _interface_addresses(facts, model, name):
    # The ifupdown2 file can also contain addresses of other interfaces.
    planned = (key.partition(":")[2] for key in model.get(ADDRESS, {}) if key.startswith(name + ":"))
    return common.connected_addresses(planned, common._kernel_addresses(facts, name))


def plan(device, facts, backend, table, op, key, changes, endpoint_impact, read_file, match_base, *, undo=False):
    if table not in TABLES or op not in ("create", "delete"):
        raise refuse("linux_request_invalid", "the native network family has no %s %s operation" % (table, op))
    if facts.guards or facts.staged:
        raise refuse("linux_guard_pending", "another NetOps safeguard is pending on the device")
    if changes and (table != ROUTE or op != "create"):
        raise refuse("linux_request_invalid", "this operation has no change attributes")
    parsed = common.parse_key(table, key)
    if table == ROUTE and not parsed["to"].prefixlen:
        raise refuse("linux_default_route", "Admin never changes the default route")
    blocked, servers, clients = protected_interfaces(facts, backend)
    if table == ADDRESS:
        name = parsed["interface"]
    elif table == VLAN:
        name = parsed["link"]
    else:
        name = route_interface(facts, backend, key, op, changes, read_file)
    affected = {name}
    if table == VLAN:
        affected.add(parsed["name"])
    common._protected(device, table, key, affected)
    if affected & blocked:
        raise refuse("linux_management_interface", "the target touches management, a default route or a protected PVE link")
    base = check_owner(facts, backend, name)
    if base:
        path, definition = base
        match_base(path, name)
        primary = files.network_overlay(definition, name)
    else:
        primary = files.INTERFACES_FILE
    before = read_file(primary)
    model = files.parse(backend, before, interface=name if base else None)
    if backend == files.IFUPDOWN2:
        inspect_hooks(facts, model, affected)
    owned = model.setdefault(table, {})
    if op == "delete" and key not in owned:
        raise refuse("linux_not_owned", "the object was not created by NetOps Admin")
    if op == "create" and key in owned:
        raise refuse("linux_object_exists", "the object already exists in the NetOps drop-in")
    values, inverse, extra = {}, {}, {}
    if table == ADDRESS:
        address = parsed["address"]
        if address.ip in servers or any(client.version == 4 and client in address.network for client in clients):
            raise refuse("linux_management_path", "the address covers the management client or server")
        if op == "create" and any(item.get("local") == str(address.ip) for link in facts.addresses
                                  for item in link.get("addr_info", ())):
            raise refuse("linux_object_exists", "the address already exists")
        if op == "create" and not undo:
            common.reject_gateway_address(address, (route["via"] for route in model.get(ROUTE, {}).values()))
            if backend == files.NETWORKD:
                for _, routes in _networkd_routes(facts, read_file, skip=name):
                    common.reject_gateway_address(address, (route["via"] for route in routes.values()))
        live_addresses = next((row.get("addr_info", ()) for row in facts.addresses if row["ifname"] == name), ())
        own_live = next((item for item in live_addresses if item["local"] == str(address.ip)
                         and item["prefixlen"] == address.network.prefixlen), None)
        if op == "delete" and own_live and not own_live.get("secondary") and any(
                item.get("family") == "inet" and item["local"] != str(address.ip)
                and item["prefixlen"] == address.network.prefixlen
                and ipaddress.IPv4Address(item["local"]) in address.network for item in live_addresses):
            raise refuse("linux_address_in_use", "removing the primary IPv4 address could remove secondary addresses")
        if op == "delete":
            gateways = (route["via"] for route in model.get(ROUTE, {}).values() if route["interface"] == name)
            common.require_route_gateways(_interface_addresses(facts, model, name), address, gateways)
        impact = op == "delete" and own_live is not None
        obj = {"kind": "address", "interface": name, "address": str(address)}
    elif table == ROUTE:
        network = parsed["to"]
        if any(client.version == 4 and client in network for client in clients):
            raise refuse("linux_management_path", "the route covers the management client")
        values = {k: str(v) for k, v in common.route_changes(changes).items()} if op == "create" else owned[key]
        via = ipaddress.IPv4Address(values["via"])
        if op == "create":
            if common._kernel_route(facts, network) is not None:
                raise refuse("linux_object_exists", "a route to this destination already exists")
            common.require_gateway(facts, via, _interface_addresses(facts, model, name), restoring=undo)
        else:
            inverse = values
        impact = op == "delete" and common._kernel_route(facts, network, via, name) is not None
        obj = {"kind": "route", "to": key, "via": str(via), "dev": name}
    else:
        child, number = parsed["name"], parsed["id"]
        existing = common._kernel_link(facts, child)
        if op == "create":
            if (existing or child in facts.ifupdown or child in facts.extra["networkd"]
                    or any(row.get("link") == name and vlan_id(row) == number for row in facts.links)):
                raise refuse("linux_object_exists", "the VLAN or its ID already exists on the parent")
        else:
            child_base = check_owner(facts, backend, child)
            if child_base and child_base[0] != files.network_file(child, "network"):
                raise refuse("linux_mixed_ownership", "the VLAN uses a foreign networkd definition")
            if existing is None or vlan_id(existing) != number or existing.get("link") != name:
                raise refuse("linux_object_changed", "the VLAN's running identity differs from its owned definition")
            if (common.vlan_in_use(facts, child)
                    or any(k.startswith(child + ":") for k in model.get(ADDRESS, {}))
                    or any(v["interface"] == child for v in model.get(ROUTE, {}).values())):
                raise refuse("linux_vlan_in_use", "the VLAN still has addresses, routes or dependent interfaces")
        if base:
            netdev, network = files.vlan_files(child)
            if op == "delete":
                child_overlay = files.network_overlay(network.rsplit("/", 1)[1], child)
                if read_file(child_overlay) is not None:
                    raise refuse("linux_vlan_in_use", "the VLAN still has an interface drop-in")
            for path, data in ((netdev, files.render_netdev(child, number)), (network, files.render_vlan_network(child))):
                current = read_file(path)
                if current != (None if op == "create" else data):
                    raise refuse("linux_dropin_foreign", "a NetOps VLAN file has unexpected content")
                extra[path] = (current, data if op == "create" else None)
        impact = op == "delete" and "UP" in (existing or {}).get("flags", ())
        obj = {"kind": "vlan", "name": child, "link": name, "id": number}
        if base:
            obj["network_file"] = files.network_file(child, "network")
    if impact and endpoint_impact != key:
        raise refuse("endpoint_impact_required", "removing an active object requires endpoint_impact naming it")
    creating = op == "create"
    if creating:
        owned[key] = values
    else:
        del owned[key]
        if not owned:
            del model[table]
    after = files.render(backend, model)
    warnings = facts.extra.get("ifupdown_warnings", ())
    apply, rollback = reloads(backend, affected, table, op, parsed, key, values, warnings)
    return Change(backend, primary, before, after, {**obj, "present": creating}, {**obj, "present": not creating},
                  {"table": table, "op": common.INVERSE[op], "key": key, "changes": inverse},
                  ["exclusive %s owner for %s" % (backend, name), "management, default routes and PVE links excluded",
                   *(TOLERATED + line for line in sorted(set(warnings)))],
                  apply, impact, extra_files=extra, restore_reload=rollback)


def vlan_id(link):
    info = link.get("linkinfo") or {}
    return (info.get("info_data") or {}).get("id") if info.get("info_kind") == "vlan" else None
