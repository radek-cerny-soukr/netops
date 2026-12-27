"""NetworkManager planning for IPv4 addresses, VLANs and static routes on owned VLAN keyfiles.

The systems are Fedora and Raspberry Pi OS 13; there Admin never writes to /etc/netplan or to a profile netplan-*."""

from __future__ import annotations

import configparser
import ipaddress
import re
import uuid
from collections import Counter
from dataclasses import dataclass

from netops_core.api import Rejected

from . import common
from .common import ADDRESS, ROUTE, VLAN, refuse
from ..adapter import linux_network_io, reads

FAMILY = "networkmanager"
TABLES = (ADDRESS, VLAN, ROUTE)
SUPPORTED = {key: {table: ("create", "delete") for table in TABLES}
             for key in (("fedora", "45", FAMILY), ("fedora", "44", FAMILY), ("raspberry-pi-os", "13", FAMILY))}
DIRECTORY = "/etc/NetworkManager/system-connections"
PREFIX = DIRECTORY + "/netops-"
SUFFIX = ".nmconnection"
CHECK_PATH = PREFIX + "check.4094" + SUFFIX
CHECK_SUDO = "/usr/bin/sha256sum ^" + PREFIX + "[A-Za-z0-9][A-Za-z0-9_-]*[.][1-9][0-9]*[.]nmconnection$"
DEVICE = "LC_ALL=C nmcli -t -f DEVICE,STATE,CONNECTION device"
CONNECTIONS = "LC_ALL=C nmcli -t -f NAME,UUID,TYPE,DEVICE,FILENAME connection show"
VLAN_DETAILS = "LC_ALL=C nmcli -g connection.interface-name,vlan.parent,vlan.id connection show uuid "
# The type and the path of each netplan file, then "end". find tells a failed listing from an empty directory, which a
# glob of the shell does not, and does not follow a link that is named like a file; the slash after $d makes it search
# a directory that is a link itself. The contents are never read: they may hold a Wi-Fi password.
NETPLAN_FILES = (
    'for d in /etc/netplan /run/netplan /lib/netplan; do [ -e "$d" ] || [ -L "$d" ] || continue; '
    '[ -d "$d" ] && [ -r "$d" ] && [ -x "$d" ] || exit 4; '
    "find \"$d/\" -mindepth 1 -maxdepth 1 -name '*.yaml' ! -name '.*' -printf '%y %p\\n' || exit 4; done; echo end")
NETPLAN_FILE = re.compile(r"(\S) (/(?:etc|run|lib)/netplan/[^/]+\.yaml)")
# The files of Raspberry Pi OS that belong to NetworkManager: a profile it keeps in netplan and the renderer. Any other
# file in /etc/netplan was replaced by files of NetworkManager after netplan generate and then a reload of
# NetworkManager (measured with both commands in this order).
NM_NETPLAN = re.compile(r"/etc/netplan/90-NM-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.yaml"
                        r"|/lib/netplan/00-network-manager-all\.yaml")
# From this version on NetworkManager of Raspberry Pi OS writes only the profiles netplan-* to /etc/netplan
NM_MINIMUM = "1.52.1-1+rpt4"
NM_VERSION = ("v=$(dpkg-query -W -f='${db:Status-Status} ${Version}' network-manager) || exit 4; "
              'case "$v" in "installed "*) ;; *) exit 4;; esac; '
              'dpkg --compare-versions "${v#installed }" ge ' + NM_MINIMUM + " || exit 3")
FILE_HASH = ('[ ! -L "$1" ] || exit 4; [ -e "$1" ] || exit 3; '
             '[ -f "$1" ] && [ "$(stat -c "%u:%a:%h" -- "$1")" = 0:600:1 ] || exit 4; '
             '/usr/bin/sha256sum -- "$1"')
# Reload and activate by UUID. When restoring absence, wait up to 5 seconds for NetworkManager to remove the VLAN of the
# profile, then remove one that stayed only if the kernel still identifies it by the expected parent and tag; the
# command fails while the interface exists. Use the same command in apply and the guard.
# With SELinux the keyfile gets the label of its path first (NetworkManager cannot read a file with the label of the
# safeguard state); a failed restorecon does not stop the reload, which would stop the return as well.
RELOAD = (
    'export LC_ALL=C; f=$1; name=$2; parent=$3; vid=$4; uuid=$5; '
    'if [ -f "$f" ] && [ -e /sys/fs/selinux/enforce ]; then /usr/sbin/restorecon "$f" || :; fi; '
    'nmcli --wait 10 connection reload || exit; '
    'if [ -f "$f" ]; then nmcli --wait 10 connection up uuid "$uuid" ifname "$name"; '
    'elif [ -e "/sys/class/net/$name" ]; then '
    'i=0; while [ -e "/sys/class/net/$name" ] && [ "$i" -lt 5 ]; do sleep 1; i=$((i+1)); done; '
    'p="/proc/net/vlan/$name"; '
    'grep -Eq "VID: *$vid([[:space:]]|$)" "$p" 2>/dev/null && grep -Fxq "Device: $parent" "$p" 2>/dev/null '
    '&& ip link delete dev "$name"; '
    '[ ! -e "/sys/class/net/$name" ]; fi')
OFFLINE_MODIFY = ('printf %s "$1" | base64 -d | LC_ALL=C nmcli --offline connection modify '
                  'ipv4.method "$2" ipv4.addresses "$3" ipv4.routes "$4"')
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _path(name):
    return PREFIX + name + SUFFIX


def _name(path):
    if not path.startswith(PREFIX) or not path.endswith(SUFFIX):
        raise ValueError("invalid NetworkManager keyfile path")
    name = path[len(PREFIX):-len(SUFFIX)]
    common.parse_key(VLAN, name)
    return name


def _uuid(name):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "netops-admin/networkmanager/vlan/" + name))


def reload_command(path):
    name = _name(path)
    parent, tag = name.rsplit(".", 1)
    return reads._sh(RELOAD, "netops-nm", path, name, parent, tag, _uuid(name))


def _rows(shell, command, fields):
    """Split nmcli's terse fields, whose colons and backslashes may be escaped."""
    _, output = reads._read(shell, command, "NetworkManager")
    for line in output.splitlines():
        # Splitting with a scanner preserves empty fields (including the trailing field).
        values = [""]
        escaped = False
        for char in line:
            if escaped:
                if char not in ":\\":
                    break
                values[-1] += char
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == ":":
                values.append("")
            else:
                values[-1] += char
        else:
            if not escaped and len(values) == fields:
                yield values
                continue
        raise refuse("linux_read_incomplete", "the terse NetworkManager read is incomplete")


@dataclass(frozen=True)
class Connection:
    name: str
    uuid: str
    type: str
    device: str
    path: str


def connections(shell):
    result = {}
    for entry in _rows(shell, CONNECTIONS, 5):
        row = Connection(*entry)
        if not row.name or not _UUID.fullmatch(row.uuid) or not row.type or row.uuid in result:
            raise refuse("linux_read_incomplete", "the NetworkManager connection list is incomplete")
        result[row.uuid] = row
    return result


def devices(shell):
    result = {}
    for name, state, connection in _rows(shell, DEVICE, 3):
        if not name or not state or name in result:
            raise refuse("linux_read_incomplete", "the NetworkManager device list is incomplete")
        result[name] = (state, connection)
    if not result:
        raise refuse("linux_read_incomplete", "the NetworkManager device list is empty")
    return result


def file_sha(writer, path):
    _name(path)
    rc, out = reads._read(writer, reads._sudo(FILE_HASH, "netops-nm-hash", path),
                          "NetworkManager keyfile digest", allow=(0, 3, 4))
    if rc == 3:
        return None
    if rc == 4:
        raise refuse("linux_nm_connection_foreign", "the keyfile is not a root-owned regular file with mode 0600")
    found = reads.SHA256_LINE.fullmatch(out.strip())
    if found is None:
        raise refuse("linux_read_incomplete", "the NetworkManager keyfile digest is incomplete")
    return found[1]


def _own_keyfile(writer, path, last_known):
    """The keyfile as the journal recorded it. One the journal does not know (an earlier instance created the VLAN) is
    read from the host and taken over only with content that Admin writes; a refusal does not show the content."""
    actual = file_sha(writer, path)
    data, known = last_known(path)
    if actual is not None and not known:
        data = reads.own_file(writer, path)
        if common.sha256(data) != actual:
            raise refuse("linux_object_changed", "the NetworkManager keyfile changed while it was read")
        _parse_own(data, _name(path))
        return data
    if actual != common.sha256(data):
        raise refuse("linux_dropin_changed", "the NetworkManager keyfile differs from the journal")
    return data


@dataclass(frozen=True)
class Settings:
    addresses: tuple = ()
    routes: tuple = ()


def _settings(data, name):
    """Accept only the secret-free settings produced for an Admin VLAN."""
    parent, tag = name.rsplit(".", 1)
    config = configparser.ConfigParser(interpolation=None)
    config.optionxform = str
    config.read_string(data.decode("ascii"))
    if config.defaults() or set(config) - {"DEFAULT", "connection", "ethernet", "vlan", "ipv4", "ipv6", "proxy"}:
        raise ValueError
    if (dict(config["connection"]) != {"id": "netops-" + name, "uuid": _uuid(name), "type": "vlan",
                                       "interface-name": name}
            or dict(config["vlan"]) != {"id": tag, "parent": parent, "flags": "1"}
            or dict(config["ipv6"]) not in ({"method": "disabled"}, {"method": "disabled", "addr-gen-mode": "default"})
            or any(config.has_section(section) and dict(config[section]) for section in ("ethernet", "proxy"))):
        raise ValueError
    ipv4 = dict(config["ipv4"])
    method = ipv4.pop("method")
    addresses, routes = [], []
    for key, value in ipv4.items():
        if key == "address%d" % (len(addresses) + 1):
            addresses.append(str(common._ipv4_interface(value)))
        elif key == "route%d" % (len(routes) + 1):
            target, gateway = value.split(",")
            network = common._ipv4_network(target)
            if network.prefixlen == 0:
                raise ValueError
            routes.append((str(network), str(common._ipv4_address(gateway, "via"))))
        else:
            raise ValueError
    if method != ("manual" if addresses else "disabled") or (routes and not addresses):
        raise ValueError
    return Settings(tuple(addresses), tuple(routes))


def _parse_own(data, name, *, candidate=False):
    try:
        return _settings(data, name)
    except (ValueError, KeyError, configparser.Error, Rejected):
        if candidate:
            raise refuse("linux_nm_invalid", "nmcli did not produce the expected NetOps VLAN keyfile") from None
        raise refuse("linux_nm_connection_foreign", "the file does not match an Admin VLAN keyfile") from None


def _generate(writer, name, before, settings):
    if before is None:
        parent, tag = name.rsplit(".", 1)
        command = ("LC_ALL=C nmcli --offline connection add type vlan con-name netops-%s ifname %s "
                   "connection.uuid %s vlan.parent %s vlan.id %s ipv4.method disabled ipv6.method disabled"
                   % (name, name, _uuid(name), parent, tag))
    else:
        command = reads._sh(OFFLINE_MODIFY, "netops-nm-modify", reads._b64(before),
                            "manual" if settings.addresses else "disabled", ",".join(settings.addresses),
                            ",".join(" ".join(route) for route in settings.routes))
    rc, out, _err = writer.run(command)
    if rc != 0:
        raise refuse("linux_nm_invalid", "nmcli rejected the offline VLAN keyfile candidate")
    data = out.encode("utf-8")
    if _parse_own(data, name, candidate=True) != settings:
        raise refuse("linux_nm_invalid", "the offline keyfile differs from the planned settings")
    return data


def _read_list(shell, command, what, required):
    rows = reads._json(shell, command, what)
    if not isinstance(rows, list) or not all(isinstance(row, dict) and required <= row.keys() for row in rows):
        raise refuse("linux_read_incomplete", "the %s read is incomplete" % what)
    return rows


def _network_reads(shell):
    links = _read_list(shell, reads.LINKS, "links", {"ifname"})
    addresses = _read_list(shell, reads.ADDRESSES, "addresses", {"ifname", "addr_info"})
    routes, routes6 = reads.all_routes(shell)
    if not links or not addresses or any(
        not isinstance(row["addr_info"], list) or not all(isinstance(item, dict) for item in row["addr_info"])
        for row in addresses
    ):
        raise refuse("linux_read_incomplete", "the kernel interface or address read is incomplete")
    return links, addresses, routes, routes6


def _expect(name, settings):
    parent, tag = name.rsplit(".", 1)
    return {"kind": FAMILY, "name": name, "link": parent, "id": int(tag), "present": settings is not None,
            "addresses": list(settings.addresses) if settings is not None else [],
            "routes": [list(route) for route in settings.routes] if settings is not None else []}


def _uses_device(route, name):
    return route.get("dev") == name or any(hop.get("dev") == name for hop in route.get("nexthops", ()))


def _kernel_matches(expect, links, addresses, routes, routes6):
    name = expect["name"]
    if not common.observed({**expect, "kind": "vlan"}, {"links": links}):
        return False
    if not expect["present"]:
        return (all(row["ifname"] != name for row in addresses)
                and not any(_uses_device(row, name) for row in (*routes, *routes6)))
    assigned = next((row["addr_info"] for row in addresses if row["ifname"] == name), None)
    if assigned is None or any(item.get("family") != "inet" for item in assigned):
        return False
    if {f"{item.get('local')}/{item.get('prefixlen')}" for item in assigned} != set(expect["addresses"]):
        return False
    # Linux still adds the link's local multicast route with ipv6.method disabled.
    if any(_uses_device(row, name) and
           (row.get("type"), row["dst"], row.get("table"), row.get("protocol")) !=
           ("multicast", "ff00::/8", "local", "kernel") for row in routes6):
        return False
    # Ignore only kernel-generated routes for addresses that the profile owns.
    interfaces = tuple(ipaddress.IPv4Interface(item) for item in expect["addresses"])
    kernel_routes = {
        "local": {str(item.ip) for item in interfaces},
        "broadcast": {str(value) for item in interfaces if item.network.prefixlen < 31
                      for value in (item.network.network_address, item.network.broadcast_address)},
        "unicast": {str(item.network) for item in interfaces if item.network.prefixlen < 32},
    }
    static = []
    for row in routes:
        if not _uses_device(row, name):
            continue
        dst = row["dst"]
        kind = row.get("type", "unicast")
        table = row.get("table", "main")
        if (row.get("protocol") == "kernel" and not row.get("nexthops") and dst in kernel_routes.get(kind, ())
                and table == ("main" if kind == "unicast" else "local")):
            continue
        if table != "main" or kind != "unicast" or row.get("nexthops") or row.get("protocol") != "static":
            return False
        if dst != "default" and "/" not in dst:
            dst += "/32"
        static.append([dst, row.get("gateway")])
    return Counter(map(tuple, static)) == Counter(map(tuple, expect["routes"]))


def _active(rows, name):
    return rows.get(_uuid(name)) == Connection("netops-" + name, _uuid(name), "vlan", name, _path(name))


def observed(checker, expect):
    rows = connections(checker)
    if expect["present"]:
        if not _active(rows, expect["name"]):
            return False
    elif any(row.uuid == _uuid(expect["name"]) or row.path == _path(expect["name"]) for row in rows.values()):
        return False
    return _kernel_matches(expect, *_network_reads(checker))


def _netplan_files(writer):
    """The (type, path) of every netplan file of the host."""
    rc, out = reads._read(writer, reads._sudo(NETPLAN_FILES, "netops-netplan-presence"), "netplan definitions",
                          allow=(0, 4))
    lines = out.splitlines()
    found = [NETPLAN_FILE.fullmatch(line) for line in lines[:-1]]
    if rc != 0 or lines[-1:] != ["end"] or None in found:
        raise refuse("linux_read_incomplete", "the netplan ownership read is incomplete")
    return [match.groups() for match in found]


def _check_version(writer):
    rc, _out = reads._read(writer, reads._sh(NM_VERSION, "netops-nm-version"), "NetworkManager version",
                           allow=(0, 3, 4))
    if rc == 4:
        raise refuse("linux_read_incomplete", "the version of the package network-manager cannot be read")
    if rc == 3:
        raise refuse("linux_family_unsupported", "network-manager %s or later is required" % NM_MINIMUM)


def check_family(writer, release=None):
    """Refuse a host whose network NetworkManager does not manage alone. Raspberry Pi OS, the only system with
    ID=debian that the support table lets through to this family, keeps its own profiles in netplan files."""
    raspberry = release is not None and release.get("ID") == "debian"
    services = reads.services(writer)
    foreign = next((path for kind, path in _netplan_files(writer)
                    if not (raspberry and kind == "f" and NM_NETPLAN.fullmatch(path))), None)
    if foreign is not None:
        raise refuse("linux_mixed_ownership", "NetworkManager shares the host with the netplan file " + foreign)
    if services["systemd-networkd"] == "active" or reads.ifupdown(writer) - ({"lo"} if raspberry else set()):
        raise refuse("linux_mixed_ownership", "NetworkManager shares the host with networkd or ifupdown")
    if services["NetworkManager"] != "active" or services["pve"] == "yes":
        raise refuse("linux_family_unsupported", "this network family requires active NetworkManager")
    if raspberry:
        _check_version(writer)


def _protect(device, facts, table, key, name, parent, target):
    interfaces, servers, clients = common.management(facts)
    touched = (name, parent) if table == VLAN else (name,)
    common._protected(device, table, key, touched)
    if (interfaces | facts.extra["management_devices"]).intersection(touched):
        raise refuse("linux_management_interface", "the operation touches an interface of a management session")
    if any(row["dst"] == "default" and any(_uses_device(row, iface) for iface in touched)
           for row in facts.extra["all_routes"]):
        raise refuse("linux_default_route", "the interface carries a default route")
    # a VLAN's lower link, a bridge or bond and its ports carry the management path without its address (as in the
    # native families)
    defaults = common.default_devices(facts.extra["all_routes"])
    if common.connected_interfaces(facts.links, interfaces | facts.extra["management_devices"] | defaults
                                   ).intersection(touched):
        raise refuse("linux_management_interface", "the operation touches an interface joined to a management session "
                                                   "or default route interface")
    if target is not None and any(client.version == 4 and client in target for client in clients):
        raise refuse("linux_management_path", "the operation would change a path to a management client")
    if table == ADDRESS and any(key.split(":", 1)[1].split("/")[0] == str(server) for server in servers):
        raise refuse("linux_management_path", "the address is used by a management session")
    return ["management session interfaces: " + ", ".join(sorted(interfaces))]


def _vlan_available(writer, facts, rows, name, parent, tag):
    if common._kernel_link(facts, name) is not None or any(
        item.get("link") == parent and (item.get("linkinfo") or {}).get("info_kind") == "vlan"
        and ((item["linkinfo"].get("info_data") or {}).get("id")) == tag for item in facts.links
    ):
        raise refuse("linux_object_exists", "the VLAN interface or tag already exists on its parent")
    for row in rows.values():
        if row.uuid == _uuid(name) or row.path == _path(name) or row.name in (name, "netops-" + name):
            raise refuse("linux_object_exists", "a NetworkManager connection already uses the VLAN identity")
        if row.type != "vlan":
            continue
        _, out = reads._read(writer, VLAN_DETAILS + row.uuid, "VLAN connection settings")
        values = out.splitlines()
        if len(values) != 3 or not values[2].isdigit():
            raise refuse("linux_read_incomplete", "the NetworkManager VLAN settings are incomplete")
        interface, configured_parent, configured_tag = values
        # A parent can be expressed as a device name or as the UUID of its connection.
        parent_connection = rows.get(configured_parent)
        if interface == name or (int(configured_tag) == tag and
                                 (configured_parent in ("", "--", parent) or
                                  (parent_connection is not None and parent_connection.device in ("", parent)))):
            raise refuse("linux_object_exists", "a NetworkManager VLAN already uses the interface or tag")


def _existing(writer, last_known, rows, name):
    if not common.VLAN_NAME.fullmatch(name) or not _active(rows, name):
        raise refuse("linux_nm_connection_foreign", "the target has no active NetOps-owned VLAN connection")
    path = _path(name)
    data = _own_keyfile(writer, path, last_known)
    if data is None:
        raise refuse("linux_nm_connection_foreign", "the active connection has no owned keyfile")
    return data, _parse_own(data, name)


def _owned_routes(writer, last_known, rows, *, skip=None):
    for row in rows.values():
        if not row.path.startswith(PREFIX) or not row.path.endswith(SUFFIX):
            continue
        name = row.path[len(PREFIX):-len(SUFFIX)]
        if name == skip or row.uuid != _uuid(name) or not common.VLAN_NAME.fullmatch(name):
            continue
        recorded, known = last_known(row.path)
        if known and recorded is None:
            continue
        try:
            data = _own_keyfile(writer, row.path, last_known)
        except Rejected as error:
            # a foreign keyfile owns no route of Admin and does not stop the routes of the own VLANs
            if known or error.reason_codes != ["linux_nm_connection_foreign"]:
                raise
            continue
        if data is None:
            continue
        settings = _parse_own(data, name)
        for target, gateway in settings.routes:
            yield name, target, gateway


def plan(device, writer, checker, release, request, last_known, *, undo=None):
    check_family(writer, release)
    if reads.guards(writer) or reads.staged(writer):
        raise refuse("linux_guard_pending", "another NetOps safeguard is pending on the device")
    table, op, key, changes = request.table, request.op, request.key, request.changes
    parsed = common.parse_key(table, key)
    if changes and (op == "delete" or table != ROUTE):
        raise refuse("linux_request_invalid", "this operation takes no changes")
    pairs, management, management_devices = linux_network_io._session_routes(writer, checker)
    links, addresses, routes, routes6 = _network_reads(writer)
    facts = common.Facts(release, pairs, management, {}, links, addresses, routes, {}, frozenset(), {}, [],
                         extra={"all_routes": [*routes, *routes6], "management_devices": management_devices})
    nm_devices, rows = devices(writer), connections(writer)
    target = via = None
    if table == VLAN:
        name, parent = parsed["name"], parsed["link"]
    elif table == ADDRESS:
        name = parsed["interface"]
        target = parsed["address"].network
    else:
        target = parsed["to"]
        common._protected(device, ROUTE, key)
        if target.prefixlen == 0:
            raise refuse("linux_default_route", "Admin never changes the default route")
        owners = [(owner, ipaddress.IPv4Address(gateway))
                  for owner, target_key, gateway in _owned_routes(writer, last_known, rows) if target_key == key]
        if op == "create":
            values = common.route_changes(changes)
            name, via = values["interface"], values["via"]
            if owners:
                raise refuse("linux_object_exists", "a NetOps-owned VLAN connection already has that route")
        else:
            if not owners:
                raise refuse("linux_nm_connection_foreign", "no NetOps-owned VLAN connection has that route")
            if len(owners) != 1:
                raise refuse("linux_object_changed", "multiple NetOps VLAN connections have that route")
            name, via = owners[0]
    checks = _protect(device, facts, table, key, name, parsed.get("link"), target)
    path = _path(name)
    inverse = {}
    impact = False
    if table == VLAN and op == "create":
        parent_state = nm_devices.get(parent, ("", ""))[0]
        if (parent_state != "connected" or common._kernel_link(facts, parent) is None
                or not any(row.device == parent for row in rows.values())):
            raise refuse("linux_interface_not_nm", "the VLAN parent has no active NetworkManager connection")
        _vlan_available(writer, facts, rows, name, parent, parsed["id"])
        if _own_keyfile(writer, path, last_known) is not None:
            raise refuse("linux_object_exists", "the VLAN keyfile already exists")
        before, previous, settings = None, None, Settings()
        checks.append("NetworkManager owns the VLAN parent " + parent)
    else:
        before, previous = _existing(writer, last_known, rows, name)
        if nm_devices.get(name) != ("connected", "netops-" + name):
            raise refuse("linux_interface_not_nm", "NetworkManager does not control the active VLAN")
        if any(link.get("link") == name or (link.get("ifname") == name and link.get("master"))
               for link in links):
            raise refuse("linux_vlan_in_use", "the VLAN is attached to another interface")
        if not _kernel_matches(_expect(name, previous), links, addresses, routes, routes6):
            raise refuse("linux_object_changed", "the running VLAN differs from the owned keyfile")
        checks.append("active NetOps VLAN keyfile: " + path)
        settings, inverse, impact = _edit(facts, previous, op, table, key, parsed, via, name,
                                           restoring=undo is not None)
        if table == ADDRESS and op == "create" and undo is None:
            gateways = (gateway for _, _, gateway in _owned_routes(writer, last_known, rows, skip=name))
            common.reject_gateway_address(parsed["address"], gateways)
    if impact and request.endpoint_impact != key:
        raise Rejected(["removing %s %s affects its users; endpoint_impact must name it" % (table, key)],
                       reason_codes=["endpoint_impact_required"])
    if undo is not None:
        if undo.path != path or undo.after != before:
            raise refuse("linux_object_changed", "the VLAN keyfile changed after the approved operation")
        if settings is not None:
            settings = _parse_own(undo.before, name)
    after = None if settings is None else _generate(writer, name, before, settings)
    if undo is not None and settings is not None:
        after = undo.before  # exact original bytes, also after a compatible nmcli upgrade
    reload = (reload_command(path),)
    return common.Change(FAMILY, path, before, after, _expect(name, settings), _expect(name, previous),
                         {"table": table, "op": common.INVERSE[op], "key": key, "changes": inverse},
                         checks, reload, impact, restore_reload=reload)


def _edit(facts, previous, op, table, key, parsed, via, name, *, restoring=False):
    addresses, routes = previous.addresses, previous.routes
    if table == VLAN:
        if addresses or routes:
            raise refuse("linux_vlan_in_use", "the VLAN still has NetOps addresses or routes")
        link = common._kernel_link(facts, name)
        return None, {}, bool(link and "UP" in link.get("flags", ()))
    if table == ADDRESS:
        address = parsed["address"]
        if op == "create":
            if any(item.get("family") == "inet" and item.get("local") == str(address.ip)
                   for link in facts.addresses for item in link["addr_info"]):
                raise refuse("linux_object_exists", "the address is already assigned")
            if not restoring:
                common.reject_gateway_address(address, (gateway for _, gateway in routes))
            return Settings((*addresses, str(address)), routes), {}, False
        if str(address) not in addresses:
            raise refuse("linux_not_owned", "the address is absent from the owned keyfile")
        remaining = tuple(item for item in addresses if item != str(address))
        common.require_route_gateways(common.connected_addresses(addresses), address,
                                      (gateway for _, gateway in routes), "linux_nm_address_in_use")
        return Settings(remaining, routes), {}, True
    if op == "create":
        if common._kernel_route(facts, parsed["to"]) is not None:
            raise refuse("linux_object_exists", "a route for the destination already exists")
        common.require_gateway(facts, via, common.connected_addresses(addresses), restoring=restoring)
        return Settings(addresses, (*routes, (key, str(via)))), {}, False
    return Settings(addresses, tuple(route for route in routes if route[0] != key)), {
        "via": str(via), "interface": name}, True
