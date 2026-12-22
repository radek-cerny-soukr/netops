"""Linux Admin planning (first family: netplan on Ubuntu 24.04 with systemd-networkd).

Admin writes only its own drop-in files (OWN_FILES). Each file holds a model that only Admin writes; the file is
rendered from the model and read back by parsing it and rendering it again, so any foreign edit is refused instead of
being merged. The netplan drop-in is JSON (valid YAML flow style) after one comment line: netplan merges its mappings
with the definitions of the administrator files and appends its addresses and routes (netplan 1.1.2 on
Ubuntu 24.04.5, netplan get --root-dir). Planning is pure: it reads the device facts gathered by exec_linux and
returns the new file content, the protections it checked and the state the check account must read afterwards.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field

from netops_admin.errors import Rejected

NETPLAN_FILE = "/etc/netplan/90-netops.yaml"
TIMESYNCD_FILE = "/etc/systemd/timesyncd.conf.d/netops.conf"
RSYSLOG_FILE = "/etc/rsyslog.d/90-netops.conf"
OWN_FILES = {"netplan": NETPLAN_FILE, "timesyncd": TIMESYNCD_FILE, "rsyslog": RSYSLOG_FILE}
# file mode of each drop-in: netplan warns about (and Ubuntu 24.04 ships) 0600 files; the others are world-readable
FILE_MODES = {"netplan": "600", "timesyncd": "644", "rsyslog": "644", "networkmanager": "600"}
HEADER = {"netplan": "# NetOps Admin drop-in: written only by NetOps Admin; edits are refused, not merged",
          "timesyncd": "# NetOps Admin drop-in: written only by NetOps Admin; edits are refused, not merged",
          "rsyslog": "# NetOps Admin drop-in: written only by NetOps Admin; edits are refused, not merged"}

ADDRESS, VLAN, ROUTE, NTP, SYSLOG = "ip-address", "vlan", "static-route", "ntp-server", "syslog-host"
TABLES = (ADDRESS, VLAN, ROUTE, NTP, SYSLOG)
FAMILY = {ADDRESS: "netplan", VLAN: "netplan", ROUTE: "netplan", NTP: "timesyncd", SYSLOG: "rsyslog"}
INVERSE = {"create": "delete", "delete": "create"}
SUPPORTED_ID = "ubuntu"

IFNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
VLAN_NAME = re.compile(r"([A-Za-z0-9][A-Za-z0-9_-]{0,9})\.([0-9]{1,4})")
HOSTNAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*")
SECTIONS = {"ethernet": "ethernets", "vlan": "vlans", "bridge": "bridges", "bond": "bonds"}
PROTOCOLS = ("udp", "tcp")


def refuse(code, message):
    return Rejected([message], reason_codes=[code])


def sha256(data) -> str | None:
    if data is None:
        return None
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8")).hexdigest()


@dataclass
class Facts:
    """What the write account (and, for its own session, the check account) read before a plan."""
    os_release: dict
    sessions: tuple            # (client, server) address pairs of the write and the check SSH session
    management: dict           # client address -> {"dev": ..., "gateway": ...} from ip -j route get
    status: dict               # netplan status --all --format json
    links: list                # ip -j -d link show
    addresses: list            # ip -j addr show
    routes: list               # ip -j route show
    services: dict             # unit -> is-active answer, plus "pve"
    ifupdown: frozenset        # interface names an ifupdown file names
    files: dict                # own file path -> bytes or None (absent)
    guards: list               # systemctl list-timers rows of netops-guard-* timers
    staged: tuple = ()         # leftover /var/lib/netops-admin/<id> directories
    ntp_servers: tuple = ()    # timedatectl show-timesync -p SystemNTPServers
    extra: dict = field(default_factory=dict)

    @property
    def version(self) -> str | None:
        return os_version(self.os_release)


def os_release(text: str) -> dict:
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[name] = value
    return values


def os_version(release: dict) -> str | None:
    """Ubuntu names its point release only in VERSION ("24.04.5 LTS (Noble Numbat)"); VERSION_ID is "24.04". Debian
    names it only in /etc/debian_version ("13.7"; VERSION_ID is "13"), which identity() adds as DEBIAN_VERSION."""
    if release.get("ID") == "debian" and release.get("DEBIAN_VERSION"):
        return release["DEBIAN_VERSION"]
    version = release.get("VERSION", "").split(" ", 1)[0]
    if re.fullmatch(r"[0-9]+(\.[0-9]+){1,3}", version or ""):
        return version
    return release.get("VERSION_ID") or None


# --- own files ---------------------------------------------------------------------------------------------------

def empty_model(family):
    return {"netplan": {}, "timesyncd": [], "rsyslog": []}[family]


def render(family, model) -> bytes | None:
    """The file content of a model; an empty model is the absent file (the state before any Admin change)."""
    if not model:
        return None
    if family == "netplan":
        body = json.dumps({"network": {"version": 2, **model}}, sort_keys=True, ensure_ascii=True,
                          separators=(", ", ": "))
        return (HEADER[family] + "\n" + body + "\n").encode("ascii")
    if family == "timesyncd":
        return (HEADER[family] + "\n[Time]\nNTP=" + " ".join(model) + "\n").encode("ascii")
    lines = [syslog_line(item) for item in model]
    return (HEADER[family] + "\n" + "\n".join(lines) + "\n").encode("ascii")


def parse_own(family, data: bytes | None):
    """The model of an own file; content that Admin would not render exactly is a foreign edit."""
    if data is None:
        return empty_model(family)
    try:
        text = data.decode("ascii")
        header, rest = text.split("\n", 1)
        if header != HEADER[family]:
            raise ValueError
        if family == "netplan":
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
        elif family == "timesyncd":
            found = re.fullmatch(r"\[Time\]\nNTP=([^\n]+)\n", rest)
            if found is None:
                raise ValueError
            model = found.group(1).split(" ")
        else:
            model = []
            for line in rest.splitlines():
                found = re.fullmatch(r'\*\.\* action\(type="omfwd" target="([0-9.]+)" port="([0-9]{1,5})" '
                                     r'protocol="(udp|tcp)"\)', line)
                if found is None:
                    raise ValueError
                model.append({"target": found.group(1), "port": int(found.group(2)), "protocol": found.group(3)})
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError):
        raise refuse("linux_dropin_foreign", "the NetOps drop-in %s was changed outside NetOps Admin"
                     % OWN_FILES[family]) from None
    if render(family, model) != data:
        raise refuse("linux_dropin_foreign", "the NetOps drop-in %s was changed outside NetOps Admin"
                     % OWN_FILES[family])
    return model


# --- keys and values ---------------------------------------------------------------------------------------------

def _ipv4_interface(text):
    try:
        value = ipaddress.IPv4Interface(text)
    except ValueError:
        raise refuse("linux_request_invalid", "an IPv4 address with its prefix length is required") from None
    if str(value) != text or value.network.prefixlen == 0:
        raise refuse("linux_request_invalid", "the address must be written as ADDRESS/PREFIX in canonical form")
    if value.ip in (value.network.network_address, value.network.broadcast_address) and value.network.prefixlen < 31:
        raise refuse("linux_request_invalid", "the address is the network or broadcast address of its prefix")
    if (value.ip.is_loopback or value.ip.is_multicast or value.ip.is_unspecified or value.ip.is_link_local
            or value.ip.is_reserved):
        raise refuse("linux_request_invalid", "the address must be a usable unicast address")
    return value


def _ipv4_address(text, label):
    try:
        value = ipaddress.IPv4Address(text)
    except ValueError:
        raise refuse("linux_request_invalid", "%s must be an IPv4 address" % label) from None
    if str(value) != text or value.is_loopback or value.is_multicast or value.is_unspecified:
        raise refuse("linux_request_invalid", "%s must be a canonical unicast IPv4 address" % label)
    return value


def _ipv4_network(text):
    try:
        value = ipaddress.IPv4Network(text)
    except ValueError:
        raise refuse("linux_request_invalid", "the destination must be an IPv4 prefix without host bits") from None
    if str(value) != text:
        raise refuse("linux_request_invalid", "the destination must be written in canonical form")
    return value


def parse_key(table, key):
    if table == ADDRESS:
        name, _, address = key.partition(":")
        if not IFNAME.fullmatch(name):
            raise refuse("linux_request_invalid", "ip-address key is INTERFACE:ADDRESS/PREFIX")
        return {"interface": name, "address": _ipv4_interface(address)}
    if table == VLAN:
        found = VLAN_NAME.fullmatch(key)
        if found is None or not 1 <= int(found.group(2)) <= 4094 or found.group(2) != str(int(found.group(2))):
            raise refuse("linux_request_invalid", "vlan key is PARENT.ID with ID 1..4094 (at most 15 characters)")
        return {"name": key, "link": found.group(1), "id": int(found.group(2))}
    if table == ROUTE:
        return {"to": _ipv4_network(key)}
    if table == NTP:
        if not HOSTNAME.fullmatch(key):
            raise refuse("linux_request_invalid", "ntp-server key is an IPv4 address or a host name")
        if re.fullmatch(r"[0-9.]+", key):
            _ipv4_address(key, "the NTP server")
        return {"server": key}
    if table == SYSLOG:
        return {"target": _ipv4_address(key, "the syslog host")}
    raise refuse("linux_request_invalid", "no Linux profile for table %s" % table)


def route_changes(changes):
    unknown = set(changes) - {"via", "interface"}
    if unknown or set(changes) != {"via", "interface"}:
        raise refuse("linux_request_invalid", "static-route create needs exactly via and interface")
    if not isinstance(changes["interface"], str) or not IFNAME.fullmatch(changes["interface"]):
        raise refuse("linux_request_invalid", "interface must be an interface name")
    if not isinstance(changes["via"], str):
        raise refuse("linux_request_invalid", "via must be an IPv4 address")
    return {"via": _ipv4_address(changes["via"], "via"), "interface": changes["interface"]}


def syslog_changes(changes):
    unknown = set(changes) - {"port", "protocol"}
    if unknown:
        raise refuse("linux_request_invalid", "syslog-host takes only port and protocol")
    port = changes.get("port", 514)
    protocol = changes.get("protocol", "udp")
    if isinstance(port, str) and port.isdigit():
        port = int(port)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise refuse("linux_request_invalid", "port must be an integer 1..65535")
    if protocol not in PROTOCOLS:
        raise refuse("linux_request_invalid", "protocol must be udp or tcp")
    return {"port": port, "protocol": protocol}


# --- device facts ------------------------------------------------------------------------------------------------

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


def management(facts):
    """Interfaces, addresses and collector addresses of the write and check SSH sessions (3.5)."""
    interfaces, servers, clients = set(), set(), set()
    for client, server in facts.sessions:
        clients.add(ipaddress.ip_address(client))
        servers.add(ipaddress.ip_address(server))
        route = facts.management.get(client)
        if not route or not route.get("dev"):
            raise refuse("linux_management_unknown", "the interface of the management session cannot be read")
        interfaces.add(route["dev"])
    for link in facts.addresses:
        for item in link.get("addr_info", ()):
            try:
                if ipaddress.ip_address(item.get("local", "")) in servers:
                    interfaces.add(link["ifname"])
            except ValueError:
                continue
    return interfaces, servers, clients


def connected_interfaces(links, names):
    """names with every interface joined to them by master or link in the kernel (ip -j -d link): a VLAN's lower link
    and a bridge or bond and its ports can carry the management path without holding its address."""
    by_index = {row.get("ifindex"): row.get("ifname") for row in links if row.get("ifindex") is not None}
    edges = [(row["ifname"], peer) for row in links if isinstance(row.get("ifname"), str)
             for peer in (row.get("master"), row.get("link"), by_index.get(row.get("link_index"))) if peer]
    found, previous = set(names), None
    while previous != found:
        previous = set(found)
        for first, second in edges:
            if first in found or second in found:
                found.update((first, second))
    return found


def _kernel_addresses(facts, name):
    for link in facts.addresses:
        if link.get("ifname") == name:
            return [ipaddress.ip_interface("%s/%s" % (item["local"], item["prefixlen"]))
                    for item in link.get("addr_info", ()) if item.get("family") == "inet"]
    return None


def _kernel_link(facts, name):
    return next((link for link in facts.links if link.get("ifname") == name), None)


def _kernel_route(facts, network, via=None, dev=None):
    for route in facts.routes:
        dst = route.get("dst")
        dst = "0.0.0.0/0" if dst == "default" else (dst if "/" in str(dst) else "%s/32" % dst)
        if dst != str(network):
            continue
        if via is not None and (route.get("gateway") != str(via) or route.get("dev") != dev):
            continue
        return route
    return None


def _protected(device, table, key, interfaces=()):
    protected = device.protected if isinstance(getattr(device, "protected", None), dict) else {}
    names = set(protected.get("interface", ())) & set(interfaces)
    if key in protected.get(table, ()) or names:
        raise refuse("linux_protected", "the inventory protects %s" % (", ".join(sorted(names)) or key))


# --- planning ----------------------------------------------------------------------------------------------------

@dataclass
class Change:
    family: str
    path: str
    before: bytes | None
    after: bytes | None
    expect: dict             # what the check account reads after the change
    restore: dict            # what the check account reads after a return to the state before
    inverse: dict            # the undo request (table, op, key, changes)
    checks: list
    reload: tuple
    endpoint_impact: bool = False
    links_created: tuple = ()  # virtual links (VLANs) the change creates: the return deletes them (ip link delete)
    links_removed: tuple = ()  # virtual links the change removes: deleted after the reload
    extra_files: dict = field(default_factory=dict)  # path -> (before, after)
    restore_reload: tuple = ()


def family_check(facts, family):
    if facts.os_release.get("ID") != SUPPORTED_ID:
        raise refuse("linux_family_unsupported", "the host is not Ubuntu with netplan (os-release ID %s)"
                     % (facts.os_release.get("ID") or "missing"))
    if facts.services.get("pve") == "yes":
        raise refuse("linux_family_unsupported", "the host is Proxmox VE (ifupdown2 owns its network configuration)")
    if family == "netplan":
        if facts.services.get("systemd-networkd") != "active":
            raise refuse("linux_family_unsupported", "systemd-networkd is not active")
        if facts.services.get("NetworkManager") not in {"inactive", "failed", "unknown"}:
            raise refuse("linux_mixed_ownership", "NetworkManager may also manage the requested interface")
    elif family == "timesyncd":
        if facts.services.get("systemd-timesyncd") != "active" or facts.services.get("chrony") == "active":
            raise refuse("linux_family_unsupported", "NTP changes need an active systemd-timesyncd without chrony")
    elif facts.services.get("rsyslog") != "active":
        raise refuse("linux_family_unsupported", "syslog changes need an active rsyslog")


def plan(device, facts, table, op, key, changes, endpoint_impact=None) -> Change:
    if table not in TABLES:
        raise refuse("linux_request_invalid", "no Linux profile for table %s" % table)
    if op not in ("create", "delete"):
        raise refuse("linux_request_invalid", "Linux %s has no operation %s" % (table, op))
    family = FAMILY[table]
    family_check(facts, family)
    if facts.guards or facts.staged:
        raise refuse("linux_guard_pending", "another NetOps safeguard (netops-guard-*) is pending on the device")
    path = OWN_FILES[family]
    before = facts.files.get(path)
    model = parse_own(family, before)
    parsed = parse_key(table, key)
    if op == "delete" and changes:
        raise refuse("linux_request_invalid", "delete takes no changes")
    interfaces, servers, clients = management(facts)
    vlans_before = set(model.get("vlans", {})) if family == "netplan" else set()
    checks = ["management session interfaces: %s" % ", ".join(sorted(interfaces)),
              "own drop-in %s: %s" % (path, "absent" if before is None else "sha256 " + sha256(before))]
    planner = {ADDRESS: _address, VLAN: _vlan, ROUTE: _route, NTP: _ntp, SYSLOG: _syslog}[table]
    expect, restore, inverse_changes, impact = planner(device, facts, model, op, key, parsed, changes,
                                                       interfaces, servers, clients, checks)
    if impact and endpoint_impact != key:
        raise Rejected(["removing %s %s affects its users; endpoint_impact must name it" % (table, key)],
                       reason_codes=["endpoint_impact_required"])
    after = render(family, model)
    if after == before:
        raise refuse("linux_no_change", "the change leaves the drop-in unchanged")
    reload = {"netplan": ("netplan generate", "netplan apply"),
              "timesyncd": ("systemctl restart systemd-timesyncd",),
              "rsyslog": ("rsyslogd -N1", "systemctl restart rsyslog")}[family]
    vlans_after = set(model.get("vlans", {})) if family == "netplan" else set()
    return Change(family, path, before, after, expect, restore,
                  {"table": table, "op": INVERSE[op], "key": key, "changes": inverse_changes},
                  checks, reload, impact, tuple(sorted(vlans_after - vlans_before)),
                  tuple(sorted(vlans_before - vlans_after)))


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


def _address(device, facts, model, op, key, parsed, changes, interfaces, servers, clients, checks):
    name, address = parsed["interface"], parsed["address"]
    if changes:
        raise refuse("linux_request_invalid", "ip-address takes no changes")
    _protected(device, ADDRESS, key, (name,))
    if name in interfaces:
        raise refuse("linux_management_interface", "interface %s carries the management session" % name)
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
        listed.append(str(address))
    else:
        if str(address) not in listed:
            raise refuse("linux_not_owned", "address %s on %s was not created by NetOps Admin" % (address, name))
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
        raise refuse("linux_management_interface", "interface %s carries the management session" % link)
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
        kernel = _kernel_addresses(facts, name) or []
        if any(not item.ip.is_link_local for item in kernel):
            raise refuse("linux_vlan_in_use", "VLAN interface %s still has addresses" % name)
        if any(route.get("dev") == name for route in facts.routes):
            raise refuse("linux_vlan_in_use", "VLAN interface %s still carries routes" % name)
        vlans.pop(name)
    if not vlans:
        model.pop("vlans")
    present = {"kind": "vlan", "name": name, "link": link, "id": number}
    return ({**present, "present": op == "create"}, {**present, "present": op != "create"}, {}, False)


def _route(device, facts, model, op, key, parsed, changes, interfaces, servers, clients, checks):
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
            raise refuse("linux_management_interface", "interface %s carries the management session" % name)
        if owned or _kernel_route(facts, network) is not None:
            raise refuse("linux_object_exists", "a route to %s already exists" % network)
        kernel = _kernel_addresses(facts, name)
        if kernel is None and name not in model.get("vlans", {}):
            raise refuse("linux_interface_unknown", "interface %s does not exist" % name)
        if not any(via in item.network for item in (kernel or ())) and not any(
                via in ipaddress.ip_interface(text).network
                for text in model.get("vlans", {}).get(name, {}).get("addresses", ())):
            raise refuse("linux_gateway_unreachable", "gateway %s is not in a connected subnet of %s" % (via, name))
        section, definition = _section_of(facts, model, name)
        model.setdefault(section, {}).setdefault(definition, {}).setdefault("routes", []).append(
            {"to": str(network), "via": str(via)})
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
            raise refuse("linux_management_interface", "interface %s carries the management session" % name)
        model[section][definition]["routes"].remove(route)
        _prune(model, section, definition, "routes")
        inverse = {"via": str(via), "interface": name}
    present = {"kind": "route", "to": str(network), "via": str(via), "dev": name}
    # removing a route the kernel uses changes the path of its traffic (kontrolní seznam 20b)
    impact = op == "delete" and _kernel_route(facts, network, via, name) is not None
    return ({**present, "present": op == "create"}, {**present, "present": op != "create"}, inverse, impact)


def _ntp(device, facts, model, op, key, parsed, changes, interfaces, servers, clients, checks):
    server = parsed["server"]
    if changes:
        raise refuse("linux_request_invalid", "ntp-server takes no changes")
    _protected(device, NTP, key)
    impact = False
    if op == "create":
        if server in model or server in facts.ntp_servers:
            raise refuse("linux_object_exists", "NTP server %s is already configured" % server)
        model.append(server)
    else:
        if server not in model:
            raise refuse("linux_not_owned", "NTP server %s was not added by NetOps Admin" % server)
        model.remove(server)
        impact = not [item for item in facts.ntp_servers if item != server]
    checks.append("systemd-timesyncd active, chrony not active")
    present = {"kind": "ntp", "server": server}
    return ({**present, "present": op == "create"}, {**present, "present": op != "create"}, {}, impact)


def _syslog(device, facts, model, op, key, parsed, changes, interfaces, servers, clients, checks):
    target = str(parsed["target"])
    _protected(device, SYSLOG, key)
    owned = [item for item in model if item["target"] == target]
    impact = False
    if op == "create":
        values = syslog_changes(changes)
        if owned:
            raise refuse("linux_object_exists", "syslog host %s is already configured" % target)
        model.append({"target": target, **values})
        inverse = {}
    else:
        if changes:
            raise refuse("linux_request_invalid", "delete takes no changes")
        if not owned:
            raise refuse("linux_not_owned", "syslog host %s was not added by NetOps Admin" % target)
        model.remove(owned[0])
        values = {"port": owned[0]["port"], "protocol": owned[0]["protocol"]}
        inverse = dict(values)
        impact = not model
    checks.append("rsyslog active; a non-empty replacement drop-in is validated with rsyslogd -N1 before installation")
    present = {"kind": "syslog", "target": target, **values}
    return ({**present, "present": op == "create"}, {**present, "present": op != "create"}, inverse, impact)


# --- verification ------------------------------------------------------------------------------------------------

def observed(expect, reads) -> bool:
    """Whether the check account's fresh reads show the expected object state (present or absent)."""
    kind = expect["kind"]
    if kind == "address":
        addresses = next((link for link in reads["addresses"] if link.get("ifname") == expect["interface"]), None)
        found = addresses is not None and any(
            "%s/%s" % (item.get("local"), item.get("prefixlen")) == expect["address"]
            for item in addresses.get("addr_info", ()) if item.get("family") == "inet")
    elif kind == "vlan":
        link = next((item for item in reads["links"] if item.get("ifname") == expect["name"]), None)
        info = (link or {}).get("linkinfo") or {}
        found = link is not None
        if found and (info.get("info_kind") != "vlan" or (info.get("info_data") or {}).get("id") != expect["id"]
                      or link.get("link") != expect["link"]):
            return False
    elif kind == "route":
        found = any(route.get("dst") == (expect["to"] if not expect["to"].endswith("/32") else expect["to"][:-3])
                    and route.get("gateway") == expect["via"] and route.get("dev") == expect["dev"]
                    for route in reads["routes"])
    elif kind == "ntp":
        found = expect["server"] in reads["ntp_servers"]
    else:
        # the forwarding line must be part of the configuration rsyslogd loads at its start (rsyslogd -N1 -o: the
        # drop-in is included), and the service restarted with it must be active
        if reads.get("rsyslog") != "active":
            return False
        loaded = reads.get("rsyslog_loaded")
        found = loaded is not None and syslog_line(expect) in loaded
        if not expect["present"]:
            return syslog_line(expect) not in (loaded or ())
    return found == expect["present"]


def syslog_line(item) -> str:
    return '*.* action(type="omfwd" target="%s" port="%d" protocol="%s")' % (item["target"], item["port"],
                                                                         item["protocol"])


def preview_text(before, after) -> list:
    """The lines of the drop-in before and after. Every line is shown: the plan of each family refuses an own file with
    content Admin does not write (linux_dropin_foreign, linux_nm_connection_foreign), so it holds no secret."""
    return {"before": None if before is None else before.decode("ascii").splitlines(),
            "after": None if after is None else after.decode("ascii").splitlines()}
