"""Owned files for native systemd-networkd and ifupdown2."""

from __future__ import annotations

import ipaddress
import json
import re
from collections import defaultdict

from netops_admin.errors import Rejected
from netops_admin.linux_netplan import IFNAME, parse_key, route_changes, refuse

NETWORK_DIR = "/etc/systemd/network"
INTERFACES_FILE = "/etc/network/interfaces.d/netops"
HEADER = "# NetOps Admin drop-in\n"
METADATA = "# NetOps objects: "
NETWORK_FILE = re.compile(r"/(?:etc|run|usr/lib|lib)/systemd/network/([A-Za-z0-9_.-]+\.network)")
# the directories systemd-networkd reads (/lib is /usr/lib on a merged /usr) and the files NetOps owns in them
NETWORKD_DIRECTORIES = ("/etc/systemd/network", "/run/systemd/network", "/usr/lib/systemd/network")
OWN_NETWORKD_FILE = re.compile(r"/etc/systemd/network/(?:50-netops-[A-Za-z0-9_.-]+\.(?:netdev|network)|"
                               r"[A-Za-z0-9_.-]+\.network\.d/50-netops-[A-Za-z0-9_.-]+\.conf)")
NETWORKD = "networkd"
IFUPDOWN2 = "ifupdown2"


def usr_path(path):
    """A path under /lib/systemd/network named as under /usr/lib (merged /usr)."""
    return "/usr" + path if path.startswith("/lib/systemd/network/") else path


def network_file(name, extension):
    return f"{NETWORK_DIR}/50-netops-{name}.{extension}"


def network_overlay(base, name):
    return f"{NETWORK_DIR}/{base}.d/50-netops-{name}.conf"


def vlan_files(name):
    return network_file(name, "netdev"), network_file(name, "network")


def render_netdev(name, number):
    return (HEADER + f"[NetDev]\nName={name}\nKind=vlan\n\n[VLAN]\nId={number}\n").encode("ascii")


def render_vlan_network(name):
    # without a static address networkd waits for an IPv6 router advertisement and keeps the link "configuring"
    # (Debian 13.7, systemd 257, measured live), which blocked every later change of the VLAN; Admin's VLAN starts without
    # addresses and takes none from router advertisements
    return (HEADER + f"[Match]\nName={name}\n\n[Network]\nIPv6AcceptRA=no\n").encode("ascii")


def ifupdown_command(kind, key, values, verb):
    if kind == "address":
        name, _, address = key.partition(":")
        return f"ip -4 address {verb} {address} dev {name}"
    return f"ip -4 route {verb} {key} via {values['via']} dev {values['interface']} proto static"



def ifupdown_route_hook(key, values):
    add = ifupdown_command("route", key, values, "add")
    query = f"ip -4 -o route show exact {key} via {values['via']} dev {values['interface']} proto static"
    return f"{add} 2>/dev/null || {query} | grep -q ."


def render(family, objects):
    if not objects:
        return None
    content = [HEADER.rstrip("\n"), METADATA + json.dumps(objects, sort_keys=True, separators=(",", ":"))]
    if family == NETWORKD:
        vlans = sorted(objects.get("vlan", {}))
        if vlans:
            content.extend(["[Network]", *(f"VLAN={name}" for name in vlans)])
        for key in sorted(objects.get("ip-address", {})):
            content.extend(["", "[Address]", f"Address={key.partition(':')[2]}"])
        for to, values in sorted(objects.get("static-route", {}).items()):
            content.extend(["", "[Route]", f"Destination={to}", f"Gateway={values['via']}"])
    else:
        stanzas = defaultdict(list)
        for name in sorted(objects.get("vlan", {})):
            vlan = parse_key("vlan", name)
            stanzas[name].extend([f"  vlan-raw-device {vlan['link']}", f"  vlan-id {vlan['id']}"])
        # ifupdown2 combines address attributes across same-interface stanzas.
        for key in sorted(objects.get("ip-address", {})):
            name, _, address = key.partition(":")
            stanzas[name].append("  address " + address)
        # Removal of a hook needs explicit reconciliation since ifreload may skip its down phase.
        for key, values in sorted(objects.get("static-route", {}).items()):
            command = ifupdown_route_hook(key, values)
            stanzas[values["interface"]].append("  post-up " + command)
        for name, lines in sorted(stanzas.items()):
            content.append("")
            if name in objects.get("vlan", {}):
                content.append(f"auto {name}")
            content.extend([f"iface {name}", *lines])
    return ("\n".join(content) + "\n").encode("ascii")


def parse(family, data, *, interface=None):
    if data is None:
        return {}
    try:
        lines = data.decode("ascii").splitlines()
        if not lines[1].startswith(METADATA):
            raise ValueError
        objects = json.loads(lines[1][len(METADATA):])
        for table, entries in objects.items():
            if table not in ("vlan", "ip-address", "static-route") or not entries or not isinstance(entries, dict):
                raise ValueError
            for key, changes in entries.items():
                parsed = parse_key(table, key)
                if table == "static-route":
                    values = route_changes(changes)
                    name = values["interface"]
                elif changes == {}:
                    name = parsed.get("interface") or parsed["link"]
                else:
                    raise ValueError
                if interface is not None and name != interface:
                    raise ValueError
        if data != render(family, objects):
            raise ValueError
        return objects
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, Rejected):
        pass
    raise refuse("linux_dropin_foreign", "a native Linux NetOps drop-in was edited outside NetOps Admin")


def networkd_rows(document):
    rows = document.get("Interfaces") if isinstance(document, dict) else None
    if not isinstance(rows, list) or not rows:
        raise refuse("linux_read_incomplete", "the networkctl interface list is incomplete")
    result = {}
    for row in rows:
        name = row.get("Name") if isinstance(row, dict) else None
        if not isinstance(name, str) or name in result or not isinstance(row.get("AdministrativeState"), str):
            raise refuse("linux_read_incomplete", "the networkctl interface list is incomplete")
        result[name] = row
    return result


def ifquery_rows(document):
    if not isinstance(document, list):
        raise refuse("linux_read_incomplete", "the ifquery interface list is incomplete")
    result = defaultdict(list)
    for row in document:
        if (not isinstance(row, dict) or not isinstance(row.get("name"), str)
                or not isinstance(row.get("config"), dict) or not IFNAME.fullmatch(row["name"])):
            raise refuse("linux_read_incomplete", "the ifquery interface list is incomplete")
        result[row["name"]].append(row)
    return dict(result)


def source_line(line):
    """Recognize a direct canonical include with a deterministic candidate position."""
    words = line.split("#", 1)[0].split()
    if len(words) == 2 and (tuple(words) in {
            ("source", INTERFACES_FILE), ("source", "/etc/network/interfaces.d/*"),
            ("source-directory", "/etc/network/interfaces.d")}):
        return True
    return False


def literal_match(text, interface):
    """Require the selected base .network file to have an exact Name match."""
    matches = re.findall(r"^\s*Name\s*=\s*(.*?)\s*$", text, re.MULTILINE)
    return matches == [interface]


def socket_matches(text, client, server, client_port, server_port):
    def endpoint(token, addr, port):
        host, sep, number = token.rpartition(":")
        if not sep or number != port:
            return False
        try:
            actual = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
            return actual == ipaddress.ip_address(addr) or getattr(actual, "ipv4_mapped", None) == ipaddress.ip_address(addr)
        except ValueError:
            return False
    return any(len(words) >= 4 and endpoint(words[-2], server, server_port)
               and endpoint(words[-1], client, client_port)
               for words in map(str.split, text.splitlines()))
