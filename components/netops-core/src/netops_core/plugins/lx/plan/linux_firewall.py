"""Manage a single nftables input table and compare its full ruleset with the persisted file."""

from __future__ import annotations

import ipaddress
import json
import re
import shlex

from netops_core.api import Rejected

from ..adapter import reads
from .common import Change, refuse

TABLE = "firewall-rule"
FAMILY = "nftables"
SUPPORTED = {key: {TABLE: ("create", "delete")} for key in (
    ("ubuntu", "26.04", "netplan"), ("ubuntu", "24.04", "netplan"), ("ubuntu", "22.04", "netplan"),
    ("debian", "13", "netplan"), ("debian", "13", "networkd"), ("debian", "13", "ifupdown"),
    ("debian", "12", "networkd"),
    ("fedora", "45", "networkmanager"),
    ("raspberry-pi-os", "13", "networkmanager"))}
FILE = "/etc/nftables.d/netops.nft"
LIST = "sudo -n /usr/sbin/nft -j list table inet netops"
BOOT = "systemctl is-enabled nftables.service"
BOOT_COMMAND = "systemctl show -p ExecStart --value nftables.service"
# the command of nftables.service names the main file it loads (Debian, Ubuntu and Raspberry Pi OS; Fedora)
BOOT_FILES = {
    "/usr/sbin/nft -f /etc/nftables.conf": "/etc/nftables.conf",
    "/sbin/nft -f /etc/sysconfig/nftables.conf": "/etc/sysconfig/nftables.conf",
}
INCLUDE_LINE = 'include "/etc/nftables.d/*.nft"'
FIREWALLD_ACTIVE = "systemctl is-active firewalld.service"
FIREWALLD_ENABLED = "systemctl is-enabled firewalld.service"
FIREWALLD_LOAD = "systemctl show -p LoadState --value firewalld.service"
# The answers (output, exit status) of a firewalld that does not run and does not start at boot. True: the unit may
# be missing (older systemd answers is-enabled with no output), which LoadState has to prove.
FIREWALLD_STOPPED = {("inactive", 3): False, ("failed", 3): False, ("inactive", 4): True}
FIREWALLD_DISABLED = {("disabled", 1): False, ("masked", 1): False, ("masked-runtime", 1): False,
                      ("not-found", 4): True, ("", 1): True}
ID = re.compile(r"[a-z][a-z0-9_-]{0,31}")
RULE = re.compile(r'  (ip6?) saddr (\S+) \1 daddr (\S+) (tcp|udp) dport ([0-9]{1,5}) (accept|drop) comment "([a-z][a-z0-9_-]{0,31})"')
HEADER = ("# NetOps Admin: inet netops", "table inet netops {",
          " chain input {", "  type filter hook input priority filter; policy accept;")
FOOTER = (" }", "}")
# `add` tolerates an existing table. The entire batch is atomic, including when restoring absence.
BATCH = ('f=$(mktemp) || exit 10; trap \'rm -f -- "$f"\' EXIT; '
        'printf "add table inet netops\\ndelete table inet netops\\n" > "$f" || exit 11; '
        'if [ -e "$1" ]; then cat -- "$1" >> "$f" || exit 12; fi; '
        '/usr/sbin/nft "$2" -f "$f" 2>/dev/null')
RELOAD = "/bin/sh -c " + shlex.quote(BATCH) + " netops-nft " + FILE + " -n"
VALIDATE = ('p=$(mktemp) || exit 10; trap \'rm -f -- "$p"\' EXIT; '
            'printf %s "$1" | base64 -d > "$p" || exit 11; '
            '/bin/sh -c ' + shlex.quote(BATCH) + ' netops-nft "$p" -c')


def include_command(path):
    return "sudo -n grep -Fx " + shlex.quote(INCLUDE_LINE) + " " + path


def rule(changes):
    try:
        source, destination = changes["source"], changes["destination"]
        if not all(isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F.:/]+", value)
                   for value in (source, destination)):
            raise ValueError
        src = ipaddress.ip_network(source)
        dst = ipaddress.ip_network(destination)
        protocol, port, verdict = (changes[name] for name in ("protocol", "port", "verdict"))
        if (type(port) is not int or not 1 <= port <= 65535 or not src.prefixlen or not dst.prefixlen
                or src.version != dst.version or protocol not in ("tcp", "udp") or verdict not in ("accept", "drop")):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise refuse("linux_request_invalid", "a firewall rule needs same-family source and destination, TCP or UDP, a port and accept or drop") from None
    return {"source": str(src), "destination": str(dst), "protocol": protocol, "port": port, "verdict": verdict}


def render(rules):
    if not rules:
        return None
    lines = list(HEADER)
    for key, values in sorted(rules.items()):
        family = "ip6" if ":" in values["source"] else "ip"
        lines.append('  %s saddr %s %s daddr %s %s dport %s %s comment "%s"' % (
            family, values["source"], family, values["destination"], values["protocol"], values["port"],
            values["verdict"], key))
    return ("\n".join([*lines, *FOOTER]) + "\n").encode("ascii")


def parse_file(data):
    if data is None:
        return {}
    try:
        lines = data.decode("ascii").splitlines()
        rules = {}
        for line in lines[len(HEADER):-len(FOOTER)]:
            match = RULE.fullmatch(line)
            if not match:
                raise ValueError
            _, src, dst, proto, port, verdict, key = match.groups()
            rules[key] = rule(dict(source=src, destination=dst, protocol=proto, port=int(port), verdict=verdict))
        if render(rules) == data:
            return rules
    except (UnicodeError, ValueError, Rejected):
        pass
    raise refuse("linux_dropin_foreign", "the nftables file is outside the NetOps Admin format")


def _address(value):
    if isinstance(value, dict):
        value = "%s/%s" % (value["prefix"]["addr"], value["prefix"]["len"])
    if not isinstance(value, str):
        raise ValueError
    return str(ipaddress.ip_network(value))


def _operands(expr, field):
    match = expr["match"]
    payload = match["left"]["payload"]
    if match["op"] != "==" or payload["field"] != field:
        raise ValueError
    return payload["protocol"], match["right"]


def parse_table(out):
    """Accept only the objects and matches the renderer emits. Handles are kernel-assigned."""
    try:
        items = json.loads(out)["nftables"]
        if len(items) < 3 or set(items[0]) != {"metainfo"} or items[0]["metainfo"]["json_schema_version"] != 1:
            raise ValueError
        _, table, chain, *rows = items
        identity = {"family": "inet", "table": "netops"}
        if ({k: v for k, v in table["table"].items() if k != "handle"} != {"family": "inet", "name": "netops"}
                or {k: v for k, v in chain["chain"].items() if k != "handle"} != {
                    **identity, "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}):
            raise ValueError
        rules = {}
        for row in rows:
            item = dict(row["rule"])
            key = item.pop("comment")
            source, destination, port, verdict = item.pop("expr")
            item.pop("handle", None)
            if item != {**identity, "chain": "input"} or not ID.fullmatch(key) or key in rules:
                raise ValueError
            src_family, src = _operands(source, "saddr")
            dst_family, dst = _operands(destination, "daddr")
            proto, number = _operands(port, "dport")
            action, = verdict
            if verdict[action] is not None or src_family != dst_family or src_family not in ("ip", "ip6"):
                raise ValueError
            rules[key] = rule(dict(source=_address(src), destination=_address(dst), protocol=proto,
                                   port=number, verdict=action))
            if (":" in rules[key]["source"]) != (src_family == "ip6"):
                raise ValueError
        if list(rules) != sorted(rules):
            raise ValueError
        # An empty live table is distinct from absence, and is never produced by Admin.
        if rules:
            return rules
    except (KeyError, TypeError, ValueError, AttributeError, Rejected):
        pass
    raise refuse("linux_nft_foreign", "the live inet netops table has unrecognized content")


def live(shell):
    rc, out, err = shell.run(LIST)
    if rc == 0:
        return parse_table(out)
    if rc == 1 and not out.strip() and err.splitlines()[:1] == ["Error: No such file or directory"] and (
            "list table inet netops" in err):
        return {}
    raise refuse("linux_nft_read_failed", "the inet netops table could not be read")


def _session(shell):
    _, text = reads._read(shell, reads.SESSION, "SSH session")
    try:
        client, client_port, server, port = text.split()
        client, server = ipaddress.ip_address(client), ipaddress.ip_address(server)
        if not (1 <= int(client_port) <= 65535 and 1 <= int(port) <= 65535):
            raise ValueError
    except ValueError:
        raise refuse("linux_management_unknown", "the SSH session endpoints could not be read") from None
    return getattr(client, "ipv4_mapped", None) or client, int(port)


def _firewalld(writer):
    """Refuse a host whose firewalld runs or starts at boot; only a consistent output and exit status prove neither."""
    (active_rc, active, _), (enabled_rc, enabled, _) = (
        writer.run(command) for command in (FIREWALLD_ACTIVE, FIREWALLD_ENABLED))
    active, enabled = active.strip(), enabled.strip()
    if (active in ("active", "activating", "reloading", "deactivating")
            or enabled in ("enabled", "enabled-runtime")):
        raise refuse("linux_firewalld_active",
                     "firewalld is running or starts at boot; Admin does not manage a host with firewalld")
    missing = (FIREWALLD_STOPPED.get((active, active_rc)), FIREWALLD_DISABLED.get((enabled, enabled_rc)))
    if None not in missing:
        if not any(missing):
            return
        rc, out, _ = writer.run(FIREWALLD_LOAD)
        if rc == 0 and out.strip() == "not-found":
            return
    raise refuse("linux_read_failed", "the state of firewalld cannot be read")


def _boot_file(writer):
    """The main file the enabled nftables service loads at boot, proved to include the NetOps rules."""
    path = None
    rc, out, _ = writer.run(BOOT)
    if rc == 0 and out.strip() == "enabled":
        rc, out, _ = writer.run(BOOT_COMMAND)
        commands = re.findall(r"argv\[\]=([^;]*?) ;", out) if rc == 0 else []
        path = BOOT_FILES.get(commands[0]) if len(commands) == 1 else None
        if path is not None and writer.run(include_command(path))[0] == 0:
            return path
    raise refuse("linux_nft_boot_unverified", "the service nftables must be enabled and %s must have the line %s" % (
        path or "the main file it loads", INCLUDE_LINE))


def plan(device, request, writer, checker):
    if request.key in device.protected.get(TABLE, ()):
        raise refuse("linux_protected", "the inventory protects this firewall rule")
    _firewalld(writer)
    _boot_file(writer)
    before = reads.own_file(writer, FILE)
    original = parse_file(before)
    if live(writer) != original or live(checker) != original:
        raise refuse("linux_nft_foreign", "the live inet netops table differs from the NetOps file")
    candidate = dict(original)
    key = request.key
    if request.op == "create":
        if key in original:
            raise refuse("linux_object_exists", "the firewall rule already exists")
        candidate[key] = rule(request.changes)
        inverse = {"op": "delete", "changes": {}}
    else:
        if request.changes:
            raise refuse("linux_request_invalid", "deleting a firewall rule takes no changes")
        if key not in original:
            raise refuse("linux_not_owned", "the firewall rule is not owned by Admin")
        inverse = {"op": "create", "changes": candidate.pop(key)}
    sessions = [_session(shell) for shell in (writer, checker)]
    for item in candidate.values():
        if item["verdict"] == "drop" and item["protocol"] == "tcp" and any(
                port == item["port"] and client in ipaddress.ip_network(item["source"]) for client, port in sessions):
            raise refuse("linux_nft_management", "a drop rule overlaps an Admin SSH source and port")
    if (request.op == "delete" or candidate[key]["verdict"] == "drop") and request.endpoint_impact != key:
        raise refuse("endpoint_impact_required", "the firewall change needs endpoint_impact naming the rule")
    after = render(candidate)
    rc, _, _ = writer.run(reads._sudo(VALIDATE, "netops-nft-check", reads._b64(after or b"")))
    if rc != 0:
        raise refuse("linux_nft_invalid", "nft -c -f rejected the candidate transaction")
    return Change(FAMILY, FILE, before, after, {"kind": FAMILY, "rules": candidate},
                  {"kind": FAMILY, "rules": original}, {**inverse, "table": TABLE, "key": key},
                  ["nftables boot include", "inet netops live state", "both SSH sources and ports", "nft -c -f"],
                  (RELOAD,), restore_reload=(RELOAD,))
