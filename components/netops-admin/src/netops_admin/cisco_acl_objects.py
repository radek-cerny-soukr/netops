"""IPv4 network and service object groups for Cisco access lists."""
from __future__ import annotations

import ipaddress
import re

from netops_admin.cisco_routing import IP, NAME, Row, Scope, paths, prefix, refuse, render

NETWORK = "acl-network-object"
SERVICE = "acl-service-object"
TABLES = (NETWORK, SERVICE)
HEAD = {
    False: {NETWORK: "object-group network ", SERVICE: "object-group service "},
    True: {NETWORK: "object-group ip address ", SERVICE: "object-group ip port "},
}
ACL_HEAD = re.compile(rf"ip access-list (?:extended |standard )?({NAME})", re.I)


def _members(value):
    return value.split(",") if value else []


def _ordered(members, nxos):
    return sorted(members, key=(lambda item: int(item.split(":", 1)[0])) if nxos else None)


class Members(Row):
    def __init__(self, context, platform, network):
        super().__init__(context, r".+", r".+", "", ("members",))
        self.platform = platform
        self.nxos = platform == "nxos"
        self.network = network

    def _value(self, line):
        if self.network:
            if host := re.fullmatch(rf"host ({IP})", line):
                return str(prefix(host[1] + "/32"))
            try:
                return str(ipaddress.IPv4Network(line.replace(" ", "/")))
            except ValueError:
                raise refuse("the ACL network object contains an unsupported member") from None
        pattern = r"eq ([1-9][0-9]{0,4})" if self.nxos else r"(tcp|udp) (?:eq )?([a-z0-9-]+)"
        if match := re.fullmatch(pattern, line):
            if self.nxos and int(match[1]) <= 65535:
                return match[1]
            if not self.nxos:
                from netops_admin import ios_acl

                ports = ios_acl.XE_SERVICES if self.platform == "iosxe" else ios_acl.SERVICES
                port = int(match[2]) if re.fullmatch(r"[1-9][0-9]{0,4}", match[2]) else ports[match[1]].get(match[2])
                if port and port <= 65535:
                    return f"{match[1]}/{port}"
        raise refuse("the ACL service object contains an unsupported member")

    def read(self, line):
        sequence = ""
        if self.nxos:
            match = re.fullmatch(r"([1-9][0-9]{0,9}) (.+)", line)
            if not match or int(match[1]) > 4294967295:
                raise refuse("the NX-OS object group needs explicit sequence numbers")
            sequence, line = match[1] + ":", match[2]
        return {"members": sequence + self._value(line)}

    def merge(self, attrs, values):
        members = _members(attrs.get("members"))
        item = values["members"]
        if item in members or (self.nxos and any(value.split(":")[0] == item.split(":")[0] for value in members)):
            raise refuse("the ACL object contains duplicate members or sequence numbers")
        attrs["members"] = ",".join(_ordered([*members, item], self.nxos))

    def lines(self, state):
        result = []
        for item in _members(state.get("members")):
            seq, value = item.split(":", 1) if self.nxos else ("", item)
            if self.network:
                net = prefix(value)
                if net.prefixlen == 32:
                    line = "host " + str(net.network_address)
                else:
                    line = str(net) if self.nxos else f"{net.network_address} {net.netmask}"
            elif self.nxos:
                line = "eq " + value
            else:
                protocol, port = value.split("/")
                line = f"{protocol} eq {port}"
            command = seq + " " + line if self.nxos else line
            if self.read(command)["members"] != item:
                raise refuse("use canonical ACL object members")
            result.append(command)
        return tuple(result)

    def remove_line(self, line, state):
        return "no " + (line.split()[0] if self.nxos else line)

    def same_line(self, configured, rendered):
        return self.read(configured) == self.read(rendered)


def scope(platform, snapshot, table, key):
    nxos = platform == "nxos"
    root = (HEAD[nxos][table] + key,)
    other = next(stem for candidate, stem in HEAD[nxos].items() if candidate != table)
    return Scope((Members(root, platform, table == NETWORK),),
                 (("show object-group", r"\b(?:object.group|OGROUP)\b|\A\s*\Z"),),
                 root=root, drop="no " + root[0], extra_claims=(((), re.escape(other + key)),))


def uses(snapshot, key):
    group = re.compile(rf"(?:^| )(?:object-group|addrgroup|portgroup|group-object) {re.escape(key)}(?: |$)", re.I)
    acls = set()
    config = list(paths(snapshot))
    for path in config:
        if len(path) < 2 or not group.search(path[-1]):
            continue
        if not (acl := ACL_HEAD.fullmatch(path[0])) or len(path) != 2 or not re.match(
                r"(?:\d+ )?(?:permit|deny) ", path[-1]):
            raise refuse("the ACL group has an unsupported consumer")
        acls.add(acl[1].casefold())

    interfaces, vty = set(), False
    for acl in acls:
        reference = re.compile(r"(?<![\w.-])" + re.escape(acl) + r"(?![\w.-])", re.I)
        for path in config:
            if ACL_HEAD.fullmatch(path[0]) or not reference.search(path[-1]):
                continue
            command = path[-1]
            if (len(path) == 2 and path[0].startswith("interface ") and re.fullmatch(
                    rf"ip (?:access-group|port access-group) {re.escape(acl)} (?:in|out)", command, re.I)):
                interfaces.add(path[0].split()[1])
            elif (len(path) == 2 and re.fullmatch(r"line vty(?: \d+(?: \d+)?)?", path[0]) and re.fullmatch(
                    rf"(?:ip )?access-class {re.escape(acl)} (?:in|out)(?: vrf-also)?", command, re.I)):
                vty = True
            else:
                raise refuse("the ACL group is used by an unsupported ACL attachment")
    return acls, interfaces, vty


def affected(platform, snapshot, table, key, before, after):
    return uses(snapshot, key)[1]


def impact_required(snapshot, table, key):
    return uses(snapshot, key)[2]


def validate(platform, snapshot, table, key, before, after):
    acl_names, _, vty = uses(snapshot, key)
    if acl_names and (after is None or not after.get("members")):
        raise refuse("detach ACL consumers before deleting or emptying an object group")
    if vty and (table != NETWORK or before is None):
        raise refuse("this VTY object change cannot be proved to preserve SSH", "port_management_interface")
    for state in (before, after):
        if not state or "members" not in state:
            continue
        members = _members(state["members"])
        nxos = platform == "nxos"
        if (len(set(members)) != len(members) or members != _ordered(members, nxos)
                or nxos and len({item.split(":")[0] for item in members}) != len(members)):
            raise refuse("ACL members must be unique and sorted by name or sequence number")
    if platform == "nxos" and vty:
        (member,) = scope(platform, snapshot, table, key).rows
        for source, target in ((before, after), (after, before)):
            count = len(member.lines(source))
            for command in _member_changes(platform, member, source, target):
                count += -1 if command.startswith("no ") else 1
                if count == 0:
                    raise refuse("add a VTY member on a free sequence before replacing these entries",
                                 "port_management_interface")


def _member_changes(platform, row, before, after):
    old, new = (row.lines(state) for state in (before, after))
    removed = [line for line in old if line not in new]
    added = [line for line in new if line not in old]
    if platform != "nxos":
        return [*added, *(row.remove_line(line, before) for line in removed)]

    replaced = {line.split()[0]: line for line in removed}
    commands = [line for line in added if line.split()[0] not in replaced]
    for line in added:
        if prior := replaced.pop(line.split()[0], None):
            commands.extend((row.remove_line(prior, before), line))
    return [*commands, *(row.remove_line(line, before) for line in replaced.values())]


def render_change(platform, table, scope, before, after):
    if before is None or after is None:
        return render(platform, scope, before, after)
    (row,) = scope.rows
    return ["configure terminal", *scope.root, *_member_changes(platform, row, before, after), "end"]


def protect_vty(platform, snapshot, plan, addresses):
    if not uses(snapshot, plan["key"])[2]:
        return
    old, new = (set(_members((plan["predicted"][side] or {}).get("members")))
                for side in ("before", "after"))
    networks = [prefix(item.split(":")[-1]) for item in old ^ new]
    if any(address.version != 4 or any(address in net for net in networks) for address in addresses):
        raise refuse("a changed VTY object member can match the SSH session", "port_management_interface")


def verify_live(access, platform, snapshot, plan):
    if not uses(snapshot, plan["key"])[2]:
        return
    from netops_admin.cisco_routing import read_operational

    # Both methods open new, independently authenticated Cisco SSH exec connections.
    for read in (access.query_status, access.check_query_status):
        read_operational(read, "show clock", r"\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\b")
