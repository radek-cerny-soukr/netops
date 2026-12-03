"""Interpret routing configuration commands received by a fake Cisco transport."""
import re


class FakeCiscoRouting:
    def __init__(self, platform, text):
        self.nxos = platform == "nxos"
        self.lines = text.splitlines()

    def snapshot(self):
        return "\n".join(self.lines) + "\n"

    def _index(self):
        indexed = {}
        parents = []
        for index, raw in enumerate(self.lines):
            line = raw.strip()
            if not line or line.startswith("!") or line in ("end", "exit-address-family"):
                continue
            indent = len(raw) - len(raw.lstrip())
            while parents and parents[-1][0] >= indent:
                parents.pop()
            indexed[(*[parent for _, parent in parents], line)] = index
            parents.append((indent, line))
        return indexed

    def config(self):
        return set(self._index())

    def _insert(self, context, line, indexed):
        if not context:
            index = self.lines.index("end") if "end" in self.lines else len(self.lines)
        else:
            index = max(number for path, number in indexed.items() if path[:len(context)] == context) + 1
            if not self.nxos and len(context) == 1 and context[0].startswith("router bgp "):
                index = next((number for path, number in indexed.items() if len(path) == 2
                              and path[0] == context[0] and path[1].startswith("address-family ")), index)
        self.lines.insert(index, ("  " if self.nxos else " ") * len(context) + line)

    def _mode(self, context, line):
        if not context:
            return re.fullmatch(
                r"interface \S+|router (?:bgp|ospf|eigrp) \d+|route-map \S+ (?:permit|deny) \d+|ip sla \d+"
                r"|(?:ip vrf|vrf definition|vrf context) \S+|vlan \d+"
                r"|object-group (?:network|service|ip address|ip port) \S+", line)
        parent = context[-1]
        if parent.startswith("router bgp ") or self.nxos and parent.startswith("neighbor "):
            return re.fullmatch(r"address-family (?:ipv4(?: unicast)?|l2vpn evpn)"
                                + (r"|neighbor [\d.]+" if self.nxos and len(context) == 1 else ""), line)
        if parent.startswith("vrf definition "):
            return line == "address-family ipv4"
        if parent == "interface nve1":
            return re.fullmatch(r"member vni \d+(?: associate-vrf)?", line)
        if self.nxos and parent.startswith("interface "):
            return re.fullmatch(r"(?:hsrp|vrrp) \d+", line)
        return False

    @staticmethod
    def _setting(context, line):
        parent = context[-1] if context else ""
        if not parent:
            stem = (r"ip prefix-list \S+ seq \d+|track \d+|ip sla schedule \d+|ip route [\d.]+ [\d.]+ [\d.]+ \d+ track \d+"
                    r"|ip nat inside source list \S+|ip route [\d.]+ [\d.]+ Tunnel\d+")
        elif parent.startswith("object-group "):
            stem = r"\d+" if re.match(r"\d+ ", line) else re.escape(line)
        elif parent.startswith(("ip vrf ", "vrf definition ", "vrf context ")):
            stem = r"description|vni"
        elif parent.startswith("vlan "):
            stem = r"vn-segment"
        elif parent.startswith("member vni "):
            stem = r"ingress-replication protocol bgp"
        elif parent.startswith("interface "):
            stem = (r"ip (?:router )?ospf \d+ area|ip ospf cost|ip ospf passive-interface|"
                    r"ip (?:router|passive-interface) eigrp \d+|ip policy route-map|"
                    r"(?:standby|vrrp) \d+ (?:ip|priority|preempt|track \d+)|"
                    r"ip nat|ip address|(?:ip )?vrf (?:forwarding|member)|"
                    r"tunnel (?:mode|source|destination|protection)|shutdown")
        elif parent.startswith(("router ospf ", "router eigrp ")):
            stem = r"(?:eigrp )?router-id|autonomous-system|passive-interface \S+|network [\d.]+ [\d.]+"
        elif parent.startswith(("router bgp ", "neighbor ", "address-family ")):
            if policy := re.fullmatch(r"((?:neighbor [\d.]+ )?route-map) \S+ (in|out)", line):
                return re.compile(re.escape(policy[1]) + r" \S+ " + policy[2] + "$")
            stem = r"(?:neighbor [\d.]+ )?remote-as|neighbor [\d.]+ activate|network \S+(?: mask [\d.]+)?|send-community|update-source"
        elif parent.startswith("route-map "):
            stem = r"match ip address prefix-list|match ip address|set ip next-hop|set local-preference"
        elif parent.startswith(("hsrp ", "vrrp ")):
            stem = r"ip|address|priority|preempt|track \d+|no shutdown"
        else:
            assert parent.startswith("ip sla "), context
            stem = r"icmp-echo|frequency"
        match = re.match(rf"(?:{stem})(?: |$)", line)
        assert match, (context, line)
        if line.startswith("network "):
            return re.compile(re.escape(line) + "$")
        return re.compile(re.escape(match[0].rstrip()) + r"(?: |$)")

    def _write(self, context, line):
        indexed = self._index()
        if context and context[-1].startswith("interface "):
            if re.fullmatch(r"(?:no )?(?:ip )?vrf (?:member|forwarding) \S+", line):
                for index in sorted((index for path, index in indexed.items() if path[:-1] == context
                                     and path[-1].startswith(("ip address ", "ipv6 address "))), reverse=True):
                    del self.lines[index]
                indexed = self._index()
            if context[-1].startswith("interface Tunnel") and line in ("shutdown", "no shutdown"):
                current = indexed.get((*context, "shutdown"))
                if line == "shutdown" and current is None:
                    self._insert(context, line, indexed)
                elif line == "no shutdown" and current is not None:
                    del self.lines[current]
                return
        explicit_preempt = re.fullmatch(r"(?:(no|default) )?(vrrp \d+ preempt)", line)
        if explicit_preempt:
            assert not self.nxos and context and context[-1].startswith("interface "), (context, line)
            command = explicit_preempt[2]
            for existing in (command, "no " + command):
                if (*context, existing) in indexed:
                    del self.lines[indexed[(*context, existing)]]
                    break
            if explicit_preempt[1] == "no":
                self._insert(context, line, self._index())
        elif line == "shutdown" or line.startswith(("no ", "default ")) and line != "no shutdown":
            target = "no shutdown" if line == "shutdown" else line.split(" ", 1)[1]
            matches = [path for path in indexed if path[:-1] == context
                       and (path[-1] == target or path[-1].startswith(target + " "))]
            if (*context, target) in indexed:
                matches = [(*context, target)]
            assert len(matches) == 1, (context, line, matches)
            for index in reversed([index for path, index in indexed.items() if path[:len(matches[0])] == matches[0]]):
                del self.lines[index]
        else:
            setting = self._setting(context, line)
            current = next((index for path, index in indexed.items()
                            if path[:-1] == context and setting.match(path[-1])), None)
            if current is None:
                self._insert(context, line, indexed)
            else:
                self.lines[current] = ("  " if self.nxos else " ") * len(context) + line

    def apply(self, commands):
        assert commands[0] == "configure terminal" and commands[-1] == "end", commands
        context = ()
        for line in commands[1:-1]:
            if line in ("exit", "exit-address-family"):
                assert context, line
                assert (line == "exit-address-family") == (
                    not self.nxos and context[-1].startswith("address-family ")), (context, line)
                context = context[:-1]
            elif self._mode(context, line):
                indexed = self._index()
                if (*context, line) not in indexed:
                    existing_mode = line.startswith("interface ") or re.fullmatch(r"vlan \d+", line)
                    assert not existing_mode or re.fullmatch(r"interface Tunnel\d+", line), line
                    self._insert(context, line, indexed)
                context = (*context, line)
            else:
                self._write(context, line)
        return len(commands)
