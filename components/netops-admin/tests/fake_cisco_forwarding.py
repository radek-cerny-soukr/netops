"""Independent IOS/NX-OS fixture model for Cisco forwarding and capture writes."""
import re

from fake_cisco_routing import FakeCiscoRouting


class FakeCiscoForwarding(FakeCiscoRouting):
    def _mode(self, context, line):
        parent = context[-1] if context else ""
        if not context and re.fullmatch(r"policy-map (?:type (?:qos|queuing) )?\w+|vlan configuration \d+", line):
            return True
        if not context and self.nxos and re.fullmatch(r"monitor session \d+", line):
            return True
        if parent.startswith("policy-map "):
            return re.fullmatch(r"class (?:class-default|type queuing c-out-q(?:1|-default))", line)
        return super()._mode(context, line)

    @staticmethod
    def _setting(context, line):
        parent = context[-1] if context else ""
        if not parent:
            stems = (r"arp [\d.]+|mac address-table static [\da-f.]+ vlan \d+|"
                     r"monitor session \d+ (?:source|destination) interface|"
                     r"ip igmp snooping vlan \d+ querier address")
        elif parent.startswith("interface "):
            stems = (r"service-policy (?:input|type qos input|type queuing output)|"
                     r"ip arp [\d.]+|bfd interval|ip ospf bfd|switchport monitor")
        elif parent.startswith("class "):
            stems = r"police|bandwidth remaining percent"
        elif parent.startswith("vlan configuration "):
            stems = r"ip igmp snooping querier"
        elif parent.startswith("monitor session "):
            stems = r"(?:source|destination) interface"
        else:
            stems = r"(?!)"
        if match := re.match(r"(?:" + stems + r")(?: |$)", line):
            return re.compile(re.escape(match[0].rstrip()) + r"(?: |$)")
        return FakeCiscoRouting._setting(context, line)

    def _write(self, context, line):
        indexed = self._index()
        parent = context[-1] if context else ""
        if re.fullmatch(r"(?:no )?ip igmp snooping(?: vlan \d+)?", line):
            positive = line.removeprefix("no ")
            if line.startswith("no "):
                self._insert(context, line, indexed)
            else:
                del self.lines[indexed[(*context, "no " + positive)]]
        elif not context and re.fullmatch(r"no monitor session \d+", line):
            command = line[3:]
            selected = [index for path, index in indexed.items()
                        if path[0] == command or path[0].startswith(command + " ")]
            assert selected
            for index in sorted(selected, reverse=True):
                del self.lines[index]
        elif line == "no shut":
            assert self.nxos and re.fullmatch(r"monitor session \d+", parent)
            self._insert(context, line, indexed)
        elif not context and re.fullmatch(r"ip igmp snooping vlan \d+ querier", line):
            self._insert(context, line, indexed)
        elif self.nxos and line == "bfd interval 50 min_rx 50 multiplier 3":
            # 9.3(5)+ removes the explicit override for these defaults.
            path = next((path for path in indexed if path[:-1] == context and path[-1].startswith("bfd interval ")),
                        None)
            if path:
                del self.lines[indexed[path]]
        elif self.nxos and re.fullmatch(r"police cir [0-9]+ bps conform transmit violate drop", line):
            super()._write(context, line.replace(" bps conform ", " bps bc 200 ms conform ", 1))
        else:
            super()._write(context, line)


class FakeCapture:
    def __init__(self, *, packets=6, interrupt_export=False, corrupt_setup=False):
        self.commands = []
        self.reads = []
        self.params = []
        self.started = False
        self.bytes = None
        self.packets = packets
        self.interrupt_export = interrupt_export
        self.corrupt_setup = corrupt_setup
        self.sleep_calls = []

    def apply(self, commands, spec):
        for command in commands:
            self.commands.append(command)
            if command.startswith("no monitor capture"):
                self.params.clear()
                self.started = False
            elif command.startswith("delete /force bootflash:/"):
                assert self.bytes is not None
                self.bytes = None
            elif command.endswith(" start"):
                assert len(self.params) == 4 and not self.started
                self.started = True
            elif " export " in command:
                assert not self.started and self.bytes is None and self.packets > 0
                assert re.fullmatch(r"bootflash:/[A-Za-z0-9]+\.pcap", command.split()[-1])
                self.bytes = 24 + 74 * self.packets
                if self.interrupt_export:
                    from netops_admin.access import AccessError
                    self.interrupt_export = False
                    raise AccessError("connection interrupted after command")
            else:
                assert re.match(r"monitor capture \w+ (?:interface|match|buffer|limit) ", command)
                self.params.append(command)
        return len(commands)

    def sleep(self, seconds):
        self.sleep_calls.append(seconds)
        assert self.started and seconds >= 10
        self.started = False

    def query_status(self, command):
        self.reads.append(("write", command))
        return self._answer(command)

    def check_query_status(self, command):
        self.reads.append(("check", command))
        return self._answer(command)

    def _answer(self, command):
        if command.startswith("dir "):
            path = command.split()[-1]
            if self.bytes is None:
                return 1, f"%Error opening {path} (No such file or directory)"
            name = path.split("/")[-1]
            return 0, "Directory of %s\n\n 17 -rw- %d Jan 1 2000 %s" % (path, self.bytes, name)
        if command.endswith(" parameter"):
            name = command.split()[-2]
            if self.params:
                output = "\n".join(self.params)
                return 0, output.replace("packets 64", "packets 640") if self.corrupt_setup else output
            return 1, "Capture point %s does not exist" % name
        assert command.endswith(" buffer") and not self.started
        return 0, "buffer size (KB) : 1024\npackets in buf : %d\npackets dropped : 0" % self.packets
