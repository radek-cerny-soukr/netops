"""Cisco forwarding plans, independent CLI replay and fail-closed monitoring."""
from dataclasses import replace
import ipaddress
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from fake_cisco_forwarding import FakeCapture, FakeCiscoForwarding
from fake_ios import FakeIos
from fake_nxos import FakeNxos
from netops_admin import engine, execute, plugin_host, prediction, profiles
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from test_cisco_routing_profiles import add, planned, request
from test_ios import make_runtime
from netops_core.host import role_callback
from netops_core.plugins.cs.plan import cisco_capture_profiles

capture = plugin_host.cisco_layer("plan.cisco_capture_profiles")
guard = plugin_host.cisco_layer("adapter.cisco_forwarding_guard")
exec_ios = plugin_host.cisco_layer("adapter.exec_ios")
exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")
ios = plugin_host.cisco_layer("plan.ios")
nxos = plugin_host.cisco_layer("plan.nxos")

FLOW = {"source": "198.51.100.5", "destination": "198.51.100.6", "protocol": "udp",
        "source-port": "42000", "destination-port": "5201"}


@pytest.fixture(params=("ios", "iosxe", "nxos"))
def forwarding(request):
    platform = request.param
    nx = platform == "nxos"
    base = FakeNxos() if nx else FakeIos("iosvl2" if platform == "ios" else "iolxe-l2")
    names = ("Ethernet1/45", "Ethernet1/46", "Ethernet1/47") if nx else (
        "GigabitEthernet8/1", "GigabitEthernet8/2", "GigabitEthernet8/3")
    snapshot = base.snapshot().replace("198.51.100.", "192.0.2.")
    for name in names:
        snapshot = re.sub(r"^interface " + re.escape(name) + r"\n(?: +[^\n]*\n)*", "", snapshot, flags=re.M)
    sport, dport, routed = names
    statements = [f"interface {sport}", " switchport mode access", " switchport access vlan 40", "!",
                  f"interface {dport}", " switchport mode access", " switchport access vlan 41", "!",
                  f"interface {routed}", " no switchport",
                  " ip address 198.51.100.5/30" if nx else " ip address 198.51.100.5 255.255.255.252",
                  " ip router ospf 40 area 0.0.0.0" if nx else " ip ospf 40 area 0",
                  "!", "router ospf 40", " router-id 203.0.113.201", "!"]
    if nx:
        statements = ["feature bfd", *[(" " + line) if line.startswith(" ") else line for line in statements]]
    return platform, base.firmware, add(snapshot, platform, "\n".join(statements)), names


def verify_sequence(platform, firmware, text, table, key, changes, *, written, inverse,
                    added=(), removed=(), impact=True, op="create"):
    model = FakeCiscoForwarding(platform, text)
    before = model.config()
    plan = planned(platform, firmware, text, table, key, changes, impact=impact, op=op)
    assert plan["commands"] == ["configure terminal", *written, "end"]
    assert plan["inverse"] == ["configure terminal", *inverse, "end"]
    assert engine.verify(plan, model.snapshot().encode(), "before")["result"] == "match"
    model.apply(plan["commands"])
    expected = before.difference(removed).union(added)
    assert model.config() == expected
    assert engine.verify(plan, model.snapshot().encode(), "after")["result"] == "match"
    assert FakeCiscoForwarding(platform, prediction.snapshot_after(text, plan)).config() == expected
    changed = model.snapshot()
    undo_request, _ = execute.undo_request(
        {"status": "finished", "result": "confirmed", "plan": plan, "device": "example",
         "change_id": "d17b5871-18a6-46a1-b0f2-d1e5d7663d73"}, "Restore prior configuration")
    undo = engine.build_plan(platform, changed.encode(), undo_request, firmware=firmware,
                             undo=True, undo_plan=plan)
    assert undo["commands"] == plan["inverse"]
    model.apply(undo["commands"])
    assert model.config() == before
    assert engine.verify(plan, model.snapshot().encode(), "before")["result"] == "match"
    return changed


def test_qos_policy_attachment_and_consumer_refusal(forwarding):
    platform, firmware, text, (source, _, _) = forwarding
    nx = platform == "nxos"
    policy = "policy-map " + ("type qos " if nx else "") + "EdgeRate"
    cls = "class class-default"
    police = ("police cir 1000000 bps conform transmit violate drop" if nx
              else "police 1000000 conform-action transmit exceed-action drop")
    shown = police.replace(" bps conform ", " bps bc 200 ms conform ", 1) if nx else police
    changed = verify_sequence(platform, firmware, text, "qos-policy", "EdgeRate", {"rate": "1000000"},
                              written=[policy, cls, police], inverse=["no " + policy], impact=False,
                              added=[(policy,), (policy, cls), (policy, cls, shown)])
    bind = "service-policy " + ("type qos " if nx else "") + "input EdgeRate"
    port = "interface " + source
    attached = verify_sequence(platform, firmware, changed, "qos-interface", source, {"policy": "EdgeRate"},
                               written=[port, bind], inverse=[port, "no " + bind], added=[(port, bind)])
    attachment_plan = planned(platform, firmware, changed, "qos-interface", source, {"policy": "EdgeRate"}, impact=True)

    def check_query_status(command):
        assert command == f"show policy-map interface {source}" + (" input type qos" if nx else "")
        return 0, "Service-policy input: EdgeRate"

    access = SimpleNamespace(snapshot=lambda: attached, check_query_status=check_query_status)
    assert (exec_nxos if nx else exec_ios).observe(access, attachment_plan) == {"policy": "EdgeRate"}
    with pytest.raises(Rejected, match="detach"):
        planned(platform, firmware, attached, "qos-policy", "EdgeRate", {"rate": "2000000"}, op="update")


def test_nxos_queue_shares_and_binding(forwarding):
    platform, firmware, text, (source, _, _) = forwarding
    if platform != "nxos":
        assert (platform, "qos-queue-policy") not in profiles.load_profiles()
        return
    root, q1, default = "policy-map type queuing EdgeQueues", "class type queuing c-out-q1", "class type queuing c-out-q-default"
    share = "bandwidth remaining percent "
    changed = verify_sequence(platform, firmware, text, "qos-queue-policy", "EdgeQueues",
                              {"queue-1": "40", "default-queue": "60"}, impact=False,
                              written=[root, q1, share + "40", "exit", default, share + "60"], inverse=["no " + root],
                              added=[(root,), (root, q1), (root, q1, share + "40"),
                                     (root, default), (root, default, share + "60")])
    bind, port = "service-policy type queuing output EdgeQueues", "interface " + source
    verify_sequence(platform, firmware, changed, "qos-queue-interface", source, {"policy": "EdgeQueues"},
                    written=[port, bind], inverse=[port, "no " + bind], added=[(port, bind)])


@pytest.mark.parametrize("name", ("ExampleRate", "ExampleRate-"))
@pytest.mark.parametrize("platform,node,rate", (("ios", "iosv", "8000"), ("iosxe", "iolxe-l2", "1000000")))
def test_ios_qos_readback_accepts_native_policer_spacing(name, platform, node, rate):
    transport = FakeIos(node)
    text = transport.snapshot()
    plan = planned(platform, transport.firmware, text, "qos-policy", name, {"rate": rate})
    folder = Path(__file__).parent / "fixtures/cisco_qos"
    fixture = folder / (platform + "-policer.conf")
    policy = fixture.read_text(encoding="utf-8").strip().replace("ExampleRate", name)
    running = add(text, platform, policy)
    assert engine.verify(plan, running.encode(), "after")["result"] == "match"
    shown = ((folder / "ios-policer-show.txt").read_text(encoding="utf-8")
             if platform == "ios" else "Policy Map ExampleRate")

    def check_query_status(command):
        assert command == "show policy-map " + name
        return 0, shown.replace("ExampleRate", shown_name)

    access = SimpleNamespace(snapshot=lambda: running, check_query_status=check_query_status)
    shown_name = name
    assert exec_ios.observe(access, plan) == {"rate": rate}
    shown_name = name + "-other"
    with pytest.raises(Rejected, match="recognizable routing output"):
        exec_ios.observe(access, plan)
    different = policy.replace("exceed-action drop", "exceed-action transmit")
    assert engine.verify(plan, add(text, platform, different).encode(), "after")["result"] == "mismatch"


def test_scoped_multicast_defaults_and_static_bindings(forwarding):
    platform, firmware, text, (source, _, routed) = forwarding
    nx = platform == "nxos"
    mac = "0200.0000.0005"
    stanza = ("vlan configuration 40",) if nx else ()
    disabled = "no ip igmp snooping" if nx else "no ip igmp snooping vlan 40"
    verify_sequence(platform, firmware, text, "igmp-snooping", "40", {"snooping-disabled": "enabled"},
                    written=[*stanza, disabled], inverse=["no " + stanza[0] if nx else "ip igmp snooping vlan 40"],
                    added=[*([stanza] if nx else []), (*stanza, disabled)])
    query = "ip igmp snooping querier 198.51.100.20" if nx else "ip igmp snooping vlan 40 querier"
    settings = [query] if nx else [query, query + " address 198.51.100.20"]
    verify_sequence(platform, firmware, text, "igmp-snooping", "40",
                    {"querier-address": "198.51.100.20", **({} if nx else {"querier": "enabled"})},
                    written=[*stanza, *settings],
                    inverse=["no " + stanza[0]] if nx else ["no " + query + " address", "no " + query],
                    added=[*([stanza] if nx else []), *((*stanza, command) for command in settings)])
    port = ("interface " + routed,) if nx else ()
    binding = ("ip arp 198.51.100.6 " + mac) if nx else ("arp 198.51.100.6 " + mac + " arpa")
    changed = verify_sequence(platform, firmware, text, "static-arp", "198.51.100.6", {"mac": mac},
                              written=[*port, binding], inverse=[*port, "no " + binding],
                              added=[(*port, binding)])
    replacement = binding.replace(mac, "0200.0000.0006")
    verify_sequence(platform, firmware, changed, "static-arp", "198.51.100.6", {"mac": "0200.0000.0006"},
                    op="update", written=[*port, replacement], inverse=[*port, binding],
                    added=[(*port, replacement)], removed=[(*port, binding)])
    bridge = "mac address-table static " + mac + " vlan 40 interface " + source
    verify_sequence(platform, firmware, text, "static-mac", "40:" + mac, {"interface": source},
                    written=[bridge], inverse=["no " + bridge], added=[(bridge,)])


def test_bfd_overrides_and_ospf_binding(forwarding):
    platform, firmware, text, (_, _, routed) = forwarding
    port = "interface " + routed
    line = "bfd interval 100 min_rx 200 multiplier 5"
    changed = verify_sequence(platform, firmware, text, "bfd-timers", routed,
                              {"tx": "100", "rx": "200", "multiplier": "5"},
                              written=[port, line], inverse=[port, "no bfd interval"], added=[(port, line)])
    verify_sequence(platform, firmware, changed, "bfd-ospf", routed, {"enabled": "enabled"},
                    written=[port, "ip ospf bfd"], inverse=[port, "no ip ospf bfd"], added=[(port, "ip ospf bfd")])
    if platform == "nxos":
        with pytest.raises(Rejected, match="suppresses default"):
            planned(platform, firmware, changed, "bfd-timers", routed,
                    {"tx": "50", "rx": "50", "multiplier": "3"}, impact=True, op="update")


def test_span_session_commands_and_return(forwarding):
    platform, firmware, text, (source, destination, _) = forwarding
    nx = platform == "nxos"
    root, port = "monitor session 7", "interface " + destination
    flags = {"destination-configured": "enabled", **({"active": "enabled", "monitor-mode": "enabled"} if nx else {})}
    if nx:
        src, dst = "source interface " + source + " rx", "destination interface " + destination
        written = [port, "switchport monitor", "exit", root, src, dst, "no shut"]
        inverse = ["no " + root, port, "no switchport monitor"]
        added = [(root,), (root, src), (root, dst), (root, "no shut"), (port, "switchport monitor")]
    else:
        written = [root + " source interface " + source + " rx", root + " destination interface " + destination]
        inverse = ["no " + root]
        added = [(command,) for command in written]
    verify_sequence(platform, firmware, text, capture.SPAN, "7:" + destination,
                    {"source": source, "direction": "rx", **flags}, written=written, inverse=inverse, added=added)


def test_static_inventory_trunk_and_impact_refusals(forwarding):
    platform, firmware, text, (source, _, routed) = forwarding
    with pytest.raises(Rejected, match="protected"):
        planned(platform, firmware, text, "bfd-timers", routed, {"tx": "100", "rx": "100", "multiplier": "5"},
                impact=True, protected={"interface": [routed]})
    with pytest.raises(Rejected, match="endpoint_impact"):
        planned(platform, firmware, text, "static-mac", "40:0200.0000.0005", {"interface": source})
    with pytest.raises(Rejected, match="uplink"):
        planned(platform, firmware, text.replace("switchport mode access", "switchport mode trunk"),
                "static-mac", "40:0200.0000.0005", {"interface": source}, impact=True)


@pytest.mark.parametrize("filename,platform,source,destination", [
    ("ios-span.out", "ios", "GigabitEthernet4/0/2", "GigabitEthernet4/0/3"),
    ("xe-span.out", "iosxe", "GigabitEthernet4/0/2", "GigabitEthernet4/0/3"),
    ("nxos-span.out", "nxos", "Ethernet1/5", "Ethernet1/21"),
])
def test_e03_span_views_and_second_source(filename, platform, source, destination):
    fixtures = Path(__file__).resolve().parents[2] / "netops-helper/tests/fixtures/docs/cisco/operational"
    text = (fixtures / filename).read_text()
    extra = source.rsplit("/", 1)[0] + "/9"
    snapshot = SimpleNamespace(interfaces={source: (), destination: (), extra: ()})
    short = "Eth1/9" if platform == "nxos" else "Gi4/0/9"
    criterion = "Eth1/5" if platform == "nxos" else "Gi4/0/2"
    contaminated = text.replace(criterion, criterion + ", " + short, 1)
    results = capture.parse_sessions(platform, snapshot, contaminated)
    assert any({source, extra} == ports for ports in results["1"]["ports"].values())
    assert results["1"]["destination"] == {destination}
    with pytest.raises(Rejected, match="could not be verified"):
        capture.parse_sessions(platform, snapshot, contaminated + "\nUnknown: data\n")


def test_ios_management_checks_return_egress_for_non_loopback():
    snapshot = ios.load(FakeIos("iosv").snapshot(), "15.9(3)M12")
    local, interface = next(iter(snapshot.addresses().items()))
    peer = "203.0.113.22"
    cmd = "show ip cef " + peer + " detail"
    alternate = next(name for name in snapshot.interfaces if name != interface)
    reads = {"show tcp brief": f"TCB Local Address Foreign Address (state)\n1 {local}.22 {peer}.52341 ESTAB\n",
             "show users": f"    Line       User       Host(s)              Idle       Location\n"
             f"*578 vty 0     operator   idle                 00:00:00 {peer}\n",
             "show ip interface brief": "Interface                  IP-Address      OK? Method Status                Protocol\n"
             f"{interface} {local} YES manual up up\n",
             cmd: f"{peer}/32, flags\n  nexthop 203.0.113.21 {alternate}\n"}
    assert guard._ios_management(reads.__getitem__, snapshot) == ({interface, alternate}, {peer})
    reads[cmd] = "unreadable"
    with pytest.raises(Rejected, match="CEF"):
        guard._ios_management(reads.__getitem__, snapshot)


def test_capture_exec_commands_and_verified_cleanup():
    req = request(capture.EPC, "GigabitEthernet8/1", FLOW,
                  op="clear", impact=True)
    target = capture.capture_target("iosxe", req)
    fake = FakeCapture()
    result = capture.run_capture(fake, None, target, fake.sleep)
    base = "monitor capture " + target.name
    assert fake.commands == [
        base + " interface GigabitEthernet8/1 in", base + " match ipv4 protocol udp host 198.51.100.5 eq 42000 host 198.51.100.6 eq 5201",
        base + " buffer size 1", base + " limit duration 10 packet-length 128 packets 64", base + " start",
        base + " export bootflash:/" + target.name + ".pcap", "no " + base,
        "delete /force bootflash:/" + target.name + ".pcap",
    ]
    assert fake.sleep_calls == [11]
    assert result == {"packets": 6, "export_bytes": 468, "capture": "absent", "file": "absent"}
    assert not fake.params and fake.bytes is None and not fake.started


@pytest.mark.parametrize("options,error", [
    ({"corrupt_setup": True}, Rejected), ({"packets": 0}, Rejected), ({"interrupt_export": True}, AccessError),
])
def test_capture_cleanup_on_bounds_no_packets_or_interrupted_export(options, error):
    req = request(capture.EPC, "GigabitEthernet8/1", FLOW,
                  op="clear", impact=True)
    target = capture.capture_target("iosxe", req)
    fake = FakeCapture(**options)
    with pytest.raises(error):
        capture.run_capture(fake, None, target, fake.sleep)
    assert not fake.params and fake.bytes is None and not fake.started
    if options.get("corrupt_setup"):
        assert not any(command.endswith(" start") for command in fake.commands)
    if options.get("packets") == 0:
        assert not any(" export " in command for command in fake.commands)
    if options.get("interrupt_export"):
        assert fake.commands[-3:] == target.commands[-3:]
        assert fake.reads[-4:] == cleanup_reads(target)


def cleanup_reads(target):
    return [(account, command) for account in ("write", "check") for command in
            (f"show monitor capture {target.name} parameter", f"dir {target.file}")]


@pytest.mark.parametrize("phase", ["setup", "started", "exported"])
def test_recover_capture_despite_running_config_drift(tmp_path, phase):
    base = FakeIos("iolxe-l2")
    key = "GigabitEthernet8/1"
    req = request(capture.EPC, key, FLOW, op="clear", impact=True)
    target = capture.capture_target("iosxe", req)
    runtime = make_runtime(tmp_path, base)
    (tmp_path / "audit").mkdir()
    device = replace(runtime.config.devices["lab-ios"], isolated_diagnostic_ports=(key,))
    runtime.config.devices[device.name] = device
    initial = base.snapshot()
    plan = engine.build_clear_plan(device, initial, req, target, target.idle_state)
    drifted = add(initial, "iosxe", "logging buffered 8192")

    class InterruptedCapture(FakeCapture):
        def snapshot(self):
            return add(drifted, "iosxe", "\n".join(self.params)) if self.params else drifted

    fake = InterruptedCapture()
    steps = [{"step": "change_start"}]
    if phase == "setup":
        fake.apply(target.setup[:2], None)
    else:
        fake.apply(target.setup, None)
    if phase == "started":
        fake.apply([target.commands[-4]], None)
    if phase == "exported":
        fake.apply([target.commands[-3]], None)
        steps.append({"step": "capture_export_started"})
    assert ios.clear_snapshot_digest(fake.snapshot()) != plan["snapshot_sha256"]
    runtime.access_factory = lambda _: fake
    runtime.sleep = fake.sleep if phase == "started" else fake.sleep_calls.append
    runtime.store.save({"change_id": "a" * 32, "device": device.name, "request_id": req.request_id,
                        "kind": execute._clear_kinds()["iosxe"], "status": "running",
                        "hostname": ios.load(initial, device.firmware).hostname, "steps": steps, "plan": plan})
    previous_commands = len(fake.commands)

    recovered, = execute.recover(runtime, device.name)

    assert recovered["result"] == "reverted"
    assert [step["step"] for step in recovered["steps"]][-2:] == ["recovery_start", "capture_cleanup_verified"]
    assert fake.sleep_calls == [capture.CAPTURE_SECONDS + 1]
    expected_cleanup = target.commands[-2:] if phase == "exported" else [target.commands[-2]]
    assert fake.commands[previous_commands:] == expected_cleanup
    assert fake.reads[-4:] == cleanup_reads(target)
    assert fake.bytes is None and not fake.started and fake.snapshot() == drifted
    assert execute.recover(runtime, device.name) == []


def test_capture_normalizes_documented_readback_spellings():
    req = request(capture.EPC, "GigabitEthernet8/1", FLOW, op="clear", impact=True)
    target = capture.capture_target("iosxe", req)
    output = "\n".join(target.setup).replace("GigabitEthernet8/1", "GigabitEthernet 8/1")
    output = output.replace("packet-length", "packet-len").replace("ipv4 protocol", "ipv4 proto")
    capture._verify_setup(lambda _: (0, output), target)
    assert capture._capture_absent(lambda _: (0, f"Capture {target.name} does not exist"), target)
    assert not capture._capture_absent(lambda _: (0, output), target)
    with pytest.raises(Rejected, match="bounds"):
        capture._verify_setup(lambda _: (0, output.replace("packets 64", "packets 65")), target)


def test_capture_reports_the_native_unsupported_command():
    req = request(capture.EPC, "GigabitEthernet8/1", FLOW, op="clear", impact=True)
    target = capture.capture_target("iosxe", req)
    with pytest.raises(Rejected) as refused:
        capture._capture_absent(lambda command: (0, f'Line has invalid autocommand "{command}"'), target)
    assert refused.value.reason_codes == ["platform_unsupported"]


def test_entrypoints_refuse_missing_plan_hash_and_unpinned_capture(tmp_path):
    base = FakeIos("iolxe-l2")
    runtime = make_runtime(tmp_path, base)
    key = "GigabitEthernet8/1"
    req = request("bfd-timers", key, {"tx": "100", "rx": "200", "multiplier": "5"}, impact=True)
    with pytest.raises(Rejected, match="plan_sha256"):
        execute.apply(runtime, "lab-ios", req)
    capture_req = request(capture.EPC, key, FLOW,
                          op="clear", impact=True)
    with pytest.raises(Rejected, match="isolated"):
        execute.preview(runtime, "lab-ios", capture_req)


class ForwardingIos(FakeIos):
    source = "GigabitEthernet8/1"
    destination = "GigabitEthernet8/2"
    routed = "GigabitEthernet8/3"

    def __init__(self):
        super().__init__("iolxe-l2")
        self.lines[self.lines.index("end"):self.lines.index("end")] = [
            "interface " + self.source, " switchport mode access", " switchport access vlan 40", " shutdown", "!",
            "interface " + self.destination, " switchport mode access", " switchport access vlan 41", " shutdown", "!",
            "interface " + self.routed, " no switchport", " ip address 198.51.100.5 255.255.255.252", " shutdown", "!",
        ]
        self.saved = list(self.lines)
        self.route_override = None
        self.span_destination_has_mac = False

    def with_interactive_reader(self, spec, inspect, *, check=False):
        assert not check
        return inspect(self.query)

    def query(self, command):
        self._fire()
        if command in (f"show interfaces {self.source} switchport", f"show interfaces {self.destination} switchport"):
            interface = command.split()[2]
            short = ios.short_name(interface)
            vlan = "40" if interface == self.source else "41"
            return (f"Name: {short}\nSwitchport: Enabled\nAdministrative Mode: static access\n"
                    f"Operational Mode: down\nAdministrative Trunking Encapsulation: negotiate\nAccess Mode VLAN: {vlan} (test)\n"
                    "Trunking Native Mode VLAN: 1 (default)\nTrunking VLANs Enabled: ALL\nVoice VLAN: none\n")
        if command in (f"show interfaces {self.source} status", f"show interfaces {self.destination} status"):
            name = command.split()[2]
            return ("Port      Name               Status       Vlan       Duplex  Speed Type\n"
                    + self._status_row(name) + "\n")
        if command in (f"show mac address-table interface {self.source}",
                       f"show mac address-table interface {self.destination}"):
            rows = ""
            if self.span_destination_has_mac and command.endswith(self.destination):
                rows = "  41    0200.0000.0005    DYNAMIC     Gi8/2\n"
            return ("Mac Address Table\n Vlan    Mac Address       Type        Ports\n"
                    " ----    -----------       --------    -----\n" + rows)
        if command == f"show interfaces {self.routed} switchport":
            return "% Invalid input detected at '^' marker."
        if command in (f"show ip interface {self.routed}", f"show interfaces {self.routed}"):
            return f"{self.routed} is administratively down, line protocol is down\n"
        if command.startswith("show ip cef "):
            parts = command.split()
            assert parts[-1] == "detail"
            peer = parts[-2]
            snapshot = ios.load(self.snapshot(), self.firmware)
            pairs = ios.session_pairs(super().query("show tcp brief"))
            local = next(local for local, remote in pairs if remote == peer)
            port = self.route_override or snapshot.addresses()[local]
            return f"{peer}/32, flags\n  nexthop {peer} {port}\n"
        if command == capture.SHOW_SPAN:
            paths = [line.split() for line in self.lines if line.startswith("monitor session ")]
            if not paths:
                return "No SPAN configuration is present in the system."
            source, destination = paths
            return (f"Session {source[2]}\nType : Local Session\nSource Ports :\n"
                    f" {source[-1].title()} : {ios.short_name(source[-2])}\n"
                    f"Destination Ports : {ios.short_name(destination[-1])}\n")
        return super().query(command)

    def check_query_status(self, command):
        if command == "show bfd neighbors":
            return 0, "IPv4 Sessions\nNeighAddr LD/RD RH/RS State Int"
        if command == capture.SHOW_SPAN:
            return 0, self.query(command)
        return super().check_query_status(command)

    def _line(self, line, mode):
        if mode[0].startswith("interface:") and re.fullmatch(r"(?:no )?bfd interval(?: .+)?", line):
            context = "interface " + mode[0].split(":", 1)[1]
        elif mode[0] == "config" and re.fullmatch(r"(?:no )?monitor session \d+(?: .+)?", line):
            context = None
        else:
            return super()._line(line, mode)
        model = FakeCiscoForwarding("iosxe", "\n".join(self.lines))
        model.apply(["configure terminal", *([context] if context else []), line, "end"])
        self.lines = model.lines
        return ""


@pytest.mark.parametrize("interactive_cef", (False, True))
def test_bfd_apply_live_egress_drift_and_undo(tmp_path, monkeypatch, interactive_cef):
    fake = ForwardingIos()
    if interactive_cef:
        fixture = Path(__file__).parent / "fixtures/iosxe_xe_access_control/admin-show-ip-cef-default-detail.txt"
        answer = fixture.read_text(encoding="utf-8")
        query = fake.query

        def interactive_query(command):
            output = query(command)
            if not command.startswith("show ip cef "):
                return output
            port = output.splitlines()[-1].split()[-1]
            body = answer.replace("attached to Ethernet0/0", f"attached to {port}")
            return f"{command}\r\n" + body.replace("\n", "\r\n") + fake.hostname

        monkeypatch.setattr(fake, "query", interactive_query)
    runtime = make_runtime(tmp_path, fake)
    req = request("bfd-timers", fake.routed, {"tx": "100", "rx": "200", "multiplier": "5"}, impact=True)
    before = FakeCiscoForwarding("iosxe", fake.snapshot()).config()
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview
    fake.route_override = fake.routed
    with pytest.raises(Rejected, match="carries management traffic"):
        execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert not fake.applied_blocks
    fake.route_override = None
    record = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record.get("reason")
    port, setting = "interface " + fake.routed, "bfd interval 100 min_rx 200 multiplier 5"
    assert record["plan"]["commands"] == ["configure terminal", port, setting, "end"]
    assert FakeCiscoForwarding("iosxe", fake.snapshot()).config() == before | {(port, setting)}
    undone = execute.undo(runtime, record["change_id"], "Restore inherited BFD timers")
    assert undone["result"] == "confirmed", undone.get("reason")
    assert undone["plan"]["commands"] == ["configure terminal", port, "no bfd interval", "end"]
    assert FakeCiscoForwarding("iosxe", fake.snapshot()).config() == before


def test_span_refuses_learned_mac_then_automatically_restores_prior_state(tmp_path):
    from dataclasses import replace
    from enrollment_helpers import certify

    fake = ForwardingIos()
    runtime = make_runtime(tmp_path, fake)
    name = "lab-ios"
    runtime.config.devices[name] = replace(runtime.config.devices[name],
                                           isolated_diagnostic_ports=(fake.source, fake.destination))
    certify(runtime, fake, name)
    req = request(capture.SPAN, "1:" + fake.destination,
                  {"source": fake.source, "direction": "rx", "destination-configured": "enabled"}, impact=True)
    before = FakeCiscoForwarding("iosxe", fake.snapshot()).config()
    fake.span_destination_has_mac = True
    result = execute.preview(runtime, name, req)
    assert result["result"] == "rejected" and "port_learned_mac" in result["reason_codes"], result
    assert not fake.applied_blocks
    fake.span_destination_has_mac = False
    result = execute.preview(runtime, name, req)
    assert result["result"] == "ready", result
    result = execute.apply(runtime, name, req, expected_plan_sha256=result["plan_sha256"])
    assert result["result"] == "reverted", result.get("reason")
    assert result["reason"] == capture.SPAN_COMPLETE
    assert any(step["step"] == "span_session_verified" for step in result["steps"])
    assert result["plan"]["commands"] == ["configure terminal", "monitor session 1 source interface " + fake.source + " rx",
                                           "monitor session 1 destination interface " + fake.destination, "end"]
    assert FakeCiscoForwarding("iosxe", fake.snapshot()).config() == before
    for undo in (execute.preview_undo, execute.undo):
        with pytest.raises(Rejected, match="already returned") as caught:
            undo(runtime, result["change_id"], "Check expiry return")
        assert caught.value.reason_codes == ["undo_not_applicable"]
    assert FakeCiscoForwarding("iosxe", fake.snapshot()).config() == before


@pytest.mark.parametrize("failure", [
    Rejected(["capture point is already in use"], reason_codes=["capture_scope"]),
    AccessError("capture check could not read the device"),
], ids=["occupied", "unreadable"])
def test_capture_refuses_a_failed_final_scope_check_before_writing(tmp_path, monkeypatch, failure):
    from enrollment_helpers import certify

    fake = ForwardingIos()
    runtime = make_runtime(tmp_path, fake)
    name = "lab-ios"
    runtime.config.devices[name] = replace(runtime.config.devices[name], isolated_diagnostic_ports=(fake.source,))
    certify(runtime, fake, name)
    req = request(capture.EPC, fake.source, FLOW, op="clear", impact=True)
    target = capture.capture_target("iosxe", req)
    observations = iter((target.idle_state, target.idle_state, failure))

    def recheck(*_args):
        observed = next(observations)
        if isinstance(observed, Exception):
            raise observed
        return observed

    monkeypatch.setattr(cisco_capture_profiles, "capture_prechecks", role_callback(recheck))
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "rejected", record
    assert record["reason_codes"] == ["capture_scope"]
    assert not fake.applied_blocks


def test_nxos_egress_recurses_and_rejects_another_vrf():
    base = FakeNxos()
    snapshot = nxos.load(base.snapshot(), base.firmware)
    routes = {
        "show ip route 203.0.113.9 vrf management":
            "0.0.0.0/0, ubest/mbest: 1/0\n   *via 192.0.2.1, [1/0], 12w0d, static",
        "show ip route 192.0.2.1 vrf management":
            "192.0.2.0/24, ubest/mbest: 1/0, attached\n   *via 192.0.2.2, mgmt0, [0/0], 12w0d, direct",
    }
    peer = ipaddress.IPv4Address("203.0.113.9")
    assert guard._nxos_egress(routes.__getitem__, peer, "management", snapshot) == {"mgmt0"}
    gateway = "show ip route 192.0.2.1 vrf management"
    routes[gateway] = routes[gateway].replace("mgmt0", "Ethernet1/3")
    with pytest.raises(Rejected, match="egress"):
        guard._nxos_egress(routes.__getitem__, peer, "management", snapshot)


def test_nxos_management_protects_in_band_ssh_and_tacacs_routes():
    base = FakeNxos()
    initial = re.sub(r"^interface Ethernet1/49\n(?: +[^\n]*\n)*", "", base.snapshot(), flags=re.M)
    text = add(initial, "nxos", "\n".join([
        "interface Vlan410", "  ip address 198.51.100.1/26", "interface Ethernet1/49",
        "  no switchport", "  ip address 203.0.113.1/24",
    ]))
    snapshot = nxos.load(text, base.firmware)
    local = next(str(address.ip) for name, _, address in nxos.interface_addresses(snapshot) if name == "mgmt0")
    fixture = Path(__file__).parent / "fixtures/nxos_nxos_routing_admin/ssh-sockets-management.txt"
    sockets = fixture.read_text().replace("sockets: 5", "sockets: 4").replace("198.51.100.55", local)
    sockets = sockets.replace("Kernel Socket Connection:", "\n".join([
        "[host]: tcp(4/6) LISTEN 0 *(22)", "  Wildcard 0 *(*)",
        "[host]: tcp ESTABLISHED 0 198.51.100.1(22)", "  default 0 198.51.100.2(42000)",
        "[host]: tcp ESTABLISHED 0 198.51.100.1(42001)", "  default 0 203.0.113.9(49)",
        "Kernel Socket Connection:",
    ]))
    sockets += "ESTAB 0 0 198.51.100.1:42001 203.0.113.9:49\n"
    pager = Path(__file__).parent / "fixtures/cisco_forwarding_profiles/nxos-sockets-pager.txt"
    reads = {
        "show users": "NAME LINE TIME IDLE PID COMMENT\nadmin pts/0 (198.51.100.60) session=ssh *\n",
        "show sockets connection tcp": pager.read_text(encoding="utf-8"),
        "show sockets connection tcp | no-more": sockets,
        "show ip route 198.51.100.60 vrf management":
            f"198.51.100.60/32, ubest/mbest: 1/0\n   *via {local}, mgmt0, [0/0], direct",
        "show ip route 198.51.100.2 vrf default":
            "198.51.100.0/26, ubest/mbest: 1/0\n   *via 198.51.100.1, Vlan410, [0/0], direct",
        "show ip route 203.0.113.9 vrf default":
            "203.0.113.0/24, ubest/mbest: 1/0\n   *via 203.0.113.1, Eth1/49, [0/0], direct",
    }
    access = SimpleNamespace(with_interactive_reader=lambda _, inspect: inspect(reads.__getitem__),
                             check_query_status=lambda _: (0, "policy-map type queuing Existing"))
    device = SimpleNamespace(protected={})
    plan = planned("nxos", base.firmware, text, "qos-queue-policy", "Pilot",
                   {"queue-1": "40", "default-queue": "60"})
    assert exec_nxos.plan_prechecks(access, device, plan, text) == []
    state = guard.management(access, device, "nxos", snapshot)
    interfaces, vlans, peers, _, _ = state
    assert interfaces == {"mgmt0", "Vlan410", "Ethernet1/49"}
    assert "410" in vlans
    assert peers == {"198.51.100.60", "198.51.100.2", "203.0.113.9"}
    with pytest.raises(Rejected, match="carries management traffic"):
        guard.port(access, "nxos", snapshot, "Ethernet1/49", state, routed=True)
    with pytest.raises(Rejected, match="VLAN is reserved or carries management"):
        guard.vlan(access, "nxos", snapshot, "410", state)
    for peer in ("198.51.100.2", "203.0.113.9"):
        with pytest.raises(Rejected, match="ARP target is a management peer"):
            guard.prechecks(access, device, snapshot, {"platform": "nxos", "table": "static-arp", "key": peer})
    reads["show sockets connection tcp | no-more"] = sockets + "ESTAB 0 0 198.51.100.1:22 198.51.100.3:42002\n"
    with pytest.raises(Rejected, match="all NX-OS SSH and TACACS"):
        guard.management(access, device, "nxos", snapshot)


def test_ios_vlan_guard_refuses_a_port_with_implicit_dynamic_mode():
    snapshot = SimpleNamespace(interfaces={"GigabitEthernet8/1": ()}, interface_lines=lambda _: [])
    access = SimpleNamespace(query=lambda _: "40 lab active")
    with pytest.raises(Rejected, match="a trunk or negotiating port may carry this VLAN"):
        guard.vlan(access, "ios", snapshot, "40", (set(), set(), set(), (), set()))


def test_span_cannot_take_second_source_of_another_session(forwarding):
    platform, firmware, text, (source, destination, other) = forwarding
    root = "monitor session 3"
    if platform == "nxos":
        lines = [root, f"  source interface {source},{destination} rx", f"  destination interface {other}", "  no shut"]
    else:
        lines = [f"{root} source interface {source},{destination} rx", f"{root} destination interface {other}"]
    snapshot = engine.adapter_for(platform).load(add(text, platform, "\n".join(lines)), firmware)
    short = engine.adapter_for(platform).short_name
    text = (f"Session 3\nType : Local Session\nSource Ports :\n"
            f" Rx : {short(source)}, {short(destination)}\nDestination Ports : {short(other)}\n")
    access = SimpleNamespace(query=lambda command: text)
    plan = {"key": "4:" + destination, "predicted": {"before": None, "after": {"source": source}}}
    with pytest.raises(Rejected, match="already in use"):
        capture.live(access, platform, snapshot, plan, (set(), set(), set(), (), {source, destination}))


def test_capture_plan_rejects_another_destination_and_cleanup_preserves_foreign_file():
    req = request(capture.EPC, "GigabitEthernet8/1", FLOW,
                  op="clear", impact=True)
    target = capture.capture_target("iosxe", req)
    base = FakeIos("iolxe-l2")
    device = SimpleNamespace(platform="iosxe", name="example", firmware=base.firmware)
    before = {"capture": "absent", "file": "absent", **FLOW}
    plan = engine.build_clear_plan(device, base.snapshot(), req, target, before)
    assert capture.capture_from_plan(engine._read_plan(plan)) == target
    plan["commands"][-3] = "monitor capture " + target.name + " export disk0:/uniquename.pcap"
    with pytest.raises(Rejected, match="different commands"):
        capture.capture_from_plan(plan)
    fake = FakeCapture()
    fake.apply(target.setup[:2], None)
    fake.bytes = 128
    with pytest.raises(Rejected, match="cleanup"):
        capture.cleanup_capture(fake, None, target, file_attempted=False, verify_owner=True)
    assert not fake.params
    assert fake.bytes == 128
    assert all(not cmd.startswith("delete") for cmd in fake.commands)
    capture.cleanup_capture(fake, None, target, file_attempted=True, verify_owner=True)
    assert fake.bytes is None


@pytest.mark.parametrize("changes", [
    {"source": "198.51.100.5", "destination": "198.51.100.6"},
    {**FLOW, "source-port": "0"},
    {**FLOW, "destination-port": "65536"},
    {**FLOW, "protocol": "ip"},
    {**FLOW, "destination": "203.0.113.8"},
])
def test_capture_refuses_broader_or_external_flows(changes):
    req = request(capture.EPC, "GigabitEthernet8/1", changes, op="clear", impact=True)
    with pytest.raises(Rejected, match="capture"):
        capture.capture_target("iosxe", req)


def iosxe_native(name):
    return (Path(__file__).parent / "fixtures/cisco_port_usage" / f"iolxe_l2_{name}.txt").read_text()


@pytest.mark.parametrize("layout", ["access", "no-members", "trunk", "missing-port", "protected",
                                    "operational-routed", "configured-routed"])
def test_iosxe_native_vlan_scope(layout):
    text = """Building configuration...
Current configuration : 192 bytes
version 17.18
hostname switch
!
interface Ethernet0/0
 switchport mode access
 switchport access vlan 99
!
interface Ethernet1/0
 switchport mode access
 switchport access vlan 901
 shutdown
!
interface Ethernet1/1
 shutdown
!
interface Ethernet3/3
 switchport mode trunk
 switchport trunk allowed vlan 20
!
interface Vlan99
 ip address 192.0.2.90 255.255.255.0
!
end
"""
    switches = iosxe_native("switchports")
    vlan = iosxe_native("vlan")
    if layout == "no-members":
        text = text.replace(" switchport access vlan 901\n", "")
        vlan = vlan.replace("    Et1/0", "")
        switches = switches.replace("Access Mode VLAN: 901 (EXAMPLE-TEST)", "Access Mode VLAN: 1 (default)")
    if layout == "trunk":
        switches = switches.replace("Trunking VLANs Enabled: 20", "Trunking VLANs Enabled: 20,901")
    if layout == "missing-port":
        switches = switches.split("Name: Et3/3")[0]
    if layout == "operational-routed":
        vlan = vlan.replace("    Et1/0", "")
        switches = switches.replace("Name: Et1/0\nSwitchport: Enabled", "Name: Et1/0\nSwitchport: Disabled")
    if layout == "configured-routed":
        text = text.replace(" switchport mode access\n switchport access vlan 901", " no switchport")
        vlan = vlan.replace("    Et1/0", "")
        switches = switches.replace("Access Mode VLAN: 901 (EXAMPLE-TEST)", "Access Mode VLAN: 1 (default)")
    snapshot = ios.load(text, "17.18.2")
    plan = planned("iosxe", "17.18.2", text, "igmp-snooping", "901", {"snooping-disabled": "enabled"}, impact=True)
    reads = {"show vlan id 901": vlan, "show interfaces switchport": switches,
             "show interfaces Ethernet1/0 switchport": re.search(r"Name: Et1/0\n.*?(?=^Name: )", switches, re.M | re.S)[0],
             "show interfaces Ethernet1/0 status": iosxe_native("port_state"),
             "show lldp neighbors": "% LLDP is not enabled",
             "show cdp neighbors": "% CDP is not enabled",
             "show mac address-table interface Ethernet1/0": iosxe_native("mac_empty")}
    session = {"show tcp brief": "TCB Local Address Foreign Address (state)\n1 192.0.2.90.22 192.0.2.95.51420 ESTAB\n",
               "show users": "* 2 vty 0 netops-admin idle 00:00:00 192.0.2.95\n",
               "show ip interface brief": "Interface  IP-Address  OK? Method Status  Protocol\n"
                                          "Vlan99 192.0.2.90 YES manual up up\n",
               "show ip cef 192.0.2.95 detail": "192.0.2.0/24, epoch 0\n  attached to Vlan99\n"}
    access = SimpleNamespace(query=reads.__getitem__,
                             check_query_status=lambda command: (0, "IGMP snooping"),
                             with_interactive_reader=lambda spec, inspect: inspect(session.__getitem__))
    device = SimpleNamespace(protected={"interface": ["Et1/0"]} if layout == "protected" else {},
                             audit_policy=None)
    refused = {"trunk": "port_uplink", "missing-port": "port_usage_unreadable", "protected": "port_protected",
               "operational-routed": "port_usage_unreadable", "configured-routed": "port_usage_unreadable"}
    if layout in refused:
        with pytest.raises(Rejected) as caught:
            guard.prechecks(access, device, snapshot, plan)
        assert caught.value.reason_codes == [refused[layout]]
    else:
        assert guard.prechecks(access, device, snapshot, plan) == []


def test_iosxe_native_span_short_ports_agree_with_the_approved_plan():
    text = FakeIos("iolxe-l2").snapshot()
    for port in ("Ethernet1/1", "Ethernet1/2"):
        text = re.sub(rf"^interface {re.escape(port)}\n(?: +[^\n]*\n)*",
                      f"interface {port}\n switchport mode access\n switchport access vlan 901\n shutdown\n",
                      text, flags=re.M)
    key = "60:Ethernet1/2"
    settings = {"source": "Ethernet1/1", "direction": "rx", "destination-configured": "enabled"}
    plan = planned("iosxe", "17.18.2", text, capture.SPAN, key, settings, impact=True)
    running = add(text, "iosxe", iosxe_native("span_config").strip())
    assert engine.verify(plan, running.encode(), "after")["result"] == "match"
    shown = iosxe_native("span_operational")

    def read(command):
        assert command == capture.SHOW_SPAN
        return 0, shown

    access = SimpleNamespace(snapshot=lambda: running, check_query_status=read)
    assert exec_ios.observe(access, plan) == settings
    shown = shown.replace("Et1/1", "Et1/2")
    with pytest.raises(Rejected, match="could not be verified"):
        exec_ios.observe(access, plan)


def test_iosxe_native_vrf_presence_and_absence_are_scoped():
    text = FakeIos("iolxe-l2").snapshot()
    key = "Example-VRF"
    plan = planned("iosxe", "17.18.2", text, "vrf", key, {"ipv4": "enabled"})
    running = text
    shown = iosxe_native("vrf_absent")

    def read(command):
        assert command == "show vrf " + key
        return 0, shown

    access = SimpleNamespace(snapshot=lambda: running, check_query_status=read)
    assert exec_ios.observe(access, plan) is None
    running = add(text, "iosxe", f"vrf definition {key}\n address-family ipv4\n exit-address-family")
    shown = iosxe_native("vrf_present").replace("\n", "\r\n")
    assert exec_ios.observe(access, plan) == {"ipv4": "enabled"}
    shown = shown.replace(key, key + "-other")
    with pytest.raises(Rejected, match="differs"):
        exec_ios.observe(access, plan)


def test_nxos_forwarding_preflight_reads_an_interactive_socket_table(monkeypatch):
    from netops_admin.access import DeviceAccess

    base = FakeNxos()
    snapshot = base.snapshot().replace("198.51.100.55/24", "192.0.2.55/24")
    plan = planned("nxos", base.firmware, snapshot, "qos-queue-policy", "ExampleQueue",
                   {"queue-1": "40", "default-queue": "60"}, impact=False)
    device = SimpleNamespace(name="fixture", platform="nxos", protected={}, audit_policy={})
    access = object.__new__(DeviceAccess)
    access.device = device
    access.read_seconds = None
    access.check_query_status = lambda command: (0, "Type queuing policy maps")
    prompt = exec_nxos.prompt_spec(base.hostname)
    fixture = Path(__file__).parent / "fixtures/cisco_forwarding_profiles/nxos-sockets-interactive.txt"
    answers = {
        "show users": "admin pts/0 Dec 2 00:01 (192.0.2.40) session=ssh *\n",
        "show sockets connection tcp | no-more": fixture.read_text(),
        "show ip route 192.0.2.40 vrf management": (
            "0.0.0.0/0, ubest/mbest: 1/0\n   *via 192.0.2.1, [1/0], 10:11:12, static\n"),
        "show ip route 192.0.2.1 vrf management": (
            "192.0.2.1/32, ubest/mbest: 1/0, attached\n   *via 192.0.2.1, mgmt0, [250/0], 10:11:12, am\n"),
    }

    class Terminal:
        def __enter__(self):
            return self

        def __exit__(self, _type, _value, _traceback):
            return False

        def send(self, command):
            self.command = command

        def expect(self, patterns, _seconds):
            if patterns == [prompt.anchor]:
                reply = self.command + "\r\r\n" + answers[self.command].replace("\n", "\r\n")
                return 0, reply.encode() + prompt.anchor
            assert patterns == list(prompt.ends)
            return 0, prompt.ends[0]

    monkeypatch.setattr(access, "_session", Terminal)
    monkeypatch.setattr(access, "_login", lambda shell, spec: None)
    assert exec_nxos.plan_prechecks(access, device, plan, snapshot) == []


def test_nxos_policer_predicts_the_native_default_burst():
    switch = FakeNxos()
    snapshot = switch.snapshot()
    fixture = Path(__file__).parent / "fixtures/cisco_forwarding_profiles/nxos-policing-default-burst.conf"
    observed = fixture.read_text().strip()
    policy = planned("nxos", switch.firmware, snapshot, "qos-policy", "ExampleRate", {"rate": "1000000"})
    running = add(snapshot, "nxos", observed)
    assert engine.verify(policy, running.encode(), "after")["result"] == "match"
    assert observed in prediction.snapshot_after(snapshot, policy)
    assert engine.verify(policy, running.replace("bc 200 ms", "bc 100 ms").encode(), "after")["result"] == "mismatch"

    update = planned("nxos", switch.firmware, running, "qos-policy", "ExampleRate", {"rate": "2000000"}, op="update")
    next_running = prediction.snapshot_after(running, update)
    assert "police cir 1000000 bps" not in next_running
    assert "police cir 2000000 bps bc 200 ms conform transmit violate drop" in next_running
