"""E21 (1.0.16) EOS Admin: SNMPv3 trap receivers, monitor sessions, storm control, port QoS, PoE limit and priority,
DHCP snooping, VRF instances and explicit trunk/LAG port changes.

The writes run through the whole Admin runtime against a simulated cEOS that INTERPRETS every configuration line the
plan sends (E21Device below): the running configuration after apply, after a returned change and after undo is the
result of those lines, never of the plan prediction. The line forms follow the Arista AVD templates
(fixtures/eos_e21_profiles/PROVENANCE.md).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import fake_eos
from fake_eos import FakeEos
from netops_admin import execute
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from netops_core.plugins.ar.plan import eos
from test_eos import make_runtime, request

FIXTURES = Path(__file__).parent / "fixtures" / "eos_e21_profiles"
DEVICE = "lab-ceos"
TRAP_HOST = "192.0.2.62"


def lines_of(name):
    return (FIXTURES / name).read_text(encoding="utf-8").rstrip("\n").split("\n")


class E21Device(FakeEos):
    """cEOS with an interpreter of the E21 configuration lines (global, vrf and interface modes)."""

    def __init__(self):
        super().__init__()
        snmp_user, snmp_host, vrf, vrf_description = lines_of("global-lines__avd-doc.txt")
        self.lines.insert(self.lines.index("end"), snmp_user)
        self.lines.insert(self.lines.index("end"), snmp_host)
        self._canonical()
        first = next(index for index, line in enumerate(self.lines) if line.startswith("interface "))
        self.lines[first:first] = ["vlan 30", "!", vrf, vrf_description, "!"]
        self._vrf_default(vrf.split()[-1])
        # Ethernet5 becomes a trunk without any SVI VLAN (a downstream switch outside the management path)
        start, stop = self._block("interface Ethernet5")
        self.lines[start + 1:stop] = ["   switchport trunk allowed vlan 30", "   switchport mode trunk"]
        self.saved = list(self.lines)
        self.lldp_ports = []
        self.ignore = None
        # live route to an SSH peer in a VRF: egress interface, None (no route in the VRF) or "unreadable"
        self.routes = {}
        self.route_queries = []
        self.storm_answer = (0, "")

    # ---- configuration lines ----
    def _line(self, line, mode):
        words = line.split()
        current = mode[0]
        if self.ignore is not None and re.fullmatch(self.ignore, line):
            return ""  # the switch accepts the line and stores nothing (failure injection)
        if current.startswith("vrf:"):
            return self._vrf_line(current[4:], words, line, mode)
        if current == "config":
            answer = self._global_line(words, line, mode)
            if answer is not None:
                return answer
        if current.startswith("interface:"):
            answer = self._interface_line(current.split(":", 1)[1], words, line)
            if answer is not None:
                return answer
        return super()._line(line, mode)

    GLOBAL = ("snmp-server ", "monitor session ", "ip dhcp snooping")
    IMPLICIT_VRF = "no ip routing vrf "

    def _vrf_default(self, name):
        index = next(i for i, line in enumerate(self.lines) if line.startswith(self.GLOBAL) or line == "end")
        self.lines.insert(index, self.IMPLICIT_VRF + name)

    def _canonical(self):
        """EOS prints the global statements in its own order whatever the order of the commands: here one sorted
        group in front of end (as running-config, the order does not depend on the history of the lines)."""
        found = [row for row in self.lines if row.startswith(self.GLOBAL)]
        rest = [row for row in self.lines if not row.startswith(self.GLOBAL)]
        end = rest.index("end")
        rest[end:end] = sorted(found, key=lambda row: (next(i for i, p in enumerate(self.GLOBAL) if row.startswith(p)),
                                                       row != "ip dhcp snooping", row))
        self.lines = rest

    def _top(self, add=None, drop=None):
        if drop is not None:
            self.lines = [row for row in self.lines if row.startswith(" ") or not drop(row)]
        if add is not None:
            self.lines.insert(self.lines.index("end"), add)
        self._canonical()

    def _global_line(self, words, line, mode):
        if words[:2] == ["snmp-server", "host"]:
            self._top(add=line, drop=lambda row: row == line)
            return ""
        if words[:3] == ["no", "snmp-server", "host"]:
            self._top(drop=lambda row: row == line[3:])
            return ""
        if line in ("snmp-server enable traps", "no snmp-server enable traps", "default snmp-server enable traps"):
            self._top(add=None if words[0] == "default" else line,
                      drop=lambda row: row in ("snmp-server enable traps", "no snmp-server enable traps"))
            return ""
        if words[:2] == ["monitor", "session"] and len(words) >= 5:
            part = words[3]
            self._top(add=line, drop=lambda row: row.startswith("monitor session %s %s " % (words[2], part)))
            return ""
        if words[:3] == ["no", "monitor", "session"] and len(words) == 4:
            self._top(drop=lambda row: row.startswith("monitor session %s " % words[3]))
            return ""
        if line.startswith(("ip dhcp snooping", "no ip dhcp snooping")):
            return self._snooping(words, line)
        if words[:2] == ["vrf", "instance"] and len(words) == 3:
            if "vrf instance " + words[2] not in self.lines:
                first = next(index for index, row in enumerate(self.lines) if row.startswith("interface "))
                self.lines[first:first] = ["vrf instance " + words[2], "!"]
                self._vrf_default(words[2])
            mode[0] = "vrf:" + words[2]
            return ""
        if words[:3] == ["no", "vrf", "instance"] and len(words) == 4:
            header = "vrf instance " + words[3]
            if header in self.lines:
                start, stop = self._block(header)
                del self.lines[start:stop + (1 if self.lines[stop] == "!" else 0)]
            default = self.IMPLICIT_VRF + words[3]
            if default in self.lines:
                self.lines.remove(default)
            return ""
        return None

    def _snooping(self, words, line):
        current = next((row for row in self.lines if row.startswith("ip dhcp snooping vlan ")), None)
        vlans = set()
        if current:
            for part in current.split()[-1].split(","):
                low, _, high = part.partition("-")
                vlans.update(range(int(low), int(high or low) + 1))
        if words[:4] == ["ip", "dhcp", "snooping", "vlan"] or words[:5] == ["no", "ip", "dhcp", "snooping", "vlan"]:
            named = set()
            for part in words[-1].split(","):
                low, _, high = part.partition("-")
                named.update(range(int(low), int(high or low) + 1))
            vlans = vlans - named if words[0] == "no" else vlans | named
            self._top(drop=lambda row: row.startswith("ip dhcp snooping vlan "))
            if vlans:
                self._top(add="ip dhcp snooping vlan " + ",".join(str(vid) for vid in sorted(vlans)))
            return ""
        statement = line[3:] if words[0] == "no" else line
        if statement not in ("ip dhcp snooping", "ip dhcp snooping information option"):
            raise AssertionError("unexpected DHCP snooping line %r" % line)
        self._top(add=None if words[0] == "no" else statement, drop=lambda row: row == statement)
        return ""

    def _vrf_line(self, name, words, line, mode):
        if words == ["end"]:
            mode[0] = "exec"
            return ""
        start, stop = self._block("vrf instance " + name)
        if words[0] == "description":
            self.lines[start + 1:stop] = ["   " + line]
        elif words == ["no", "description"]:
            self.lines[start + 1:stop] = []
        else:
            raise AssertionError("unexpected VRF line %r" % line)
        return ""

    def _interface_line(self, name, words, line):
        patterns = (
            (r"storm-control (broadcast|multicast|unknown-unicast) level (?:pps )?[0-9.]+", r"^storm-control %s "),
            (r"no storm-control (broadcast|multicast|unknown-unicast)", r"^storm-control %s "),
            (r"qos trust (cos|dscp)", r"^(?:no )?qos trust"), (r"(no) qos trust", r"^(?:no )?qos trust"),
            (r"(default) qos trust", r"^(?:no )?qos trust"),
            (r"qos cos ([0-7])", r"^qos cos "), (r"(no) qos cos", r"^qos cos "),
            (r"poe priority (critical|high|medium|low)", r"^poe priority "), (r"(no) poe priority", r"^poe priority "),
            (r"poe limit ([0-9.]+) watts", r"^poe limit "), (r"(no) poe limit", r"^poe limit "),
        )
        for pattern, drop in patterns:
            match = re.fullmatch(pattern, line)
            if match is None:
                continue
            if line.startswith("poe ") or line.startswith("no poe "):
                if name not in self.poe_ports:
                    return "% Unavailable command (not supported on this hardware platform)\n"
            keep = None if words[0] in ("no", "default") else line
            if line in ("no qos trust",):
                keep = line
            self._set(name, re.compile(drop % match[1] if "%s" in drop else drop), keep)
            return ""
        return None

    # ---- reads ----
    def _interface_query(self, command):
        # EOS prints Po20 for Port-Channel20 in its interface tables (the fake abbreviates Ethernet and Management only)
        saved, fake_eos.short = fake_eos.short, eos.short_name
        try:
            return super()._interface_query(command)
        finally:
            fake_eos.short = saved

    def query(self, command):
        match = re.fullmatch(r"show ip route vrf (\S+) (\S+) \| json", command)
        if match:
            self.route_queries.append(command)
            via = self.routes.get((match[1], match[2]), self.routes.get(match[2], "Management0"))
            if via == "unreadable":
                return "% Invalid input\n"
            routes = {} if via is None else {"0.0.0.0/0": {"routeAction": "forward", "routeType": "static",
                                                            "vias": [{"interface": via}]}}
            return json.dumps({"vrfs": {match[1]: {"routes": routes}}})
        if command == "show lldp neighbors | json":
            return json.dumps({"lldpNeighbors": [{"port": port, "neighborDevice": "host09", "neighborPort": "Gi0/9",
                                                  "ttl": 120} for port in self.lldp_ports]})
        return super().query(command)

    def query_status(self, command):
        if command == "show storm-control":
            if isinstance(self.storm_answer, AccessError):
                raise self.storm_answer
            return self.storm_answer
        return super().query_status(command)

    def check_query(self, command):
        if command == "show vrf | json":
            self.check_queries.append(command)
            names = ["default"] + [row.split()[2] for row in self.lines if row.startswith("vrf instance ")]
            return json.dumps({"vrfs": {name: {"routeDistinguisher": "", "vrfState": "up", "interfaces": []}
                                        for name in names}})
        return super().check_query(command)


def run_change(tmp_path, device, req, *, protected=None):
    runtime = make_runtime(tmp_path, device, protected=protected)
    before = device.snapshot()
    preview = execute.preview(runtime, DEVICE, req)
    assert preview["result"] == "ready", preview
    assert not device.applied_blocks
    record = execute.apply(runtime, DEVICE, req, expected_plan_sha256=preview["plan_sha256"])
    return runtime, before, preview, record


def undo_change(runtime, record):
    undo = execute.preview_undo(runtime, record["change_id"], "undo E21 test", issue=True)
    assert undo["result"] == "ready", undo
    returned = execute.undo(runtime, record["change_id"], "undo E21 test", undo["plan_sha256"])
    assert returned["result"] == "confirmed" and not returned["reason"], returned
    return undo


def body(device):
    return [line for line in device.snapshot().split("\n") if not line.startswith(("! Command:", "> "))]


CASES = [
    # (table, op, key, changes, endpoint_impact, lines expected in the interpreted running-config)
    ("snmp-host", "create", TRAP_HOST, {"user": "netops-trap", "security": "priv"}, None,
     ["snmp-server host %s version 3 priv netops-trap" % TRAP_HOST]),
    ("snmp-host", "update", "192.0.2.61", {"security": "auth"}, "192.0.2.61",
     ["snmp-server host 192.0.2.61 version 3 auth netops-trap"]),
    ("snmp-traps", "update", "snmp-traps", {"traps": "enabled"}, "snmp-traps", ["snmp-server enable traps"]),
    ("monitor-session", "create", "NETOPS-SPAN", {"source": "Ethernet10", "direction": "rx",
                                                   "destination": "Ethernet11"}, "NETOPS-SPAN",
     ["monitor session NETOPS-SPAN source Ethernet10 rx", "monitor session NETOPS-SPAN destination Ethernet11"]),
    ("monitor-session", "create", "NETOPS-BOTH", {"source": "Ethernet10", "destination": "Ethernet11"}, "NETOPS-BOTH",
     ["monitor session NETOPS-BOTH source Ethernet10", "monitor session NETOPS-BOTH destination Ethernet11"]),
    ("storm-control", "update", "Ethernet10", {"broadcast": "10", "multicast": "pps 5000"}, "Ethernet10",
     ["   storm-control broadcast level 10", "   storm-control multicast level pps 5000"]),
    ("port-qos", "update", "Ethernet10", {"trust": "dscp", "cos": "3"}, "Ethernet10",
     ["   qos trust dscp", "   qos cos 3"]),
    ("port-qos", "update", "Ethernet10", {"trust": "disabled"}, "Ethernet10", ["   no qos trust"]),
    ("poe-port", "update", "Ethernet12", {"priority": "high", "limit": "30"}, "Ethernet12",
     ["   poe priority high", "   poe limit 30.00 watts"]),
    ("dhcp-snooping", "update", "dhcp-snooping",
     {"snooping": "enabled", "information-option": "enabled", "vlans": "30,10"}, "dhcp-snooping",
     ["ip dhcp snooping", "ip dhcp snooping information option", "ip dhcp snooping vlan 10,30"]),
    ("vrf", "create", "NETOPS-RED", {"description": "red lab"}, None, ["vrf instance NETOPS-RED", "   description red lab"]),
    ("vrf", "update", "BLUE", {"description": "renamed blue"}, None, ["   description renamed blue"]),
    ("vrf", "delete", "BLUE", {}, None, []),
    ("uplink-port", "update", "Ethernet5", {"admin-state": "disabled", "description": "uplink to host09"}, "Ethernet5",
     ["   description uplink to host09", "   shutdown"]),
]


@pytest.mark.parametrize(("table", "op", "key", "changes", "impact", "expected"), CASES,
                         ids=["%s-%s-%d" % (case[0], case[1], index) for index, case in enumerate(CASES)])
def test_interpreted_apply_readback_and_undo(tmp_path, table, op, key, changes, impact, expected):
    device = E21Device()
    device.poe_ports = {"Ethernet12": "powered"}
    req = request(table=table, op=op, key=key, changes=changes,
                  **({"endpoint_impact": impact} if impact else {}))
    runtime, before, preview, record = run_change(tmp_path, device, req)
    assert record["result"] == "confirmed" and not record["reason"], record
    assert "check_identity_passed" in {step["step"] for step in record["steps"]}
    after = body(device)
    for line in expected:
        assert line in after, (line, after)
    if table == "vrf" and op == "delete":
        assert "vrf instance BLUE" not in after
    assert device.snapshot() != before
    undo = undo_change(runtime, record)
    assert undo["commands"]
    assert device.snapshot() == before
    assert not device.sessions and device.timer is None


def test_vrf_apply_and_undo_include_the_live_implicit_routing_line(tmp_path):
    header, disabled = lines_of("eos-vrf-implicit-routing.txt")
    key = header.split()[-1]
    device = E21Device()
    runtime, before, _, actual = run_change(tmp_path, device, request(
        table="vrf", op="create", key=key, changes={"description": "temporary VRF"}))
    assert actual["result"] == "confirmed", actual.get("postcheck_differences")
    assert disabled in device.lines
    undo_change(runtime, actual)
    assert device.snapshot() == before


@pytest.mark.parametrize(("answer", "code"), [
    ((1, lines_of("show-storm-control__unavailable.txt")[0]), "platform_unsupported"),
    ((1, "% Authorization denied"), "eos_l2_readback_unreadable"),
    (AccessError("SSH command timed out"), "eos_l2_read_timeout"),
])
def test_storm_control_preflight_requires_a_supported_read(tmp_path, answer, code):
    device = E21Device()
    device.storm_answer = answer
    runtime = make_runtime(tmp_path, device)
    req = request(table="storm-control", op="update", key="Ethernet10", changes={"broadcast": "10"},
                  endpoint_impact="Ethernet10")
    preview = execute.preview(runtime, DEVICE, req)
    assert preview["result"] == "rejected" and preview["reason_codes"] == [code]
    assert not device.applied_blocks


@pytest.mark.parametrize("state", ["pending", "committed"])
def test_snmp_host_preview_reports_the_retained_eos_session(tmp_path, state):
    device = E21Device()
    runtime = make_runtime(tmp_path, device)
    device.sessions["netops-0123456789ab"] = {"state": state}
    req = request(table="snmp-host", op="create", key=TRAP_HOST, changes={"user": "netops-trap", "security": "priv"})
    preview = execute.preview(runtime, DEVICE, req)
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["eos_config_session_pending"]
    assert not device.applied_blocks


def test_unconfirmed_write_is_returned_by_the_abort_of_its_session(tmp_path):
    # the switch applies the first changed line (broadcast) and stores nothing of the second (multicast): the readback
    # differs from the plan and the abort of the timed session returns the configuration. The applied first change is
    # present in the running configuration until the abort and is gone after it (a return of a real change, not of nothing).
    device = E21Device()
    device.ignore = r"storm-control multicast level .*"
    seen = {}

    def watched(fake, block):
        if block[0].endswith(" abort"):
            seen["before_return"] = fake.interface("Ethernet10")

    device.on_apply = watched
    req = request(table="storm-control", op="update", key="Ethernet10", changes={"broadcast": "20", "multicast": "30"},
                  endpoint_impact="Ethernet10")
    runtime, before, preview, record = run_change(tmp_path, device, req)
    assert preview["commands"] == ["configure terminal", "interface Ethernet10", "storm-control broadcast level 20",
                                   "storm-control multicast level 30", "end"], preview["commands"]
    assert record["result"] != "confirmed", record
    assert "storm-control broadcast level 20" in seen["before_return"], seen
    assert not any(line.startswith("storm-control multicast") for line in seen["before_return"]), seen
    assert any("COMMIT_REVERTED" in line for line in device.log), device.log
    assert not any("COMMIT_TIMER_TIMEDOUT" in line for line in device.log), device.log
    assert not any(line.startswith("storm-control") for line in device.interface("Ethernet10"))
    assert device.snapshot() == before


def test_preview_commands_and_inverse_are_the_lines_sent(tmp_path):
    device = E21Device()
    req = request(table="monitor-session", op="create", key="NETOPS-SPAN",
                  changes={"source": "Ethernet10", "destination": "Ethernet11"}, endpoint_impact="NETOPS-SPAN")
    runtime = make_runtime(tmp_path, device)
    preview = execute.preview(runtime, DEVICE, req)
    assert preview["commands"] == ["configure terminal", "monitor session NETOPS-SPAN source Ethernet10",
                                   "monitor session NETOPS-SPAN destination Ethernet11", "end"], preview
    assert any("no LLDP neighbor" in line for line in preview["prechecks"]), preview["prechecks"]
    with pytest.raises(Rejected, match="approved preview"):
        execute.apply(runtime, DEVICE, req)
    assert not device.applied_blocks


@pytest.mark.parametrize(("table", "op", "key", "changes", "impact", "code"), [
    ("storm-control", "update", "Ethernet10", {"broadcast": "10"}, None, "endpoint_impact_required"),
    ("uplink-port", "update", "Ethernet5", {"admin-state": "disabled"}, None, "endpoint_impact_required"),
    ("snmp-traps", "update", "snmp-traps", {"traps": "enabled"}, None, "endpoint_impact_required"),
    ("snmp-host", "delete", "192.0.2.61", {}, None, "endpoint_impact_required"),
    ("snmp-host", "create", TRAP_HOST, {"user": "nobody", "security": "priv"}, None, "eos_management_user_missing"),
    # Ethernet1 carries VLANs 10 and 20 whose SVIs are in the SSH management VRF
    ("uplink-port", "update", "Ethernet1", {"admin-state": "disabled"}, "Ethernet1", "port_management_vlan"),
    ("uplink-port", "update", "Ethernet10", {"admin-state": "disabled"}, "Ethernet10", "port_unsupported_interface"),
    ("monitor-session", "create", "S1", {"source": "Ethernet10", "destination": "Ethernet1"}, "S1", "port_uplink"),
    ("monitor-session", "create", "S1", {"source": "Ethernet10", "destination": "Management0"}, "S1", None),
    ("poe-port", "update", "Ethernet10", {"priority": "low"}, "Ethernet10", "poe_not_capable"),
    ("dhcp-snooping", "update", "dhcp-snooping", {"vlans": "3999"}, "dhcp-snooping", "vlan_missing"),
])
def test_refusals_write_nothing(tmp_path, table, op, key, changes, impact, code):
    device = E21Device()
    runtime = make_runtime(tmp_path, device)
    before = device.snapshot()
    req = request(table=table, op=op, key=key, changes=changes, **({"endpoint_impact": impact} if impact else {}))
    try:
        outcome = execute.preview(runtime, DEVICE, req)
    except Rejected as exc:
        outcome = {"result": "rejected", "reason_codes": exc.reason_codes}
    assert outcome["result"] == "rejected", outcome
    if code is not None:
        assert code in outcome["reason_codes"], outcome
    assert not device.applied_blocks and device.snapshot() == before


def test_mirror_destination_with_an_endpoint_is_refused(tmp_path):
    device = E21Device()
    device.lldp_ports = ["Ethernet11"]
    runtime = make_runtime(tmp_path, device)
    req = request(table="monitor-session", op="create", key="S1",
                  changes={"source": "Ethernet10", "destination": "Ethernet11"}, endpoint_impact="S1")
    outcome = execute.preview(runtime, DEVICE, req)
    assert outcome["result"] == "rejected" and "port_lldp_neighbor" in outcome["reason_codes"], outcome
    assert not device.applied_blocks


@pytest.mark.parametrize("uses_vrf", ("interface", "ipv4 routing"))
def test_vrf_in_use_and_protected_interfaces(tmp_path, uses_vrf):
    device = E21Device()
    if uses_vrf == "interface":
        start, stop = device._block("interface Ethernet13")
        device.lines[start + 1:stop] = ["   no switchport", "   vrf BLUE"]
    else:
        device.lines[device.lines.index("no ip routing vrf BLUE")] = "ip routing vrf BLUE"
    device.saved = list(device.lines)
    runtime = make_runtime(tmp_path, device, protected={"interface": ["Ethernet5"]})
    outcome = execute.preview(runtime, DEVICE, request(table="vrf", op="delete", key="BLUE", changes={}))
    assert outcome["result"] == "rejected" and "eos_forwarding_vrf_in_use" in outcome["reason_codes"], outcome
    outcome = execute.preview(runtime, DEVICE, request(table="uplink-port", key="Ethernet5", changes={
        "admin-state": "disabled"}, endpoint_impact="Ethernet5"))
    assert outcome["result"] == "rejected" and "port_protected" in outcome["reason_codes"], outcome
    assert not device.applied_blocks


def test_snapshot_parsing_of_documented_lines():
    device = E21Device()
    start, stop = device._block("interface Ethernet10")
    device.lines[start + 1:stop] = ["   " + line for line in lines_of("interface-lines__avd-doc.txt")]
    device.lines.insert(device.lines.index("end"), "snmp-server host 192.0.2.70 version 2c not-a-real-community")
    snapshot = eos.load(device.snapshot(), "4.36.1F")
    assert snapshot.entries("storm-control")["Ethernet10"].attributes == {"broadcast": "10", "multicast": "pps 5000"}
    assert snapshot.entries("port-qos")["Ethernet10"].attributes == {"trust": "dscp", "cos": "3"}
    assert snapshot.entries("poe-port")["Ethernet10"].attributes == {"priority": "high", "limit": "30.00"}
    assert snapshot.entries("snmp-host")["192.0.2.61"].attributes == {"security": "priv", "user": "netops-trap"}
    community = snapshot.entries("snmp-host")["192.0.2.70"]
    assert community.unsupported and "not-a-real-community" not in " ".join(community.unsupported)
    assert snapshot.entries("vrf")["BLUE"].attributes == {"description": "lab blue"}
    from netops_core.plugins.ar.plan import eos_forwarding_profiles
    assert {name for name in snapshot.entries("uplink-port") if eos_forwarding_profiles.uplink_kind(snapshot, name)} \
        == {"Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4", "Ethernet5"}
    assert snapshot.entries("dhcp-snooping")["dhcp-snooping"].attributes == {}
    # the rest digest of one object ignores its own lines only
    other = eos.load(device.snapshot().replace("   qos cos 3\n", ""), "4.36.1F")
    assert other.rest_digest("port-qos", "Ethernet10") == snapshot.rest_digest("port-qos", "Ethernet10")
    assert other.rest_digest("storm-control", "Ethernet10") != snapshot.rest_digest("storm-control", "Ethernet10")


def test_account_and_aaa_lines_stay_outside_every_e21_table():
    # E37 is refused by design: username/aaa lines belong to the account fingerprint, no E21 table owns them
    from netops_core.plugins.ar.plan import eos_access_profiles, eos_forwarding_profiles, eos_management_profiles
    lines = ["username netops-x role network-operator secret sha512 <REDIGOVANO>",
             "aaa authentication login default group tacacs+ local"]
    for module in (eos_access_profiles, eos_forwarding_profiles, eos_management_profiles):
        for table in module.TABLES:
            assert list(module.without_object(lines + ["end"], table, "netops-x")) == lines + ["end"]
