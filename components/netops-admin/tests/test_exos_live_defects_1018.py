"""Regressions of the 1.0.18 live tests of Admin on Extreme 5320, 4220 and X440-G2 (2026-12-05/06).

Each test drives the real plan and the ExtremeXOS execution adapter over a fake transport. The switch answers are
the anonymised outputs of the existing fixtures, changed only in the lines that the live tests measured (each test
names the measured line). Lines that no live output proves (for example a user VR row on Switch Engine) are marked.
"""
from __future__ import annotations

import json
import re

import pytest
from fake_exos import FakeExos
from fake_exos_maintenance import FakeExosBoot, saved_xml
from test_execute_exos import make_runtime, request, steps
from test_exos_aaa import AaaExos, approved, change, undone
from test_exos_aaa import make_runtime as aaa_runtime
from test_exos_maintenance import make_runtime as maintenance_runtime
from test_exos_switch_dhcp import SCENARIOS as SERVICE_SCENARIOS
from test_exos_switch_dhcp import SEVERITY_RESET, ServiceExos
from test_exos_switch_dynamic_routing import AREA, VLAN, RoutingExos
from test_exos_switch_dynamic_routing import request as routing_request
from test_exos_switch_engine import MODELS, VR_5320, SavedSwitchEngine
from test_exos_switch_ip_routing import G45Exos, runtime_for
from test_exos_switch_port_controls import ControlExos
from test_exos_switch_vlan_admin import args, preview_apply, setup
from test_mcp_server import call

from netops_admin import execute, plugin_host
from netops_core import api, registry
from netops_admin.errors import Rejected

backup_exos = registry.layer(api.Family.EXTREME, "adapter.backup_exos")
exos_restore = plugin_host.xt_layer("adapter.exos_restore")


def outcome(call, *arguments, **options):
    """The reply of a preview, or the refusal it raised, as one dictionary."""
    try:
        return call(*arguments, **options)
    except Rejected as exc:
        return {"result": "rejected", "reasons": exc.reasons, "reason_codes": exc.reason_codes}


def confirmed(runtime, change_request):
    preview = execute.preview(runtime, "sw", change_request)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "sw", change_request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", (record.get("reason"), record.get("differences"), steps(record))
    return preview, record


def returned(runtime, record, **options):
    preview = outcome(execute.preview_undo, runtime, record["change_id"], "return the live test change", issue=True,
                      **options)
    assert preview["result"] == "ready", preview
    result = execute.undo(runtime, record["change_id"], "return the live test change",
                          expected_plan_sha256=preview["plan_sha256"], **options)
    assert result["result"] == "confirmed", (result.get("reason"), result.get("differences"))
    return preview, result


# --- 5320 and 4220: system-name with the factory name ------------------------------------------------------------

FACTORY = "5320-48T-8XE"


class FactoryNameExos(FakeExos):
    """A switch with its factory system name (5320/4220, 33.7.1.6-patch1-32): module devmgr without configure snmp
    sysName, show switch prints the model name as SysName. configure snmp sysName writes an explicit line; with
    omit_default the switch shows no line for the factory name (the documented default), which Admin must accept too.
    The prompt follows the name; the transport anchors on the names of the plan (exec_exos.plan_hostnames)."""

    def __init__(self, omit_default=False, hostname=FACTORY):
        super().__init__(hostname)
        self.factory, self.sysname, self.omit_default, self.renamed = hostname, None, omit_default, False

    def _command(self, words, automatic):
        if words[:3] == ["configure", "snmp", "sysName"] and len(words) == 4:
            self.sysname = self.hostname = words[3]
            self.unsaved = self.renamed = True
            return True
        return super()._command(words, automatic)

    def apply(self, steps, spec):
        assert ("%s." % self.hostname).encode("ascii") in (spec.anchor, *spec.anchors)
        shown, self.hostname, self.renamed = self.hostname, spec.anchor.decode("ascii")[:-1], False
        try:
            return super().apply(steps, spec)
        finally:
            if not self.renamed:
                self.hostname = shown

    def check_query(self, command):
        return self.answer(command) if command == "show switch" else super().check_query(command)

    def snapshot(self):
        explicit = self.sysname is not None and not (self.omit_default and self.sysname == self.factory)
        line = 'configure snmp sysName "%s"\n' % self.sysname if explicit else ""
        return super().snapshot().replace("#\n# Module ems configuration.",
                                          "#\n# Module devmgr configuration.\n#\n" + line + "#\n# Module ems configuration.", 1)


def shown_sysname(device):
    return re.search(r"^SysName:\s+(\S+)", device.check_query("show switch"), re.MULTILINE)[1]


def name_request(name="lab-switch", **fields):
    return request(table="system-name", key="system-name", op="update", changes={"sysname": name},
                   endpoint_impact="system-name", **fields)


# Review of 1.0.18, finding 4: the factory name is a returnable state. ExtremeXOS 31.1 and Switch Engine 33.1 document
# no unconfigure snmp sysName (only configure snmp sysName, default = model name), so the inverse writes the factory
# name that show switch printed before the change, and the check account reads it back.
@pytest.mark.parametrize("omit_default", [False, True], ids=["explicit-line-after-undo", "no-line-after-undo"])
def test_factory_system_name_is_changed_and_returned_to_the_factory_name(tmp_path, omit_default):
    device = FactoryNameExos(omit_default)
    assert "# Module devmgr configuration." in device.snapshot() and "sysName" not in device.snapshot()
    runtime = make_runtime(tmp_path, device)
    preview, record = confirmed(runtime, name_request())
    assert preview["commands"] == ['configure snmp sysName "lab-switch"']
    assert record["plan"]["inverse"] == ['configure snmp sysName "%s"' % FACTORY]
    assert record["plan"]["predicted"]["before"] == {"sysname": FACTORY}
    assert shown_sysname(device) == "lab-switch" and 'configure snmp sysName "lab-switch"' in device.snapshot()
    undo_preview, _ = returned(runtime, record)
    assert undo_preview["commands"] == ['configure snmp sysName "%s"' % FACTORY]
    assert shown_sysname(device) == FACTORY
    assert ('configure snmp sysName "%s"' % FACTORY in device.snapshot()) is not omit_default
    assert not device.profiles and not device.timers


def test_factory_system_name_without_a_usable_shown_name_is_refused_before_any_write(tmp_path):
    # the factory name is written back by the inverse; a SysName that is no usable name cannot be
    device = FactoryNameExos(hostname="X440G2.lab")
    runtime = make_runtime(tmp_path, device)
    result = execute.preview(runtime, "sw", name_request())
    assert result["result"] == "rejected" and result["reason_codes"] == ["exos_sysname_factory_default"], result
    assert not device.applied_blocks and not device.profiles


class StaleShownNameExos(FactoryNameExos):
    """A factory 5320 that omits the line of the factory name, but whose show switch still prints the changed name
    after the undo wrote the factory name back (no live output; the negative case of the readback)."""

    def __init__(self):
        super().__init__(omit_default=True)

    def check_query(self, command):
        text = super().check_query(command)
        if command == "show switch" and self.sysname == self.factory:
            text = re.sub(r"^SysName:\s+\S+", "SysName:          lab-switch", text, flags=re.MULTILINE)
        return text


def test_factory_system_name_undo_is_not_confirmed_while_show_switch_prints_another_name(tmp_path):
    # without a configuration line the live show switch decides, not the factory name recorded in the plan
    device = StaleShownNameExos()
    runtime = make_runtime(tmp_path, device)
    _preview, record = confirmed(runtime, name_request())
    preview = outcome(execute.preview_undo, runtime, record["change_id"], "return the live test change", issue=True)
    assert preview["result"] == "ready", preview
    result = execute.undo(runtime, record["change_id"], "return the live test change",
                          expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] not in ("confirmed", "unverified"), result
    assert result["reason"] == "check identity mismatch", result
    # the undo did not stand: the switch keeps the changed name, as the operational readback showed
    assert 'configure snmp sysName "lab-switch"' in device.snapshot() and shown_sysname(device) == "lab-switch"


# --- 5320: virtual-router with the Switch Engine flags -------------------------------------------------------------

class SwitchEngineVrExos(ControlExos):
    """The port-control fake with the real 5320 show virtual-router (11-character flags, no VR-Mgmt)."""

    def __init__(self, user_flags):
        super().__init__()
        self.user_flags = user_flags

    def check_query_status(self, command):
        if command != "show virtual-router":
            return super().check_query_status(command)
        rows = "".join("%-37s %9d %12d    %-12s\n" % (name, 0, 0, self.user_flags) for name in sorted(self.vrs))
        text = VR_5320.replace("VR-Default                                    1           56    bopri-ORS46 \n",
                               "VR-Default                                    1           56    bopri-ORS46 \n" + rows)
        text = re.sub(r"(Total VRs\s+:\s+)\d+", lambda match: match[1] + str(2 + len(self.vrs)), text)
        text = re.sub(r"(Total User VRs\s+:\s+)\d+", lambda match: match[1] + str(len(self.vrs)), text)
        return 250, text


# The user VR row of Switch Engine is not in the live evidence: the 5320 stopped at the system rows. Both the
# ExtremeXOS layout of the L column and the 11-character layout without it are accepted.
@pytest.mark.parametrize("user_flags", ["--------UL46", "--------U46"])
def test_virtual_router_create_and_undo_read_the_switch_engine_list(tmp_path, user_flags):
    device = SwitchEngineVrExos(user_flags)
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="virtual-router", key="netops-tvr", op="create",
                                                  changes={}, request_id="vr-5320-0001"))
    assert device.vrs == {"netops-tvr"}
    returned(runtime, record)
    assert device.snapshot() == baseline and not device.vrs and not device.timers


# --- 4220: syslog severity critical ------------------------------------------------------------------------------

CRITICAL = "configure log target syslog 192.0.2.25 udp-port 514 vr VR-Mgmt local1 severity critical"
CRITICAL_ONLY = CRITICAL + " only"


class CriticalSyslogExos(ServiceExos):
    """4220 (33.7.1.6-patch1-32): the switch saves "severity critical" as "severity Critical only" and shows it as
    "Severity    : Critical (only)" (syslog-critical-cli-proof of the live test)."""

    def __init__(self):
        super().__init__("x440", "syslog-target")
        self.present = True
        self.critical = False

    def snapshot(self):
        text = super().snapshot()
        if self.critical:
            text = text.replace("severity Debug-Data", "severity Critical only")
        return text

    def _command(self, words, automatic):
        command = " ".join(words)
        if command in (CRITICAL, CRITICAL_ONLY):
            self.critical = True
            self.unsaved = True
            return True
        if command == SEVERITY_RESET:
            self.critical = False
        return super()._command(words, automatic)

    def check_query_status(self, command):
        status, text = super().check_query_status(command)
        if command == self.read and self.critical:
            text = re.sub(r"Severity    : \S+ \(through Critical\)", "Severity    : Critical (only)", text)
        return status, text


# Both inputs are the same level; the switch keeps "Critical only" for either. critical-only worked before 1.0.18
# (review of 1.0.18, finding 2) and critical is the input of the 4220 live test.
@pytest.mark.parametrize("severity", ["critical", "critical-only"])
def test_syslog_severity_critical_is_confirmed_and_undone(tmp_path, severity):
    device = CriticalSyslogExos()
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    key = SERVICE_SCENARIOS["syslog-target"][0]
    preview, record = confirmed(runtime, request(table="syslog-target", key=key, op="update",
                                                 changes={"severity": severity}))
    assert preview["commands"] == [CRITICAL_ONLY] and device.critical
    assert "severity Critical only" in device.snapshot()
    again = execute.preview(runtime, "sw", request(table="syslog-target", key=key, op="update",
                                                   changes={"severity": "critical"}, request_id="crit-again-0001"))
    assert again["result"] == "rejected" and "update changes nothing" in again["reasons"], again
    undo_preview, _ = returned(runtime, record)
    assert undo_preview["commands"] == [SEVERITY_RESET]
    assert device.snapshot() == baseline


# --- 4220 and X440: L3 VLAN with the OSPF Edge priority line -----------------------------------------------------

EDGE_HEADER = "#\n# Module ospf configuration.\n#\n"


class EdgeExos(G45Exos):
    """Switch Engine with the OSPF Edge license (4220 33.7.1.6-patch1-32, X440-G2 33.7.1.6-patch1-11): the switch
    writes configure ospf vlan <vlan> priority 0 by itself for a VLAN with IPv4 forwarding (vlan-l3-outside-object of
    the 4220 live test) and removes it with the VLAN or its forwarding."""

    def snapshot(self):
        text = super().snapshot()
        edge = "".join("configure ospf vlan %s priority 0\n" % name for name, state in self.l3.items() if state["fwd"])
        return text.replace("#\n# Module upm configuration.", EDGE_HEADER + edge + "#\n# Module upm configuration.")


@pytest.mark.parametrize("changes", [
    {"tag": 3993, "ipaddress": "198.51.100.1/24", "ipforwarding": "enabled"},
    {"tag": 3993, "ipaddress": "198.51.100.1/24", "ipforwarding": "enabled",
     "ipv6-address": "2001:db8:46::1/64", "ipforwarding-ipv6": "enabled"},
], ids=["ipv4", "dual-stack"])
def test_l3_vlan_create_with_forwarding_is_confirmed_beside_the_edge_priority_line(tmp_path, changes):
    device = EdgeExos()
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="create", changes=changes))
    assert "configure ospf vlan netops-tl3 priority 0" in device.snapshot()
    returned(runtime, record)
    assert device.snapshot() == baseline and "priority 0" not in device.snapshot()


def test_l3_vlan_with_the_edge_priority_line_is_deleted_and_returned(tmp_path):
    device = EdgeExos()
    device.vlans["netops-tl3"] = {"tag": "3993"}
    device.l3["netops-tl3"] = {"ipv4": "198.51.100.1/24", "fwd": True, "ipv6": [], "fwd6": False}
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="delete", changes={}))
    assert "netops-tl3" not in device.vlans
    returned(runtime, record)
    assert device.snapshot() == baseline


def test_l3_vlan_forwarding_enable_is_confirmed_beside_the_edge_priority_line(tmp_path):
    # turning IPv4 forwarding on is the plan that makes the switch write the line (4220 vlan-l3-outside-object)
    device = EdgeExos()
    device.vlans["netops-tl3"] = {"tag": "3993"}
    device.l3["netops-tl3"] = {"ipv4": "198.51.100.1/24", "fwd": False, "ipv6": [], "fwd6": False}
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    assert "priority 0" not in baseline
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="update",
                                                  changes={"ipforwarding": "enabled"}))
    assert "configure ospf vlan netops-tl3 priority 0" in device.snapshot()
    returned(runtime, record)
    assert device.snapshot() == baseline


class UnplannedEdgeExos(G45Exos):
    """A routed dual-stack VLAN whose OSPF Edge priority line appears or disappears with a change that does not turn
    IPv4 routing on or off (a changed IPv6 address or description), so the change does not explain the line (review
    of 1.0.18, finding 1). Admin adds or removes the first IPv6 address only with the VLAN (link-local address)."""

    def __init__(self, edge, trigger):
        super().__init__()
        self.vlans["netops-tl3"] = {"tag": "3993", "description": "edge test"}
        self.l3["netops-tl3"] = {"ipv4": "198.51.100.1/24", "fwd": True, "ipv6": ["2001:db8:46::1/64"], "fwd6": True}
        self.edge, self.trigger = edge, trigger

    def snapshot(self):
        text = super().snapshot()
        edge = "configure ospf vlan netops-tl3 priority 0\n" if self.edge != self.trigger(self) else ""
        return text.replace("#\n# Module upm configuration.", EDGE_HEADER + edge + "#\n# Module upm configuration.")


UNPLANNED = {
    "ipv6-address": ({"ipv6-address": "2001:db8:46::2/64"},
                     lambda device: "2001:db8:46::2/64" in device.l3["netops-tl3"]["ipv6"]),
    "description": ({"description": "edge test two"},
                    lambda device: device.vlans["netops-tl3"].get("description") == "edge test two"),
}


@pytest.mark.parametrize("edge", [False, True], ids=["line-appears", "line-disappears"])
@pytest.mark.parametrize("change", sorted(UNPLANNED))
def test_vlan_change_that_moves_the_edge_priority_line_is_not_confirmed(tmp_path, edge, change):
    changes, trigger = UNPLANNED[change]
    device = UnplannedEdgeExos(edge, trigger)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    assert ("configure ospf vlan netops-tl3 priority 0" in baseline) is edge
    change_request = request(table="vlan", key="netops-tl3", op="update", changes=changes)
    preview = execute.preview(runtime, "sw", change_request)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "sw", change_request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", (record["result"], record.get("reason"), steps(record))
    assert "configuration outside the planned object changed" in json.dumps(record)
    assert device.snapshot() == baseline


@pytest.mark.parametrize("change", sorted(UNPLANNED))
def test_vlan_change_that_keeps_the_edge_priority_line_is_confirmed(tmp_path, change):
    # the same changes are confirmed and undone when the line stays as it was
    changes, _trigger = UNPLANNED[change]
    device = UnplannedEdgeExos(True, lambda device: False)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="update", changes=changes))
    assert "configure ospf vlan netops-tl3 priority 0" in device.snapshot()
    if change == "ipv6-address":
        # the planned address replaces the original one, which undo returns
        assert device.l3["netops-tl3"]["ipv6"] == ["2001:db8:46::2/64"]
    returned(runtime, record)
    assert device.snapshot() == baseline
    assert device.l3["netops-tl3"]["ipv6"] == ["2001:db8:46::1/64"]


class DirectionEdgeExos(G45Exos):
    """The routed test VLAN netops-tl3 whose OSPF Edge priority line follows rule(IPv4 forwarding of the VLAN). The
    measured switch writes the line when forwarding goes on and removes it when forwarding goes off (EdgeExos);
    the inverted rule writes it when forwarding goes off and removes it when forwarding goes on, a direction that
    no live test measured and that the change does not explain (review of 1.0.18 r2, finding 1)."""

    def __init__(self, forwarding, rule):
        super().__init__()
        self.vlans["netops-tl3"] = {"tag": "3993"}
        self.l3["netops-tl3"] = {"ipv4": "198.51.100.1/24", "fwd": forwarding, "ipv6": [], "fwd6": False}
        self.rule = rule

    def snapshot(self):
        text = super().snapshot()
        state = self.l3.get("netops-tl3")
        edge = ("configure ospf vlan netops-tl3 priority 0\n"
                if "netops-tl3" in self.vlans and state is not None and self.rule(state["fwd"]) else "")
        return text.replace("#\n# Module upm configuration.", EDGE_HEADER + edge + "#\n# Module upm configuration.")


MEASURED, INVERTED, KEPT = (lambda fwd: fwd), (lambda fwd: not fwd), (lambda fwd: True)


@pytest.mark.parametrize("forwarding", ["enabled", "disabled"], ids=["enable-line-disappears", "disable-line-appears"])
def test_forwarding_change_that_moves_the_edge_priority_line_the_other_way_is_not_confirmed(tmp_path, forwarding):
    device = DirectionEdgeExos(forwarding == "disabled", INVERTED)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    assert ("configure ospf vlan netops-tl3 priority 0" in baseline) is (forwarding == "enabled")
    change_request = request(table="vlan", key="netops-tl3", op="update", changes={"ipforwarding": forwarding})
    preview = execute.preview(runtime, "sw", change_request)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "sw", change_request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", (record["result"], record.get("reason"), steps(record))
    assert "configuration outside the planned object changed" in json.dumps(record)
    assert device.snapshot() == baseline


@pytest.mark.parametrize("rule", [MEASURED, KEPT], ids=["line-follows", "line-stays"])
@pytest.mark.parametrize("forwarding", ["enabled", "disabled"])
def test_forwarding_change_that_keeps_or_follows_the_edge_priority_line_is_confirmed(tmp_path, forwarding, rule):
    # the line may appear when forwarding goes on, disappear when it goes off, or stay as it was
    device = DirectionEdgeExos(forwarding == "disabled", rule)
    runtime = runtime_for(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="vlan", key="netops-tl3", op="update",
                                                  changes={"ipforwarding": forwarding}))
    assert device.l3["netops-tl3"]["fwd"] is (forwarding == "enabled")
    assert ("configure ospf vlan netops-tl3 priority 0" in device.snapshot()) is rule(forwarding == "enabled")
    returned(runtime, record)
    assert device.snapshot() == baseline


class EdgeRoutingExos(RoutingExos):
    """The OSPF fake of 33.6.1.14 with the priority line that the 4220 kept for the routed test VLAN."""

    def snapshot(self):
        text = super().snapshot()
        line = "configure ospf vlan %s priority 0\n" % VLAN
        assert "# Module ospf configuration.\n#\n" in text
        return text.replace("# Module ospf configuration.\n#\n", "# Module ospf configuration.\n#\n" + line, 1)


def test_ospf_interface_and_process_accept_the_edge_priority_line(tmp_path):
    device = EdgeRoutingExos()
    runtime = runtime_for(tmp_path, device)
    runtime.config.limits["changes_per_device_per_hour"] = 10
    baseline = device.snapshot()
    records = [confirmed(runtime, routing_request(*item))[1] for item in (
        ("ospf-area", "create", f"ospf:{AREA}"),
        ("ospf-interface", "create", f"ospf:{VLAN}", {"area": AREA, "passive": "yes"}),
        ("ospf-interface", "update", f"ospf:{VLAN}", {"cost": 42}),
        ("ospf", "update", "ospf", {"admin-state": "enabled"}))]
    assert device.routing["ospf"] == "enabled"
    for record in reversed(records):
        returned(runtime, record)
    assert device.snapshot() == baseline


# --- 5320: OSPF without an interface in routing mode --------------------------------------------------------------

class UnroutedOspfExos(RoutingExos):
    """The OSPF fake without IPv4 forwarding on its VLAN: no IP interface in routing mode (5320 live test)."""

    def snapshot(self):
        return super().snapshot().replace("enable ipforwarding vlan %s\n" % VLAN, "")


def test_ospf_enable_without_a_routed_interface_is_refused_before_any_write(tmp_path):
    device = UnroutedOspfExos()
    runtime = runtime_for(tmp_path, device)
    result = execute.preview(runtime, "sw", routing_request("ospf", "update", "ospf", {"admin-state": "enabled"}))
    assert result["result"] == "rejected" and result["reason_codes"] == ["exos_routing_scope"]
    assert "routing mode" in result["reasons"][0]
    assert not device.applied_blocks


class UserVrOspfExos(RoutingExos):
    """The routed OSPF test VLAN created in the user VR test-vr (saved in module vlan as create vr "test-vr"
    local-only and create vlan "NAME" vr test-vr, as exos_vlan_vr documents): VR-Default has no IPv4 interface in
    routing mode (review of 1.0.18, finding 3)."""

    def snapshot(self):
        text = super().snapshot()
        line, header = 'create vlan "%s"\n' % VLAN, "# Module vlan configuration.\n#\n"
        assert line in text and header in text
        text = text.replace(line, "", 1)
        return text.replace(header, header + 'create vr "test-vr" local-only\ncreate vlan "%s" vr test-vr\n' % VLAN, 1)


def test_ospf_enable_with_a_routed_interface_only_in_a_user_vr_is_refused_before_any_write(tmp_path):
    device = UserVrOspfExos()
    assert "enable ipforwarding vlan %s\n" % VLAN in device.snapshot()
    runtime = runtime_for(tmp_path, device)
    result = execute.preview(runtime, "sw", routing_request("ospf", "update", "ospf", {"admin-state": "enabled"}))
    assert result["result"] == "rejected" and result["reason_codes"] == ["exos_routing_scope"], result
    assert "routing mode" in result["reasons"][0] and "VR-Default" in result["reasons"][0]
    assert not device.applied_blocks


class NamedOspfVrExos(UnroutedOspfExos):
    """The only routed VLAN of VR-Default is named ospf (the test VLAN netops-ospf has no forwarding) and a user VR
    names the protocol ospf in module vlan (configure vr test-vr add protocol ospf; the line is not from a live
    output). With assigned, the VLAN ospf is put into test-vr instead (configure vr test-vr add vlan ospf, the
    assignment syntax that outside_default_vr reads; not from a live output). Review of 1.0.18 r2, finding 2."""

    def __init__(self, assigned):
        super().__init__()
        self.vlans["ospf"] = {"tag": "3994"}
        self.l3["ospf"] = {"ipv4": "198.51.100.1/24", "fwd": True, "ipv6": [], "fwd6": False}
        self.assigned = assigned

    def snapshot(self):
        text, header = super().snapshot(), "# Module vlan configuration.\n#\n"
        assert header in text and "enable ipforwarding vlan ospf\n" in text
        lines = 'create vr "test-vr" local-only\nconfigure vr test-vr add protocol ospf\n'
        if self.assigned:
            lines += "configure vr test-vr add vlan ospf\n"
        return text.replace(header, header + lines, 1)


def test_ospf_enable_with_a_vlan_named_like_a_protocol_of_a_user_vr_is_ready(tmp_path):
    device = NamedOspfVrExos(assigned=False)
    runtime = runtime_for(tmp_path, device)
    result = execute.preview(runtime, "sw", routing_request("ospf", "update", "ospf", {"admin-state": "enabled"}))
    assert result["result"] == "ready", result
    assert not device.applied_blocks


def test_ospf_enable_with_the_vlan_assigned_to_a_user_vr_is_refused_before_any_write(tmp_path):
    device = NamedOspfVrExos(assigned=True)
    runtime = runtime_for(tmp_path, device)
    result = execute.preview(runtime, "sw", routing_request("ospf", "update", "ospf", {"admin-state": "enabled"}))
    assert result["result"] == "rejected" and result["reason_codes"] == ["exos_routing_scope"], result
    assert "VR-Default" in result["reasons"][0]
    assert not device.applied_blocks


def test_ospfv3_enable_keeps_working_without_an_ipv4_routed_interface(tmp_path):
    # measured on 5320: enabling OSPFv3 passed while OSPFv2 was refused
    device = UnroutedOspfExos()
    runtime = runtime_for(tmp_path, device)
    result = execute.preview(runtime, "sw", routing_request("ospf", "update", "ospfv3", {"admin-state": "enabled"}))
    assert result["result"] == "ready", result


# --- 4220: MAC network login with the inherited RADIUS state ------------------------------------------------------

class InheritedRadiusExos(AaaExos):
    """4220 (33.7.1.6-patch1-32) prints "Netlogin RADIUS: disabled *" before network login is configured (netlogin-
    global-create-before of the live test); the legend says "*" marks a global value in use."""

    def check_query_status(self, command):
        status, text = super().check_query_status(command)
        if command == "show radius netlogin":
            text = text.replace("Netlogin RADIUS: disabled\n", "Netlogin RADIUS: disabled *\n")
        return status, text


def test_netlogin_mac_create_and_undo_read_the_inherited_radius_state(tmp_path):
    device = InheritedRadiusExos()
    assert "Netlogin RADIUS: disabled *" in device.check_query_status("show radius netlogin")[1]
    runtime = aaa_runtime(tmp_path, device)
    baseline = device.snapshot()
    record, _preview = approved(runtime, change("netlogin-mac", "mac", "create", {"vlan": "e19-nl", "radius": "enabled"}, 1))
    assert record["result"] == "confirmed", (steps(record), record.get("reason"))
    undo, _ = undone(runtime, record)
    assert undo["result"] == "confirmed", undo.get("reason")
    assert device.snapshot() == baseline


# --- 4220 and X440: model in firmware_support of a confirmed change ------------------------------------------------

def test_confirmed_mcp_change_names_the_model_like_its_preview(monkeypatch, tmp_path):
    device = SavedSwitchEngine("4220")
    setup(monkeypatch, tmp_path, device, firmware=device.firmware)
    preview, applied = preview_apply(device, args("vlan", {"tag": 3999}, key="test-vlan", op="create",
                                                  request_id="swe-model-3999"))
    assert preview["firmware_support"]["model"] == MODELS["4220"]
    assert applied["firmware_support"]["model"] == MODELS["4220"]
    assert applied["firmware_support"]["status"] == preview["firmware_support"]["status"]
    # the MCP reply of the undo names the model as well (review of 1.0.18, non-blocking note on V7)
    base = {"change_id": applied["change_id"], "reason": "return the model test VLAN"}
    check = call("admin_undo_preview", base)
    assert check["result"] == "ready", check
    undone = call("admin_undo", dict(base, expected_plan_sha256=check["plan_sha256"]))
    assert undone["result"] == "confirmed", undone
    assert undone["firmware_support"]["model"] == MODELS["4220"]
    assert undone["firmware_support"]["status"] == preview["firmware_support"]["status"]


# --- X440: flood limit with a QoS profile that the switch does not have ---------------------------------------------

def test_flood_limit_with_a_missing_qos_profile_is_refused_before_any_write(tmp_path):
    device = ControlExos()
    runtime = make_runtime(tmp_path, device)
    result = execute.preview(runtime, "sw", request(table="port-flood-limit", key="5", op="update",
                                                    changes={"broadcast": 1000, "qosprofile": "qp2"}))
    assert result["result"] == "rejected" and result["reason_codes"] == ["exos_port_control_scope"]
    assert "QP2 does not exist" in result["reasons"][0]
    assert not device.applied_blocks and not device.flood


class CreatedQosExos(ControlExos):
    def snapshot(self):
        return super().snapshot().replace("configure vlan default delete ports all\n",
                                          'create qosprofile "QP2"\nconfigure vlan default delete ports all\n', 1)


def test_flood_limit_with_a_created_qos_profile_is_confirmed_and_undone(tmp_path):
    device = CreatedQosExos()
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="port-flood-limit", key="5", op="update",
                                                  changes={"broadcast": 1000, "qosprofile": "qp2"}))
    assert device.flood["5"] == {"broadcast": "1000", "qosprofile": "qp2"}
    returned(runtime, record)
    assert device.snapshot() == baseline


# --- 5320 and 4220: undo with the endpoint_impact of the approved change -------------------------------------------

def test_undo_accepts_the_endpoint_impact_of_the_approved_change(tmp_path):
    device = ControlExos()
    runtime = make_runtime(tmp_path, device)
    baseline = device.snapshot()
    _preview, record = confirmed(runtime, request(table="inline-power-port", key="2", op="update",
                                                  changes={"priority": "high", "operator-limit": 15400},
                                                  endpoint_impact="2"))
    other = outcome(execute.preview_undo, runtime, record["change_id"], "return the live test change", issue=True,
                    endpoint_impact="3")
    assert other["result"] == "rejected"
    returned(runtime, record, endpoint_impact="2")
    assert device.snapshot() == baseline


# --- X440: restore preview of a file that is not selected ---------------------------------------------------------

class SilentDifferenceBoot(FakeExosBoot):
    """X440-G2 (33.7.1.6-patch1-11): the one-shot show configuration difference primary answered nothing although
    primary.cfg differed from the running configuration (an interactive session listed 17 changed lines)."""

    def _plain_difference(self, name):
        return "" if name == "primary" else super()._plain_difference(name)


def test_restore_preview_does_not_call_an_empty_answer_for_another_file_identical(tmp_path, monkeypatch):
    # primary.cfg lacks the VLAN DATA of the running configuration, yet the switch answers the comparison with nothing
    switch = SilentDifferenceBoot()
    switch.files["primary.cfg"] = ([line for line in switch.running if "DATA" not in line], saved_xml(marker="   "))
    assert switch.files["primary.cfg"][0] != switch.running
    assert switch._difference("primary") != "" and switch._plain_difference("primary") == ""
    monkeypatch.setattr(backup_exos, "read_saved", switch.read_saved)
    runtime = maintenance_runtime(tmp_path, switch)
    device = runtime.config.devices["sw"]
    assert switch.config_selected == "site-a.cfg"
    other = exos_restore.run(runtime, device, "primary.cfg")["difference"]
    # 1.0.18 (2026-12-06): the comparison is read with | count, complete with its line count, so it shows the change
    assert other["identical"] is False and other["changed_lines"] > 0
    assert "warning" not in other
    selected = exos_restore.run(runtime, device, "site-a.cfg")["difference"]
    assert selected == {"changed_lines": 0, "lines": [], "identical": True}
    assert not switch.writes
