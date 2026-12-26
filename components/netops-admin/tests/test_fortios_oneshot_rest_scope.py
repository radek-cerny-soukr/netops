"""FortiSwitch one-shot actions through FortiOS bind only the configuration they decide on (NetOps 1.0.20).

A FortiGate with a live quarantine (an automation stitch or IoC writes `user quarantine` targets, `qtn.mac_*` firewall
addresses and the members of the `QuarantinedDevices` group every few minutes) refused every port bounce and PoE cycle
with plan_changed: the rest digest of the plan covered the whole configuration. The rest digest of a one-shot action
covers the sections of fortios.ONESHOT_SECTIONS (plan field rest_scope); the port check itself runs again on fresh
reads before the write.

The simulated lab is the FortiGate-60F 7.6.9 with its FortiSwitch 108E of test_fortios_port_guard. The quarantine
sections are real 60F 7.6.9 answers (fixtures/mgmt-path/fortios/7.6.9/fg60f__*quarantine*, PROVENANCE.md): the empty
`user quarantine` of the baseline, the target and the objects FortiOS creates with it, and the state after the target
is deleted.
"""
from __future__ import annotations

import pytest

from test_execute import make_runtime, request as address_request
from test_fortios_oneshot import runtime_for
from test_fortios_port_guard import LAB, LabSwitch, request
from test_port_guard import enforcing

from netops_admin import plugin_host
from netops_admin import engine, execute, gate
from netops_core.plugins.ft.plan import fortios
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.errors import Rejected
from fake_fortios import FakeFortiOS
from test_fortios_switch_ports import ManagedSwitch
from test_fortios_switch_vlans import ask

REST_SCOPE = plugin_host.family_layer("fortios", "plan.state_fortinet").REST_SCOPE


def lab(name):
    return (LAB / name).read_text()


def address_stanzas(*names):
    """The captured `qtn.mac_*` stanzas of `show firewall address | grep -A 6 qtn` named by names."""
    text = lab("fg60f__show-firewall-address-grep-qtn.txt")
    stanzas = text.split("    edit ")[1:]
    picked = ["    edit " + stanza.replace("end\n", "") for stanza in stanzas
              if any(stanza.startswith(f'"{name}"') for name in names)]
    assert len(picked) == len(names)
    return "".join(picked)


DUMMY = "qtn.mac_00:00:00:00:00:00"
TARGET = "qtn.mac_00:00:5e:00:53:01"


def quarantine_text(state):
    """(user quarantine section, qtn address stanzas, addrgrp section) of a quarantine state of the 60F."""
    group = lab("fg60f__show-full-configuration-addrgrp-quarantineddevices.txt")
    if state == "baseline":
        return lab("fg60f__show-user-quarantine-empty.txt"), "", ""
    if state == "target":
        # the member line captured with the target (fg60f__show-firewall-addrgrp-grep-qtn.txt) in the captured group
        members = lab("fg60f__show-firewall-addrgrp-grep-qtn.txt").splitlines()[0]
        group = group.replace(f'        set member "{DUMMY}"', members)
        return lab("fg60f__show-user-quarantine-target.txt"), address_stanzas(TARGET, DUMMY), group
    assert state == "deleted"
    return lab("fg60f__show-user-quarantine-after-delete.txt"), address_stanzas(DUMMY), group


class QuarantineSwitch(LabSwitch):
    """The lab FortiGate with the quarantine sections of the 60F in one of its captured states."""

    def __init__(self):
        super().__init__()
        self.quarantine = "baseline"
        self.extra_sections = ""

    def snapshot(self):
        section, addresses, group = quarantine_text(self.quarantine)
        text = super().snapshot()
        text = text.replace("config firewall address\n", "config firewall address\n" + addresses, 1)
        return text.replace("config firewall policy\n", section + group + self.extra_sections
                            + "config firewall policy\n", 1)


def approve(runtime, switch, action="port-bounce"):
    warn = exec_fortios.preview(runtime, "lab", action, request(switch))
    assert warn["result"] == "ready", warn
    modes = enforcing(warn)
    with gate.use(modes):
        preview = exec_fortios.preview(runtime, "lab", action, request(switch))
    assert preview["result"] == "ready", preview
    return modes, preview


def bounce(runtime, switch, modes, preview):
    with gate.use(modes):
        return exec_fortios.apply(runtime, "lab", "port-bounce", request(switch),
                                  expected_plan_sha256=preview["plan_sha256"])


# --- the digest -----------------------------------------------------------------------------------------------------

def test_quarantine_fixtures_parse_as_the_sections_they_were_read_from():
    switch = QuarantineSwitch()
    switch.quarantine = "target"
    snapshot = fortios.load(switch.snapshot(), None, requests=plugin_host.host().request)
    assert set(snapshot.entries("firewall address")) >= {TARGET, DUMMY}
    assert list(snapshot.entries("firewall addrgrp")["QuarantinedDevices"].values("member")) == [DUMMY, TARGET]
    assert "user quarantine" in snapshot.root.sub
    assert not fortios.oneshot_section("user quarantine") and not fortios.oneshot_section("firewall address")
    assert not fortios.oneshot_section("firewall addrgrp") and not fortios.oneshot_section("switch-controller quarantine")
    for name in (fortios.MANAGED_SWITCH, "system interface", "system zone", fortios.PHASE1_TABLE, "router static",
                 "router policy", "router bgp", "system sdwan", "system ha", "system admin", "system accprofile"):
        assert fortios.oneshot_section(name), name


def _digests(switch):
    snapshot = fortios.load(switch.snapshot(), None, requests=plugin_host.host().request)
    return (snapshot.rest_digest(fortios.SWITCH_BOUNCE, switch.key, oneshot_scope=True),
            snapshot.rest_digest(fortios.SWITCH_BOUNCE, switch.key))


@pytest.mark.parametrize("state", ["target", "deleted"])
def test_the_quarantine_changes_only_the_full_rest_digest(state):
    switch = QuarantineSwitch()
    scoped, full = _digests(switch)
    switch.quarantine = state
    assert _digests(switch)[0] == scoped
    assert _digests(switch)[1] != full


# the changes the scoped digest must keep seeing: the port, a VLAN on the FortiLink, the FortiLink, a LAG on the
# switch, the management path (IPsec tunnel, static route, SD-WAN, HA management interface) and the write account
SECTION_CHANGES = {
    "port": ("port_lines", '                set vlan "quarantine"\n'),
    "port-lldp-profile": ("port_lines", '                set lldp-profile "default-auto-isl"\n'),
    "fortilink-vlan": ("extra_interfaces",
                       '    edit "vlan30"\n        set vdom "root"\n        set interface "fortilink"\n'
                       '        set vlanid 30\n    next\n'),
    "fortilink": ("extra_interfaces", '    edit "fortilink2"\n        set vdom "root"\n        set fortilink enable\n'
                                      '    next\n'),
    "ipsec-tunnel": ("phase1", '    edit "VPN-X"\n        set interface "wan2"\n        set remote-gw 203.0.113.200\n'
                               '    next\n'),
    "static-route": ("extra_sections", 'config router static\n    edit 7\n        set dst 203.0.113.0 255.255.255.0\n'
                                       '        set gateway 192.0.2.254\n        set device "_default"\n    next\nend\n'),
    "sdwan": ("extra_sections", 'config system sdwan\n    set status enable\nend\n'),
    "ha-management": ("extra_sections", 'config system ha\n    set ha-mgmt-status enable\nend\n'),
    "accprofile": ("extra_sections", 'config system accprofile\n    edit "netops-write"\n        set wifi read\n'
                                     '    next\nend\n'),
}


def _change(switch, case):
    field, text = SECTION_CHANGES[case]
    if field == "port_lines":
        switch.port_lines += text
    else:
        setattr(switch, field, getattr(switch, field) + text)


@pytest.mark.parametrize("case", sorted(SECTION_CHANGES))
def test_the_scoped_digest_sees_every_section_the_action_decides_on(case):
    switch = QuarantineSwitch()
    scoped, _ = _digests(switch)
    _change(switch, case)
    assert _digests(switch)[0] != scoped


def test_a_lag_on_the_managed_switch_changes_the_scoped_digest():
    switch = QuarantineSwitch()
    scoped, _ = _digests(switch)
    original = switch.port_config

    def with_trunk():
        return original().replace('            edit "port10"\n',
                                  '            edit "trunk1"\n                set type trunk\n'
                                  '                set members "port9" "port10"\n            next\n'
                                  '            edit "port10"\n', 1)

    switch.port_config = with_trunk
    assert _digests(switch)[0] != scoped


# --- (a) the quarantine changes between the preview and the apply: confirmed ----------------------------------------

@pytest.mark.parametrize("change", [("baseline", "target"), ("target", "deleted"), ("baseline", "deleted")])
def test_a_quarantine_entry_written_between_preview_and_apply_does_not_change_the_bounce(tmp_path, change):
    switch = QuarantineSwitch()
    switch.quarantine = change[0]
    runtime = runtime_for(tmp_path, switch)
    modes, preview = approve(runtime, switch)
    switch.quarantine = change[1]
    result = bounce(runtime, switch, modes, preview)
    assert result["result"] == "confirmed", result
    assert result["plan"]["plan_sha256"] == preview["plan_sha256"]
    assert result["plan"][REST_SCOPE] == fortios.ONESHOT_REST_SCOPE
    assert len(switch.applied_blocks) == 2 and switch.admin == "up"
    assert "postcheck_passed" in [step["step"] for step in result["steps"]]


def test_a_quarantine_entry_written_during_the_bounce_keeps_the_postcheck(tmp_path):
    switch = QuarantineSwitch()
    runtime = runtime_for(tmp_path, switch)
    modes, preview = approve(runtime, switch)
    original = switch._run

    def stitch_fires(lines, automatic=False):
        # the stitch quarantines a MAC address while the port is down
        switch.quarantine = "target"
        return original(lines, automatic)

    switch._run = stitch_fires
    result = bounce(runtime, switch, modes, preview)
    assert result["result"] == "confirmed", result
    assert "postcheck_passed" in [step["step"] for step in result["steps"]]
    # the record keeps a scoped plan: verify of the confirmed state with the quarantine still matches
    verdict = engine.verify(result["plan"], switch.snapshot().encode(), expect="before")
    assert verdict["result"] == "match", verdict


def test_the_check_still_runs_on_the_fresh_reads_of_the_apply(tmp_path):
    """The narrower digest skips no port check: the quarantine changes and the management path moves onto the port;
    the apply refuses on the fresh reads with port_management_path, not with a stale ready."""
    from test_fortios_port_guard import PEER, PEER_MAC

    switch = QuarantineSwitch()
    runtime = runtime_for(tmp_path, switch)
    modes, preview = approve(runtime, switch)
    switch.quarantine = "target"
    switch.session_from(PEER)
    switch.learn(PEER, PEER_MAC, "_default", "port2")
    with pytest.raises(Rejected) as caught:
        bounce(runtime, switch, modes, preview)
    assert caught.value.reason_codes == ["port_management_path"]
    assert switch.applied_blocks == []


# --- (b) a change of the port, a VLAN, a LAG, the FortiLink or the management path: plan_changed --------------------

@pytest.mark.parametrize("case", ["port", "port-lldp-profile", "fortilink-vlan", "fortilink", "ipsec-tunnel",
                                  "static-route", "sdwan"])
def test_a_change_the_action_decides_on_between_preview_and_apply_is_plan_changed(tmp_path, case):
    switch = QuarantineSwitch()
    runtime = runtime_for(tmp_path, switch)
    modes, preview = approve(runtime, switch)
    _change(switch, case)
    # the changed configuration alone passes the port check: the refusal is the approved plan, not the check
    with gate.use(modes):
        again = exec_fortios.preview(runtime, "lab", "port-bounce", request(switch))
    assert again["result"] == "ready", again
    assert again["plan_sha256"] != preview["plan_sha256"]
    with pytest.raises(Rejected) as caught:
        bounce(runtime, switch, modes, preview)
    assert caught.value.reason_codes == ["plan_changed"]
    assert switch.applied_blocks == []


def test_a_port_change_together_with_the_quarantine_is_plan_changed(tmp_path):
    switch = QuarantineSwitch()
    runtime = runtime_for(tmp_path, switch)
    modes, preview = approve(runtime, switch)
    switch.quarantine = "target"
    _change(switch, "port")
    with pytest.raises(Rejected) as caught:
        bounce(runtime, switch, modes, preview)
    assert caught.value.reason_codes == ["plan_changed"]
    assert switch.applied_blocks == []


def test_a_port_change_during_the_bounce_fails_the_postcheck(tmp_path):
    switch = QuarantineSwitch()
    runtime = runtime_for(tmp_path, switch)
    modes, preview = approve(runtime, switch)
    original = switch._run

    def someone_edits_the_port(lines, automatic=False):
        if not switch.port_lines:
            switch.port_lines = SECTION_CHANGES["port"][1]
        return original(lines, automatic)

    switch._run = someone_edits_the_port
    result = bounce(runtime, switch, modes, preview)
    assert result["result"] == "unknown", result
    assert "postcheck_failed" in [step["step"] for step in result["steps"]]


# --- (c) table operations keep the whole rest digest ----------------------------------------------------------------

class QuarantineFortiOS(FakeFortiOS):
    def __init__(self):
        super().__init__()
        self.quarantine = "baseline"

    def snapshot(self):
        section, addresses, group = quarantine_text(self.quarantine)
        text = super().snapshot()
        text = text.replace("config firewall address\n", "config firewall address\n" + addresses, 1)
        return text.replace("config firewall policy\n", section + group + "config firewall policy\n", 1)


class QuarantinePortTable(ManagedSwitch):
    """The FortiSwitch port table lab of test_fortios_switch_ports with the quarantine sections of the 60F."""

    def __init__(self):
        super().__init__()
        self.quarantine = "baseline"

    def snapshot(self):
        section, addresses, group = quarantine_text(self.quarantine)
        text = super().snapshot()
        text = text.replace("config firewall address\n", "config firewall address\n" + addresses, 1)
        return text.replace("config firewall policy\n", section + group + "config firewall policy\n", 1)


def test_a_port_table_change_with_a_changing_quarantine_stays_plan_changed(tmp_path):
    """The table switch-controller managed-switch/ports binds the whole rest as in 1.0.19: a quarantine entry written
    between its preview and apply is plan_changed, nothing written."""
    lab = QuarantinePortTable()
    runtime = make_runtime(tmp_path, lab)
    req = ask(changes={"vlan": "host02"})
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "ready", preview
    lab.quarantine = "target"
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert lab.applied_blocks == []


def test_a_port_table_change_with_an_unchanged_quarantine_is_confirmed_without_a_rest_scope(tmp_path):
    lab = QuarantinePortTable()
    lab.quarantine = "target"
    runtime = make_runtime(tmp_path, lab)
    req = ask(changes={"vlan": "host02"})
    preview = execute.preview(runtime, "lab", req)
    result = execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert REST_SCOPE not in result["plan"]


def test_an_address_create_with_a_changing_quarantine_keeps_its_former_binding(tmp_path):
    """An address create binds its object, commands and inverse, not the rest (as in 1.0.19): it is confirmed with
    the quarantine changed, and its plan has no rest scope."""
    device = QuarantineFortiOS()
    runtime = make_runtime(tmp_path, device)
    approved = address_request(request_id="req-scope-0001")
    ahead = execute.preview(runtime, "lab", approved)
    assert ahead["result"] == "ready", ahead
    device.quarantine = "target"
    record = execute.apply(runtime, "lab", approved, expected_plan_sha256=ahead["plan_sha256"])
    assert record["result"] == "confirmed", record
    assert record["plan"]["plan_sha256"] == ahead["plan_sha256"] and REST_SCOPE not in record["plan"]


def test_a_managed_switch_port_update_keeps_the_whole_rest_digest():
    switch = QuarantineSwitch()
    snapshot = fortios.load(switch.snapshot(), None, requests=plugin_host.host().request)
    before = snapshot.rest_digest(fortios.SWITCH_PORT, switch.key, switch_port_g18=True)
    switch.quarantine = "target"
    after = fortios.load(switch.snapshot(), None, requests=plugin_host.host().request).rest_digest(fortios.SWITCH_PORT, switch.key, switch_port_g18=True)
    assert before != after


# --- plans and records of 1.0.19 ------------------------------------------------------------------------------------

def test_a_record_of_a_plan_without_rest_scope_is_compared_over_the_whole_configuration(tmp_path):
    """A one-shot plan of 1.0.19 has no rest_scope and hashes the whole configuration outside the port: its record is
    compared as 1.0.19 compared it, so recover and status read it unchanged."""
    switch = QuarantineSwitch()
    runtime = runtime_for(tmp_path, switch)
    modes, preview = approve(runtime, switch)
    plan = bounce(runtime, switch, modes, preview)["plan"]
    snapshot = fortios.load(switch.snapshot(), None, requests=plugin_host.host().request)
    old = {name: value for name, value in plan.items() if name != REST_SCOPE}
    old["rest_sha256"] = snapshot.rest_digest(fortios.SWITCH_BOUNCE, switch.key)
    old["plan_sha256"] = engine.plan_digest(old)
    assert engine.verify(old, switch.snapshot().encode(), expect="before")["result"] == "match"
    switch.quarantine = "target"
    verdict = engine.verify(old, switch.snapshot().encode(), expect="before")
    assert verdict["result"] == "mismatch" and verdict["rest_matches"] is False
    assert engine.verify(plan, switch.snapshot().encode(), expect="before")["result"] == "match"


def test_a_preview_of_1_0_19_returns_plan_changed_at_the_apply(tmp_path):
    """The approved plan_sha256 of a 1.0.19 preview bound the whole rest: the same device previewed by 1.0.20 has
    another plan_sha256, so the apply asks for a new preview (CHANGELOG 1.0.20)."""
    switch = QuarantineSwitch()
    runtime = runtime_for(tmp_path, switch)
    modes, preview = approve(runtime, switch)
    plan = bounce(runtime, switch, modes, preview)["plan"]
    old = {name: value for name, value in plan.items() if name != REST_SCOPE}
    old["rest_sha256"] = fortios.load(switch.snapshot(), None, requests=plugin_host.host().request).rest_digest(fortios.SWITCH_BOUNCE, switch.key)
    assert engine.plan_digest(old) != plan["plan_sha256"]
    again = exec_fortios.request("port-bounce", "lab", switch.key, "test", "bounce", "port-fsw-2", switch.key)
    with gate.use(modes), pytest.raises(Rejected) as caught:
        exec_fortios.apply(runtime, "lab", "port-bounce", again, expected_plan_sha256=engine.plan_digest(old))
    assert caught.value.reason_codes == ["plan_changed"]


@pytest.mark.parametrize("value", ["fortios-oneshot/2", "", None])
def test_a_plan_with_another_rest_scope_is_refused(tmp_path, value):
    switch = QuarantineSwitch()
    runtime = runtime_for(tmp_path, switch)
    modes, preview = approve(runtime, switch)
    plan = dict(bounce(runtime, switch, modes, preview)["plan"], rest_scope=value)
    with pytest.raises(Rejected, match="rest scope"):
        engine.verify(plan, switch.snapshot().encode(), expect="before")


def test_a_rest_scope_on_a_table_plan_is_refused(tmp_path):
    device = QuarantineFortiOS()
    runtime = make_runtime(tmp_path, device)
    approved = address_request(request_id="req-scope-0003")
    ahead = execute.preview(runtime, "lab", approved)
    record = execute.apply(runtime, "lab", approved, expected_plan_sha256=ahead["plan_sha256"])
    plan = dict(record["plan"], rest_scope=fortios.ONESHOT_REST_SCOPE)
    with pytest.raises(Rejected, match="rest scope"):
        engine.verify(plan, device.snapshot().encode(), expect="after")


def test_a_poe_cycle_plan_is_scoped_too():
    switch = QuarantineSwitch()
    snapshot = fortios.load(switch.snapshot(), None, requests=plugin_host.host().request)
    scoped = snapshot.rest_digest(fortios.SWITCH_POE_CYCLE, switch.key, oneshot_scope=True)
    switch.quarantine = "target"
    assert fortios.load(switch.snapshot(), None, requests=plugin_host.host().request).rest_digest(
        fortios.SWITCH_POE_CYCLE, switch.key, oneshot_scope=True) == scoped
    assert engine._normalizer().FORTIOS_ONESHOT_TABLES == (fortios.SWITCH_BOUNCE, fortios.SWITCH_POE_CYCLE)
