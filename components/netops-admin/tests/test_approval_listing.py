"""netops admin approve --list shows what a person approves: the planned commands and the difference, on every platform.

Each preview is made by the product through the MCP tool of a simulated device; the operator command reads it back.
"""
from __future__ import annotations

import json
import re

import pytest

pytest.importorskip("fastmcp")

import netops_admin.config  # noqa: E402
from netops_admin import approval, enrollment, mcp_server  # noqa: E402
from netops_admin.config import ADMIN_PLATFORMS  # noqa: E402

import test_fabric_engine_mcp_workflows as fabric  # noqa: E402
import test_linux_admin as linux  # noqa: E402
import test_ruckus_wireless_wlans as ruckus  # noqa: E402
import test_zoneflex_admin as zf  # noqa: E402
import oneshot_endpoint_replay as endpoints  # noqa: E402
import test_eos_eos_port_maintenance as eos  # noqa: E402
import test_exos_oneshot_endpoints as exos  # noqa: E402
import test_fortios_oneshot as fortios  # noqa: E402
import test_ios_ios_port_maintenance as ios  # noqa: E402
import test_ios_xe_port_maintenance as iosxe  # noqa: E402
import test_junos_junos_port_maintenance as junos  # noqa: E402
import test_nxos_oneshot_endpoints as nxos  # noqa: E402
from fake_eos import FakeEos  # noqa: E402
from fake_junos import FakeJunos  # noqa: E402
from fake_ruckus import FakeRuckus  # noqa: E402
from test_admin_approval import (  # noqa: E402,F401
    enforced, maintenance, maintenance_enforced, operator, pair_enforced)
from test_fabric_engine_mcp_workflows import admin  # noqa: E402,F401
from test_fortios_maintenance import bench, request as maintenance_request  # noqa: E402,F401
from test_linux_admin import enrolled, fake, runtime  # noqa: E402,F401
from test_mcp_server import call  # noqa: E402
from test_plan_required_every_table import CASES  # noqa: E402
from test_zoneflex_admin import zoneflex  # noqa: E402,F401

SECRET = "FictitiousNtpKey77"
FLAT_FIELDS = ("platform", "firmware", "table", "op", "key", "commands", "predicted", "return_mechanism",
               "operation", "steps", "firmware_support")


@pytest.fixture
def listed(monkeypatch, enforced, capsys):  # noqa: F811
    """preview(runtime, tool, body) -> (the MCP answer, the summary netops admin approve --list prints for it)."""
    def run(context, tool, body):
        monkeypatch.setattr(mcp_server, "configured_runtime", lambda: context)
        monkeypatch.setattr(netops_admin.config, "load_config", lambda path: context.config)
        answer = call(tool, body)
        assert answer["result"] == "ready", answer
        code, output = operator(capsys, "approve", "--list")
        shown, = [item for item in output["previews"] if item["preview_id"] == answer["approval"]["preview_id"]]
        assert code == 0
        return answer, shown["summary"]
    return run


def request_body(name, item):
    body = {"device": name, "table": item.table, "op": item.op, "key": item.key, "changes": item.changes,
            "reason": "approved change", "user_request": "change the device", "request_id": "req-listing-0001"}
    if item.endpoint_impact is not None:
        body["endpoint_impact"] = item.endpoint_impact
    return json.loads(json.dumps(body, default=dict))


def planned(document):
    """Every non-empty list of commands of the forward change, at any depth."""
    found = []
    if isinstance(document, dict):
        for name, value in document.items():
            if name in ("commands", "reload") and isinstance(value, list) and value:
                found.append(value)
            elif name not in ("inverse", "restore_reload"):
                found.extend(planned(value))
    elif isinstance(document, list):
        for value in document:
            found.extend(planned(value))
    return found


def fabric_runtime(admin):  # noqa: F811
    context, wire, _ = admin
    enrollment.run(context, "example", None, fabric_engine=True)
    return context, wire


@pytest.mark.parametrize("case", list(CASES.values()), ids=list(CASES))
def test_flat_previews_list_their_commands_and_nothing_else(tmp_path, monkeypatch, listed, case):
    _device, context, name, item = case(tmp_path, monkeypatch)
    check_flat(listed, context, request_body(name, item))


def test_ruckus_unleashed_lists_its_commands(tmp_path, listed):
    check_flat(listed, ruckus.make_runtime(tmp_path, FakeRuckus()), request_body("ap", ruckus.request()))


def test_ruckus_zoneflex_lists_its_commands(zoneflex, listed):  # noqa: F811
    context, _ap, _clock = zf.enrolled(zoneflex)
    check_flat(listed, context, request_body("ap", zf.request()))


def check_flat(listed, context, body):
    answer, summary = listed(context, "admin_preview", body)
    assert answer["commands"] and "plan" not in answer
    assert summary.pop("request") == {name: value for name, value in body.items() if name != "request_id"}
    assert summary == {name: answer[name] for name in FLAT_FIELDS if name in answer}


def test_every_admin_platform_has_a_listing_case():
    names = {"ios-interface": "ios", "iosxe-interface": "iosxe"}
    flat = {names.get(name, name.split("-")[0]) for name in CASES}
    assert flat | {"ruckus", "ruckus_zoneflex", "fabric_engine", "linux"} == set(ADMIN_PLATFORMS)


def test_fabric_engine_change_lists_commands_and_diff(admin, listed):  # noqa: F811
    context, wire = fabric_runtime(admin)
    wire.running = fabric.fixture("running-derived")
    answer, summary = listed(context, "admin_preview", fabric.vlan_body())
    plan = answer["plan"]
    assert summary["commands"] == plan["commands"] == ['vlan create 3999 name "Guarded" type port-mstprstp 0']
    assert summary["diff"] == plan["diff"] and any("vlan create 3999" in line for line in summary["diff"])
    assert (summary["platform"], summary["table"], summary["op"], summary["key"]) == (
        "fabric_engine", "vlan", "create", "3999")
    assert summary["inverse"] == plan["inverse"] and summary["inverse"]
    complete(plan, summary)


def test_fabric_engine_save_lists_the_startup_diff_without_the_secret(admin, listed, tmp_path):  # noqa: F811
    context, wire = fabric_runtime(admin)
    wire.running = wire.running.replace(b"end\n", b"ntp authentication-key 1 md5 %s\nend\n" % SECRET.encode())
    answer, summary = listed(context, "admin_preview", fabric.save_body())
    assert summary["commands"] == answer["plan"]["commands"] == [fabric.fabric_engine_save.COMMAND]
    assert summary["diff"] == answer["plan"]["diff"]
    assert "+ ntp authentication-key 1 md5 <REDACTED>" in summary["diff"]
    assert any(line.startswith("+ vlan create 3999") for line in summary["diff"])
    # what is overwritten, the other boot file and that the save has no way back
    plan = answer["plan"]
    assert summary["selected"] == plan["selected"] and summary["selected"].endswith(".cfg")
    assert summary["backup"] == plan["backup"] and summary["backup"]
    assert summary["rollback_evidence"] == plan["rollback_evidence"] == fabric.fabric_engine_save.NO_UNDO
    complete(plan, summary)
    assert SECRET not in json.dumps(summary)
    stored = context.store.root / "approvals" / (answer["approval"]["preview_id"] + ".json")
    assert SECRET not in stored.read_text()


def test_a_fabric_engine_save_over_the_limit_keeps_the_target_and_that_it_has_no_undo(
        admin, listed, monkeypatch):  # noqa: F811
    context, _wire = fabric_runtime(admin)
    monkeypatch.setattr(approval, "MAX_SUMMARY_BYTES", 100)
    answer, summary = listed(context, "admin_preview", fabric.save_body())
    assert summary["truncated"] is True
    for name in ("selected", "backup", "rollback_evidence"):
        assert summary[name] == answer["plan"][name]


# the plan fields the listing leaves out: hashes and versions of the plan format, the readback and audit details
# (the whole preview has them), and what the listing shows elsewhere (the device, the request, plan_sha256). A new
# plan field must be listed or named here.
NOT_LISTED = {
    "format", "admin_version", "device", "devices", "plan_sha256", "snapshot_input", "audit_coverage", "family",
    "startup_sha256", "running_sha256", "vist_readback", "peers",
    "changes", "before_sha256", "after_sha256", "expect", "netplan_files_sha256", "netplan_pending",
    "other_files_sha256", "rsyslog_config",
    "before", "configuration_checksum", "gates",
}


def complete(plan, summary):
    missing = {name for name, value in plan.items() if value is not None} - set(summary) - NOT_LISTED
    assert not missing, missing
    assert all(summary[name] == plan[name] for name in set(summary) & set(plan) - {"peers"})


def test_fabric_engine_pair_lists_commands_and_diff_of_both_peers(pair_enforced, listed):  # noqa: F811
    _lab, context, body, names = pair_enforced
    answer, summary = listed(context, "admin_fabric_engine_pair_preview", body)
    assert [peer["device"] for peer in summary["peers"]] == list(names)
    for shown, peer in zip(summary["peers"], answer["plan"]["peers"], strict=True):
        assert shown["commands"] == peer["commands"] and shown["commands"]
        assert shown["diff"] == peer["diff"] and shown["diff"]
        assert shown["boot"] == peer["boot"] and shown["timer_minutes"] and shown["inverse"] == peer["inverse"]
        complete(peer, {**summary, **shown})
    complete(answer["plan"], summary)
    assert planned(summary) == planned(answer["plan"])


def test_fortios_maintenance_lists_its_commands(maintenance_enforced, capsys):  # noqa: F811
    answer = maintenance("restart", maintenance_request())
    assert answer["result"] == "ready", answer
    _code, output = operator(capsys, "approve", "--list")
    summary = output["previews"][0]["summary"]
    assert summary["commands"] == answer["plan"]["commands"] and summary["commands"]
    assert summary["op"] == "restart"
    assert summary["return_note"] and summary["rescue"] and summary["evidence"][0]["backup_sha256"]
    assert summary["inventory"][0]["device"] == "gate"
    complete(answer["plan"], summary)


def test_linux_lists_its_commands_and_drop_in(runtime, listed):  # noqa: F811
    item = linux.request("ip-address", "create", "eth1:192.0.2.20/24")
    answer, summary = listed(runtime, "admin_preview", request_body(linux.DEVICE, item))
    plan = answer["plan"]
    assert summary["reload"] == plan["reload"] == ["netplan generate", "netplan apply"]
    assert summary["file"] == plan["file"]
    assert summary["drop_in"] == plan["drop_in"] and "192.0.2.20/24" in json.dumps(summary["drop_in"]["after"])
    assert summary["safeguard"]["on_active_seconds"] and summary["prechecks"]
    complete(plan, summary)


def netplan_applied(fake, name, document):  # noqa: F811
    path = fake.path("/etc/netplan/" + name)
    path.write_bytes(document)
    path.chmod(0o600)
    assert fake.linux_command("sudo -n netplan apply")[0] == 0


WIFI = {"wifis": {"wlan0": {"access-points": {"office": {"password": SECRET}}}}}


def test_linux_never_lists_the_wifi_password_of_another_netplan_file(runtime, fake, listed):  # noqa: F811
    netplan_applied(fake, "10-wifi.yaml", json.dumps({"network": {"version": 2, **WIFI}}).encode())
    body = request_body(linux.DEVICE, linux.request("ip-address", "create", "eth1:192.0.2.20/24"))
    answer, _summary = listed(runtime, "admin_preview", body)
    assert SECRET not in json.dumps(answer)
    assert SECRET not in stored_previews(runtime)


def test_linux_refuses_an_own_netplan_file_with_a_password(runtime, fake, enforced, monkeypatch):  # noqa: F811
    # exactly the form Admin renders, with an attribute Admin never writes
    netplan_applied(fake, linux.NETPLAN.rsplit("/", 1)[1], linux.linux_netplan.render("netplan", WIFI))
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    body = request_body(linux.DEVICE, linux.request("ip-address", "create", "eth1:192.0.2.20/24"))
    answer = call("admin_preview", body)
    assert SECRET not in json.dumps(answer)
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["linux_dropin_foreign"]
    assert stored_previews(runtime) == ""


@pytest.mark.parametrize("model", [
    {"renderer": "networkd"},
    {"ethernets": ["eth1"]},
    {"ethernets": {"eth1": "networkd"}},
    {"ethernets": {"eth1": []}},
    {"ethernets": {"eth1": ["addresses"]}},
    {"ethernets": {"eth1": {"routes": ["198.51.100.0/24"]}}},
], ids=["renderer", "section-list", "entry-text", "entry-empty-list", "entry-list", "route-text"])
def test_linux_refuses_an_own_netplan_file_with_a_value_admin_never_writes(runtime, fake, enforced, monkeypatch,  # noqa: F811
                                                                           model):
    # exactly the form Admin renders, with another type where Admin writes a mapping
    path = fake.path(linux.NETPLAN)
    path.write_bytes(linux.linux_netplan.render("netplan", model))
    path.chmod(0o600)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    answer = call("admin_preview", request_body(linux.DEVICE, linux.request("ip-address", "create",
                                                                            "eth1:192.0.2.20/24")))
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["linux_dropin_foreign"]
    assert stored_previews(runtime) == ""


def stored_previews(context):
    return "".join(path.read_text() for path in (context.store.root / "approvals").glob("*.json"))


def eos_cycle(tmp_path, monkeypatch, action):
    device = FakeEos()
    device.poe_ports[eos.PORT] = "powered"
    device.lldp_extra.append("Et12")
    device.saved = list(device.lines)
    endpoints.replay(monkeypatch, device, {
        "show lldp neighbors ethernet 12 detail": endpoints.capture("eos-lldp-ap")})
    make = eos.bounce if action == "port-bounce" else eos.poe_cycle
    return eos.runtime_for(tmp_path, device), "lab-ceos", make(endpoint_impact=eos.PORT)


def ios_cycle(platform):
    def case(tmp_path, monkeypatch, action):
        if platform == "iosxe":
            device = iosxe.Switch(poe=True)
            port, runtime_for = device.port, iosxe.make_runtime
        else:
            device = ios.device_with("switchport mode access", poe={"device": True})
            port, runtime_for = ios.PORT, ios.runtime_for
        device.saved = list(device.lines)
        endpoints.replay(monkeypatch, device, {
            "show lldp neighbors": endpoints.capture(platform + "-lldp-summary"),
            "show lldp neighbors detail": endpoints.capture(platform + "-lldp-ap"),
            "show cdp neighbors": endpoints.capture(platform + "-cdp-summary-empty")})
        endpoints.replay_check(monkeypatch, device, endpoints.safety_answers(
            platform, peer="203.0.113.252", interfaces=device.query("show ip interface brief")))
        return runtime_for(tmp_path, device), "lab-ios", ios.cycle(action, port, impact=port)
    return case


def junos_cycle(tmp_path, monkeypatch, action):
    device = FakeJunos()
    device.poe_capable, device.powered = True, {junos.PORT}
    device.lldp_extra.append(junos.PORT)
    endpoints.replay(monkeypatch, device, {
        f"show lldp neighbors interface {junos.PORT} | no-more": endpoints.capture("junos-lldp-ap")})
    return junos.make_runtime(tmp_path, device), junos.NAME, junos.cycle_request(action, endpoint_impact=junos.PORT)


def exos_cycle(tmp_path, _monkeypatch, action):
    return exos.poe_runtime(tmp_path, exos.X435PoweredSwitch()), "sw", exos.endpoint_request(action)


def nxos_cycle(tmp_path, monkeypatch, _action):
    device, answers = nxos.endpoint_switch(False)
    endpoints.replay(monkeypatch, device, answers)
    endpoints.replay_check(monkeypatch, device, endpoints.safety_answers("nxos", port=nxos.KEY))
    return nxos.configured(device, tmp_path), "lab-nxos", nxos.bounce_request()


def fortios_cycle(tmp_path, _monkeypatch, action):
    switch = fortios.Switch("fg80-poe")
    switch.ap_is_bridge = False
    context = fortios.runtime_for(tmp_path, switch)
    return context, "lab", fortios.prepare(context, switch, action)[0]


# platform and action -> the case, the line that turns the port off, the line that turns it on, the pause
CYCLES = {
    ("eos", "port-bounce"): (eos_cycle, "shutdown", "no shutdown", 5),
    ("eos", "poe-cycle"): (eos_cycle, "poe disabled", "no poe disabled", 5),
    ("ios", "port-bounce"): (ios_cycle("ios"), "shutdown", "no shutdown", 5),
    ("ios", "poe-cycle"): (ios_cycle("ios"), "power inline never", r"power inline (auto|static).*", 5),
    ("iosxe", "port-bounce"): (ios_cycle("iosxe"), "shutdown", "no shutdown", 5),
    ("iosxe", "poe-cycle"): (ios_cycle("iosxe"), "power inline never", r"power inline (auto|static).*", 5),
    ("junos", "port-bounce"): (junos_cycle, r"set interfaces \S+ disable", r"delete interfaces \S+ disable", 5),
    ("junos", "poe-cycle"): (junos_cycle, r"set poe interface \S+ disable", r"delete poe interface \S+ disable", 5),
    ("exos", "port-bounce"): (exos_cycle, "disable ports 3", "enable ports 3", 5),
    ("exos", "poe-cycle"): (exos_cycle, "disable inline-power ports 3", "enable inline-power ports 3", 5),
    ("nxos", "port-bounce"): (nxos_cycle, "shutdown", "no shutdown", 5),
    ("fortios", "port-bounce"): (fortios_cycle, "set status down", "set status up", 2),
}


def test_every_platform_with_a_cycle_has_a_listing_case():
    from netops_admin.profiles import ACTIONS

    assert {(platform, action) for action, platforms in ACTIONS.items() for platform in platforms} == {
        *CYCLES, ("fortios", "poe-cycle")}


@pytest.mark.parametrize("name", list(CYCLES), ids="-".join)
def test_a_cycle_lists_both_steps_and_the_pause(tmp_path, monkeypatch, listed, name):
    case, off, on, pause = CYCLES[name]
    context, device, item = case(tmp_path, monkeypatch, name[1])
    answer, summary = listed(context, "admin_preview", request_body(device, item))
    assert summary["platform"] == name[0]
    if "oneshot" in summary:
        first, second = (step["commands"] for step in summary["oneshot"]["steps"])
        assert [step["phase"] for step in summary["oneshot"]["steps"]] == ["off", "on"]
        assert summary["oneshot"]["criteria"]["pause_seconds"] == pause
    else:
        first, second = answer["commands"], summary["cycle_commands"][len(answer["commands"]):]
        assert summary["cycle_commands"][:len(first)] == first and summary["hold_seconds"] == pause
    assert first == summary["commands"]
    assert any(re.fullmatch(off, line.strip()) for line in first), first
    assert any(re.fullmatch(on, line.strip()) for line in second), second


def test_the_fortios_poe_reset_lists_its_single_step(tmp_path, monkeypatch, listed):
    # the device turns the power off and on by itself: one command, no pause of Admin
    context, device, item = fortios_cycle(tmp_path, monkeypatch, "poe-cycle")
    _answer, summary = listed(context, "admin_preview", request_body(device, item))
    step, = summary["oneshot"]["steps"]
    assert (step["phase"], step["commands"]) == ("reset", summary["commands"])
    assert summary["oneshot"]["criteria"]["outage_estimate"]


def test_a_summary_over_the_limit_keeps_the_number_of_nested_commands(admin, listed, monkeypatch):  # noqa: F811
    context, wire = fabric_runtime(admin)
    wire.running = fabric.fixture("running-derived")
    monkeypatch.setattr(approval, "MAX_SUMMARY_BYTES", 100)
    _answer, summary = listed(context, "admin_preview", fabric.vlan_body())
    assert summary["truncated"] is True and summary["commands"] == 1
