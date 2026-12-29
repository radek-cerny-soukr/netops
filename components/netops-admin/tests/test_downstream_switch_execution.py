"""One-shot switch guards and restoration through preview, apply and recovery transports.

Admin 1.0.14 does not check the forwarding path behind a downstream switch (default gateway, Admin SSH source,
spanning-tree root): a one-shot action on a port with a single confirmed downstream switch runs on every platform
once endpoint_impact names the port. The guards older than the downstream switch support stay."""

from dataclasses import replace
import json
import re

import pytest

from fake_eos import FakeEos
from fake_junos import FakeJunos
from enrollment_helpers import certify
from netops_admin import endpoint_neighbors, execute, oneshot, plugin_host, profiles
from netops_admin.errors import Rejected
from oneshot_endpoint_replay import (GATEWAY, HARDWARE, STP_ROOT, capture, ios_route, nx_macs, nx_route, refused,
                                     replay, replay_check, safety_answers)
from test_eos_eos_port_maintenance import PORT as EOS_PORT, bounce, runtime_for as eos_runtime
from test_ios_ios_port_maintenance import PORT as IOS_PORT, cycle, device_with, runtime_for as ios_runtime
from test_ios_xe_port_maintenance import Switch, make_runtime as xe_runtime
from test_junos_junos_port_maintenance import NAME as JUNOS_NAME, PORT as JUNOS_PORT, cycle_request, make_runtime as junos_runtime
from test_nxos_oneshot_endpoints import KEY as NX_PORT, bounce_request, configured, endpoint_switch
from netops_core.plugins.cs.adapter import exec_nxos as nxos_adapter

exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")
ios_cycle = plugin_host.cisco_layer("adapter.ios_cycle")

eos_cycle = plugin_host.family_layer("eos", "adapter.eos_cycle")
exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")
junos_cycle = plugin_host.family_layer("junos", "adapter.junos_cycle")


PLATFORMS = ("eos", "ios", "iosxe", "junos", "nxos")
QUALIFICATION = ("live verification", "automated tests only", "tested versions", "measured on firmware")
CHASSIS = "0000.5e00.53a1"


def setup(platform, tmp_path, monkeypatch, *, tagged=True):
    action = "port-bounce"
    peer = "192.0.2.36"
    if platform == "eos":
        name, port, device, adapter = "lab-ceos", EOS_PORT, FakeEos(), eos_cycle
        device.lldp_extra.append("Et12")
        command = "show lldp neighbors ethernet 12 detail"
        answers = {command: capture("eos-lldp-switch").replace("Enabled Capabilities: Bridge, Router",
                                                                "Enabled Capabilities: Bridge")}
        if tagged:
            device._set(port, re.compile("^switchport mode "), "switchport mode trunk")
            answers[f"show interfaces {port} switchport"] = capture("eos-trunk")
        device.saved = list(device.lines)
        runtime = eos_runtime(tmp_path, device)
        request = lambda impact: bounce(endpoint_impact=impact)
    elif platform in ("ios", "iosxe"):
        name, adapter = "lab-ios", ios_cycle
        device = Switch(poe=True) if platform == "iosxe" else device_with("switchport mode access")
        port = device.port if platform == "iosxe" else IOS_PORT
        command = "show lldp neighbors detail"
        answers = {
            "show lldp neighbors": capture(f"{platform}-lldp-summary"),
            command: capture(f"{platform}-lldp-switch").replace("Enabled Capabilities: B, R", "Enabled Capabilities: B"),
            "show cdp neighbors": capture(f"{platform}-cdp-summary-empty"),
        }
        if tagged:
            device._set(port, re.compile("^switchport mode "), "switchport mode trunk")
            answers[f"show interfaces {port} switchport"] = capture(f"{platform}-trunk")
        device.saved = list(device.lines)
        runtime = (xe_runtime if platform == "iosxe" else ios_runtime)(tmp_path, device)

        @plugin_host.converting()
        def request(impact):
            return cycle(action, port, impact=impact)

        peer = "203.0.113.252"
    elif platform == "junos":
        name, port, device, adapter = JUNOS_NAME, JUNOS_PORT, FakeJunos(), junos_cycle
        device.lldp_extra.append(port)
        device.ssh_paths = [("192.0.2.56", peer)]
        device.up_ports.add(port)
        if tagged:
            device.lines.extend(capture("junos-trunk").splitlines())
        command = f"show lldp neighbors interface {port} | no-more"
        answers = {command: capture("junos-lldp-switch").replace("Enabled  : Bridge Router", "Enabled  : Bridge")}
        runtime = junos_runtime(tmp_path, device)
        request = lambda impact: cycle_request(action, endpoint_impact=impact)
    else:
        name, port, adapter = "lab-nxos", NX_PORT, exec_nxos
        device, answers = endpoint_switch(tagged)
        command = "show lldp neighbors detail"
        answers[command] = capture("nxos-lldp-switch").replace("Enabled Capabilities: B, R", "Enabled Capabilities: B")
        monkeypatch.setattr(nxos_adapter, "PAUSE", device.advance)
        request = plugin_host.converting()(bounce_request)
        runtime = configured(device, tmp_path)
        runtime.config.devices[name] = replace(runtime.config.devices[name], safeguard_seconds=420)
        certify(runtime, device, name)
    interfaces = device.query("show ip interface brief") if platform in ("ios", "iosxe") else None
    safety = safety_answers(platform, peer=peer, port=port, interfaces=interfaces)
    if platform == "junos":
        device.lines.append("set interfaces fxp0 unit 0 family inet address 192.0.2.56/24")
        safety[f"show route {peer} | display json | no-more"] = junos_route(peer, "fxp0.0", peer + "/32")
        safety[f"show arp no-resolve expiration-time hostname {peer} | no-more"] = (
            "MAC Address Address Interface TTE Flags\n"
            f"00:00:5e:00:53:01 {peer} fxp0.0 225 none\nTotal entries: 1\n")
    replay(monkeypatch, device, answers)
    replay_check(monkeypatch, device, safety)
    return device, runtime, name, port, adapter, request, answers, safety, command, peer


def path_replies(platform, port, peer, scenario, answers, safety):
    stp = "show spanning-tree root"
    if scenario in ("root", "partial-stp"):
        if platform == "junos":
            safety["show spanning-tree interface | no-more"] = (
                "Spanning tree interface parameters for instance 0\n"
                "Interface Port ID Designated Designated Port State Role\nport ID bridge ID Cost\n"
                f"{port} 128:1 128:4 32768.00005e005302 20000 FWD ROOT\n")
        else:
            safety[stp] = STP_ROOT.replace("0    2    20  15   None", f"4    2    20  15   {port}")
        if scenario == "partial-stp":
            safety["show spanning-tree interface | no-more" if platform == "junos" else stp] = "Instance  Root Port\n"
        return
    active_ip = peer if scenario == "ssh" else GATEWAY
    gateway = scenario != "ssh"
    egress = port if scenario == "l3" else "Vlan30"
    if platform in ("ios", "iosxe"):
        answers[f"show mac address-table interface {port}"] = mac_table(port)
        if gateway:
            safety["show ip route 0.0.0.0 0.0.0.0"] = ios_route("0.0.0.0/0", f"{GATEWAY}, via {egress}")
        else:
            safety[f"show ip route {peer}"] = ios_route(peer + "/32", f"{active_ip}, via {egress}")
        safety["show ip arp"] = (
            "Protocol Address Age (min) Hardware Addr Type Interface\n"
            f"Internet {active_ip} 0 {HARDWARE} ARPA Vlan30\n"
        ) + (f"Internet {peer} 0 0000.5e00.5301 ARPA Vlan99\n" if gateway else "")
    elif platform == "junos":
        answers[f"show ethernet-switching table interface {port}"] = (
            f"MAC database for interface {port}\nAP-DATA 00:00:5e:00:53:50 D - {port}.0\n")
        if gateway:
            safety["show route 0.0.0.0/0 exact | display json | no-more"] = junos_route(
                GATEWAY, f"{port}.0" if scenario == "l3" else "irb.30")
        else:
            safety[f"show route {peer} | display json | no-more"] = junos_route(peer, "irb.30", peer + "/32")
        safety[f"show arp no-resolve expiration-time hostname {active_ip} | no-more"] = (
            "MAC Address Address Interface TTE Flags\n"
            f"00:00:5e:00:53:50 {active_ip} irb.30 225 none\nTotal entries: 1\n")
    else:
        answers[f"show mac address-table interface {port}"] = nx_macs(HARDWARE, port.replace("Ethernet", "Eth"))
        safety[f"show mac address-table count interface {port}"] = "Total Address Count: 1\n"
        vrf = "default" if gateway else "management"
        destination = "0.0.0.0/0" if gateway else peer
        safety[f"show ip route {destination} vrf {vrf}"] = nx_route(
            vrf, destination if gateway else peer + "/32", active_ip, egress)
        safety[f"show ip arp {active_ip} vrf {vrf}"] = (
            "IP ARP Table\nTotal number of entries: 1\nAddress Age MAC Address Interface Flags\n"
            f"{active_ip} 00:00:01 {HARDWARE} Vlan30\n")


def mac_table(port, *, eos=False):
    ports = port.replace("GigabitEthernet", "Gi").replace("Ethernet", "Et")
    return ("Mac Address Table\n-----------------\n"
            "Vlan Mac Address Type Ports" + (" Moves Last Move" if eos else "") + "\n---- ----------- ---- -----\n"
            f"30 {HARDWARE} DYNAMIC {ports}" + (" 1 0:00:10 ago" if eos else "")
            + "\nTotal Mac Addresses for this criterion: 1\n")


def junos_route(gateway, interface, prefix="0.0.0.0/0"):
    leaf = lambda value: [{"data": value}]
    return json.dumps({"route-information": [{
        "attributes": {"xmlns": "http://xml.juniper.net/junos/26.2R0/junos-routing"},
        "route-table": [{"table-name": leaf("inet.0"), "rt": [{
            "rt-destination": leaf(prefix), "rt-entry": [
                {"active-tag": leaf("*"), "nh": [{"to": leaf(gateway), "via": leaf(interface)}]}
            ],
        }]}],
    }]})


@pytest.mark.parametrize("platform", PLATFORMS)
@pytest.mark.parametrize("scenario", ["root", "partial-stp", "gateway", "ssh", "l3"])
def test_switch_path_is_not_checked(tmp_path, monkeypatch, platform, scenario):
    # The removed checks refused these paths (port_stp_root, port_stp_unreadable, port_upstream_path); the
    # documentation names what Admin does not check behind a downstream switch.
    device, runtime, name, port, adapter, req, answers, safety, _, peer = setup(platform, tmp_path, monkeypatch)
    if platform != "eos":
        path_replies(platform, port, peer, scenario, answers, safety)
    preview = adapter.preview(runtime, name, "port-bounce", req(port))
    assert preview["result"] == "ready", preview
    assert preview["port_impact"]["neighbors"][0]["neighbor_class"] == "downstream_switch"
    assert not any("STP root ports" in check for check in preview["prechecks"])
    assert not runtime.store.records()


@pytest.mark.parametrize("platform", PLATFORMS)
@pytest.mark.parametrize("tagged", [False, True])
def test_downstream_switch_needs_endpoint_impact_on_every_platform(tmp_path, monkeypatch, platform, tagged):
    _, runtime, name, port, adapter, req, _, _, _, _ = setup(platform, tmp_path, monkeypatch, tagged=tagged)
    refused(adapter.preview(runtime, name, "port-bounce", req(None)), "endpoint_impact_required")
    preview = adapter.preview(runtime, name, "port-bounce", req(port))
    assert preview["result"] == "ready", preview
    assert any("all devices behind it" in check for check in preview["prechecks"])
    assert not any(text in check for check in preview["prechecks"] for text in QUALIFICATION)
    assert not any(code in json.dumps(preview) for code in ("port_upstream_path", "port_stp_"))


@pytest.mark.parametrize("platform", PLATFORMS)
@pytest.mark.parametrize("same", [True, False])
def test_switch_checks_chassis_on_check_account_after_partial_boot_output(tmp_path, monkeypatch, platform, same):
    device, runtime, name, port, adapter, req, answers, safety, detail, _ = setup(platform, tmp_path, monkeypatch)
    action = "port-bounce"
    preview = adapter.preview(runtime, name, action, req(port))
    assert preview["result"] == "ready", preview
    assert preview["port_impact"]["neighbors"][0]["neighbor_class"] == "downstream_switch"
    assert not any(text in check for check in preview["prechecks"] for text in QUALIFICATION)
    contexts = []
    if platform == "nxos":
        readers, attribute = nxos_adapter, "port_neighbors"
        state_cmd = f"show interface {port} | json"
        running = device.check_query
        partial_links = []

        def read_link(command):
            if command == state_cmd:
                if "shutdown" in device.interface(port):
                    state = json.loads(answers[state_cmd])
                    state["TABLE_interface"]["ROW_interface"].update(admin_state="down", state="down")
                    return json.dumps(state)
                if len(device.port_writes) == 2 and not partial_links:
                    partial_links.append(command)
                    return '{"TABLE_interface":'
            return running(command)

        monkeypatch.setattr(device, "check_query", read_link)
    elif platform in ("ios", "iosxe"):
        with plugin_host.converting():
            readers, attribute = ios_cycle.ONESHOT_DRIVER, "read_neighbors"
    else:
        readers, attribute = None, None
    if readers is not None:
        classify = getattr(readers, attribute)

        def remember_context(query, key, **kwargs):
            contexts.append(kwargs)
            return classify(query, key, **kwargs)

        monkeypatch.setattr(readers, attribute, remember_context)
    writer = device.query
    observed = []

    def check(command):
        if command == detail:
            observed.append(command)
            if len(observed) == 1:
                raise ValueError("truncated discovery record")
            text = answers[detail]
            return text if same else text.replace("53a1", "53a2").replace("53:a1", "53:a2")
        if command in answers and command.startswith(("show lldp neighbors", "show cdp neighbors")):
            return answers[command]
        if platform in ("junos", "eos") and command == "show lldp neighbors":
            return writer(command)
        return independent(command)

    independent = device.check_query
    monkeypatch.setattr(device, "check_query", check)
    result = adapter.apply(runtime, name, action, req(port), expected_plan_sha256=preview["plan_sha256"])
    assert (result["result"] == "confirmed") is same, (result.get("reason"), result["steps"], result.get("cycle"))
    assert len(observed) >= 2, (result.get("reason"), result["steps"], result.get("cycle"))
    if platform == "nxos":
        assert partial_links and contexts and all(context["tagged"] is True for context in contexts)
    elif platform in ("ios", "iosxe"):
        assert contexts and all(context == {"xe": platform == "iosxe", "trunk": True} for context in contexts)
    if same:
        assert result["cycle"]["after"]["neighbor_chassis"] == [
            "00:00:5e:00:53:a1" if platform == "junos" else CHASSIS]


def test_preview_named_switch_warns_about_every_device_behind_it(tmp_path, monkeypatch):
    _, runtime, name, port, adapter, req, _, _, _, _ = setup("junos", tmp_path, monkeypatch, tagged=False)
    result = adapter.preview(runtime, name, "port-bounce", req(None))
    refused(result, "endpoint_impact_required")
    assert "all devices behind it" in " ".join(result["reasons"])


def test_nxos_short_safeguard_is_refused_at_preview(tmp_path, monkeypatch):
    device, runtime, name, port, adapter, req, _, _, _, _ = setup("nxos", tmp_path, monkeypatch)
    runtime.config.devices[name] = replace(runtime.config.devices[name], safeguard_seconds=180)
    certify(runtime, device, name)
    refused(adapter.preview(runtime, name, "port-bounce", req(port)), "port_safeguard_margin")
    assert not device.applied_blocks and not device.port_writes


@pytest.mark.parametrize("platform,code", [
    ("ios", "port_management_vlan"),
    ("iosxe", "port_management_vlan"), ("junos", "port_management_interface"), ("nxos", "port_protected"),
])
def test_management_vlan_guards_downstream_switches(tmp_path, monkeypatch, platform, code):
    device, runtime, name, port, adapter, req, _, _, _, _ = setup(platform, tmp_path, monkeypatch)
    runtime.config.devices[name] = replace(runtime.config.devices[name], audit_policy={"management_vlans": ["30"]})
    certify(runtime, device, name)
    refused(adapter.preview(runtime, name, "port-bounce", req(port)), code)


@pytest.mark.parametrize("platform,code", [
    ("junos", "port_uplink"), ("nxos", "port_lag_member"),
])
def test_multi_chassis_links_remain_protected(tmp_path, monkeypatch, platform, code):
    device, runtime, name, port, adapter, req, _, _, _, _ = setup(platform, tmp_path, monkeypatch)
    if platform == "junos":
        device.lines.append(f"set multi-chassis multi-chassis-protection 198.51.100.1 interface {port}")
    else:
        device.add_pair()
        device._set(port, re.compile("^channel-group "), "channel-group 200 mode active")
        device.saved = device._config()
    refused(adapter.preview(runtime, name, "port-bounce", req(port)), code)


def test_switch_preview_shows_no_qualification_with_or_without_class_evidence(tmp_path, monkeypatch):
    platform = "nxos"
    _, runtime, name, port, adapter, req, _, _, _, _ = setup(platform, tmp_path, monkeypatch)
    request = req(port)
    preview = adapter.preview(runtime, name, "port-bounce", request)
    assert preview["result"] == "ready"
    stock = execute.load_profiles()
    key = (platform, request.table)
    original = stock[key]
    record = next(entry for entry in original.measured_evidence if entry.version == preview["firmware"])
    measured = profiles._evidence({
        "action": "port-bounce",
        "platform": platform,
        "measured_evidence": [{
            "platform": record.platform, "version": record.version, "date": "2026-11-28",
            "operations": ["apply"], "neighbor_class": "downstream_switch",
        }],
    }, True, original.versions)
    monkeypatch.setattr(execute, "load_profiles", lambda: stock | {
        key: replace(original, measured_evidence=original.measured_evidence + measured),
    })
    qualified = adapter.preview(runtime, name, "port-bounce", request)
    assert qualified["result"] == "ready" and qualified["prechecks"] == preview["prechecks"]
    assert not any(text in check for check in qualified["prechecks"] for text in QUALIFICATION)


@pytest.mark.parametrize("same", [True, False])
def test_nxos_recover_checks_current_chassis_independently(tmp_path, monkeypatch, same):
    device, runtime, name, port, adapter, req, answers, safety, detail, _ = setup("nxos", tmp_path, monkeypatch)
    state_cmd = f"show interface {port} | json"
    state = json.loads(answers[state_cmd])
    state["TABLE_interface"]["ROW_interface"].update(admin_state="down", state="down")
    discovery = {command: text for command, text in answers.items()
                 if command.startswith(("show lldp neighbors", "show cdp neighbors"))}
    replay_check(monkeypatch, device, safety, discovery=discovery)
    check = device.check_query

    def read(command):
        if command == state_cmd and "shutdown" in device.interface(port):
            return json.dumps(state)
        return check(command)

    monkeypatch.setattr(device, "check_query", read)
    request = req(port)
    preview = adapter.preview(runtime, name, "port-bounce", request)
    execution = plugin_host.host().execute
    original_persist = execution.persist

    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(execution, "persist", interrupt)
    with pytest.raises(KeyboardInterrupt):
        adapter.apply(runtime, name, "port-bounce", request, expected_plan_sha256=preview["plan_sha256"])
    monkeypatch.setattr(execution, "persist", original_persist)
    assert device.clean()
    if not same:
        discovery[detail] = discovery[detail].replace("53a1", "53a2")
    result, = execute.recover(runtime, name)
    assert result["result"] == ("confirmed" if same else "unknown"), result
    assert len(device.port_writes) == 2


def test_nxos_refuses_when_verified_timer_loses_the_full_window(tmp_path, monkeypatch):
    device, runtime, name, port, adapter, req, _, _, detail, _ = setup("nxos", tmp_path, monkeypatch)
    request = req(port)
    preview = adapter.preview(runtime, name, "port-bounce", request)
    assert preview["result"] == "ready", preview
    read = device.query

    def slow_discovery(command):
        if command == detail and device.schedules:
            device.advance(150)
        return read(command)

    monkeypatch.setattr(device, "query", slow_discovery)
    result = adapter.apply(runtime, name, "port-bounce", request, expected_plan_sha256=preview["plan_sha256"])
    refused(result, "port_safeguard_margin")
    assert not device.port_writes and device.clean()


def test_eos_cycle_state_uses_check_account_and_preserves_no_poe(monkeypatch):
    switch = FakeEos()
    monkeypatch.setattr(switch, "query", lambda command: pytest.fail("used the write account for readback"))
    assert eos_cycle._action_state(switch, "port-bounce", EOS_PORT)["status"] in ("connected", "notconnect")
    with pytest.raises(Rejected) as refusal:
        eos_cycle._action_state(switch, "poe-cycle", EOS_PORT)
    assert refusal.value.reason_codes == ["poe_not_capable"]


def test_eos_ssh_sources_come_from_the_write_account_only(monkeypatch):
    # Restores the base: _management_svi does not require the separate check account to read SSH sessions,
    # which EOS refuses to an unprivileged account (B3 of the poe-bridge-r3 review).
    from types import SimpleNamespace

    switch = FakeEos()
    switch.credential = SimpleNamespace(login="netops-admin")
    switch.check_credential = SimpleNamespace(login="netops-ro")
    monkeypatch.setattr(switch, "check_query", lambda asked: pytest.fail("read %s with the check account" % asked))
    peers, writer_seen = exec_eos._ssh_sources(switch)
    assert writer_seen and {str(peer) for peer in peers} == {"192.0.2.36"}
    with pytest.raises(TypeError):
        exec_eos._ssh_sources(switch, check_path=True)


def test_prepared_preview_keeps_the_precheck_order_without_a_firmware_line(tmp_path, monkeypatch):
    _, runtime, name, port, adapter, req, _, _, _, _ = setup("nxos", tmp_path, monkeypatch)
    build_plan = execute.engine.build_plan_with_operation

    def prepend(*args, **kwargs):
        plan, operation = build_plan(*args, **kwargs)
        plan["prechecks"].insert(0, "Independent precheck")
        return plan, operation

    monkeypatch.setattr(execute.engine, "build_plan_with_operation", prepend)
    result = adapter.preview(runtime, name, "port-bounce", req(port))
    assert result["result"] == "ready", result
    assert result["prechecks"][0] == "Independent precheck"
    assert not any(text in check for check in result["prechecks"] for text in QUALIFICATION)
    assert any("all devices behind it" in check for check in result["prechecks"])


@pytest.mark.parametrize("platform", ("eos", "ios", "junos"))
@pytest.mark.parametrize("same", [True, False])
def test_recover_rechecks_a_previously_approved_switch(tmp_path, monkeypatch, platform, same):
    device, runtime, name, port, adapter, req, answers, safety, detail, _ = setup(platform, tmp_path, monkeypatch)
    discovery = {command: text for command, text in answers.items()
                 if command.startswith(("show lldp neighbors", "show cdp neighbors"))}
    if platform in ("eos", "junos"):
        discovery["show lldp neighbors"] = device.query("show lldp neighbors")
    replay_check(monkeypatch, device, safety, discovery=discovery)

    request = req(port)
    def interrupt(_runtime, _record, result, *_args, **_kwargs):
        assert result == "confirmed"
        raise KeyboardInterrupt

    with monkeypatch.context() as seeding:
        preview = adapter.preview(runtime, name, "port-bounce", request)
        assert preview["result"] == "ready", preview
        seeding.setattr(execute, "_finish", interrupt)
        with pytest.raises(KeyboardInterrupt):
            adapter.apply(runtime, name, "port-bounce", request, expected_plan_sha256=preview["plan_sha256"])
    if not same:
        discovery[detail] = discovery[detail].replace("53a1", "53a2").replace("53:a1", "53:a2")
    result, = execute.recover(runtime, name)
    assert result["result"] == ("confirmed" if same else "unknown"), result


def lab_replies(node):
    parts = re.split(r"(?m)^\$ ([^\n]+)\n", capture(f"lab-{node}-paths"))
    return dict(zip(parts[1::2], parts[2::2]))


def test_exos_replays_the_full_fdb_and_per_vr_routes():
    # The FDB and route parsers stay; they also serve the EXOS management path check.
    from netops_admin import plugin_host
    exos = plugin_host.xt_layer("plan.exos")

    measured = lab_replies("exos")
    full = exos.fdb_locations(measured["show fdb"])
    assert len(full) == 10
    with pytest.raises(Rejected):
        exos.fdb_locations(measured["show fdb ports 4"])
    ipv4 = exos.route_rows(measured["show iproute vr VR-Mgmt"], 4)
    ipv6 = exos.route_rows(measured["show iproute ipv6 vr VR-Default"], 6)
    assert any(row.network.prefixlen == 0 and row.active_unicast for row in ipv4)
    assert any(row.network.prefixlen == 64 and row.active_unicast for row in ipv6)


def test_removed_path_checks_are_gone():
    from netops_core.plugins.cs.adapter import exec_ios, exec_nxos
    exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")

    for name in ("check_downstream", "check_forwarding", "cli_root_ports", "cli_port_macs", "resolve_route_hops",
                 "upstream_path"):
        assert not hasattr(endpoint_neighbors, name), name
    for module in (exec_exos, exec_ios, exec_junos, exec_nxos):
        for name in ("_switch_path", "_route_hops", "_default_hops", "_stpd_root_ports", "_stp_root_ports"):
            assert not hasattr(module, name), (module.__name__, name)


@pytest.mark.parametrize("platform", ["eos", "ios"])
@pytest.mark.parametrize("action", ["port-bounce", "poe-cycle"])
def test_action_link_reads_the_port_link_with_the_check_account(monkeypatch, platform, action):
    """legatus-21 finding 13: the link that ReturnWatch needs is read by the check account (show interfaces N
    status through check_query), for a bounce from the state the check account read, for a PoE cycle separately."""
    if platform == "eos":
        switch, module, port = FakeEos(), oneshot.action_adapter("eos"), EOS_PORT
    else:
        switch, module, port = device_with("switchport mode access"), ios_cycle, IOS_PORT
    reads = []
    check = switch.check_query
    monkeypatch.setattr(switch, "query", lambda command: pytest.fail("used the write account: %s" % command))
    monkeypatch.setattr(switch, "check_query", lambda command: reads.append(command) or check(command))
    state = {"status": "connected"} if action == "port-bounce" else None
    with plugin_host.converting():
        if action == "port-bounce":
            state = module.ONESHOT_DRIVER.read(switch, action, port)
            assert reads == ["show interfaces %s status" % port]
        assert module._action_link(switch, action, port, state) in (True, False)
    assert reads[-1] == "show interfaces %s status" % port
