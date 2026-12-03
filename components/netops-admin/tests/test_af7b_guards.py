"""One-shot port guards through MCP and capture-backed switches."""

from dataclasses import replace
import json
from pathlib import Path
import re

import pytest

from enrollment_helpers import certify
from netops_admin import mcp_server
from netops_auditor.management import load_policy
from test_af7b_ports import target
from test_fortios_oneshot import Switch, capture, runtime_for
from test_mcp_server import call


def request_for(tmp_path, monkeypatch, platform, action, *, port=None):
    if platform == "fortios":
        device = Switch("fg80-poe")
        device.ap_is_bridge = False
        runtime, name, port = runtime_for(tmp_path, device), "lab", device.key
        changes = {"status": "down"} if action == "port-bounce" else {"poe-status": "disable"}
    else:
        device, runtime, name, default_port = target(tmp_path, platform, action)
        port = port or default_port
        changes = {"admin-state": "disabled"}
    table = "inline-power" if action == "poe-cycle" and platform in ("eos", "junos") else action
    if platform == "junos":
        device.up_ports.add(port)
        if action == "poe-cycle":
            device.powered = {port}
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    request = dict(device=name, table=table, op="update", key=port, changes=changes, endpoint_impact=port,
                   reason="test a guarded port", user_request="cycle the selected port", request_id="af7b-guard")
    return device, runtime, request


def approved_hash(request):
    preview = call("admin_preview", request)
    assert preview["result"] == "ready", preview
    assert preview["predicted"]["before"] == preview["predicted"]["after"]
    assert preview["oneshot"]
    return preview["plan_sha256"]


def assert_refused(device, runtime, request, plan_hash, code):
    before = device.snapshot()
    # Apply rechecks the new guard with the existing approval. A later PoE preview withdraws that approval.
    for tool, args in (("admin_apply", dict(request, expected_plan_sha256=plan_hash)),
                       ("admin_preview", request)):
        result = call(tool, args)
        assert result["result"] == "rejected" and result["reason_codes"] == [code], (tool, result)
    # Junos probes the right to enter and exit configuration mode with an empty candidate.
    probe = ["set cli screen-width 1024", "configure", "exit configuration-mode"]
    assert [block for block in device.applied_blocks if block != probe] == []
    assert device.snapshot() == before
    assert runtime.store.records() == []


def protect(device, runtime, name, port, path):
    config = runtime.config.devices[name]
    path.write_text(json.dumps({"version": 1, "platform": config.platform, "protected_ports": [port]}))
    policy = load_policy(path, config.platform)
    runtime.config.devices[name] = replace(config, audit_policy=policy)
    certify(runtime, device, name)


def add_exos_vlans(device, monkeypatch, *lines):
    snapshot = device.snapshot
    monkeypatch.setattr(device, "snapshot", lambda: snapshot().replace(
        "# Module vlan configuration.\n#\n", "# Module vlan configuration.\n#\n" + "\n".join(lines) + "\n", 1))


def set_fortios_port(device, line):
    header = f'            edit "{device.port}"\n'
    assert header in device.config
    device.config = device.config.replace(header, header + f"                set {line}\n", 1)


def install_guard(device, runtime, request, monkeypatch, platform, guard, path):
    key = request["key"]
    if guard == "policy":
        protect(device, runtime, request["device"], key.swapcase() if platform == "fortios" else key, path)
    elif platform == "eos":
        if guard == "lag":
            device._set(key, re.compile("^channel-group "), "channel-group 7 mode active")
        elif guard == "peer":
            device.lines[-1:-1] = ["mlag configuration", f"   peer-link {key}", "!"]
        elif guard == "uplink":
            device._set(key, re.compile("^switchport mode "), "switchport mode trunk")
        else:
            device._set(key, re.compile("^switchport access vlan "), "switchport access vlan 996")
            device.lines[-1:-1] = ["interface Vlan996", "   ip address 192.0.2.53/24", "!"]
        device.saved = list(device.lines)
    elif platform in ("ios", "iosxe"):
        if guard == "lag":
            device._set(key, re.compile("^channel-group "), "channel-group 7 mode active")
        elif guard == "peer":
            # The captured IOS/IOS XE nodes see the inter-switch link via LLDP.
            device.lldp_extra.append(key)
        elif guard == "uplink":
            device.query_override[f"show interfaces {key} switchport"] = (
                device.query(f"show interfaces {key} switchport")
                .replace("Mode: static access", "Mode: trunk")
                .replace("Trunking VLANs Enabled: ALL", "Trunking VLANs Enabled: 30,40"))
        else:
            # Move the existing local SSH address onto the selected interface.
            command = "show ip interface brief"
            rows = device.query(command).splitlines()
            holder = next(row for row in rows if row.startswith("Vlan99 "))
            device.query_override[command] = "\n".join(
                [row for row in rows if not row.startswith(("Vlan99 ", key + " "))]
                + [holder.replace("Vlan99", key, 1)])
        device.saved = list(device.lines)
    elif platform == "exos":
        if guard == "lag":
            add_exos_vlans(device, monkeypatch, f"enable sharing {key} grouping {key}-11 algorithm address-based L2")
        elif guard == "peer":
            add_exos_vlans(device, monkeypatch, 'create mlag peer "peerA"')
        elif guard == "uplink":
            add_exos_vlans(device, monkeypatch, f"configure vlan DATA add ports {key} tagged")
        else:
            add_exos_vlans(device, monkeypatch, f"configure vlan Default add ports {key} untagged")
            device.ssh_client_port = key
    elif platform == "junos":
        prefix = f"set interfaces {key} "
        if guard == "lag":
            device.lines.append(prefix + "ether-options 802.3ad ae0")
        elif guard == "peer":
            device.lldp_extra.append(key)
        elif guard == "uplink":
            device.lines.append(prefix + "unit 0 family ethernet-switching interface-mode trunk")
        else:
            device.lines.extend([prefix + "unit 0 family ethernet-switching vlan members data",
                                 "set vlans data vlan-id 20", "set vlans data l3-interface irb.20",
                                 "set interfaces irb unit 20 family inet address 192.0.2.56/24"])
    elif guard == "lag":
        query = device.check_query
        trunk = capture("fg80-poe-trunk")
        member = next(re.finditer(r"(?m)^slave: (port\d+)$", trunk))[1]
        assert member != device.port
        trunk = re.sub(rf"\b{member}\b", device.port, trunk)
        monkeypatch.setattr(device, "check_query",
                            lambda command: trunk if " trunk status " in command else query(command))
    elif guard == "peer":
        set_fortios_port(device, "mclag-icl-port 1")
    elif guard == "uplink":
        device.ap_is_bridge = True
    else:
        set_fortios_port(device, "fortilink-port 1")


GUARDS = {
    "eos": ("port_lag_member", "port_uplink", "port_uplink", "port_protected", "port_management_vlan"),
    "ios": ("port_lag_member", "port_lldp_neighbor", "port_uplink", "port_protected", "port_management_interface"),
    "iosxe": ("port_lag_member", "port_lldp_neighbor", "port_uplink", "port_protected", "port_management_interface"),
    "exos": ("port_lag_member", "port_uplink", "port_uplink", "port_protected", "port_management_interface"),
    "junos": ("port_lag_member", "port_lldp_neighbor", "port_uplink", "port_protected", "port_management_interface"),
    "fortios": ("port_protected", "port_protected", "port_protected", "port_protected", "port_protected"),
}


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
@pytest.mark.parametrize("platform,guard,code", [
    pytest.param(platform, guard, code, id=f"{platform}-{guard}")
    for platform, codes in GUARDS.items()
    for guard, code in zip(("lag", "peer", "uplink", "policy", "management"), codes, strict=True)
    # Admin 1.0.14: a FortiLink bridge neighbor is a downstream switch, see the test below
    if (platform, guard) != ("fortios", "uplink")
])
def test_mcp_refuses_guarded_port_before_any_write(tmp_path, monkeypatch, platform, action, guard, code):
    # The reported Junos case uses ge-0/0/3 with link up and endpoint consent.
    port = "ge-0/0/3" if platform == "junos" and guard == "lag" else None
    device, runtime, request = request_for(tmp_path, monkeypatch, platform, action, port=port)
    plan_hash = approved_hash(request)
    install_guard(device, runtime, request, monkeypatch, platform, guard, tmp_path / "policy.json")
    assert_refused(device, runtime, request, plan_hash, code)


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_fortios_bridge_neighbor_requires_impact_and_for_poe_a_verified_ap(tmp_path, monkeypatch, action):
    device, runtime, request = request_for(tmp_path, monkeypatch, "fortios", action)
    install_guard(device, runtime, request, monkeypatch, "fortios", "uplink", tmp_path / "policy.json")
    missing = call("admin_preview", {name: value for name, value in request.items() if name != "endpoint_impact"})
    assert missing["result"] == "rejected" and missing["reason_codes"] == ["endpoint_impact_required"], missing
    preview = call("admin_preview", request)
    if action == "poe-cycle":
        assert preview["result"] == "rejected" and preview["reason_codes"] == ["port_protected"], preview
    else:
        assert preview["result"] == "ready", preview
        assert any("downstream switch" in check for check in preview["prechecks"])
    assert not device.applied_blocks and runtime.store.records() == []


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_fortios_refuses_a_tagged_uplink_without_a_bridge_neighbor(tmp_path, monkeypatch, action):
    device, runtime, request = request_for(tmp_path, monkeypatch, "fortios", action)
    plan_hash = approved_hash(request)
    set_fortios_port(device, 'vlan "host01"')
    set_fortios_port(device, 'allowed-vlans "host02"')
    assert_refused(device, runtime, request, plan_hash, "port_uplink")


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
@pytest.mark.parametrize("platform", ("eos", "ios", "iosxe"))
@pytest.mark.parametrize("spelling", ("space", "range"))
def test_inventory_spaced_names_and_ranges(tmp_path, monkeypatch, platform, action, spelling):
    from test_af7b_r2b import alias

    device, runtime, request = request_for(tmp_path, monkeypatch, platform, action)
    plan_hash = approved_hash(request)
    prefix, number = re.fullmatch(r"([A-Za-z-]+)([0-9/]+)", alias(platform, request["key"])).groups()
    if spelling == "space":
        guarded = f"{prefix} {number}"
    else:
        last = int(number.rsplit("/", 1)[-1])
        guarded = f"{prefix}{number} - {last + 1}"
    config = runtime.config.devices[request["device"]]
    runtime.config.devices[config.name] = replace(
        config, protected={**config.protected, "interface": [guarded]})
    certify(runtime, device, config.name)
    assert_refused(device, runtime, request, plan_hash, "port_protected")


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_eos_inventory_protects_exact_ethernet12(tmp_path, monkeypatch, action):
    device, runtime, request = request_for(tmp_path, monkeypatch, "eos", action, port="Ethernet12")
    plan_hash = approved_hash(request)
    config = runtime.config.devices[request["device"]]
    runtime.config.devices[config.name] = replace(config, protected={**config.protected, "interface": ["Ethernet12"]})
    certify(runtime, device, config.name)
    assert_refused(device, runtime, request, plan_hash, "port_protected")


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
@pytest.mark.parametrize("name", ("port3", "OTHER:port3"))
def test_fortios_inventory_checks_switch_identity(tmp_path, monkeypatch, action, name):
    device, runtime, request = request_for(tmp_path, monkeypatch, "fortios", action)
    config = runtime.config.devices[request["device"]]
    runtime.config.devices[config.name] = replace(config, protected={"interface": [name]})
    certify(runtime, device, config.name)
    approved_hash(request)


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
@pytest.mark.parametrize("platform", ("eos", "junos"))
def test_configured_multichassis_link_without_lldp(tmp_path, monkeypatch, platform, action):
    device, runtime, request = request_for(tmp_path, monkeypatch, platform, action)
    plan_hash = approved_hash(request)
    key = request["key"]
    if platform == "eos":
        device._set(key, re.compile("^mlag "), "mlag 7")
        device.saved = list(device.lines)
    else:
        device.lines.append(f"set multi-chassis multi-chassis-protection peer 192.0.2.11 interface {key}.0")
    assert_refused(device, runtime, request, plan_hash, "port_uplink")


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_fortios_permits_explicit_lldp_med_voice_vlan(tmp_path, monkeypatch, action):
    device, runtime, request = request_for(tmp_path, monkeypatch, "fortios", action)
    set_fortios_port(device, 'vlan "data"')
    set_fortios_port(device, 'allowed-vlans "voice"')
    set_fortios_port(device, 'lldp-profile "phone profile"')
    device.config += (
        'config switch-controller lldp-profile\n    edit "phone profile"\n        set med-tlvs network-policy\n'
        '        config med-network-policy\n            edit "voice"\n                set status enable\n'
        '                set vlan-intf "voice"\n            next\n        end\n    next\nend\n'
    )
    digest = approved_hash(request)
    result = call("admin_apply", dict(request, expected_plan_sha256=digest))
    assert result["result"] == "confirmed", result


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_fortios_management_zone_with_spaces(tmp_path, monkeypatch, action):
    device, runtime, request = request_for(tmp_path, monkeypatch, "fortios", action)
    device.config += (
        'config system zone\n    edit "admin access"\n        set interface "management vlan"\n'
        '    next\nend\n'
    )
    config = runtime.config.devices[request["device"]]
    runtime.config.devices[config.name] = replace(config, protected={"system zone": ["admin access"]})
    certify(runtime, device, config.name)
    plan_hash = approved_hash(request)
    set_fortios_port(device, 'vlan "management vlan"')
    assert_refused(device, runtime, request, plan_hash, "port_management_vlan")


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
@pytest.mark.parametrize("access,address,protected", [
    ("ping https ssh", "2001:db8:1::2/64", True),
    ("ping", "2001:db8:1::2/64", False),
    ("ping https ssh", "::/0", False),
])
def test_fortios_ipv6_management_vlan(tmp_path, monkeypatch, action, access, address, protected):
    device, runtime, request = request_for(tmp_path, monkeypatch, "fortios", action)
    plan_hash = approved_hash(request)
    set_fortios_port(device, 'vlan "ipv6 management"')
    fixture = Path(__file__).parent / "fixtures" / "fortios_oneshot" / "show-system-interface-ipv6-management.txt"
    interface = fixture.read_text().splitlines(keepends=True)[1:-1]
    entry = "".join(interface).replace("ping https ssh", access).replace("2001:db8:1::2/64", address)
    snapshot = device.snapshot
    header = "config system interface\n"
    monkeypatch.setattr(device, "snapshot", lambda: snapshot().replace(header, header + entry, 1))
    if protected:
        assert_refused(device, runtime, request, plan_hash, "port_management_vlan")
    else:
        approved_hash(request)


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
@pytest.mark.parametrize("diagnostic", ("port-stats", "trunk status", "lldp neighbors-summary"))
@pytest.mark.parametrize("ambiguous", (False, True))
def test_fortios_refuses_a_diagnostic_from_a_different_serial(tmp_path, monkeypatch, action, diagnostic, ambiguous):
    device, runtime, request = request_for(tmp_path, monkeypatch, "fortios", action)
    plan_hash = approved_hash(request)
    query = device.check_query

    def wrong_switch(command):
        answer = query(command)
        if f" {diagnostic} " not in command:
            return answer
        other = "S000000000000000"
        if not ambiguous:
            return answer.replace(device.serial, other)
        if diagnostic == "port-stats":
            first, last = answer.rstrip().rsplit("\n", 1)
            return f"{first}\n{other}:\n{last}\n"
        header = f"Managed Switch : {other}  1" if diagnostic.startswith("lldp") else f"{other}:"
        return f"{answer}\n{header}\n"

    monkeypatch.setattr(device, "check_query", wrong_switch)
    assert_refused(device, runtime, request, plan_hash, "state_unreadable")
