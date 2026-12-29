"""One Switch Engine plan per shipped table, replaying the Admin transport fixtures."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ADMIN_TESTS = Path(__file__).resolve().parents[3] / "netops-admin/tests"


def cases():
    from netops_admin import plugin_host
    from test_exos_live_defects_1018 import FactoryNameExos
    from fake_exos import FakeExos
    import test_exos_aaa as aaa
    import test_exos_acl as acl
    import test_exos_stpd_vlan_port as binding
    import test_exos_switch_access_control as dhcp
    import test_exos_switch_aggregation as links
    import test_exos_switch_dhcp as services
    import test_exos_switch_dynamic_routing as routing
    import test_exos_switch_ip_routing as ip
    import test_exos_switch_port_controls as controls

    exos_acl = plugin_host.xt_layer("plan.exos_acl")
    switch = FakeExos()
    yield switch, "vlan", "guest", "create", {"tag": 3000}
    for table in ("ports", "inline-power", "port-bounce", "poe-cycle"):
        yield switch, table, "10", "update", {"admin-state": "disabled"}
    yield FactoryNameExos(), "system-name", "system-name", "update", {"sysname": "example"}
    yield controls.TRUNK, "vlan-membership", "2", "update", {"untagged": None, "tagged": ["trunk", "voice"]}
    control = controls.ControlExos()
    for table, key, op, changes, *_ in controls.SCENARIOS.values():
        yield control, table, key, op, changes
    control.vrs.add("local-vr")
    yield control, "vr-vlan", "local", "create", {"vr": "local-vr", "tag": 3992}

    server = dhcp.DHCPDevice()
    yield server, "bootprelay", dhcp.VLAN, "update", dhcp.RELAY
    yield server, "dhcp-server", dhcp.VLAN, "update", dhcp.POOL
    for table, (key, *_, changes) in services.SCENARIOS.items():
        yield services.ServiceExos("x440", table), table, key, "create", changes
    yield services.SntpExos(), "sntp-server", "primary", "update", {"server": "192.0.2.55", "vr": "VR-Default"}
    yield switch, "dns-suffix", "example.org", "create", {}
    ntp = services.ServiceExos("x440", "ntp-server").snapshot().replace("enable sntp-client", "")
    yield ntp, "ntp", "VR-Mgmt", "update", {"admin-state": "enabled"}

    access = aaa.AaaExos()
    for table, key, changes, _ in aaa.SCENARIOS.values():
        yield access, table, key, "create", changes
    yield access, "account", "svc-backup", "create", {"role": "user", "password-ref": next(iter(aaa.VAULT))}
    access.netlogin = dict(mac=True, maclist=True, vlan="e19-nl", radius=True)
    yield access, "netlogin-port", "5", "create", {}
    access.snmp_users["u1"] = ("sha", "aes-128")
    yield access, "snmpv3-group", "g1", "create", {"user": "u1", "sec-level": "priv",
                                                    "read-view-subtree": "1.3.6.1.2.1.1"}
    yield access, "snmpv3-target", "t1", "create", {"address": "192.0.2.66", "port": 162,
                                                     "vr": "VR-Default", "user": "u1", "sec-level": "priv"}
    switch.vlans[acl.VLAN] = {"tag": "3947"}
    snapshot = switch.snapshot() + "# Module acl configuration.\n# Module next configuration.\n"
    yield exos_acl.snapshot_line(acl.NAME, None) + snapshot, "acl-policy", acl.NAME, "create", {"policy-content": acl.POLICY}
    yield snapshot, "acl-attachment", "vlan:" + acl.VLAN, "create", {"policy": acl.NAME}

    link = links.Links()
    yield link, "port-link", "10", "update", {"jumbo-frame": "enabled"}
    yield links.ElrpLinks(""), "elrp", "V10", "create", {"ports": ["10"], "interval": 1}
    link.stp = True
    yield link, "stpd", "g44stp", "update", {"priority": 28672}
    yield link, "stpd-port", "g44stp:10", "update", {"link-type": "edge", "cost": 30000}
    yield binding.BindingSwitch(), "stpd-vlan-port", binding.KEY, "create", {"mode": "dot1d"}
    yield links.SharingLinks(), "sharing", "10", "create", {"members": ["10"]}
    yield links.JumboLinks(), "jumbo-frame-size", "global", "update", {"size": 9000}
    peer = links.PeerLinks()
    yield peer, "mlag-peer", "host04", "create", {"peer-ip": "192.0.2.2"}
    peer.peer = "192.0.2.2"
    yield peer, "mlag-port", "8", "create", {"peer": "host04", "mlag-id": 104}

    yield ip.config("routes"), "iproute", "203.0.113.0/24", "update", {"gateway": "198.51.100.253"}
    yield ip.config("vrrp"), "vrrp", "switch-ip-multicast:45", "update", {"admin-state": "disabled"}
    router = routing.RoutingExos()
    yield router, "bgp", "VR-Default", "update", {"local-as": 65146}
    yield router, "bgp-neighbor", routing.PEER, "create", {"remote-as": 65146}
    yield router, "ospf-area", "ospf:" + routing.AREA, "create", {}
    router.routing["ospf"] = "area"
    yield router, "ospf-interface", "ospf:" + routing.VLAN, "create", {"area": routing.AREA}
    yield router, "ospf", "ospf", "update", {"admin-state": "enabled"}


def plans():
    from conftest import request_bytes
    from netops_admin import engine, plugin_host, profiles
    from netops_admin.request import parse_request

    exos = plugin_host.xt_layer("plan.exos")
    result = {}
    for source, table, key, op, changes in cases():
        raw = source.snapshot() if hasattr(source, "snapshot") else source
        impact = (*exos.SCOPED_TABLES, *exos.DHCP_TABLES, "ports", "vlan-membership", "acl-attachment",
                  "port-bounce", "poe-cycle", "bgp-neighbor")
        options = {"endpoint_impact": key} if table in impact else {}
        request = parse_request(request_bytes(table=table, key=key, op=op, changes=changes, **options))
        plan = engine.build_plan("exos", raw if isinstance(raw, bytes) else raw.encode(), request,
                                 firmware="33.7.1.6", ports=[str(i) for i in range(1, 17)],
                                 exos_sysname="switch", exos_model="X440-G2")
        assert plan["table"] == table and table not in result
        result[table] = plan
    assert len(result) == 50
    assert result.keys() == {table for platform, table in profiles.load_profiles() if platform == "exos"}
    return hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()


if __name__ == "__main__":
    from exos_reference import pin_admin_version

    pin_admin_version()
    print(plans())


def test_switch_engine_plans_and_location():
    from netops_admin import profiles

    # Load the Admin fixtures and their own conftest in a fresh interpreter.
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(ADMIN_TESTS), *sys.path]))
    actual = subprocess.check_output([sys.executable, "-B", __file__], env=env, text=True)
    assert actual.strip() == "e5449cdd2b90e37262180a1752f860e87aaea8424c2be7dc9d29a862225c827a"
    assert not list(Path(profiles.__file__).with_name("profiles").glob("exos-*.json"))
    targets = Path(__file__).resolve().parents[2] / "src/netops_core/plugins/xt/plan/profiles"
    sources = {path for name, _, _, path in profiles.profile_sources() if name.startswith("exos-")}
    assert len(sources) == 50 and sources == set(targets.glob("exos-*.json"))
