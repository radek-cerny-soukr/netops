"""Cisco L2 layers, registry lookups and host calls in fresh interpreters."""

import importlib
import importlib.util
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import ANY, Mock, call, patch

import pytest


EXPORTS = {
    "adapter.cisco_endpoint_neighbors": "cisco_endpoints",
    "adapter.ios_port_guard": "observe",
    "plan.cisco_l2_access": "DISCOVERY TRUST VLAN VLAN_COMMANDS",
    "plan.cisco_l2_guard": "GUARD PRIORITY STORMS STORM_LEVEL priority storm_level",
    "plan.cisco_link_profile": "DUPLEX LINK MTU ROUTED_LINK SPEED TABLES validate",
    "plan.cisco_port_settings": (
        "INCOMPLETE PLATFORMS Setting TABLES _check_query _interface_status _ios_mode _management_vlans "
        "_neighbors _nxos_mode _read _read_error attributes canonical_changes choices digest_lines entries "
        "live_prechecks observe protect_port reject render rest_digest snapshot_after toggle validate"
    ),
    "plan.ios_ap_profile": "TABLES",
    "plan.iosxe_wlc_profiles": "TABLES channel_access",
    "plan.cisco_qos_profiles": "TABLES NxosPolicer",
}


def _missing_plan(name, **members):
    plan = importlib.import_module("netops_core.plugins.cs.plan")
    full_name = plan.__name__ + "." + name
    if importlib.util.find_spec(full_name) is None:
        module = ModuleType(full_name)
        vars(module).update(members)
        sys.modules[full_name] = module
        setattr(plan, name, module)


def _check_neighbors(layer, services):
    port = "Gi0/1"
    mac = "020000000001"
    lldp = "Chassis id: 0200.0000.0001\nLocal Intf: Gi0/1\nTotal entries displayed: 1\n"
    cdp = ("Device ID: peer\nPlatform: Switch, Capabilities: Switch\n"
           "Interface: Gi0/1, Port ID (outgoing port): Gi0/2\nPeer Source MAC: 0200.0000.0001\n")
    read = Mock(side_effect=[lldp, cdp])
    services.read_confirmed.side_effect = lambda reader, command, parse, key, code: parse(reader(command))
    services.field.side_effect = lambda block, label: {"Device ID": "peer"}.get(label)
    services.lldp_identity.return_value = {"system_name": "peer"}
    services.cdp_switch.return_value = True
    services.identity.return_value = {"protocol": "cdp"}
    assert layer.cisco_endpoints(read, port, 1, 1, str, nxos=True) == (
        1, [services.lldp_identity.return_value, services.identity.return_value])
    assert services.read_confirmed.call_args_list == [
        call(read, "show lldp neighbors detail", ANY, port, "port_lldp_neighbor"),
        call(read, "show cdp neighbors detail", ANY, port, "port_cdp_neighbor"),
    ]
    services.lldp_identity.assert_called_once_with(lldp, codes=True)
    services.cdp_switch.assert_called_once_with({"switch"})
    services.identity.assert_called_once_with("cdp", mac, "peer", ["switch"])
    assert services.field.call_args_list == [
        call(lldp, "Management Address"), call(lldp, "Port id"),
        call(cdp, "Device ID"), call(cdp, "System Name"), call(cdp, "IP address"),
    ]


def _check_guard(layer, guard):
    port = "GigabitEthernet0/1"
    snapshot = SimpleNamespace(interface_lines=lambda name: [])
    tcp = "Local Address Foreign Address\n1 192.0.2.1.22 192.0.2.2.5000 ESTAB\n"
    route = ("Routing entry for 192.0.2.0/24\nRouting Descriptor Blocks:\n"
             "  * directly connected, via GigabitEthernet0/1\n")
    query = Mock(side_effect=[route, "No spanning tree instance exists."])
    layer.observe(query, snapshot, port, tcp, {"192.0.2.1": port})
    assert query.call_args_list == [call("show ip route 192.0.2.2"), call("show spanning-tree root")]
    assert guard.method_calls == [
        call.observe_management(guard.THIS_PORT, "peer 192.0.2.2, egress " + port),
        call.observe_port(stp_root=False),
    ]
    guard.reset_mock()
    layer.observe(Mock(side_effect=[route, "--More--"]), snapshot, "GigabitEthernet0/2", tcp, {"192.0.2.1": port})
    assert guard.method_calls == [
        call.observe_management(guard.ELSEWHERE, None),
        call.observe_port_unreadable("stp_root", "show spanning-tree root: the answer is incomplete"),
    ]


def _check_host(layers):
    from netops_core.api import Rejected, without_own_code
    from netops_core.domain import Role
    from netops_core.host import converting_errors

    class ReadFailure(Exception):
        pass

    host = SimpleNamespace(access=SimpleNamespace(AccessError=ReadFailure), endpoint_neighbors=Mock(),
                           port_guard=Mock(THIS_PORT=object(), ELSEWHERE=object()))
    settings = layers["plan.cisco_port_settings"]
    assert settings.without_own_code is without_own_code
    for name in ("cisco_link_profile", "cisco_port_settings", "ios_ap_profile", "iosxe_wlc_profiles"):
        assert layers["plan." + name].Rejected is Rejected
    with converting_errors(lambda error: None, host=lambda: host, role=Role.ADMIN):
        _check_neighbors(layers["adapter.cisco_endpoint_neighbors"], host.endpoint_neighbors)
        _check_guard(layers["adapter.ios_port_guard"], host.port_guard)
        read = Mock(side_effect=ReadFailure("timeout"))
        with pytest.raises(Rejected) as refused:
            settings._read(read, "ios", "show vlan")
        read.assert_called_once_with("show vlan")
        assert refused.value.reason_codes == ["ios_port_read_timeout"]
        assert refused.value.reason_details == [{"code": "ios_port_read_timeout", "command": "show vlan"}]


def _run(order):
    from netops_core import plugins, registry
    from netops_core.api import Family

    _missing_plan("cisco_port_auth", TABLE="port-authentication")
    _missing_plan("cisco_routing", PLATFORMS=("ios", "iosxe", "nxos"), NUMBER=r"[0-9]+",
                  Row=object, Scope=object, flag=Mock(), paths=Mock(), render=Mock(), row=Mock())
    _missing_plan("ios", SHORT_NAMES=(("GigabitEthernet", "Gi"),), refused=lambda text: False,
                  session_pairs=lambda text: {("192.0.2.1", "192.0.2.2")}, vrf_of=lambda snapshot, name: None,
                  clear_interface=str)
    _missing_plan("nxos")

    def direct_imports():
        return {name: importlib.import_module("netops_core.plugins.cs." + name) for name in EXPORTS}

    if order == "import-first":
        direct = direct_imports()
    layers = {name: registry.layer(Family.CISCO, name) for name in EXPORTS}
    for name, module in layers.items():
        assert module is sys.modules["netops_core.plugins.cs." + name]
        for member in EXPORTS[name].split():
            assert hasattr(module, member), (name, member)
    if order == "registry-first":
        _check_host(layers)
        assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
        direct = direct_imports()
    for name, module in layers.items():
        assert direct[name] is module
        member = EXPORTS[name].split()[0]
        for source, target in ((direct[name], module), (module, direct[name])):
            with patch.object(source, member, object()) as replacement:
                assert getattr(target, member) is replacement
    assert "cs" in plugins.PACKAGE_NAMES and not plugins._ROLES
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
    assert not [name for name in sys.modules if name.startswith("netops_core.plugins.") and name.split(".")[2] != "cs"]


@pytest.mark.parametrize("order", ["registry-first", "import-first"])
def test_isolated_layers(order):
    subprocess.run([sys.executable, "-B", __file__, order], check=True, timeout=120)


if __name__ == "__main__":
    _run(sys.argv[1])
