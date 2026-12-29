"""NX-OS planning layers load independently of the roles."""

from importlib import import_module
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

EXPORTS = {
    "plan.nxos": """
        ACL_BINDING_TABLE ACL_FAMILIES ACL_TABLE ACL_TABLES BOUNCE_TABLE CHANNEL_MEMBER_TABLE CHANNEL_TABLE
        COMMAND_LINE DNS_DOMAIN DNS_SERVER ETHERNET Entry INDENT L2_STATE_TABLES L3_TABLE LINK_TABLES
        LOOPBACK MANAGEMENT MEMBERSHIP_DEFAULTS MEMBERSHIP_TABLE MONTHS NTP_SERVER NTP_SOURCE PORT_CHANNEL
        RELAY RELAY_TABLE RESERVED_VLANS ROUTE_TABLE SAFEGUARD_PREFIX SAVE_KIND SAVE_TABLE SCHEDULER_BLOCK
        SERVICE_INTERFACE SERVICE_SOURCE_PREFIX SERVICE_TABLES SHORT_PORT STATE_TABLES SVI SYSLOG_SERVER
        SYSLOG_SOURCE VLAN_TABLE VPC_DOMAIN_TABLE VPC_PEER_LINK_TABLE VPC_PORT_TABLE VPC_TABLES VRF
        _interface_vrf acl_binding_state acl_port_is_routed acl_prechecks acl_references acl_rules
        acl_unreadable arp_entry bounce_mode canonical_acl_changes canonical_address cdp_ports cdp_rows
        channel_key channel_members cli_error description_row disruptive feature_state firmware_of
        impact_table interface_addresses interface_networks interface_protected interface_target l3_entry
        learned_macs link_check_view link_entries link_mode link_prechecks lldp_ports lldp_rows load
        loopback_operational mac_ports mac_types membership_status membership_vlans nxos_version
        render_link render_service render_state reserved_vlan route_key route_paths safeguard_label
        save_snapshot_digest service_address service_prechecks service_unrestorable short_name
        snapshot_after spanning_tree_root_ports ssh_session_peer ssh_session_vrf status_row svi_operational
        switchport trunk_ports trunk_vlans unmap_ipv4 unreadable users vlan_exists vlan_name vlan_status
        vpc_channels
    """.split(),
    "plan.nxos_overlay_profiles": "MEMBER PEER PEER_FAMILY TABLES VLAN VRF_MEMBER protect_trunks".split(),
    "plan.nxos_vlan_usage": "access_members verify_stp".split(),
}
CORE_NAMES = """
    ACTION_UNSUPPORTED ANSWER_UNREADABLE ATTRIBUTE_UNSUPPORTED OBJECT_EXISTS OBJECT_MISSING
    OUTSIDE_PROFILE Rejected SNAPSHOT_FIRMWARE_MISMATCH SNAPSHOT_INCOMPLETE SNAPSHOT_UNREADABLE
    SnapshotRejected VALUE_INVALID
""".split()


def _check_planning():
    from pytest import raises
    from netops_core import api, plugins, registry

    layers = {}
    for name, exports in EXPORTS.items():
        layer = registry.layer(api.Family.CISCO, name)
        assert layer.__name__ == "netops_core.plugins.cs." + name
        assert not set(exports).difference(vars(layer)), name
        layers[name] = layer
    nxos = layers["plan.nxos"]
    assert layers["plan.nxos_overlay_profiles"].nxos is layers["plan.nxos_vlan_usage"].nxos is nxos
    for name in CORE_NAMES:
        assert getattr(nxos, name) is getattr(api, name), name

    with raises(api.SnapshotRejected) as caught:
        nxos.load("", None)
    assert caught.value.category == api.SNAPSHOT_UNREADABLE
    assert caught.value.reason_codes == [api.ANSWER_UNREADABLE]
    assert caught.value.reasons == [
        "snapshot does not start with '!Command: show running-config'; it is not an NX-OS running configuration"
    ]
    with raises(api.Rejected) as caught:
        nxos.render_update(None, "Ethernet1/1", {"admin-state": "unknown"}, [])
    assert caught.value.reasons == ["admin-state must be enabled or disabled"]
    assert caught.value.reason_codes == [api.VALUE_INVALID]

    assert not {"netops_admin", "netops_auditor", "netops_helper"}.intersection(sys.modules)
    assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"cs"}
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
    assert registry._package(api.Family.CISCO).FAMILY is api.Family.CISCO


def _check_import_order(import_first):
    from netops_core import api, registry

    for name, member in (("nxos", "load"), ("nxos_overlay_profiles", "protect_trunks"),
                         ("nxos_vlan_usage", "verify_stp")):
        path = "netops_core.plugins.cs.plan." + name
        assert path not in sys.modules
        if import_first:
            direct = import_module(path)
        layer = registry.layer(api.Family.CISCO, "plan." + name)
        if not import_first:
            direct = import_module(path)
        assert direct is layer is sys.modules[path]
        assert layer.__name__ == path
        for source, target in ((direct, layer), (layer, direct)):
            with patch.object(source, member) as replacement:
                assert getattr(target, member) is replacement
    assert registry._package(api.Family.CISCO).FAMILY is api.Family.CISCO


def _run(mode):
    subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), mode], check=True, timeout=120)


def test_planning_without_roles():
    _run("isolated")


def test_import_first():
    _run("import")


def test_registry_first():
    _run("registry")


if __name__ == "__main__":
    if sys.argv[1] == "isolated":
        _check_planning()
    else:
        _check_import_order(import_first=sys.argv[1] == "import")
