"""Cisco routing layers and their native import paths."""

import subprocess
import sys
from importlib import import_module
from importlib.util import find_spec
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from netops_core import api, host, plugins, registry
from netops_core.domain import Role

# Dependencies precede their consumers so either import order starts with an unloaded module.
EXPORTS = {
    "plan.cisco_routing": (
        "INTERFACE IP NAME NUMBER PLATFORMS READ_ERROR Row Scope affected connected_interface contextual_tables "
        "default_interface digest entries flag forwarding_profile interface_networks ipv4 live_prechecks observe "
        "operational paths plan prefix profile_keys protected_interfaces read_operational refuse registered "
        "registry render row snapshot_after"
    ),
    "plan.cisco_route_policy": "route_map_clauses",
    "plan.cisco_acl_objects": "HEAD TABLES protect_vty uses",
    "plan.cisco_bfd_profiles": "live",
    "plan.cisco_bgp_profiles": "REFRESH RefreshTarget config_digest refresh_before refresh_read refresh_target",
    "plan.cisco_forwarding_profiles": "live",
    "plan.cisco_igp_profiles": "scope",
    "plan.cisco_ios_rib": "lookup resolve",
    "plan.cisco_tracking_profiles": "ios_vrrp vrrp_effective_state",
    "plan.cisco_vrf_profiles": (
        "PORT exists nxos_l3_vni nxos_vni_owners protect_names protect_targets protect_vrfs referenced vrf_match vrf_of"
    ),
    "plan.cisco_edge_gateway": (
        "NAT_VFR NAT_VFR_FIELD ROUTE TABLES TUNNEL ios_nat_vfr nat_vfr_commands nat_vfr_state require_idle_pat"
    ),
    "plan.ios_acl": (
        "ACL BINDING LISTING_COMMANDS LISTING_MARK MARK SERVICES TABLES V4_HEADER V6_HEADER XE_SERVICES "
        "acl_rules batch_stanzas entries observe_acl observe_binding permits_ssh references refuse snapshot_after "
        "with_listing without_object"
    ),
    "plan.ios_services": "TABLES entries rest_digest snapshot_after",
    "adapter.cisco_forwarding_guard": "_nxos_egress config_port management port prechecks vlan",
}
PREFIX = "netops_core.plugins.cs."


def _layer(name):
    return registry.layer(api.Family.CISCO, name)


def _assert_isolated():
    assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
    assert not [name for name in sys.modules if name.startswith("netops_core.plugins.")
                and name != PREFIX[:-1] and not name.startswith(PREFIX)]
    assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)


def _check_imports(order):
    for name, exports in EXPORTS.items():
        path = PREFIX + name
        assert path not in sys.modules
        if order == "import":
            direct = import_module(path)
        module = _layer(name)
        assert module is sys.modules[path]
        assert not [key for key in exports.split() if not hasattr(module, key)], name
        if order == "isolated":
            continue
        if order == "registry":
            direct = import_module(path)
        assert direct is module
        key = exports.split()[0]
        for source, target in ((module, direct), (direct, module)):
            with patch.object(source, key, object()) as marker:
                assert getattr(target, key) is marker
    assert "cs" in plugins.PACKAGE_NAMES
    if order == "isolated":
        _assert_isolated()
        _check_services()
        _assert_isolated()


def _dependency(name, **members):
    full_name = PREFIX + name
    if find_spec(full_name) is None:
        module = sys.modules[full_name] = ModuleType(full_name)
        vars(module).update(members)
        return module
    return _layer(name)


def _check_services():
    routing = _layer("plan.cisco_routing")
    bgp = _layer("plan.cisco_bgp_profiles")
    acl = _layer("plan.ios_acl")
    services = _layer("plan.ios_services")
    guard = _layer("adapter.cisco_forwarding_guard")
    assert type(acl.refuse("invalid")) is api.Rejected
    assert acl.refuse("invalid").reason_codes == ["ios_acl_unsupported"]
    with pytest.raises(api.Rejected) as invalid:
        services.render(services.NTP, "invalid", None, {})
    assert invalid.value.reason_codes == [api.VALUE_INVALID]

    _dependency("plan.ios")
    _dependency("plan.nxos")
    ports = _dependency("plan.cisco_port_settings", _read_error=Mock())

    class ReadFailure(Exception):
        pass

    error = ReadFailure("timed out")
    access = Mock()
    access.check_query_status.side_effect = access.query_status.side_effect = error
    access.with_interactive_reader.side_effect = error
    execute = SimpleNamespace(PromptSpec=Mock())
    provider = Mock(return_value=SimpleNamespace(access=SimpleNamespace(AccessError=ReadFailure), execute=execute))
    with host.converting_errors(lambda exc: exc, role=Role.ADMIN, host=provider):
        with pytest.raises(api.Rejected) as failure:
            routing.read_operational(access.check_query_status, "show ip route")
        access.check_query_status.assert_called_once_with("show ip route")
        assert failure.value.reason_details == [{"code": "cisco_routing_read_timeout", "command": "show ip route"}]
        access.check_query_status.reset_mock()
        target = SimpleNamespace(read="show ip bgp neighbors")
        with pytest.raises(api.Rejected) as failure:
            bgp.refresh_read(access, target)
        access.check_query_status.assert_called_once_with(target.read)
        assert failure.value.reason_codes == ["cisco_routing_read_timeout"]
        with pytest.raises(api.Rejected) as failure:
            services.observe(access, services.NTP, "invalid", None)
        access.query_status.assert_called_once_with(services.READ)
        assert failure.value.reason_codes == ["ios_service_read_timeout"]
        for platform, anchor in (("ios", b"\nswitch"), ("nxos", b"\rswitch")):
            execute.PromptSpec.reset_mock()
            access.with_interactive_reader.reset_mock()
            refused = api.Rejected(["unreadable"])
            with patch.object(ports, "_read_error", return_value=refused) as read_error:
                with pytest.raises(api.Rejected) as failure:
                    guard.management(access, None, platform, SimpleNamespace(hostname="switch"))
                assert failure.value is refused
                read_error.assert_called_once_with(platform, error)
            execute.PromptSpec.assert_called_once()
            assert execute.PromptSpec.call_args.kwargs["anchor"] == anchor
            access.with_interactive_reader.assert_called_once()
            assert access.with_interactive_reader.call_args.args[0] is execute.PromptSpec.return_value
    assert provider.call_count == 7


@pytest.mark.parametrize("order", ["isolated", "import", "registry"])
def test_layer_imports(order):
    subprocess.run([sys.executable, "-B", __file__, order], check=True, timeout=120)


if __name__ == "__main__":
    _check_imports(sys.argv[1])
