"""Cisco declarations and lazy access to its implementation layers."""

from collections.abc import Callable, Mapping
from functools import partial
from types import ModuleType

from netops_core import __version__, api
from netops_core.api import Family
from netops_core.domain import Role, RoleKeys
from netops_core.platforms import MANIFEST

FAMILY: Family = Family.CISCO
SYSTEMS = tuple(spec.os for spec in MANIFEST.values() if spec.vendor == "cisco")
BOUND_PROFILE_SYSTEMS = SYSTEMS
LAYERS = ("identity", "read", "disclosure", "audit", "adapter", "plan")

ROLE_LAYER_NAMES = {
    Role.AUDITOR: {
        "audit.collect_role": None,
        "audit.cli_role": None,
        "audit.disclosure_role": "audit.uaudit",
    },
}


def module(name: str) -> ModuleType:
    """Only explicitly listed modules can be loaded."""
    if name == "adapter.aacct":
        import netops_core.plugins.cs.adapter.aacct as found
    elif name == "adapter.aapply":
        import netops_core.plugins.cs.adapter.aapply as found
    elif name == "adapter.aback":
        import netops_core.plugins.cs.adapter.aback as found
    elif name == "adapter.acli":
        import netops_core.plugins.cs.adapter.acli as found
    elif name == "adapter.aprep":
        import netops_core.plugins.cs.adapter.aprep as found
    elif name == "adapter.backup_ios":
        import netops_core.plugins.cs.adapter.backup_ios as found
    elif name == "adapter.backup_nxos":
        import netops_core.plugins.cs.adapter.backup_nxos as found
    elif name == "adapter.backup_xe":
        import netops_core.plugins.cs.adapter.backup_xe as found
    elif name == "adapter.bindings":
        import netops_core.plugins.cs.adapter.bindings as found
    elif name == "adapter.cisco_endpoint_neighbors":
        import netops_core.plugins.cs.adapter.cisco_endpoint_neighbors as found
    elif name == "adapter.cisco_forwarding_guard":
        import netops_core.plugins.cs.adapter.cisco_forwarding_guard as found
    elif name == "adapter.cisco_identity":
        import netops_core.plugins.cs.adapter.cisco_identity as found
    elif name == "adapter.cisco_maintenance":
        import netops_core.plugins.cs.adapter.cisco_maintenance as found
    elif name == "adapter.cisco_restore":
        import netops_core.plugins.cs.adapter.cisco_restore as found
    elif name == "adapter.exec_ios":
        import netops_core.plugins.cs.adapter.exec_ios as found
    elif name == "adapter.exec_ios_vlan":
        import netops_core.plugins.cs.adapter.exec_ios_vlan as found
    elif name == "adapter.exec_nxos":
        import netops_core.plugins.cs.adapter.exec_nxos as found
    elif name == "adapter.family_cisco_apply":
        import netops_core.plugins.cs.adapter.family_cisco_apply as found
    elif name == "adapter.family_cisco_build_commands":
        import netops_core.plugins.cs.adapter.family_cisco_build_commands as found
    elif name == "adapter.family_cisco_build_document":
        import netops_core.plugins.cs.adapter.family_cisco_build_document as found
    elif name == "adapter.family_cisco_build_input":
        import netops_core.plugins.cs.adapter.family_cisco_build_input as found
    elif name == "adapter.family_cisco_build_state":
        import netops_core.plugins.cs.adapter.family_cisco_build_state as found
    elif name == "adapter.family_cisco_change":
        import netops_core.plugins.cs.adapter.family_cisco_change as found
    elif name == "adapter.family_cisco_clear":
        import netops_core.plugins.cs.adapter.family_cisco_clear as found
    elif name == "adapter.family_cisco_cli":
        import netops_core.plugins.cs.adapter.family_cisco_cli as found
    elif name == "adapter.family_cisco_device_access":
        import netops_core.plugins.cs.adapter.family_cisco_device_access as found
    elif name == "adapter.family_cisco_dispatch":
        import netops_core.plugins.cs.adapter.family_cisco_dispatch as found
    elif name == "adapter.family_cisco_operations":
        import netops_core.plugins.cs.adapter.family_cisco_operations as found
    elif name == "adapter.family_cisco_prepare":
        import netops_core.plugins.cs.adapter.family_cisco_prepare as found
    elif name == "adapter.family_cisco_profile_rules":
        import netops_core.plugins.cs.adapter.family_cisco_profile_rules as found
    elif name == "adapter.family_cisco_recover":
        import netops_core.plugins.cs.adapter.family_cisco_recover as found
    elif name == "adapter.family_cisco_return":
        import netops_core.plugins.cs.adapter.family_cisco_return as found
    elif name == "adapter.family_cisco_state":
        import netops_core.plugins.cs.adapter.family_cisco_state as found
    elif name == "adapter.family_cisco_stored":
        import netops_core.plugins.cs.adapter.family_cisco_stored as found
    elif name == "adapter.family_cisco_undo":
        import netops_core.plugins.cs.adapter.family_cisco_undo as found
    elif name == "adapter.family_cisco_verify":
        import netops_core.plugins.cs.adapter.family_cisco_verify as found
    elif name == "adapter.ios_cycle":
        import netops_core.plugins.cs.adapter.ios_cycle as found
    elif name == "adapter.ios_port_guard":
        import netops_core.plugins.cs.adapter.ios_port_guard as found
    elif name == "adapter.ios_save":
        import netops_core.plugins.cs.adapter.ios_save as found
    elif name == "adapter.nxos_clear":
        import netops_core.plugins.cs.adapter.nxos_clear as found
    elif name == "audit.bindings":
        import netops_core.plugins.cs.audit.bindings as found
    elif name == "audit.checks_cisco_ios":
        import netops_core.plugins.cs.audit.checks_cisco_ios as found
    elif name == "audit.checks_cisco_nxos":
        import netops_core.plugins.cs.audit.checks_cisco_nxos as found
    elif name == "audit.family_cisco":
        import netops_core.plugins.cs.audit.family_cisco as found
    elif name == "audit.uaudit":
        import netops_core.plugins.cs.audit.uaudit as found
    elif name == "bindings":
        import netops_core.plugins.cs.bindings as found
    elif name == "disclosure.disclosure_strict.grammars.cisco_ios":
        import netops_core.plugins.cs.disclosure.disclosure_strict.grammars.cisco_ios as found
    elif name == "disclosure.disclosure_strict.grammars.cisco_nxos":
        import netops_core.plugins.cs.disclosure.disclosure_strict.grammars.cisco_nxos as found
    elif name == "disclosure.disclosure_strict.grammars.log_cisco_ios":
        import netops_core.plugins.cs.disclosure.disclosure_strict.grammars.log_cisco_ios as found
    elif name == "disclosure.disclosure_strict.grammars.log_cisco_nxos":
        import netops_core.plugins.cs.disclosure.disclosure_strict.grammars.log_cisco_nxos as found
    elif name == "disclosure.disclosure_strict.tables.cisco_ios":
        import netops_core.plugins.cs.disclosure.disclosure_strict.tables.cisco_ios as found
    elif name == "disclosure.kmask":
        import netops_core.plugins.cs.disclosure.kmask as found
    elif name == "disclosure.secret_syntax_cisco":
        import netops_core.plugins.cs.disclosure.secret_syntax_cisco as found
    elif name == "disclosure.vpc_fields":
        import netops_core.plugins.cs.disclosure.vpc_fields as found
    elif name == "identity.c9800":
        import netops_core.plugins.cs.identity.c9800 as found
    elif name == "identity.cisco_identity":
        import netops_core.plugins.cs.identity.cisco_identity as found
    elif name == "identity.ksys":
        import netops_core.plugins.cs.identity.ksys as found
    elif name == "identity.nxos_config":
        import netops_core.plugins.cs.identity.nxos_config as found
    elif name == "identity.tested_builds":
        import netops_core.plugins.cs.identity.tested_builds as found
    elif name == "plan.aplan":
        import netops_core.plugins.cs.plan.aplan as found
    elif name == "plan.aread":
        import netops_core.plugins.cs.plan.aread as found
    elif name == "plan.areq":
        import netops_core.plugins.cs.plan.areq as found
    elif name == "plan.bindings":
        import netops_core.plugins.cs.plan.bindings as found
    elif name == "plan.cisco_accounts":
        import netops_core.plugins.cs.plan.cisco_accounts as found
    elif name == "plan.cisco_acl_objects":
        import netops_core.plugins.cs.plan.cisco_acl_objects as found
    elif name == "plan.cisco_bfd_profiles":
        import netops_core.plugins.cs.plan.cisco_bfd_profiles as found
    elif name == "plan.cisco_bgp_profiles":
        import netops_core.plugins.cs.plan.cisco_bgp_profiles as found
    elif name == "plan.cisco_capture_profiles":
        import netops_core.plugins.cs.plan.cisco_capture_profiles as found
    elif name == "plan.cisco_edge_gateway":
        import netops_core.plugins.cs.plan.cisco_edge_gateway as found
    elif name == "plan.cisco_forwarding_profiles":
        import netops_core.plugins.cs.plan.cisco_forwarding_profiles as found
    elif name == "plan.cisco_igp_profiles":
        import netops_core.plugins.cs.plan.cisco_igp_profiles as found
    elif name == "plan.cisco_ios_rib":
        import netops_core.plugins.cs.plan.cisco_ios_rib as found
    elif name == "plan.cisco_l2_access":
        import netops_core.plugins.cs.plan.cisco_l2_access as found
    elif name == "plan.cisco_l2_guard":
        import netops_core.plugins.cs.plan.cisco_l2_guard as found
    elif name == "plan.cisco_link_profile":
        import netops_core.plugins.cs.plan.cisco_link_profile as found
    elif name == "plan.cisco_management_auth":
        import netops_core.plugins.cs.plan.cisco_management_auth as found
    elif name == "plan.cisco_port_auth":
        import netops_core.plugins.cs.plan.cisco_port_auth as found
    elif name == "plan.cisco_port_settings":
        import netops_core.plugins.cs.plan.cisco_port_settings as found
    elif name == "plan.cisco_qos_profiles":
        import netops_core.plugins.cs.plan.cisco_qos_profiles as found
    elif name == "plan.cisco_route_policy":
        import netops_core.plugins.cs.plan.cisco_route_policy as found
    elif name == "plan.cisco_routing":
        import netops_core.plugins.cs.plan.cisco_routing as found
    elif name == "plan.cisco_snmp_profile":
        import netops_core.plugins.cs.plan.cisco_snmp_profile as found
    elif name == "plan.cisco_snmp_vacm":
        import netops_core.plugins.cs.plan.cisco_snmp_vacm as found
    elif name == "plan.cisco_tracking_profiles":
        import netops_core.plugins.cs.plan.cisco_tracking_profiles as found
    elif name == "plan.cisco_vrf_profiles":
        import netops_core.plugins.cs.plan.cisco_vrf_profiles as found
    elif name == "plan.ios":
        import netops_core.plugins.cs.plan.ios as found
    elif name == "plan.ios_acl":
        import netops_core.plugins.cs.plan.ios_acl as found
    elif name == "plan.ios_ap_profile":
        import netops_core.plugins.cs.plan.ios_ap_profile as found
    elif name == "plan.ios_services":
        import netops_core.plugins.cs.plan.ios_services as found
    elif name == "plan.iosxe_wlc_profiles":
        import netops_core.plugins.cs.plan.iosxe_wlc_profiles as found
    elif name == "plan.nxos":
        import netops_core.plugins.cs.plan.nxos as found
    elif name == "plan.nxos_overlay_profiles":
        import netops_core.plugins.cs.plan.nxos_overlay_profiles as found
    elif name == "plan.nxos_vlan_usage":
        import netops_core.plugins.cs.plan.nxos_vlan_usage as found
    elif name == "read.bindings":
        import netops_core.plugins.cs.read.bindings as found
    elif name == "read.cdp":
        import netops_core.plugins.cs.read.cdp as found
    elif name == "read.cisco_monitoring":
        import netops_core.plugins.cs.read.cisco_monitoring as found
    elif name == "read.cisco_multicast":
        import netops_core.plugins.cs.read.cisco_multicast as found
    elif name == "read.cisco_system_state":
        import netops_core.plugins.cs.read.cisco_system_state as found
    elif name == "read.config_cisco_ios":
        import netops_core.plugins.cs.read.config_cisco_ios as found
    elif name == "read.config_cisco_ios_adapter":
        import netops_core.plugins.cs.read.config_cisco_ios_adapter as found
    elif name == "read.config_cisco_nxos_adapter":
        import netops_core.plugins.cs.read.config_cisco_nxos_adapter as found
    elif name == "read.config_cisco_projection":
        import netops_core.plugins.cs.read.config_cisco_projection as found
    elif name == "read.config_cisco_xe_adapter":
        import netops_core.plugins.cs.read.config_cisco_xe_adapter as found
    elif name == "read.family_cisco_config":
        import netops_core.plugins.cs.read.family_cisco_config as found
    elif name == "read.family_cisco_config_rules":
        import netops_core.plugins.cs.read.family_cisco_config_rules as found
    elif name == "read.family_cisco_engine":
        import netops_core.plugins.cs.read.family_cisco_engine as found
    elif name == "read.family_cisco_locate":
        import netops_core.plugins.cs.read.family_cisco_locate as found
    elif name == "read.family_cisco_page":
        import netops_core.plugins.cs.read.family_cisco_page as found
    elif name == "read.family_cisco_policy":
        import netops_core.plugins.cs.read.family_cisco_policy as found
    elif name == "read.family_cisco_proxy":
        import netops_core.plugins.cs.read.family_cisco_proxy as found
    elif name == "read.family_cisco_slots":
        import netops_core.plugins.cs.read.family_cisco_slots as found
    elif name == "read.family_cisco_tables":
        import netops_core.plugins.cs.read.family_cisco_tables as found
    elif name == "read.family_cisco_transport":
        import netops_core.plugins.cs.read.family_cisco_transport as found
    elif name == "read.family_cisco_triage":
        import netops_core.plugins.cs.read.family_cisco_triage as found
    elif name == "read.fhrp":
        import netops_core.plugins.cs.read.fhrp as found
    elif name == "read.hcfg":
        import netops_core.plugins.cs.read.hcfg as found
    elif name == "read.hdiag":
        import netops_core.plugins.cs.read.hdiag as found
    elif name == "read.hfam":
        import netops_core.plugins.cs.read.hfam as found
    elif name == "read.history_rules":
        import netops_core.plugins.cs.read.history_rules as found
    elif name == "read.hpage":
        import netops_core.plugins.cs.read.hpage as found
    elif name == "read.hport":
        import netops_core.plugins.cs.read.hport as found
    elif name == "read.hwifi":
        import netops_core.plugins.cs.read.hwifi as found
    elif name == "read.ios_ports":
        import netops_core.plugins.cs.read.ios_ports as found
    elif name == "read.log_cisco":
        import netops_core.plugins.cs.read.log_cisco as found
    elif name == "read.overview.cisco":
        import netops_core.plugins.cs.read.overview.cisco as found
    elif name == "read.overview_rules":
        import netops_core.plugins.cs.read.overview_rules as found
    elif name == "read.proxy":
        import netops_core.plugins.cs.read.proxy as found
    elif name == "read.query_catalog.cisco":
        import netops_core.plugins.cs.read.query_catalog.cisco as found
    elif name == "read.query_catalog.model":
        import netops_core.plugins.cs.read.query_catalog.model as found
    elif name == "read.route_fallback":
        import netops_core.plugins.cs.read.route_fallback as found
    elif name == "read.route_ipv6":
        import netops_core.plugins.cs.read.route_ipv6 as found
    elif name == "read.sanitize_cisco":
        import netops_core.plugins.cs.read.sanitize_cisco as found
    elif name == "read.sanitize_cisco_mgmt":
        import netops_core.plugins.cs.read.sanitize_cisco_mgmt as found
    elif name == "read.switch_vpc":
        import netops_core.plugins.cs.read.switch_vpc as found
    elif name == "read.tables":
        import netops_core.plugins.cs.read.tables as found
    else:
        raise KeyError((FAMILY, name))
    return found


def identities() -> tuple[api.TestedIdentity, ...]:
    from .identity.tested_builds import CONNECTION

    return tuple(api.TestedIdentity(os, build, model)
                 for os, entries in CONNECTION.items() for model, build in entries)


def login_patterns() -> Mapping[str, tuple[tuple, Callable[..., object]]]:
    from .identity.ksys import LOGIN_PATTERNS

    return LOGIN_PATTERNS


def firmware_records() -> Mapping[str, object]:
    from .identity.ksys import FIRMWARE_RECORDS

    return FIRMWARE_RECORDS


def snapshot_parsers() -> dict[tuple[str, str], Callable]:
    return {}


def strict_grammars() -> tuple[Callable, ...]:
    # The default layer inserts the Cisco grammars in their original positions.
    return ()


def _disclose(role, os, resources, request):
    bindings = module("bindings")

    disclosure = next(iter(bindings.capabilities(role, os)))
    return disclosure.handler(resources, request)


def declaration(*roles: Role) -> api.PluginV1:
    """Keep the other roles' disclosure handlers lazy."""
    if not roles or not all(isinstance(role, Role) for role in roles):
        raise ValueError("declaration requires at least one Role")
    bindings = module("bindings")

    systems = []
    for os in SYSTEMS:
        spec = MANIFEST[os]
        keys = RoleKeys(spec.helper, spec.auditor, spec.admin)
        caps = []
        for role in Role:
            if getattr(keys, role.value) is None:
                continue
            if role in roles:
                caps.extend(bindings.capabilities(role, spec.os))
            else:
                caps.append(api.Capability(role, api.CapabilityKind.DISCLOSURE, "disclosure",
                                           handler=partial(_disclose, role, spec.os), requires_host=role is Role.ADMIN))
        systems.append(api.OperatingSystem(spec.os, keys, tuple(caps), spec.aliases))
    return api.PluginV1(FAMILY, __version__, "cisco", tuple(systems), identities=identities())
