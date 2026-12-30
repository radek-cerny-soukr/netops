"""Juniper declarations and lazy access to Junos layers."""

from collections.abc import Callable, Mapping
from functools import partial
from types import ModuleType
from typing import TYPE_CHECKING

from netops_core import __version__
from netops_core.api import Capability, CapabilityKind, Family, OperatingSystem, PluginV1, TestedIdentity
from netops_core.domain import Role, RoleKeys
from netops_core.platforms import MANIFEST

if TYPE_CHECKING:
    from netops_core.firmware_warnings import FirmwareRecords

FAMILY: Family = Family.JUNIPER
BOUND_PROFILE_SYSTEMS = ("juniper_junos",)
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
        import netops_core.plugins.ju.adapter.aacct as found
    elif name == "adapter.aapply":
        import netops_core.plugins.ju.adapter.aapply as found
    elif name == "adapter.aback":
        import netops_core.plugins.ju.adapter.aback as found
    elif name == "adapter.acli":
        import netops_core.plugins.ju.adapter.acli as found
    elif name == "adapter.aprep":
        import netops_core.plugins.ju.adapter.aprep as found
    elif name == "adapter.backup_junos":
        import netops_core.plugins.ju.adapter.backup_junos as found
    elif name == "adapter.bindings":
        import netops_core.plugins.ju.adapter.bindings as found
    elif name == "adapter.exec_junos":
        import netops_core.plugins.ju.adapter.exec_junos as found
    elif name == "adapter.exec_junos_dhcp":
        import netops_core.plugins.ju.adapter.exec_junos_dhcp as found
    elif name == "adapter.exec_junos_filter":
        import netops_core.plugins.ju.adapter.exec_junos_filter as found
    elif name == "adapter.exec_junos_g140":
        import netops_core.plugins.ju.adapter.exec_junos_g140 as found
    elif name == "adapter.exec_junos_routing":
        import netops_core.plugins.ju.adapter.exec_junos_routing as found
    elif name == "adapter.exec_junos_srx":
        import netops_core.plugins.ju.adapter.exec_junos_srx as found
    elif name == "adapter.family_junos_apply":
        import netops_core.plugins.ju.adapter.family_junos_apply as found
    elif name == "adapter.family_junos_build_commands":
        import netops_core.plugins.ju.adapter.family_junos_build_commands as found
    elif name == "adapter.family_junos_build_document":
        import netops_core.plugins.ju.adapter.family_junos_build_document as found
    elif name == "adapter.family_junos_build_input":
        import netops_core.plugins.ju.adapter.family_junos_build_input as found
    elif name == "adapter.family_junos_build_state":
        import netops_core.plugins.ju.adapter.family_junos_build_state as found
    elif name == "adapter.family_junos_change":
        import netops_core.plugins.ju.adapter.family_junos_change as found
    elif name == "adapter.family_junos_clear":
        import netops_core.plugins.ju.adapter.family_junos_clear as found
    elif name == "adapter.family_junos_cli":
        import netops_core.plugins.ju.adapter.family_junos_cli as found
    elif name == "adapter.family_junos_device_access":
        import netops_core.plugins.ju.adapter.family_junos_device_access as found
    elif name == "adapter.family_junos_dispatch":
        import netops_core.plugins.ju.adapter.family_junos_dispatch as found
    elif name == "adapter.family_junos_operations":
        import netops_core.plugins.ju.adapter.family_junos_operations as found
    elif name == "adapter.family_junos_prepare":
        import netops_core.plugins.ju.adapter.family_junos_prepare as found
    elif name == "adapter.family_junos_profile_rules":
        import netops_core.plugins.ju.adapter.family_junos_profile_rules as found
    elif name == "adapter.family_junos_readiness":
        import netops_core.plugins.ju.adapter.family_junos_readiness as found
    elif name == "adapter.family_junos_recover":
        import netops_core.plugins.ju.adapter.family_junos_recover as found
    elif name == "adapter.family_junos_return":
        import netops_core.plugins.ju.adapter.family_junos_return as found
    elif name == "adapter.family_junos_state":
        import netops_core.plugins.ju.adapter.family_junos_state as found
    elif name == "adapter.family_junos_stored":
        import netops_core.plugins.ju.adapter.family_junos_stored as found
    elif name == "adapter.family_junos_undo":
        import netops_core.plugins.ju.adapter.family_junos_undo as found
    elif name == "adapter.family_junos_verify":
        import netops_core.plugins.ju.adapter.family_junos_verify as found
    elif name == "adapter.junos_clear":
        import netops_core.plugins.ju.adapter.junos_clear as found
    elif name == "adapter.junos_cycle":
        import netops_core.plugins.ju.adapter.junos_cycle as found
    elif name == "adapter.junos_maintenance":
        import netops_core.plugins.ju.adapter.junos_maintenance as found
    elif name == "audit.bindings":
        import netops_core.plugins.ju.audit.bindings as found
    elif name == "audit.checks_juniper_junos":
        import netops_core.plugins.ju.audit.checks_juniper_junos as found
    elif name == "audit.family_junos":
        import netops_core.plugins.ju.audit.family_junos as found
    elif name == "audit.l1_junos":
        import netops_core.plugins.ju.audit.l1_junos as found
    elif name == "audit.uaudit":
        import netops_core.plugins.ju.audit.uaudit as found
    elif name == "bindings":
        import netops_core.plugins.ju.bindings as found
    elif name == "disclosure.disclosure.secret_syntax_junos":
        import netops_core.plugins.ju.disclosure.disclosure.secret_syntax_junos as found
    elif name == "disclosure.disclosure_strict.grammars.junos":
        import netops_core.plugins.ju.disclosure.disclosure_strict.grammars.junos as found
    elif name == "disclosure.disclosure_strict.grammars.log_junos":
        import netops_core.plugins.ju.disclosure.disclosure_strict.grammars.log_junos as found
    elif name == "disclosure.disclosure_strict.tables.junos":
        import netops_core.plugins.ju.disclosure.disclosure_strict.tables.junos as found
    elif name == "disclosure.kmask":
        import netops_core.plugins.ju.disclosure.kmask as found
    elif name == "disclosure.marker_rules":
        import netops_core.plugins.ju.disclosure.marker_rules as found
    elif name == "identity.ksys":
        import netops_core.plugins.ju.identity.ksys as found
    elif name == "plan.aplan":
        import netops_core.plugins.ju.plan.aplan as found
    elif name == "plan.aread":
        import netops_core.plugins.ju.plan.aread as found
    elif name == "plan.areq":
        import netops_core.plugins.ju.plan.areq as found
    elif name == "plan.bindings":
        import netops_core.plugins.ju.plan.bindings as found
    elif name == "plan.junos":
        import netops_core.plugins.ju.plan.junos as found
    elif name == "plan.junos_aaa":
        import netops_core.plugins.ju.plan.junos_aaa as found
    elif name == "plan.junos_access_profiles":
        import netops_core.plugins.ju.plan.junos_access_profiles as found
    elif name == "plan.junos_dhcp":
        import netops_core.plugins.ju.plan.junos_dhcp as found
    elif name == "plan.junos_filter":
        import netops_core.plugins.ju.plan.junos_filter as found
    elif name == "plan.junos_g140":
        import netops_core.plugins.ju.plan.junos_g140 as found
    elif name == "plan.junos_management_profiles":
        import netops_core.plugins.ju.plan.junos_management_profiles as found
    elif name == "plan.junos_platform_profiles":
        import netops_core.plugins.ju.plan.junos_platform_profiles as found
    elif name == "plan.junos_profile_leaves":
        import netops_core.plugins.ju.plan.junos_profile_leaves as found
    elif name == "plan.junos_routing":
        import netops_core.plugins.ju.plan.junos_routing as found
    elif name == "plan.junos_srx":
        import netops_core.plugins.ju.plan.junos_srx as found
    elif name == "read.bindings":
        import netops_core.plugins.ju.read.bindings as found
    elif name == "read.config_junos_adapter":
        import netops_core.plugins.ju.read.config_junos_adapter as found
    elif name == "read.family_junos_config":
        import netops_core.plugins.ju.read.family_junos_config as found
    elif name == "read.family_junos_config_rules":
        import netops_core.plugins.ju.read.family_junos_config_rules as found
    elif name == "read.family_junos_engine":
        import netops_core.plugins.ju.read.family_junos_engine as found
    elif name == "read.family_junos_page":
        import netops_core.plugins.ju.read.family_junos_page as found
    elif name == "read.family_junos_policy":
        import netops_core.plugins.ju.read.family_junos_policy as found
    elif name == "read.family_junos_proxy":
        import netops_core.plugins.ju.read.family_junos_proxy as found
    elif name == "read.family_junos_slots":
        import netops_core.plugins.ju.read.family_junos_slots as found
    elif name == "read.family_junos_tables":
        import netops_core.plugins.ju.read.family_junos_tables as found
    elif name == "read.family_junos_transport":
        import netops_core.plugins.ju.read.family_junos_transport as found
    elif name == "read.family_junos_triage":
        import netops_core.plugins.ju.read.family_junos_triage as found
    elif name == "read.hcfg":
        import netops_core.plugins.ju.read.hcfg as found
    elif name == "read.hdiag":
        import netops_core.plugins.ju.read.hdiag as found
    elif name == "read.history_rules":
        import netops_core.plugins.ju.read.history_rules as found
    elif name == "read.hpage":
        import netops_core.plugins.ju.read.hpage as found
    elif name == "read.hport":
        import netops_core.plugins.ju.read.hport as found
    elif name == "read.hproxy":
        import netops_core.plugins.ju.read.hproxy as found
    elif name == "read.htab":
        import netops_core.plugins.ju.read.htab as found
    elif name == "read.junos_management":
        import netops_core.plugins.ju.read.junos_management as found
    elif name == "read.junos_non_els":
        import netops_core.plugins.ju.read.junos_non_els as found
    elif name == "read.junos_poe":
        import netops_core.plugins.ju.read.junos_poe as found
    elif name == "read.junos_redundancy":
        import netops_core.plugins.ju.read.junos_redundancy as found
    elif name == "read.overview.junos":
        import netops_core.plugins.ju.read.overview.junos as found
    elif name == "read.query_catalog.junos":
        import netops_core.plugins.ju.read.query_catalog.junos as found
    else:
        raise KeyError((FAMILY, name))
    return found


def identities() -> tuple[TestedIdentity, ...]:
    from .identity.ksys import CONNECTION

    return tuple(TestedIdentity(os, build) for os, builds in CONNECTION.items() for build in builds)


def login_patterns() -> Mapping[str, tuple[tuple, Callable]]:
    from .identity.ksys import LOGIN_PATTERNS

    return LOGIN_PATTERNS


def firmware_records() -> Mapping[str, "FirmwareRecords"]:
    from .identity.ksys import FIRMWARE_RECORDS

    return FIRMWARE_RECORDS


def snapshot_parsers() -> Mapping[tuple[str, str], Callable]:
    return {}


def strict_grammars() -> tuple:
    # Core loads both grammars in their original positions.
    return ()


def _disclose(role, os, resources, request):
    from . import bindings

    disclosure = next(iter(bindings.capabilities(role, os)))
    return disclosure.handler(resources, request)


def declaration(*roles: Role) -> PluginV1:
    """Retain every manifest key, loading only the requested catalogues."""
    if not roles or not all(isinstance(role, Role) for role in roles):
        raise ValueError("declaration requires at least one Role")
    from . import bindings

    vendor = MANIFEST["juniper_junos"].vendor
    systems = []
    for os, spec in MANIFEST.items():
        if spec.vendor != vendor:
            continue
        keys = RoleKeys(spec.helper, spec.auditor, spec.admin)
        caps = []
        for role in Role:
            if getattr(keys, role.value) is None:
                continue
            if role in roles:
                caps.extend(bindings.capabilities(role, os))
            else:
                caps.append(Capability(role, CapabilityKind.DISCLOSURE, "disclosure",
                                       handler=partial(_disclose, role, os), requires_host=role is Role.ADMIN))
        systems.append(OperatingSystem(os, keys, tuple(caps), spec.aliases))
    return PluginV1(FAMILY, __version__, vendor, tuple(systems), identities=identities())
