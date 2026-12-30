"""Arista EOS declarations and lazy access to its implementation layers."""

from functools import partial
from types import ModuleType

from netops_core import __version__, api
from netops_core.api import Family
from netops_core.domain import Role, RoleKeys
from netops_core.platforms import MANIFEST

FAMILY: Family = Family.ARISTA
LAYERS = ("identity", "read", "disclosure", "audit", "adapter", "plan")
OS = "arista_eos"
BOUND_PROFILE_SYSTEMS = (OS,)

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
        from .adapter import aacct as found
    elif name == "adapter.aapply":
        from .adapter import aapply as found
    elif name == "adapter.aback":
        from .adapter import aback as found
    elif name == "adapter.acli":
        from .adapter import acli as found
    elif name == "adapter.acs":
        from .adapter import acs as found
    elif name == "adapter.aprep":
        from .adapter import aprep as found
    elif name == "adapter.backup_eos":
        from .adapter import backup_eos as found
    elif name == "adapter.bindings":
        from .adapter import bindings as found
    elif name == "adapter.eos_clear":
        from .adapter import eos_clear as found
    elif name == "adapter.eos_cycle":
        from .adapter import eos_cycle as found
    elif name == "adapter.eos_maintenance":
        from .adapter import eos_maintenance as found
    elif name == "adapter.eos_save":
        from .adapter import eos_save as found
    elif name == "adapter.exec_eos":
        from .adapter import exec_eos as found
    elif name == "adapter.family_eos_apply":
        from .adapter import family_eos_apply as found
    elif name == "adapter.family_eos_build_commands":
        from .adapter import family_eos_build_commands as found
    elif name == "adapter.family_eos_build_document":
        from .adapter import family_eos_build_document as found
    elif name == "adapter.family_eos_build_input":
        from .adapter import family_eos_build_input as found
    elif name == "adapter.family_eos_build_state":
        from .adapter import family_eos_build_state as found
    elif name == "adapter.family_eos_change":
        from .adapter import family_eos_change as found
    elif name == "adapter.family_eos_clear":
        from .adapter import family_eos_clear as found
    elif name == "adapter.family_eos_cli":
        from .adapter import family_eos_cli as found
    elif name == "adapter.family_eos_device_access":
        from .adapter import family_eos_device_access as found
    elif name == "adapter.family_eos_dispatch":
        from .adapter import family_eos_dispatch as found
    elif name == "adapter.family_eos_operations":
        from .adapter import family_eos_operations as found
    elif name == "adapter.family_eos_prepare":
        from .adapter import family_eos_prepare as found
    elif name == "adapter.family_eos_profile_rules":
        from .adapter import family_eos_profile_rules as found
    elif name == "adapter.family_eos_recover":
        from .adapter import family_eos_recover as found
    elif name == "adapter.family_eos_state":
        from .adapter import family_eos_state as found
    elif name == "adapter.family_eos_stored":
        from .adapter import family_eos_stored as found
    elif name == "adapter.family_eos_undo":
        from .adapter import family_eos_undo as found
    elif name == "adapter.family_eos_verify":
        from .adapter import family_eos_verify as found
    elif name == "audit.bindings":
        from .audit import bindings as found
    elif name == "audit.checks_arista_eos":
        from .audit import checks_arista_eos as found
    elif name == "audit.family_eos":
        from .audit import family_eos as found
    elif name == "audit.uaudit":
        from .audit import uaudit as found
    elif name == "bindings":
        from . import bindings as found
    elif name == "disclosure.disclosure_strict.grammars.arista_eos":
        from .disclosure.disclosure_strict.grammars import arista_eos as found
    elif name == "disclosure.disclosure_strict.grammars.log_arista_eos":
        from .disclosure.disclosure_strict.grammars import log_arista_eos as found
    elif name == "disclosure.eos_statements":
        import netops_core.plugins.ar.disclosure.eos_statements as found
    elif name == "disclosure.kmask":
        from .disclosure import kmask as found
    elif name == "disclosure.marker_rules":
        import netops_core.plugins.ar.disclosure.marker_rules as found
    elif name == "identity.ksys":
        from .identity import ksys as found
    elif name == "plan.aplan":
        from .plan import aplan as found
    elif name == "plan.aread":
        from .plan import aread as found
    elif name == "plan.areq":
        from .plan import areq as found
    elif name == "plan.bindings":
        from .plan import bindings as found
    elif name == "plan.eos":
        from .plan import eos as found
    elif name == "plan.eos_access_profiles":
        from .plan import eos_access_profiles as found
    elif name == "plan.eos_acl":
        from .plan import eos_acl as found
    elif name == "plan.eos_bgp":
        from .plan import eos_bgp as found
    elif name == "plan.eos_dhcp":
        from .plan import eos_dhcp as found
    elif name == "plan.eos_forwarding_profiles":
        from .plan import eos_forwarding_profiles as found
    elif name == "plan.eos_identity":
        from .plan import eos_identity as found
    elif name == "plan.eos_l2":
        from .plan import eos_l2 as found
    elif name == "plan.eos_l3":
        from .plan import eos_l3 as found
    elif name == "plan.eos_management_profiles":
        from .plan import eos_management_profiles as found
    elif name == "plan.eos_routing":
        from .plan import eos_routing as found
    elif name == "plan.eos_services":
        from .plan import eos_services as found
    elif name == "plan.eos_snmp_user":
        from .plan import eos_snmp_user as found
    elif name == "read.bindings":
        from .read import bindings as found
    elif name == "read.config_arista_eos_adapter":
        from .read import config_arista_eos_adapter as found
    elif name == "read.eos_chassis":
        from .read import eos_chassis as found
    elif name == "read.eos_ports":
        from .read import eos_ports as found
    elif name == "read.family_eos_config_rules":
        from .read import family_eos_config_rules as found
    elif name == "read.family_eos_engine":
        from .read import family_eos_engine as found
    elif name == "read.family_eos_page":
        from .read import family_eos_page as found
    elif name == "read.family_eos_policy":
        from .read import family_eos_policy as found
    elif name == "read.family_eos_proxy":
        from .read import family_eos_proxy as found
    elif name == "read.family_eos_slots":
        from .read import family_eos_slots as found
    elif name == "read.family_eos_tables":
        from .read import family_eos_tables as found
    elif name == "read.family_eos_triage":
        from .read import family_eos_triage as found
    elif name == "read.hcfg":
        from .read import hcfg as found
    elif name == "read.hdiag":
        from .read import hdiag as found
    elif name == "read.history_rules":
        import netops_core.plugins.ar.read.history_rules as found
    elif name == "read.hpage":
        from .read import hpage as found
    elif name == "read.hport":
        from .read import hport as found
    elif name == "read.hproxy":
        from .read import hproxy as found
    elif name == "read.htab":
        from .read import htab as found
    elif name == "read.overview.eos":
        from .read.overview import eos as found
    elif name == "read.query_catalog.arista":
        from .read.query_catalog import arista as found
    elif name == "read.sanitize_eos":
        from .read import sanitize_eos as found
    elif name == "read.switch_mlag_eos":
        from .read import switch_mlag_eos as found
    elif name == "read.switch_mlag_eos_interfaces":
        from .read import switch_mlag_eos_interfaces as found
    else:
        raise KeyError((FAMILY, name))
    return found


def identities() -> tuple[api.TestedIdentity, ...]:
    from .identity.ksys import CONNECTION

    return tuple(api.TestedIdentity(os, build, model)
                 for os, entries in CONNECTION.items() for model, build in entries)


def login_patterns():
    from .identity.ksys import LOGIN_PATTERNS

    return LOGIN_PATTERNS


def firmware_records():
    from .identity.ksys import FIRMWARE_RECORDS

    return FIRMWARE_RECORDS


def snapshot_parsers():
    return {}


def strict_grammars():
    # The default layer inserts both EOS grammars in their original positions.
    return ()


def _disclose(role, os, resources, request):
    from . import bindings

    disclosure = next(iter(bindings.capabilities(role, os)))
    return disclosure.handler(resources, request)


def declaration(*roles: Role) -> api.PluginV1:
    """Keep the other roles' disclosure handlers lazy."""
    if not roles or not all(isinstance(role, Role) for role in roles):
        raise ValueError("declaration requires at least one Role")
    from . import bindings

    spec = MANIFEST[OS]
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
    system = api.OperatingSystem(spec.os, keys, tuple(caps), spec.aliases)
    return api.PluginV1(FAMILY, __version__, spec.vendor, (system,), identities=identities())
