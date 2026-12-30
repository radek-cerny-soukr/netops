"""Native Ruckus declarations for Unleashed and ZoneFlex: the Helper reads, the Auditor rules and the Admin layers."""

from collections.abc import Mapping
from functools import partial
from types import ModuleType

from netops_core import __version__
from netops_core.api import Capability, CapabilityKind, Family, OperatingSystem, PluginV1, TestedIdentity
from netops_core.domain import Role, RoleKeys
from netops_core.platforms import MANIFEST

FAMILY = Family.RUCKUS
# The operating systems of the family (canonical OS names).
SYSTEMS = ("ruckus_unleashed", "ruckus_zoneflex")

# The layer subpackages, in the order of the plugin layout (adapter and plan: the Admin write layers).
LAYERS = ("identity", "read", "disclosure", "audit", "adapter", "plan")

# The layers each role will reach; the registry loads a module only when the role asks for it.
ROLE_LAYERS = {
    Role.HELPER: ("identity", "read", "disclosure"),
    Role.AUDITOR: ("identity", "audit"),
    Role.ADMIN: ("identity", "disclosure", "audit", "adapter", "plan"),
}


def module(name: str) -> ModuleType:
    """A layer module of this package by its name relative to it, imported on first use (registry.layer).

    The imports are literal, so the import checks see every module that the registry loads. An empty module is the
    reserved target of a pending move.
    """
    if name == "adapter.access":
        import netops_core.plugins.ru.adapter.access as found
    elif name == "adapter.exec_ruckus":
        import netops_core.plugins.ru.adapter.exec_ruckus as found
    elif name == "adapter.ruckus_maintenance":
        import netops_core.plugins.ru.adapter.ruckus_maintenance as found
    elif name == "adapter.zoneflex_compensation":
        import netops_core.plugins.ru.adapter.zoneflex_compensation as found
    elif name == "adapter.zoneflex_execution":
        import netops_core.plugins.ru.adapter.zoneflex_execution as found
    elif name == "audit.checks_ruckus":
        import netops_core.plugins.ru.audit.checks_ruckus as found
    elif name == "audit.disclosure_ruckus":
        import netops_core.plugins.ru.audit.disclosure_ruckus as found
    elif name == "audit.l1_ruckus":
        import netops_core.plugins.ru.audit.l1_ruckus as found
    elif name == "audit.l1_ruckus_zoneflex":
        import netops_core.plugins.ru.audit.l1_ruckus_zoneflex as found
    elif name == "audit.policy_fields":
        import netops_core.plugins.ru.audit.policy_fields as found
    elif name == "audit.ruckus_collect":
        import netops_core.plugins.ru.audit.ruckus_collect as found
    elif name == "audit.ruckus_zoneflex_collect":
        import netops_core.plugins.ru.audit.ruckus_zoneflex_collect as found
    elif name == "disclosure.class_rules":
        import netops_core.plugins.ru.disclosure.class_rules as found
    elif name == "disclosure.grammar_ruckus":
        import netops_core.plugins.ru.disclosure.grammar_ruckus as found
    elif name == "disclosure.marker_rules":
        import netops_core.plugins.ru.disclosure.marker_rules as found
    elif name == "disclosure.ruckus_redaction":
        import netops_core.plugins.ru.disclosure.ruckus_redaction as found
    elif name == "disclosure.sanitize_ruckus":
        import netops_core.plugins.ru.disclosure.sanitize_ruckus as found
    elif name == "disclosure.tables.table_ruckus":
        import netops_core.plugins.ru.disclosure.tables.table_ruckus as found
    elif name == "identity.ruckus_zoneflex":
        import netops_core.plugins.ru.identity.ruckus_zoneflex as found
    elif name == "identity.ruckus_zoneflex_ssh":
        import netops_core.plugins.ru.identity.ruckus_zoneflex_ssh as found
    elif name == "identity.tested_builds":
        import netops_core.plugins.ru.identity.tested_builds as found
    elif name == "plan.ruckus":
        import netops_core.plugins.ru.plan.ruckus as found
    elif name == "plan.ruckus_management_profiles":
        import netops_core.plugins.ru.plan.ruckus_management_profiles as found
    elif name == "plan.ruckus_radio_profiles":
        import netops_core.plugins.ru.plan.ruckus_radio_profiles as found
    elif name == "plan.ruckus_users":
        import netops_core.plugins.ru.plan.ruckus_users as found
    elif name == "plan.zoneflex_admin":
        import netops_core.plugins.ru.plan.zoneflex_admin as found
    elif name == "read.overview.overview_ruckus":
        import netops_core.plugins.ru.read.overview.overview_ruckus as found
    elif name == "read.overview_rules":
        import netops_core.plugins.ru.read.overview_rules as found
    elif name == "read.query_catalog.catalog_ruckus":
        import netops_core.plugins.ru.read.query_catalog.catalog_ruckus as found
    elif name == "read.query_catalog.catalog_ruckus_zoneflex":
        import netops_core.plugins.ru.read.query_catalog.catalog_ruckus_zoneflex as found
    elif name == "read.read_policy_ruckus":
        import netops_core.plugins.ru.read.read_policy_ruckus as found
    elif name == "read.ruckus_profile":
        import netops_core.plugins.ru.read.ruckus_profile as found
    elif name == "read.ssh_ruckus":
        import netops_core.plugins.ru.read.ssh_ruckus as found
    elif name == "read.triage_health_ruckus":
        import netops_core.plugins.ru.read.triage_health_ruckus as found
    elif name == "read.triage_wifi_ruckus":
        import netops_core.plugins.ru.read.triage_wifi_ruckus as found
    elif name == "read.visibility_rules":
        import netops_core.plugins.ru.read.visibility_rules as found
    elif name == "read.wifi_parse_ruckus":
        import netops_core.plugins.ru.read.wifi_parse_ruckus as found
    elif name == "read.zoneflex_reads":
        import netops_core.plugins.ru.read.zoneflex_reads as found
    elif name == "adapter.apply_ruckus":
        import netops_core.plugins.ru.adapter.apply_ruckus as found
    elif name == "adapter.cli_ruckus":
        import netops_core.plugins.ru.adapter.cli_ruckus as found
    elif name == "adapter.device_access_ruckus":
        import netops_core.plugins.ru.adapter.device_access_ruckus as found
    elif name == "adapter.dispatch_ruckus":
        import netops_core.plugins.ru.adapter.dispatch_ruckus as found
    elif name == "adapter.prepare_ruckus":
        import netops_core.plugins.ru.adapter.prepare_ruckus as found
    elif name == "adapter.readiness_ruckus":
        import netops_core.plugins.ru.adapter.readiness_ruckus as found
    elif name == "adapter.recover_ruckus":
        import netops_core.plugins.ru.adapter.recover_ruckus as found
    elif name == "adapter.return_ruckus":
        import netops_core.plugins.ru.adapter.return_ruckus as found
    elif name == "adapter.undo_ruckus":
        import netops_core.plugins.ru.adapter.undo_ruckus as found
    elif name == "audit.cli_role":
        import netops_core.plugins.ru.audit.cli_role as found
    elif name == "audit.collect_role":
        import netops_core.plugins.ru.audit.collect_role as found
    elif name == "audit.disclosure_role":
        import netops_core.plugins.ru.audit.disclosure_role as found
    elif name == "identity.firmware_ruckus":
        import netops_core.plugins.ru.identity.firmware_ruckus as found
    elif name == "plan.build_commands_ruckus":
        import netops_core.plugins.ru.plan.build_commands_ruckus as found
    elif name == "plan.build_document_ruckus":
        import netops_core.plugins.ru.plan.build_document_ruckus as found
    elif name == "plan.build_input_ruckus":
        import netops_core.plugins.ru.plan.build_input_ruckus as found
    elif name == "plan.build_state_ruckus":
        import netops_core.plugins.ru.plan.build_state_ruckus as found
    elif name == "plan.profile_rules_ruckus":
        import netops_core.plugins.ru.plan.profile_rules_ruckus as found
    elif name == "plan.state_ruckus":
        import netops_core.plugins.ru.plan.state_ruckus as found
    elif name == "plan.stored_ruckus":
        import netops_core.plugins.ru.plan.stored_ruckus as found
    elif name == "plan.verify_ruckus":
        import netops_core.plugins.ru.plan.verify_ruckus as found
    elif name == "read.config_rules_ruckus":
        import netops_core.plugins.ru.read.config_rules_ruckus as found
    elif name == "read.enrolment_zoneflex":
        import netops_core.plugins.ru.read.enrolment_zoneflex as found
    elif name == "read.history_ruckus":
        import netops_core.plugins.ru.read.history_ruckus as found
    elif name == "read.locate_ruckus":
        import netops_core.plugins.ru.read.locate_ruckus as found
    elif name == "read.logs_ruckus":
        import netops_core.plugins.ru.read.logs_ruckus as found
    elif name == "read.page_ruckus":
        import netops_core.plugins.ru.read.page_ruckus as found
    elif name == "read.proxy_ruckus":
        import netops_core.plugins.ru.read.proxy_ruckus as found
    elif name == "read.table_read_ruckus":
        import netops_core.plugins.ru.read.table_read_ruckus as found
    elif name == "read.transport_ruckus":
        import netops_core.plugins.ru.read.transport_ruckus as found
    elif name == "read.triage_run_ruckus":
        import netops_core.plugins.ru.read.triage_run_ruckus as found
    else:
        raise KeyError((FAMILY, name))
    return found


def login_patterns() -> Mapping[str, object]:
    """The login lines and account readers of the family by OS (LOGIN_PATTERNS of the module below); empty until the module holds them."""
    return {}


def firmware_records() -> Mapping[str, object]:
    """The version commands and readers of the family by OS (FIRMWARE_RECORDS of the module below); empty until the module holds them."""
    from .identity import firmware_ruckus

    return getattr(firmware_ruckus, "FIRMWARE_RECORDS", {})


def snapshot_parsers():
    """Ruckus has no entries in the shared file parser registry."""
    return {}


def identities():
    """Connection builds in release order, without loading any role bindings; a ZoneFlex build names its model."""
    from .identity.tested_builds import CONNECTION

    return tuple(TestedIdentity(os, entry) if isinstance(entry, str) else TestedIdentity(os, entry[1], entry[0])
                 for os, entries in CONNECTION.items() for entry in entries)


def strict_grammars():
    """The default layer loads the Unleashed grammar in place, preserving its order. ZoneFlex has none."""
    return ()


def _bindings(role):
    """The function of the role's layer that yields the capabilities of one OS (a literal import on first use)."""
    if role is Role.HELPER:
        from .read.bindings import helper as found
    elif role is Role.AUDITOR:
        from .audit.bindings import auditor as found
    else:
        from .adapter.bindings import admin as found
    return found


def _disclose(role, os, resources, request):
    # Each role yields its disclosure first, before loading the operation catalogue.
    disclosure = next(_bindings(role)(os))
    return disclosure.handler(resources, request)


def _system(os, roles):
    spec = MANIFEST[os]
    caps = []
    for role in Role:
        if role in roles:
            caps.extend(_bindings(role)(os))
        else:
            caps.append(Capability(role, CapabilityKind.DISCLOSURE, "disclosure", handler=partial(_disclose, role, os)))
    return OperatingSystem(os, RoleKeys(spec.helper, spec.auditor, spec.admin), tuple(caps), spec.aliases)


def declaration(*roles):
    """Keep all role keys present, loading only the requested roles' bindings."""
    if not roles or not all(isinstance(role, Role) for role in roles):
        raise ValueError("declaration requires at least one Role")
    return PluginV1(FAMILY, __version__, "ruckus", tuple(_system(os, roles) for os in SYSTEMS), identities=identities())
