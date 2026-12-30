"""Native Extreme declarations for Switch Engine (EXOS) and Fabric Engine (VOSS)."""

from collections.abc import Mapping
from functools import partial
from types import ModuleType

from netops_core import __version__
from netops_core.api import Capability, CapabilityKind, Family, OperatingSystem, PluginV1, TestedIdentity
from netops_core.domain import Role, RoleKeys
from netops_core.platforms import MANIFEST

FAMILY = Family.EXTREME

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
    if name == "adapter.bindings":
        import netops_core.plugins.xt.adapter.bindings as found
    elif name == "audit.policy_fields":
        import netops_core.plugins.xt.audit.policy_fields as found
    elif name == "audit.policy_values":
        import netops_core.plugins.xt.audit.policy_values as found
    elif name == "identity.banner":
        from .identity import banner as found
    elif name == "identity.exos_config":
        from .identity import exos_config as found
    elif name == "identity.fabric_engine":
        from .identity import fabric_engine as found
    elif name == "identity.fabric_engine_config":
        from .identity import fabric_engine_config as found
    elif name == "identity.fabric_engine_ssh":
        from .identity import fabric_engine_ssh as found
    elif name == "disclosure.config_exos":
        import netops_core.plugins.xt.disclosure.config_exos as found
    elif name == "disclosure.config_exos_adapter":
        import netops_core.plugins.xt.disclosure.config_exos_adapter as found
    elif name == "disclosure.config_fabric_engine_adapter":
        import netops_core.plugins.xt.disclosure.config_fabric_engine_adapter as found
    elif name == "disclosure.grammar_exos":
        import netops_core.plugins.xt.disclosure.grammar_exos as found
    elif name == "disclosure.grammar_fabric_engine":
        import netops_core.plugins.xt.disclosure.grammar_fabric_engine as found
    elif name == "disclosure.grammar_log_exos":
        import netops_core.plugins.xt.disclosure.grammar_log_exos as found
    elif name == "disclosure.sanitize_exos":
        import netops_core.plugins.xt.disclosure.sanitize_exos as found
    elif name == "disclosure.secret_syntax_exos":
        import netops_core.plugins.xt.disclosure.secret_syntax_exos as found
    elif name == "disclosure.voss":
        import netops_core.plugins.xt.disclosure.voss as found
    elif name == "identity.port_rules":
        import netops_core.plugins.xt.identity.port_rules as found
    elif name == "read.backup_events":
        import netops_core.plugins.xt.read.backup_events as found
    elif name == "read.edp":
        from .read import edp as found
    elif name == "read.exos_ports":
        from .read import exos_ports as found
    elif name == "read.exos_routing_tables":
        from .read import exos_routing_tables as found
    elif name == "read.exos_stack":
        from .read import exos_stack as found
    elif name == "read.fabric_engine_health_tables":
        from .read import fabric_engine_health_tables as found
    elif name == "read.fabric_engine_reads":
        from .read import fabric_engine_reads as found
    elif name == "read.fabric_engine_tables":
        from .read import fabric_engine_tables as found
    elif name == "read.history_rules":
        import netops_core.plugins.xt.read.history_rules as found
    elif name == "read.log_exos":
        from .read import log_exos as found
    elif name == "read.overview.overview_exos":
        from .read.overview import overview_exos as found
    elif name == "read.overview.overview_fabric_engine":
        from .read.overview import overview_fabric_engine as found
    elif name == "read.overview_rules":
        import netops_core.plugins.xt.read.overview_rules as found
    elif name == "read.query_catalog.catalog_fabric_engine":
        from .read.query_catalog import catalog_fabric_engine as found
    elif name == "read.query_catalog.extreme":
        from .read.query_catalog import extreme as found
    elif name == "read.read_exos_services":
        from .read import read_exos_services as found
    elif name == "read.session_steps":
        import netops_core.plugins.xt.read.session_steps as found
    elif name == "read.switch_mlag_exos":
        from .read import switch_mlag_exos as found
    elif name == "adapter.backup_exos":
        import netops_core.plugins.xt.adapter.backup_exos as found
    elif name == "adapter.backup_fabric_engine":
        import netops_core.plugins.xt.adapter.backup_fabric_engine as found
    elif name == "adapter.exec_exos":
        import netops_core.plugins.xt.adapter.exec_exos as found
    elif name == "adapter.exec_exos_acl":
        import netops_core.plugins.xt.adapter.exec_exos_acl as found
    elif name == "adapter.exec_fabric_engine":
        import netops_core.plugins.xt.adapter.exec_fabric_engine as found
    elif name == "adapter.exos_maintenance":
        import netops_core.plugins.xt.adapter.exos_maintenance as found
    elif name == "adapter.exos_restore":
        import netops_core.plugins.xt.adapter.exos_restore as found
    elif name == "adapter.exos_save":
        import netops_core.plugins.xt.adapter.exos_save as found
    elif name == "adapter.fabric_engine_execution":
        import netops_core.plugins.xt.adapter.fabric_engine_execution as found
    elif name == "adapter.fabric_engine_restore":
        import netops_core.plugins.xt.adapter.fabric_engine_restore as found
    elif name == "adapter.fabric_engine_save":
        import netops_core.plugins.xt.adapter.fabric_engine_save as found
    elif name == "plan.exos":
        import netops_core.plugins.xt.plan.exos as found
    elif name == "plan.exos_aaa":
        import netops_core.plugins.xt.plan.exos_aaa as found
    elif name == "plan.exos_access_profiles":
        import netops_core.plugins.xt.plan.exos_access_profiles as found
    elif name == "plan.exos_acl":
        import netops_core.plugins.xt.plan.exos_acl as found
    elif name == "plan.exos_g44":
        import netops_core.plugins.xt.plan.exos_g44 as found
    elif name == "plan.exos_g46":
        import netops_core.plugins.xt.plan.exos_g46 as found
    elif name == "plan.exos_netlogin":
        import netops_core.plugins.xt.plan.exos_netlogin as found
    elif name == "plan.exos_poe":
        import netops_core.plugins.xt.plan.exos_poe as found
    elif name == "plan.exos_port_controls":
        import netops_core.plugins.xt.plan.exos_port_controls as found
    elif name == "plan.exos_secrets":
        import netops_core.plugins.xt.plan.exos_secrets as found
    elif name == "plan.exos_services":
        import netops_core.plugins.xt.plan.exos_services as found
    elif name == "plan.exos_vlan_vr":
        import netops_core.plugins.xt.plan.exos_vlan_vr as found
    elif name == "plan.membership":
        import netops_core.plugins.xt.plan.membership as found
    elif name == "audit.checks_exos":
        import netops_core.plugins.xt.audit.checks_exos as found
    elif name == "audit.checks_fabric_engine":
        import netops_core.plugins.xt.audit.checks_fabric_engine as found
    elif name == "audit.exos_collect":
        import netops_core.plugins.xt.audit.exos_collect as found
    elif name == "audit.exos_readback":
        import netops_core.plugins.xt.audit.exos_readback as found
    elif name == "audit.fabric_engine_collect":
        import netops_core.plugins.xt.audit.fabric_engine_collect as found
    elif name == "audit.l1_exos":
        import netops_core.plugins.xt.audit.l1_exos as found
    elif name == "audit.l1_fabric_engine":
        import netops_core.plugins.xt.audit.l1_fabric_engine as found
    elif name == "plan":
        import netops_core.plugins.xt.plan as found
    elif name == "plan.fabric_engine_accounts":
        import netops_core.plugins.xt.plan.fabric_engine_accounts as found
    elif name == "plan.fabric_engine_admin":
        import netops_core.plugins.xt.plan.fabric_engine_admin as found
    elif name == "plan.fabric_engine_enrollment":
        import netops_core.plugins.xt.plan.fabric_engine_enrollment as found
    elif name == "plan.fabric_engine_fabric":
        import netops_core.plugins.xt.plan.fabric_engine_fabric as found
    elif name == "plan.fabric_engine_pair":
        import netops_core.plugins.xt.plan.fabric_engine_pair as found
    elif name == "plan.fabric_engine_services":
        import netops_core.plugins.xt.plan.fabric_engine_services as found
    elif name == "plan.fabric_engine_l2":
        import netops_core.plugins.xt.plan.fabric_engine_l2 as found
    elif name == "plan.fabric_engine_l3":
        import netops_core.plugins.xt.plan.fabric_engine_l3 as found
    elif name == "audit.management_exos":
        import netops_core.plugins.xt.audit.management_exos as found
    elif name == "adapter.apply_extreme":
        import netops_core.plugins.xt.adapter.apply_extreme as found
    elif name == "adapter.change_extreme":
        import netops_core.plugins.xt.adapter.change_extreme as found
    elif name == "adapter.clear_extreme":
        import netops_core.plugins.xt.adapter.clear_extreme as found
    elif name == "adapter.cli_extreme":
        import netops_core.plugins.xt.adapter.cli_extreme as found
    elif name == "adapter.device_access_extreme":
        import netops_core.plugins.xt.adapter.device_access_extreme as found
    elif name == "adapter.dispatch_extreme":
        import netops_core.plugins.xt.adapter.dispatch_extreme as found
    elif name == "adapter.prepare_extreme":
        import netops_core.plugins.xt.adapter.prepare_extreme as found
    elif name == "adapter.readiness_extreme":
        import netops_core.plugins.xt.adapter.readiness_extreme as found
    elif name == "adapter.recover_extreme":
        import netops_core.plugins.xt.adapter.recover_extreme as found
    elif name == "adapter.return_extreme":
        import netops_core.plugins.xt.adapter.return_extreme as found
    elif name == "adapter.sftp_exos":
        import netops_core.plugins.xt.adapter.sftp_exos as found
    elif name == "adapter.sftp_fabric_engine":
        import netops_core.plugins.xt.adapter.sftp_fabric_engine as found
    elif name == "adapter.shell_fabric_engine":
        import netops_core.plugins.xt.adapter.shell_fabric_engine as found
    elif name == "adapter.transaction_fabric_engine":
        import netops_core.plugins.xt.adapter.transaction_fabric_engine as found
    elif name == "adapter.transaction_ops_fabric_engine":
        import netops_core.plugins.xt.adapter.transaction_ops_fabric_engine as found
    elif name == "adapter.undo_extreme":
        import netops_core.plugins.xt.adapter.undo_extreme as found
    elif name == "audit.cli_role":
        import netops_core.plugins.xt.audit.cli_role as found
    elif name == "audit.collect_role":
        import netops_core.plugins.xt.audit.collect_role as found
    elif name == "audit.disclosure_role":
        import netops_core.plugins.xt.audit.disclosure_role as found
    elif name == "disclosure.failed_login_exos":
        import netops_core.plugins.xt.disclosure.failed_login_exos as found
    elif name == "identity.firmware_extreme":
        import netops_core.plugins.xt.identity.firmware_extreme as found
    elif name == "plan.build_commands_extreme":
        import netops_core.plugins.xt.plan.build_commands_extreme as found
    elif name == "plan.build_document_extreme":
        import netops_core.plugins.xt.plan.build_document_extreme as found
    elif name == "plan.build_input_extreme":
        import netops_core.plugins.xt.plan.build_input_extreme as found
    elif name == "plan.build_state_extreme":
        import netops_core.plugins.xt.plan.build_state_extreme as found
    elif name == "plan.operations_extreme":
        import netops_core.plugins.xt.plan.operations_extreme as found
    elif name == "plan.profile_rules_extreme":
        import netops_core.plugins.xt.plan.profile_rules_extreme as found
    elif name == "plan.state_extreme":
        import netops_core.plugins.xt.plan.state_extreme as found
    elif name == "plan.stored_extreme":
        import netops_core.plugins.xt.plan.stored_extreme as found
    elif name == "plan.verify_extreme":
        import netops_core.plugins.xt.plan.verify_extreme as found
    elif name == "read.config_read_exos":
        import netops_core.plugins.xt.read.config_read_exos as found
    elif name == "read.config_rules_exos":
        import netops_core.plugins.xt.read.config_rules_exos as found
    elif name == "read.dhcp_exos":
        import netops_core.plugins.xt.read.dhcp_exos as found
    elif name == "read.enrolment_fabric_engine":
        import netops_core.plugins.xt.read.enrolment_fabric_engine as found
    elif name == "read.identity_exos":
        import netops_core.plugins.xt.read.identity_exos as found
    elif name == "read.ip_interfaces_exos":
        import netops_core.plugins.xt.read.ip_interfaces_exos as found
    elif name == "read.locate_exos":
        import netops_core.plugins.xt.read.locate_exos as found
    elif name == "read.optics_exos":
        import netops_core.plugins.xt.read.optics_exos as found
    elif name == "read.overview_run_extreme":
        import netops_core.plugins.xt.read.overview_run_extreme as found
    elif name == "read.page_exos":
        import netops_core.plugins.xt.read.page_exos as found
    elif name == "read.page_fabric_engine":
        import netops_core.plugins.xt.read.page_fabric_engine as found
    elif name == "read.port_errors_exos":
        import netops_core.plugins.xt.read.port_errors_exos as found
    elif name == "read.port_vlan_exos":
        import netops_core.plugins.xt.read.port_vlan_exos as found
    elif name == "read.proxy_extreme":
        import netops_core.plugins.xt.read.proxy_extreme as found
    elif name == "read.read_policy_extreme":
        import netops_core.plugins.xt.read.read_policy_extreme as found
    elif name == "read.routes_ipv6_exos":
        import netops_core.plugins.xt.read.routes_ipv6_exos as found
    elif name == "read.sources_extreme":
        import netops_core.plugins.xt.read.sources_extreme as found
    elif name == "read.table_read_extreme":
        import netops_core.plugins.xt.read.table_read_extreme as found
    elif name == "read.tables_exos":
        import netops_core.plugins.xt.read.tables_exos as found
    elif name == "read.tables_hooks_extreme":
        import netops_core.plugins.xt.read.tables_hooks_extreme as found
    elif name == "read.topology_exos":
        import netops_core.plugins.xt.read.topology_exos as found
    elif name == "read.transport_exos":
        import netops_core.plugins.xt.read.transport_exos as found
    elif name == "read.triage_health_exos":
        import netops_core.plugins.xt.read.triage_health_exos as found
    elif name == "read.triage_health_fabric_engine":
        import netops_core.plugins.xt.read.triage_health_fabric_engine as found
    elif name == "read.triage_port_exos":
        import netops_core.plugins.xt.read.triage_port_exos as found
    elif name == "read.triage_port_fabric_engine":
        import netops_core.plugins.xt.read.triage_port_fabric_engine as found
    elif name == "read.triage_routing_exos":
        import netops_core.plugins.xt.read.triage_routing_exos as found
    elif name == "read.triage_routing_fabric_engine":
        import netops_core.plugins.xt.read.triage_routing_fabric_engine as found
    elif name == "read.triage_run_exos":
        import netops_core.plugins.xt.read.triage_run_exos as found
    elif name == "read.triage_run_fabric_engine":
        import netops_core.plugins.xt.read.triage_run_fabric_engine as found
    else:
        raise KeyError((FAMILY, name))
    return found


def login_patterns() -> Mapping[str, object]:
    """The login lines and account readers of the family by OS (LOGIN_PATTERNS of the module below); empty until the module holds them."""
    from .disclosure import failed_login_exos

    return getattr(failed_login_exos, "LOGIN_PATTERNS", {})


def firmware_records() -> Mapping[str, object]:
    """The version commands and readers of the family by OS (FIRMWARE_RECORDS of the module below); empty until the module holds them."""
    from .identity import firmware_extreme

    return getattr(firmware_extreme, "FIRMWARE_RECORDS", {})


def lag_members() -> Mapping[str, object]:
    """The member selectors of the aggregates of the family by OS (LAG_MEMBERS of the module below)."""
    from .read import fabric_engine_tables

    return fabric_engine_tables.LAG_MEMBERS


def snapshot_parsers():
    """Extreme has no entries in the shared file parser registry."""
    return {}


def identities():
    """Connection builds in release order, without loading any role bindings."""
    from .identity.tested_builds import CONNECTION

    rows = []
    for os, entries in CONNECTION.items():
        for entry in entries:
            model, build = (None, entry) if isinstance(entry, str) else entry
            rows.append(TestedIdentity(os, build, model))
    return tuple(rows)


def verified_builds(os, captures):
    """Match a layer's measured pairs against local rows without loading other plugins.

    A build-only connection can have a narrower set of models for the layer.
    """
    rows = identities()
    return tuple((model, build) for model, build in captures
                 if any(row.os == os and row.function is None and row.build == build
                        and row.model in (None, model) for row in rows))


def strict_grammars():
    """The default layer loads these grammars in place, preserving its order."""
    return ()


def _capabilities(role, os):
    if role is Role.HELPER:
        from .read.bindings import helper

        return helper(os)
    if role is Role.AUDITOR:
        from .audit.bindings import auditor

        return auditor(os)
    from .adapter.bindings import admin

    return admin(os)


def _disclose(role, os, resources, request):
    # Each role yields its disclosure first, before loading the operation catalogue.
    disclosure = next(_capabilities(role, os))
    return disclosure.handler(resources, request)


def declaration(*roles):
    """Keep all role keys present, loading only the requested roles' bindings."""
    if not roles or not all(isinstance(role, Role) for role in roles):
        raise ValueError("declaration requires at least one Role")
    systems = []
    for os in ("exos", "fabric_engine"):
        spec = MANIFEST[os]
        keys = RoleKeys(spec.helper, spec.auditor, spec.admin)
        caps = []
        for role in Role:
            if role in roles:
                caps.extend(_capabilities(role, os))
            else:
                caps.append(Capability(role, CapabilityKind.DISCLOSURE, "disclosure",
                                       handler=partial(_disclose, role, os)))
        systems.append(OperatingSystem(os, keys, tuple(caps), spec.aliases))
    return PluginV1(FAMILY, __version__, "extreme", tuple(systems), identities=identities())
