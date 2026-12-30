"""Native Linux declaration: the Helper reads, the Auditor rules and the Admin write layers of the family."""

from functools import partial
from types import ModuleType

from netops_core import __version__
from netops_core.api import Capability, CapabilityKind, Family, OperatingSystem, PluginV1, TestedIdentity
from netops_core.domain import Role, RoleKeys
from netops_core.platforms import MANIFEST

FAMILY = Family.LINUX
# The only operating system of the family (canonical OS name).
OS = "linux"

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
    if name == "adapter.linux_account_host":
        import netops_core.plugins.lx.adapter.linux_account_host as found
    elif name == "adapter.linux_admin":
        import netops_core.plugins.lx.adapter.linux_admin as found
    elif name == "adapter.linux_network_io":
        import netops_core.plugins.lx.adapter.linux_network_io as found
    elif name == "adapter.ntp_io":
        import netops_core.plugins.lx.adapter.ntp_io as found
    elif name == "adapter.reads":
        import netops_core.plugins.lx.adapter.reads as found
    elif name == "adapter.syslog_io":
        import netops_core.plugins.lx.adapter.syslog_io as found
    elif name == "adapter.transaction":
        import netops_core.plugins.lx.adapter.transaction as found
    elif name == "audit.audit_policy_linux":
        import netops_core.plugins.lx.audit.audit_policy_linux as found
    elif name == "audit.checks_linux":
        import netops_core.plugins.lx.audit.checks_linux as found
    elif name == "audit.l1_linux":
        import netops_core.plugins.lx.audit.l1_linux as found
    elif name == "audit.linux_collect":
        import netops_core.plugins.lx.audit.linux_collect as found
    elif name == "disclosure.class_rules":
        import netops_core.plugins.lx.disclosure.class_rules as found
    elif name == "disclosure.sanitize_linux":
        import netops_core.plugins.lx.disclosure.sanitize_linux as found
    elif name == "identity.login_patterns":
        import netops_core.plugins.lx.identity.login_patterns as found
    elif name == "identity.system":
        import netops_core.plugins.lx.identity.system as found
    elif name == "identity.tested_builds":
        import netops_core.plugins.lx.identity.tested_builds as found
    elif name == "plan.common":
        import netops_core.plugins.lx.plan.common as found
    elif name == "plan.linux_accounts":
        import netops_core.plugins.lx.plan.linux_accounts as found
    elif name == "plan.linux_firewall":
        import netops_core.plugins.lx.plan.linux_firewall as found
    elif name == "plan.linux_network":
        import netops_core.plugins.lx.plan.linux_network as found
    elif name == "plan.linux_network_files":
        import netops_core.plugins.lx.plan.linux_network_files as found
    elif name == "plan.linux_networkmanager":
        import netops_core.plugins.lx.plan.linux_networkmanager as found
    elif name == "plan.netplan":
        import netops_core.plugins.lx.plan.netplan as found
    elif name == "plan.ntp":
        import netops_core.plugins.lx.plan.ntp as found
    elif name == "plan.support":
        import netops_core.plugins.lx.plan.support as found
    elif name == "plan.syslog":
        import netops_core.plugins.lx.plan.syslog as found
    elif name == "read.history_rules":
        import netops_core.plugins.lx.read.history_rules as found
    elif name == "read.linux_tables":
        import netops_core.plugins.lx.read.linux_tables as found
    elif name == "read.log_rules":
        import netops_core.plugins.lx.read.log_rules as found
    elif name == "read.overview.overview_linux":
        import netops_core.plugins.lx.read.overview.overview_linux as found
    elif name == "read.overview_rules":
        import netops_core.plugins.lx.read.overview_rules as found
    elif name == "read.query_catalog.catalog_linux":
        import netops_core.plugins.lx.read.query_catalog.catalog_linux as found
    elif name == "read.query_catalog.catalog_overview_linux":
        import netops_core.plugins.lx.read.query_catalog.catalog_overview_linux as found
    elif name == "read.read_policy_linux":
        import netops_core.plugins.lx.read.read_policy_linux as found
    elif name == "adapter.apply_linux":
        import netops_core.plugins.lx.adapter.apply_linux as found
    elif name == "adapter.cli_linux":
        import netops_core.plugins.lx.adapter.cli_linux as found
    elif name == "adapter.device_access_linux":
        import netops_core.plugins.lx.adapter.device_access_linux as found
    elif name == "adapter.dispatch_linux":
        import netops_core.plugins.lx.adapter.dispatch_linux as found
    elif name == "adapter.readiness_linux":
        import netops_core.plugins.lx.adapter.readiness_linux as found
    elif name == "adapter.recover_linux":
        import netops_core.plugins.lx.adapter.recover_linux as found
    elif name == "adapter.undo_linux":
        import netops_core.plugins.lx.adapter.undo_linux as found
    elif name == "audit.cli_role":
        import netops_core.plugins.lx.audit.cli_role as found
    elif name == "audit.collect_role":
        import netops_core.plugins.lx.audit.collect_role as found
    elif name == "audit.disclosure_role":
        import netops_core.plugins.lx.audit.disclosure_role as found
    elif name == "read.identity_linux":
        import netops_core.plugins.lx.read.identity_linux as found
    elif name == "read.ip_interfaces_linux":
        import netops_core.plugins.lx.read.ip_interfaces_linux as found
    elif name == "read.locate_linux":
        import netops_core.plugins.lx.read.locate_linux as found
    elif name == "read.page_linux":
        import netops_core.plugins.lx.read.page_linux as found
    elif name == "read.tables_hooks_linux":
        import netops_core.plugins.lx.read.tables_hooks_linux as found
    elif name == "read.transport_linux":
        import netops_core.plugins.lx.read.transport_linux as found
    else:
        raise KeyError((FAMILY, name))
    return found


def login_patterns():
    """No login lines are declared until the identity layer supplies its table."""
    return getattr(module("identity.login_patterns"), "LOGIN_PATTERNS", {})


def snapshot_parsers():
    """Linux has no entries in the shared file parser registry."""
    return {}


def identities():
    """Connection builds, then the Admin operations with live evidence (the network manager is the model of a row),
    in release order, without loading any role bindings."""
    from .identity.tested_builds import ADMIN, CONNECTION

    rows = [TestedIdentity(os, build) for os, builds in CONNECTION.items() for build in builds]
    rows.extend(TestedIdentity(OS, build, manager, "admin_profile:" + operation)
                for (build, manager), operations in ADMIN.items() for operation in operations)
    return tuple(rows)


def strict_grammars():
    """Linux has no strict grammar: the default layer hides its configuration and log texts."""
    return ()


def _capabilities(role):
    if role is Role.HELPER:
        from .read.bindings import helper

        return helper(OS)
    if role is Role.AUDITOR:
        from .audit.bindings import auditor

        return auditor(OS)
    from .adapter.bindings import admin

    return admin(OS)


def _disclose(role, resources, request):
    # Each role yields its disclosure first, before loading the operation catalogue.
    disclosure = next(_capabilities(role))
    return disclosure.handler(resources, request)


def declaration(*roles):
    """Keep all role keys present, loading only the requested roles' bindings."""
    if not roles or not all(isinstance(role, Role) for role in roles):
        raise ValueError("declaration requires at least one Role")
    spec = MANIFEST[OS]
    caps = []
    for role in Role:
        if role in roles:
            caps.extend(_capabilities(role))
        else:
            caps.append(Capability(role, CapabilityKind.DISCLOSURE, "disclosure", handler=partial(_disclose, role)))
    system = OperatingSystem(OS, RoleKeys(spec.helper, spec.auditor, spec.admin), tuple(caps), spec.aliases)
    return PluginV1(FAMILY, __version__, spec.vendor, (system,), identities=identities())
