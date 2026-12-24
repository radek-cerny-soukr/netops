"""Native Linux declaration: the Helper reads, the Auditor rules and the Admin write layers of the family."""

from functools import partial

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
