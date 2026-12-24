"""Native Ruckus declarations for Unleashed and ZoneFlex: the Helper reads, the Auditor rules and the Admin layers."""

from functools import partial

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
