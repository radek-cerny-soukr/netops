"""Native Extreme declarations for Switch Engine (EXOS) and Fabric Engine (VOSS)."""

from functools import partial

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
