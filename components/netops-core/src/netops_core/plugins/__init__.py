"""Fixed plugin list in release order."""

from ..api import Family, PluginV1
from ..domain import Role

PACKAGE_NAMES = ("ft", "xt", "lx", "ru", "ar", "ju", "cs")

# PACKAGES is bound on first use (module __getattr__): plugin packages in release order. Each declares its native
# family in FAMILY; the registry reads it before the declarations below are built. A direct Extreme layer lookup
# before that point (registry.layer) does not bind it, so it does not import the Fortinet plugin.

_ROLES: dict[Role, tuple[PluginV1, ...]] = {}


def _packages() -> tuple:
    return globals()["PACKAGES"] if "PACKAGES" in globals() else __getattr__("PACKAGES")


def declarations(role: Role) -> tuple[PluginV1, ...]:
    """The fixed list as one role's registry needs it, built once per process on first use."""
    if not isinstance(role, Role):
        raise TypeError("role must be a Role")
    if role not in _ROLES:
        _ROLES[role] = tuple(package.declaration(role) for package in _packages())
    return _ROLES[role]


def union() -> tuple[PluginV1, ...]:
    """The full fixed list with the declarations of all roles (imports every role's bindings)."""
    global PLUGINS
    try:
        return PLUGINS
    except NameError:
        PLUGINS = tuple(package.declaration(*Role) for package in _packages())
        return PLUGINS


def __getattr__(name: str) -> object:
    # PLUGINS is the explicit union, built only when a caller asks for it.
    if name == "PLUGINS":
        return union()
    if name == "PACKAGES":
        # Use the same literal imports as a first layer lookup, in release order.
        from ..registry import _package

        packages = tuple(_package(Family(key)) for key in PACKAGE_NAMES)
        if None in packages:
            raise RuntimeError("unregistered plugin in the fixed package list")
        globals()[name] = packages
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return globals()[name]
