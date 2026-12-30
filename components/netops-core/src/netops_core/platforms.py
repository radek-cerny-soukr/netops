"""Inventory platforms, role catalog keys and identities from verified records."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import KW_ONLY, dataclass, field
from functools import partial
import sys
from types import MappingProxyType, ModuleType

from . import identity as _identity
from .identity import Build, NO_BUILD, SessionIdentity  # noqa: F401


@dataclass(frozen=True)
class Platform:
    """Role fields point to existing catalog entries. A shared catalog need not imply the same OS."""

    os: str
    vendor: str
    family: str
    _: KW_ONLY
    helper: str | None = None
    admin: str | None = None
    auditor: str | None = None
    version_format: str = "release"
    aliases: tuple[str, ...] = ()
    auditor_aliases: tuple[str, ...] = ()
    # The public Auditor ID in outputs and inputs when it differs from the Auditor catalogue key `auditor` (the
    # rule-engine catalogue key, also the rule ID prefix and the catalogue file name, which stays).
    auditor_id: str | None = None
    hardware: tuple[str, ...] = ()
    admin_order: int = 0
    port_selectors: bool = field(default=False, repr=False)
    prompt_order: int = field(default=0, repr=False)
    prompt_layer: Callable[[], ModuleType] | None = field(default=None, repr=False)
    # Resolve only the requested operation, never load a plugin during inventory construction.
    split_layer: Callable[[], ModuleType] | None = field(default=None, repr=False)
    comparison_layer: Callable[[], ModuleType] | None = field(default=None, repr=False)


def _constant_layer(family):
    """Resolve legacy constants also used while a family is importing on its own.

    An isolated family has its own literal layer registry before the fixed list
    exists. Reuse that binding without importing a package or starting a role.
    """
    from .registry import layer

    package = sys.modules.get(f"{__package__}.plugins.{family.value}")
    if package is not None and package.FAMILY is family:
        return package.module
    return partial(layer, family)


def _ft():
    from .api import Family
    from .registry import layer

    return layer(Family.FORTINET, "identity.firmware_fortinet")


def _xt():
    from .api import Family
    from .registry import layer

    return layer(Family.EXTREME, "identity.firmware_extreme")


def _ru():
    from .api import Family
    from .registry import layer

    return layer(Family.RUCKUS, "identity.firmware_ruckus")


def _fabric_engine():
    from .api import Family
    from .registry import layer

    return layer(Family.EXTREME, "identity.fabric_engine")


def _zoneflex():
    from .api import Family
    from .registry import layer

    return layer(Family.RUCKUS, "identity.ruckus_zoneflex")


# Inventory order is public. Admin lists its profiles in a different order.
_PLATFORMS = (
    Platform("fortios", "fortinet", "fortios", helper="fortinet", admin="fortios", auditor="fortios",
             version_format="fortinet", split_layer=_ft, comparison_layer=_ft, port_selectors=True,
             prompt_layer=_ft, prompt_order=1, aliases=("fortinet",),
             hardware=("FortiGate-", "FortiWiFi-"), admin_order=1),
    Platform("exos", "extreme", "exos", helper="exos", admin="exos", auditor="exos",
             version_format="exos", comparison_layer=_xt, port_selectors=True,
             prompt_layer=_xt, prompt_order=2, aliases=("extreme_exos", "extreme_switch_engine"), admin_order=2),
    Platform("fabric_engine", "extreme", "fabric_engine", helper="fabric_engine", admin="fabric_engine",
             auditor="fabric-engine", auditor_id="fabric_engine", version_format="image", admin_order=10,
             auditor_aliases=("voss",), port_selectors=True, prompt_layer=_fabric_engine,
             aliases=("extreme_fabric_engine", "fabric engine", "voss", "vsp")),
    Platform("linux", "linux", "linux", helper="linux", admin="linux", auditor="linux", admin_order=12),
    Platform("cisco_ios", "cisco", "ios", helper="cisco_ios", admin="ios", auditor="cisco-ios", admin_order=4),
    Platform("cisco_xe", "cisco", "ios", helper="cisco_xe", admin="iosxe", auditor="cisco-ios", admin_order=5),
    Platform("cisco_nxos", "cisco", "nxos", helper="cisco_nxos", admin="nxos", auditor="cisco-nxos", admin_order=7),
    Platform("arista_eos", "arista", "eos", helper="arista_eos", admin="eos", auditor="arista-eos", admin_order=3),
    Platform("juniper_junos", "juniper", "junos", helper="juniper_junos", admin="junos",
             auditor="juniper-junos", admin_order=8),
    Platform("juniper_junos_els", "juniper", "junos", helper="juniper_junos_els", auditor="juniper-junos"),
    Platform("ruckus_unleashed", "ruckus", "ruckus_unleashed", helper="ruckus_unleashed", admin="ruckus",
             auditor="ruckus", version_format="unleashed", split_layer=_ru, admin_order=9),
    Platform("ruckus_zoneflex", "ruckus", "ruckus_zoneflex", helper="ruckus_zoneflex", admin="ruckus_zoneflex",
             auditor="ruckus", admin_order=11, prompt_layer=_zoneflex, prompt_order=4),
    Platform("fortiadc", "fortinet", "fortiadc", helper="fortiadc", admin="fortiadc", auditor="fortiadc",
             version_format="fortinet", split_layer=_ft, prompt_layer=_ft, prompt_order=3,
             hardware=("FortiADC-",), admin_order=6),
    # Only Auditor reads a FortiLink switch as an inventory target, via its FortiGate.
    Platform("fortiswitch", "fortinet", "fortiswitch", auditor="fortiswitch",
             version_format="fortinet", split_layer=_ft),
)
# FortiOS reports extender firmware without an independent inventory or catalog platform.
_EXTENDER = Platform("fortiextender", "fortinet", "fortiextender", version_format="fortinet", split_layer=_ft)

MANIFEST = MappingProxyType({spec.os: spec for spec in _PLATFORMS})
PLATFORMS = tuple(spec.os for spec in _PLATFORMS if spec.helper)
AUDITOR_PLATFORMS = tuple(spec.os for spec in _PLATFORMS if not spec.helper)
ALIASES = {alias: spec.os for spec in _PLATFORMS for alias in spec.aliases}


@dataclass(frozen=True)
class PlatformName:
    """Display name of an OS family: `name` is the platform name of firmware_support, `family` the OS abbreviation."""

    name: str
    family: str
    vendor: str


# The single name table of the two Extreme OS families. Admin reads it; the secret class names (disclosure.classes,
# standard library only) equal its long form.
NAMES = MappingProxyType({
    "exos": PlatformName("Switch Engine", "EXOS", "Extreme"),
    "fabric_engine": PlatformName("Fabric Engine", "VOSS", "Extreme"),
})


def display_name(platform: str) -> str:
    """Short name, e.g. Switch Engine."""
    return NAMES[normalize(platform)].name


def long_name(platform: str) -> str:
    """Long form with vendor and OS abbreviation, e.g. Extreme Switch Engine (EXOS)."""
    entry = NAMES[normalize(platform)]
    return "%s %s (%s)" % (entry.vendor, entry.name, entry.family)


PRODUCT_HARDWARE = {os: spec.hardware for os, spec in sorted(MANIFEST.items()) if spec.hardware}

# Helper stores FortiOS under its inventory name, but indexes the query catalog under fortinet.
HELPER_INVENTORY = tuple(spec.os if spec.os == "fortios" else spec.helper for spec in _PLATFORMS if spec.helper)
HELPER_CATALOGS = MappingProxyType({
    name: spec.helper
    for spec in sorted(_PLATFORMS, key=lambda spec: spec.os != "linux") if spec.helper
    for name in ((spec.helper, spec.os) if spec.os == "fortios" else (spec.os, *spec.aliases))
})
ADMIN_PROFILES = MappingProxyType({
    spec.admin: spec.os for spec in sorted(_PLATFORMS, key=lambda spec: spec.admin_order) if spec.admin
})
AUDITOR_CATALOGS = MappingProxyType({
    catalog: tuple(name for spec in _PLATFORMS if spec.auditor == catalog
                   for name in (spec.os, *spec.auditor_aliases) if name != catalog)
    for catalog in sorted({spec.auditor for spec in _PLATFORMS})
})
# Auditor catalogue key -> public Auditor ID (outputs), and public ID -> catalogue key (inputs).
AUDITOR_IDS = MappingProxyType({
    spec.auditor: spec.auditor_id or spec.auditor
    for spec in sorted(_PLATFORMS, key=lambda spec: spec.auditor or "") if spec.auditor
})
AUDITOR_RULES = MappingProxyType({public: catalog for catalog, public in AUDITOR_IDS.items()})


class PlatformError(Exception):
    pass


class VersionRecordError(Exception):
    pass


def normalize(value) -> str:
    if isinstance(value, str):
        name = value.strip().lower()
        if name in PLATFORMS or name in AUDITOR_PLATFORMS:
            return name
        if name in ALIASES:
            return ALIASES[name]
    raise PlatformError(
        "platform must be one of %s or an alias of one (%s), got %s"
        % (
            ", ".join(PLATFORMS),
            ", ".join("%s -> %s" % (alias, ALIASES[alias]) for alias in sorted(ALIASES)),
            type(value).__name__,
        )
    )


def version_record(status_output):
    from .api import Family
    from .registry import layer

    return layer(Family.FORTINET, "identity.firmware_fortinet").version_record(status_output)


def require_identity(platform, status_output) -> str:
    selected = normalize(platform)
    if selected == "fabric_engine":
        from .api import Family
        from .registry import layer

        identity = layer(Family.EXTREME, "identity.fabric_engine").identity
        if identity(status_output) is None:
            raise PlatformError("the device did not return one Fabric Engine SysDescr record")
        return selected
    if selected == "ruckus_zoneflex":
        from .api import Family
        from .registry import layer

        identity = layer(Family.RUCKUS, "identity.ruckus_zoneflex").identity
        if identity(status_output) is None:
            raise PlatformError("the device did not return a Ruckus ZoneFlex AP model and Version")
        return selected
    if selected not in PRODUCT_HARDWARE:
        raise PlatformError(
            "product identity can be checked only for %s, got %r"
            % (", ".join((*PRODUCT_HARDWARE, "fabric_engine", "ruckus_zoneflex")), selected)
        )
    return _ft().require_identity(selected, status_output)


@dataclass(frozen=True)
class DeviceIdentity(_identity.DeviceIdentity):
    """Keep the original display fields and compare the normalized firmware identity."""

    @property
    def key(self):
        version = self.version
        model = self.model.strip().upper() or None if self.model is not None else None
        spec = MANIFEST.get(self.os)
        if spec and spec.comparison_layer:
            version, model = spec.comparison_layer().comparison_fields(version, model)
        return self.vendor, self.os, version, self.build, model


def device_identity(platform, version=None, model=None, *, build=None) -> DeviceIdentity:
    """Convert already verified fields or a role's firmware string, without inferring missing fields."""
    spec = _EXTENDER if platform == _EXTENDER.os else MANIFEST[normalize(platform)]
    if spec.split_layer is None and spec.version_format != "image":
        if build is not None:
            raise ValueError("this OS has no separate build")
        build = NO_BUILD
    elif spec.split_layer and version and build is None:
        version, build = spec.split_layer().split_version(version)
    return DeviceIdentity(spec.vendor, spec.os, version, build, model)
