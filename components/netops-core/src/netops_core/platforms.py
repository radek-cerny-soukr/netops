"""Inventory platforms, role catalog keys and identities from verified records."""

from __future__ import annotations

from dataclasses import KW_ONLY, dataclass
import re
from types import MappingProxyType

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


# Inventory order is public. Admin lists its profiles in a different order.
_PLATFORMS = (
    Platform("fortios", "fortinet", "fortios", helper="fortinet", admin="fortios", auditor="fortios",
             version_format="fortinet", aliases=("fortinet",), hardware=("FortiGate-", "FortiWiFi-"), admin_order=1),
    Platform("exos", "extreme", "exos", helper="exos", admin="exos", auditor="exos",
             version_format="exos", aliases=("extreme_exos", "extreme_switch_engine"), admin_order=2),
    Platform("fabric_engine", "extreme", "fabric_engine", helper="fabric_engine", admin="fabric_engine",
             auditor="fabric-engine", auditor_id="fabric_engine", version_format="image", admin_order=10,
             auditor_aliases=("voss",),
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
             auditor="ruckus", version_format="unleashed", admin_order=9),
    Platform("ruckus_zoneflex", "ruckus", "ruckus_zoneflex", helper="ruckus_zoneflex", admin="ruckus_zoneflex",
             auditor="ruckus", admin_order=11),
    Platform("fortiadc", "fortinet", "fortiadc", helper="fortiadc", admin="fortiadc", auditor="fortiadc",
             version_format="fortinet", hardware=("FortiADC-",), admin_order=6),
    # Only Auditor reads a FortiLink switch as an inventory target, via its FortiGate.
    Platform("fortiswitch", "fortinet", "fortiswitch", auditor="fortiswitch", version_format="fortinet"),
)
# FortiOS reports extender firmware without an independent inventory or catalog platform.
_EXTENDER = Platform("fortiextender", "fortinet", "fortiextender", version_format="fortinet")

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


VERSION_RECORD = re.compile(r"Version:\s+([A-Za-z0-9_.+-]+)\s+v(\d+\.\d+\.\d+),\s*build(\d{4,6})(?:,|\s|$)")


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
    if isinstance(status_output, str):
        candidates = [line for line in status_output.split("\n") if line.startswith("Version:")]
        if len(candidates) == 1:
            found = VERSION_RECORD.match(candidates[0])
            if found:
                return found.groups()
    raise VersionRecordError("the status output does not contain exactly one well-formed Version record")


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
    try:
        hardware = version_record(status_output)[0]
    except VersionRecordError:
        raise PlatformError("the device did not return one exact Version record") from None
    if not hardware.startswith(PRODUCT_HARDWARE[selected]):
        raise PlatformError("the live device is not a %s product" % selected)
    return selected


def _model_key(os, model):
    if model is None:
        return None
    name = model.strip().upper()
    if os == "fortios":
        # Full product names in status and the corresponding codes in configuration headers.
        match = re.fullmatch(r"(FORTIGATE-VM|FORTIGATE-|FORTIWIFI-)([A-Z0-9]+(?:-[A-Z0-9]+)*)", name)
        if match:
            name = {"FORTIGATE-VM": "FGVM", "FORTIGATE-": "FGT", "FORTIWIFI-": "FWF"}[match[1]] + match[2]
        if re.fullmatch(r"FGT[0-9]+[A-Z]-POE", name):
            name = name.replace("-POE", "POE")
    return name or None


@dataclass(frozen=True)
class DeviceIdentity(_identity.DeviceIdentity):
    """Legacy comparison rules until each adapter supplies its identity."""

    @property
    def key(self):
        version = self.version
        if self.os == "exos" and version:
            version = version.lower()
        return self.vendor, self.os, version, self.build, _model_key(self.os, self.model)


def device_identity(platform, version=None, model=None, *, build=None) -> DeviceIdentity:
    """Convert already verified fields or a role's firmware string, without inferring missing fields."""
    spec = _EXTENDER if platform == _EXTENDER.os else MANIFEST[normalize(platform)]
    if spec.version_format in ("release", "exos"):
        if build is not None:
            raise ValueError("this OS has no separate build")
        build = NO_BUILD
    elif version and build is None:
        if spec.version_format == "fortinet":
            match = re.fullmatch(r"v?([0-9]+\.[0-9]+\.[0-9]+)(?:[,\s]+build\s*([0-9]+))?", version, re.I)
            if match:
                version, build = match.groups()
        elif spec.version_format == "unleashed":
            # The CLI separates the build with 'build', the historical catalog uses a dot.
            match = re.fullmatch(r"([0-9]+(?:\.[0-9]+){3})(?:\s+build\s+|\.)([0-9]+)", version, re.I)
            if match:
                version, build = match.groups()
    return DeviceIdentity(spec.vendor, spec.os, version, build, model)
