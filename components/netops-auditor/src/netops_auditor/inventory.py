from __future__ import annotations

from dataclasses import dataclass

from netops_core import config, inventory as core

from .findings import FingerprintError, checked_component
from .platforms import PLATFORMS, catalog_key
from .plugin_host import family_layer

CONSUMER = "auditor"
FILE_VERSION = core.FILE_VERSION
SECTION_FIELDS = ("channel", "source", "required_sections", "tls_fingerprint")
# Only a fortiswitch device carries `fortilink`: {"controller": <device name>, "serial": <serial>}.
OPTIONAL_SECTION_FIELDS = ("fortilink",)
CHANNEL_FILE = "file"
CHANNEL_REST = "fortios-rest"
CHANNEL_SSH = "ssh"
CHANNELS = (CHANNEL_FILE, CHANNEL_REST, CHANNEL_SSH)
SOURCE_CHANNELS = (CHANNEL_FILE, CHANNEL_REST)

InventoryError = core.InventoryError
Device = core.Device

# The FortiLink of a FortiSwitch and the supplemental read of a FortiADC, in the Fortinet plugin.
_fortinet = family_layer("fortios", "audit.inventory_role")
FortiLink = _fortinet.FortiLink
_PUBLIC_KEY_PLATFORMS = _fortinet.PUBLIC_KEY_PLATFORMS.union(
    key for key in PLATFORMS
    if key in getattr(family_layer(key, "audit.collect_role"), "PUBLIC_KEY_PLATFORMS", ())
)


@dataclass(frozen=True)
class AuditorSection:
    channel: str
    source: str | None
    required_sections: tuple
    tls_fingerprint: str | None
    fortilink: FortiLink | None = None


def section(entry) -> AuditorSection:
    where = "device %s: auditor section" % entry.name
    try:
        checked_component("name", entry.name)
    except FingerprintError as error:
        raise InventoryError("device %r: %s" % (entry.name, error), field='inventory.devices[].name', code='component') from None
    item = config.section(entry, CONSUMER, required=SECTION_FIELDS, allowed=SECTION_FIELDS + OPTIONAL_SECTION_FIELDS)
    channel = config.checked_channel(where, item["channel"], CHANNELS)
    key = catalog_key(entry.platform)
    platform = PLATFORMS.get(key)
    if platform is not None and platform.channels and channel not in platform.channels:
        raise InventoryError("%s: channel %s is unavailable for this platform" % (where, channel),
                             field="inventory.devices[].auditor.channel", code="channel")
    # Interactive sessions need the enrolled public key itself, not just its fingerprint.
    interactive = key if key in _PUBLIC_KEY_PLATFORMS else None
    config.check_channel_target(where, channel, entry, inherited=_fortinet.inherited_target(entry.platform),
                                public_key_platform=interactive)
    pin_channel = _fortinet.pin_channel(key, channel, item["tls_fingerprint"], CHANNEL_REST)
    return AuditorSection(
        channel=channel,
        source=config.checked_source(where, channel, item["source"], rest_channel=CHANNEL_REST),
        required_sections=config.checked_required_sections(where, item["required_sections"]),
        tls_fingerprint=config.checked_tls_fingerprint(where, pin_channel, item["tls_fingerprint"],
                                                       rest_channel=CHANNEL_REST),
        fortilink=_fortinet._checked_fortilink(where, entry, channel, item.get("fortilink")),
    )


def load(path) -> tuple:
    devices = core.load(path)
    for index, entry in enumerate(devices):
        if entry.auditor is not None:
            try:
                section(entry)
            except InventoryError as error:
                error.diagnostic_index = index
                raise
    _fortinet.check_links(devices, section, catalog_key)
    return devices


def resolved(devices, entry) -> tuple:
    """The device and its auditor section ready for collection.

    A fortiswitch device comes back with the address, port and pin of its FortiLink controller
    and with the serials of the other switches behind that controller; it keeps its own name, so
    history, baseline and status stay per switch. Any other device comes back unchanged.
    """
    item = section(entry)
    return _fortinet.resolved(devices, entry, item, section, catalog_key)


def device(devices, name) -> Device:
    return core.device(devices, name)
