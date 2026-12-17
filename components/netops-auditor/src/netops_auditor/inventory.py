from __future__ import annotations

import re
from dataclasses import dataclass, replace

from netops_core import config, inventory as core

from .findings import FingerprintError, checked_component
from .platforms import PLATFORMS, catalog_key

CONSUMER = "auditor"
FILE_VERSION = core.FILE_VERSION
SECTION_FIELDS = ("channel", "source", "required_sections", "tls_fingerprint")
# Only a fortiswitch device carries `fortilink`: {"controller": <device name>, "serial": <serial>}.
OPTIONAL_SECTION_FIELDS = ("fortilink",)
FORTILINK_FIELDS = ("controller", "serial")
# Core's auditor-only platform; the Auditor registers it in platforms.PLATFORMS together with its
# rule catalog (until then `collect` refuses it for want of a catalog, collect.collect_ssh reads it).
FORTISWITCH = "fortiswitch"
FORTISWITCH_SERIAL = re.compile(r"S[0-9A-Z]{11,15}")
# The switch inherits address, port and pin of its controller; it repeats none of them.
INHERITED_FIELDS = ("address", "port", "host_key_fingerprint", "host_key", "legacy_ssh")
CHANNEL_FILE = "file"
CHANNEL_REST = "fortios-rest"
CHANNEL_SSH = "ssh"
CHANNELS = (CHANNEL_FILE, CHANNEL_REST, CHANNEL_SSH)
SOURCE_CHANNELS = (CHANNEL_FILE, CHANNEL_REST)

InventoryError = core.InventoryError
Device = core.Device


@dataclass(frozen=True)
class FortiLink:
    """A FortiSwitch behind its FortiLink controller; ``known_switches`` are the serials of the
    other switches that the inventory places behind the same controller."""
    controller: str
    serial: str
    known_switches: tuple = ()


@dataclass(frozen=True)
class AuditorSection:
    channel: str
    source: str | None
    required_sections: tuple
    tls_fingerprint: str | None
    fortilink: FortiLink | None = None


def _shape(value) -> str:
    if isinstance(value, str):
        return "a string of %d characters" % len(value)
    return type(value).__name__


def _checked_fortilink(where: str, entry, channel, value):
    if entry.platform != FORTISWITCH:
        if value is not None:
            raise InventoryError("%s: fortilink belongs only to a device of platform %s" % (where, FORTISWITCH),
                                 field="inventory.devices[].auditor.fortilink", code="null")
        return None
    if not isinstance(value, dict) or sorted(value) != sorted(FORTILINK_FIELDS):
        raise InventoryError(
            "%s: fortilink must be an object with exactly %s, a FortiSwitch is read through its FortiLink"
            " controller" % (where, ", ".join(FORTILINK_FIELDS)),
            field="inventory.devices[].auditor.fortilink", code="fortilink")
    controller, serial = value["controller"], value["serial"]
    if not isinstance(controller, str) or not controller.strip():
        raise InventoryError("%s: fortilink.controller must name the controller device, got %s"
                             % (where, _shape(controller)), field="inventory.devices[].auditor.fortilink.controller",
                             code="text")
    if not isinstance(serial, str) or FORTISWITCH_SERIAL.fullmatch(serial) is None:
        raise InventoryError("%s: fortilink.serial must be a FortiSwitch serial number (S and 11 to 15 upper-case"
                             " letters or digits), got %s" % (where, _shape(serial)),
                             field="inventory.devices[].auditor.fortilink.serial", code="fortiswitch-serial")
    if channel != CHANNEL_SSH:
        raise InventoryError("%s: channel must be %s, a FortiSwitch is read over SSH on its controller"
                             % (where, CHANNEL_SSH), field="inventory.devices[].auditor.channel", code="channel")
    inherited = [name for name in INHERITED_FIELDS if getattr(entry, name) is not None]
    if inherited:
        raise InventoryError(
            "%s: %s must be null, the switch is reached through its controller and inherits its address and pin"
            % (where, ", ".join(inherited)), field="inventory.devices[]." + inherited[0], code="inherited")
    return FortiLink(controller, serial)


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
    interactive = key if key in {"fortiadc", "fabric-engine", "ruckus"} else None
    config.check_channel_target(where, channel, entry, inherited=entry.platform == FORTISWITCH,
                                public_key_platform=interactive)
    # A FortiADC SSH collection can opt into a supplemental HTTPS read on the same host.
    pin_channel = channel
    if key == "fortiadc" and channel == CHANNEL_SSH and item["tls_fingerprint"] is not None:
        pin_channel = CHANNEL_REST
    return AuditorSection(
        channel=channel,
        source=config.checked_source(where, channel, item["source"], rest_channel=CHANNEL_REST),
        required_sections=config.checked_required_sections(where, item["required_sections"]),
        tls_fingerprint=config.checked_tls_fingerprint(where, pin_channel, item["tls_fingerprint"],
                                                       rest_channel=CHANNEL_REST),
        fortilink=_checked_fortilink(where, entry, channel, item.get("fortilink")),
    )


def _controller(devices, entry, link):
    where = "device %s: auditor section" % entry.name
    controller = next((item for item in devices if item.name == link.controller), None)
    if controller is None or catalog_key(controller.platform) != "fortios":
        raise InventoryError("%s: fortilink.controller must name a fortios device of the inventory" % where,
                             field="inventory.devices[].auditor.fortilink.controller", code="reference")
    if controller.address is None or controller.host_key_fingerprint is None or controller.host_key is None:
        raise InventoryError(
            "%s: the FortiLink controller %s must carry address, host_key_fingerprint and host_key, the switch"
            " inherits its pinned SSH target" % (where, controller.name),
            field="inventory.devices[].auditor.fortilink.controller", code="pin-required")
    return controller


def _switches(devices):
    """(entry, FortiLink) of every auditor fortiswitch device."""
    return [(entry, section(entry).fortilink) for entry in devices
            if entry.auditor is not None and entry.platform == FORTISWITCH]


def load(path) -> tuple:
    devices = core.load(path)
    for index, entry in enumerate(devices):
        if entry.auditor is not None:
            try:
                section(entry)
            except InventoryError as error:
                error.diagnostic_index = index
                raise
    serials = {}
    for entry, link in _switches(devices):
        try:
            _controller(devices, entry, link)
            if link.serial in serials:
                raise InventoryError("device %s: fortilink.serial %s is already the switch %s"
                                     % (entry.name, link.serial, serials[link.serial]),
                                     field="inventory.devices[].auditor.fortilink.serial", code="duplicate")
            serials[link.serial] = entry.name
        except InventoryError as error:
            error.diagnostic_index = devices.index(entry)
            raise
    return devices


def resolved(devices, entry) -> tuple:
    """The device and its auditor section ready for collection.

    A fortiswitch device comes back with the address, port and pin of its FortiLink controller
    and with the serials of the other switches behind that controller; it keeps its own name, so
    history, baseline and status stay per switch. Any other device comes back unchanged.
    """
    item = section(entry)
    if item.fortilink is None:
        return entry, item
    controller = _controller(devices, entry, item.fortilink)
    known = tuple(sorted(link.serial for other, link in _switches(devices)
                         if other.name != entry.name and link.controller == controller.name))
    target = replace(entry, **{name: getattr(controller, name) for name in INHERITED_FIELDS})
    return target, replace(item, fortilink=replace(item.fortilink, known_switches=known))


def device(devices, name) -> Device:
    return core.device(devices, name)
