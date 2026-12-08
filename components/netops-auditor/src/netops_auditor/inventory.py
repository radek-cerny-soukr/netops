from __future__ import annotations

import re
from dataclasses import dataclass, replace

from netops_core import inventory as core
from netops_core.validation import unprintable_character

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
REST_SCHEME = "https://"
TLS_FINGERPRINT_LENGTH = 64
TLS_FINGERPRINT_CHARS = frozenset("0123456789abcdef")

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


def _checked_choice(where: str, name: str, value, allowed) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise InventoryError(
            "%s: %s must be one of %s, got %s" % (where, name, ", ".join(allowed), _shape(value))
        , field='inventory.devices[].auditor.channel', code='channel')
    return value


def _checked_source(where: str, channel: str, value):
    if channel == CHANNEL_SSH:
        if value is not None:
            raise InventoryError(
                "%s: source must be null for channel %s, the session is opened against the"
                " address and port of the device, got %s" % (where, CHANNEL_SSH, _shape(value))
            , field='inventory.devices[].auditor.source', code='null')
        return None
    if not isinstance(value, str) or not value.strip():
        raise InventoryError(
            "%s: source must be a non-empty string for channel %s, got %s"
            % (where, channel, _shape(value))
        , field='inventory.devices[].auditor.source', code='text')
    if channel == CHANNEL_REST and not value.startswith(REST_SCHEME):
        raise InventoryError(
            "%s: source must name the device as %shost[:port] for channel %s, got %s"
            % (where, REST_SCHEME, CHANNEL_REST, _shape(value))
        , field='inventory.devices[].auditor.source', code='https')
    problem = unprintable_character(value) if channel == CHANNEL_REST else None
    if problem is not None:
        raise InventoryError(
            "%s: source must not contain %s for channel %s" % (where, problem, CHANNEL_REST)
        , field='inventory.devices[].auditor.source', code='control-character')
    return value


def _checked_sections(where: str, value) -> tuple:
    if not isinstance(value, list) or not value:
        raise InventoryError(
            "%s: required_sections must be a non-empty list, got %s" % (where, _shape(value))
        , field='inventory.devices[].auditor.required_sections', code='nonempty-list')
    for index, section in enumerate(value):
        if not isinstance(section, str) or not section.strip():
            raise InventoryError(
                "%s: required_sections[%d] must be a non-empty string, got %s"
                % (where, index, _shape(section))
            , field='inventory.devices[].auditor.required_sections[]', code='text')
    return tuple(value)


def _checked_tls_fingerprint(where: str, channel: str, value):
    if channel != CHANNEL_REST:
        if value is not None:
            raise InventoryError(
                "%s: tls_fingerprint must be null for channel %s, got %s"
                % (where, channel, _shape(value))
            , field='inventory.devices[].auditor.tls_fingerprint', code='null')
        return None
    if (
        not isinstance(value, str)
        or len(value) != TLS_FINGERPRINT_LENGTH
        or not set(value.lower()) <= TLS_FINGERPRINT_CHARS
    ):
        raise InventoryError(
            "%s: tls_fingerprint must hold the sha256 certificate fingerprint of the device"
            " for channel %s, %d hexadecimal characters, no first contact trust, got %s"
            % (where, CHANNEL_REST, TLS_FINGERPRINT_LENGTH, _shape(value))
        , field='inventory.devices[].auditor.tls_fingerprint', code='tls-pin')
    return value.lower()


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


def _checked_common(where: str, channel: str, entry) -> None:
    if channel == CHANNEL_FILE:
        if entry.credential is not None:
            raise InventoryError(
                "%s: credential must be null for channel %s, a dump on disk is opened without"
                " logging in anywhere; the reference is not repeated" % (where, CHANNEL_FILE)
            , field='inventory.devices[].credential', code='null')
        return
    if entry.credential is None:
        raise InventoryError(
            "%s: credential must name a record in the credential store for channel %s"
            % (where, channel)
        , field='inventory.devices[].credential', code='required')
    if channel == CHANNEL_REST:
        if entry.host_key_fingerprint is not None:
            raise InventoryError(
                "%s: host_key_fingerprint must be null for channel %s, that channel pins the"
                " certificate in tls_fingerprint, got %r"
                % (where, CHANNEL_REST, entry.host_key_fingerprint)
            , field='inventory.devices[].host_key_fingerprint', code='null')
        return
    if entry.platform == FORTISWITCH:
        return
    if entry.address is None:
        raise InventoryError(
            "%s: address must name the device for channel %s" % (where, CHANNEL_SSH)
        , field='inventory.devices[].address', code='required')
    if entry.host_key_fingerprint is None:
        raise InventoryError(
            "%s: host_key_fingerprint must pin the host key for channel %s, there is no first"
            " contact trust" % (where, CHANNEL_SSH)
        , field='inventory.devices[].host_key_fingerprint', code='pin-required')
    key = catalog_key(entry.platform)
    if key in {"fortiadc", "fabric-engine", "ruckus"} and entry.host_key is None:
        # An interactive collection opens a held interactive session that verifies the enrolled public key
        # itself (Core hostkey.pinned_line); a fingerprint alone is not enough to build that pin.
        raise InventoryError(
            "%s: host_key must hold the enrolled public host key matching host_key_fingerprint for"
            " platform %s over channel %s" % (where, key, CHANNEL_SSH)
        , field='inventory.devices[].host_key', code='pin-required')


def section(entry) -> AuditorSection:
    where = "device %s: auditor section" % entry.name
    try:
        checked_component("name", entry.name)
    except FingerprintError as error:
        raise InventoryError("device %r: %s" % (entry.name, error), field='inventory.devices[].name', code='component') from None
    item = entry.auditor
    if not isinstance(item, dict):
        raise InventoryError(
            "%s: must be an object, got %s" % (where, _shape(item))
        , field='inventory.devices[].auditor', code='object')
    missing = [name for name in SECTION_FIELDS if name not in item]
    if missing:
        raise InventoryError("%s: missing fields: %s" % (where, ", ".join(missing)), field='inventory.devices[].auditor.' + missing[0], code='required')
    unknown = sorted(set(item) - set(SECTION_FIELDS) - set(OPTIONAL_SECTION_FIELDS))
    if unknown:
        raise InventoryError("%s: unknown fields: %s" % (where, ", ".join(unknown)), field='inventory.devices[].auditor', code='unknown-fields')
    channel = _checked_choice(where, "channel", item["channel"], CHANNELS)
    platform = PLATFORMS.get(catalog_key(entry.platform))
    if platform is not None and platform.channels and channel not in platform.channels:
        raise InventoryError("%s: channel %s is unavailable for this platform" % (where, channel),
                             field="inventory.devices[].auditor.channel", code="channel")
    _checked_common(where, channel, entry)
    # A FortiADC SSH collection can opt into a supplemental HTTPS read on the same host.
    pin_channel = channel
    if catalog_key(entry.platform) == "fortiadc" and channel == CHANNEL_SSH and item["tls_fingerprint"] is not None:
        pin_channel = CHANNEL_REST
    return AuditorSection(
        channel=channel,
        source=_checked_source(where, channel, item["source"]),
        required_sections=_checked_sections(where, item["required_sections"]),
        tls_fingerprint=_checked_tls_fingerprint(where, pin_channel, item["tls_fingerprint"]),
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
