"""Fortinet in the inventory of the Auditor: a FortiSwitch behind its FortiLink controller and the supplemental HTTPS
read of a FortiADC.

The Auditor (netops_auditor.inventory) asks these functions through the registry and passes what belongs to the role:
`section` reads the auditor section of a device, `catalog_key` gives the catalogue key of an inventory platform.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace

from netops_core.config import CHANNEL_SSH, _shape
from netops_core.inventory import InventoryError

FORTILINK_FIELDS = ("controller", "serial")
# Core's auditor-only platform; the Auditor registers it in platforms.PLATFORMS together with its
# rule catalog (until then `collect` refuses it for want of a catalog, collect.collect_ssh reads it).
FORTISWITCH = "fortiswitch"
PUBLIC_KEY_PLATFORMS = frozenset({"fortiadc"})
FORTISWITCH_SERIAL = re.compile(r"S[0-9A-Z]{11,15}")
# The switch inherits address, port and pin of its controller; it repeats none of them.
INHERITED_FIELDS = ("address", "port", "host_key_fingerprint", "host_key", "legacy_ssh")


@dataclass(frozen=True)
class FortiLink:
    """A FortiSwitch behind its FortiLink controller; ``known_switches`` are the serials of the
    other switches that the inventory places behind the same controller."""
    controller: str
    serial: str
    known_switches: tuple = ()


def inherited_target(platform) -> bool:
    return platform == FORTISWITCH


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


def pin_channel(key, channel, tls_fingerprint, rest_channel):
    """The channel whose rules hold for the TLS pin of the section."""
    # A FortiADC SSH collection can opt into a supplemental HTTPS read on the same host.
    if key == "fortiadc" and channel == CHANNEL_SSH and tls_fingerprint is not None:
        return rest_channel
    return channel


def _controller(devices, entry, link, catalog_key):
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


def _switches(devices, section):
    """(entry, FortiLink) of every auditor fortiswitch device."""
    return [(entry, section(entry).fortilink) for entry in devices
            if entry.auditor is not None and entry.platform == FORTISWITCH]


def check_links(devices, section, catalog_key) -> None:
    """Every switch has its controller in the inventory and a serial number of its own."""
    serials = {}
    for entry, link in _switches(devices, section):
        try:
            _controller(devices, entry, link, catalog_key)
            if link.serial in serials:
                raise InventoryError("device %s: fortilink.serial %s is already the switch %s"
                                     % (entry.name, link.serial, serials[link.serial]),
                                     field="inventory.devices[].auditor.fortilink.serial", code="duplicate")
            serials[link.serial] = entry.name
        except InventoryError as error:
            error.diagnostic_index = devices.index(entry)
            raise


def resolved(devices, entry, item, section, catalog_key) -> tuple:
    """The switch with the target of its controller and the serials of the other switches behind it; a device without
    fortilink unchanged."""
    if item.fortilink is None:
        return entry, item
    controller = _controller(devices, entry, item.fortilink, catalog_key)
    known = tuple(sorted(link.serial for other, link in _switches(devices, section)
                         if other.name != entry.name and link.controller == controller.name))
    target = replace(entry, **{name: getattr(controller, name) for name in INHERITED_FIELDS})
    return target, replace(item, fortilink=replace(item.fortilink, known_switches=known))
