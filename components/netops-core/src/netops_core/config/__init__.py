"""Common inventory checks. Roles supply field lists, defaults and platform policy."""

from __future__ import annotations

import re
from typing import Any

from ..inventory import CONSUMERS, Device, InventoryError
from ..validation import unprintable_character

INVENTORY_GROUP_PATTERN = r"^[a-z0-9][a-z0-9_.-]{0,31}$"
RESERVED_INVENTORY_GROUPS = frozenset({"switch", "router", "firewall"})
MAX_INVENTORY_GROUPS = 8
_INVENTORY_GROUP = re.compile(INVENTORY_GROUP_PATTERN)
DEVICE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PIN = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
CHANNEL_FILE = "file"
CHANNEL_SSH = "ssh"
REST_SCHEME = "https://"
TLS_FINGERPRINT_LENGTH = 64
TLS_FINGERPRINT_CHARS = frozenset("0123456789abcdef")


def section(entry: Device, consumer: str, *, required, allowed) -> dict:
    """Check declared fields before the role interprets their values."""
    if consumer not in CONSUMERS:
        raise InventoryError("consumer must be one of %s, got %r" % (", ".join(CONSUMERS), consumer))
    where = "device %s: %s section" % (entry.name, consumer)
    field = "inventory.devices[]." + consumer
    item = getattr(entry, consumer)

    def refuse(message, code, problem, names=()):
        error = InventoryError("%s: %s" % (where, message))
        if consumer == "helper":
            label = ", ".join("helper." + name for name in names) or consumer
            error.helper_field = (label, problem)
        else:
            error.diagnostic = (field + ("." + names[0] if names else ""), code)
        raise error

    if not isinstance(item, dict):
        shape = _helper_shape(item) if consumer == "helper" else _shape(item)
        refuse("must be an object, got %s" % shape, "object", "must be an object")
    missing = [name for name in required if name not in item]
    if missing:
        refuse("missing fields: " + ", ".join(missing), "required",
               "is missing" if len(missing) == 1 else "are missing", missing)
    unknown = sorted(set(item) - set(allowed))
    if unknown:
        refuse("unknown fields: " + ", ".join(unknown), "unknown-fields",
               "contains unknown fields; only documented fields are accepted")
    return item


def _helper_shape(value: Any) -> str:
    if isinstance(value, dict):
        return "the fields %s" % (", ".join(sorted(str(name) for name in value)) or "none")
    if isinstance(value, list):
        return "a list of %d entries" % len(value)
    return type(value).__name__


def valid_inventory_group(value: object) -> bool:
    return (isinstance(value, str) and _INVENTORY_GROUP.fullmatch(value) is not None
            and value not in RESERVED_INVENTORY_GROUPS)


def target_inventory_groups(helper: Any) -> frozenset[str] | None:
    """The inventory groups of one Helper inventory section; None when the section declares them wrongly.

    A section without the field is in no group. A wrong declaration never matches any group, so a target is not
    selected through a group it may not belong to.
    """
    if not isinstance(helper, dict) or "inventory_groups" not in helper:
        return frozenset()
    values = helper["inventory_groups"]
    if (not isinstance(values, list) or not 1 <= len(values) <= MAX_INVENTORY_GROUPS
            or len(set(map(str, values))) != len(values) or not all(map(valid_inventory_group, values))):
        return None
    return frozenset(values)


def checked_inventory_groups(where: str, item: dict) -> tuple[str, ...]:
    if target_inventory_groups(item) is None:
        raise InventoryError(
            "%s: inventory_groups must contain 1 to %d unique names matching "
            "[a-z0-9][a-z0-9_.-]{0,31}; switch, router and firewall are reserved"
            % (where, MAX_INVENTORY_GROUPS)
        )
    return tuple(item.get("inventory_groups", ()))


def _shape(value) -> str:
    if isinstance(value, str):
        return "a string of %d characters" % len(value)
    return type(value).__name__


def checked_channel(where: str, value, allowed) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise InventoryError(
            "%s: %s must be one of %s, got %s" % (where, "channel", ", ".join(allowed), _shape(value))
        , field='inventory.devices[].auditor.channel', code='channel')
    return value


def checked_required_sections(where: str, value) -> tuple:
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


def check_channel_target(where: str, channel: str, entry: Device, *, inherited: bool,
                         public_key_platform: str | None) -> None:
    """Check an already approved channel. The adapter identifies inherited and interactive targets."""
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
    if channel != CHANNEL_SSH:
        if entry.host_key_fingerprint is not None:
            raise InventoryError(
                "%s: host_key_fingerprint must be null for channel %s, that channel pins the"
                " certificate in tls_fingerprint, got %r"
                % (where, channel, entry.host_key_fingerprint)
            , field='inventory.devices[].host_key_fingerprint', code='null')
        return
    if inherited:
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
    if public_key_platform is not None and entry.host_key is None:
        raise InventoryError(
            "%s: host_key must hold the enrolled public host key matching host_key_fingerprint for"
            " platform %s over channel %s" % (where, public_key_platform, CHANNEL_SSH)
        , field='inventory.devices[].host_key', code='pin-required')


def check_admin_device(name: str, data, *, allowed, platforms, require, shown) -> None:
    """Validate the separate Admin mapping using the role's rejection and display functions."""
    require(DEVICE_NAME.fullmatch(name) is not None, "device name is not an inventory alias", field='config.devices[].name', code='component')
    require(isinstance(data, dict) and not set(data) - allowed,
             "device %s has unknown fields" % name, field='config.devices[]', code='unknown-fields')
    for field in ("platform", "address", "host_key_fingerprint", "vault", "credential", "check_credential"):
        require(field in data, "device %s needs %s" % (name, field), field="config.devices[]." + field, code='required')
    network_text(data["address"], "device %s address" % name, field="config.devices[].address", require=require)
    require(data["platform"] in platforms, "device %s platform must be one of %s"
             % (name, ", ".join(platforms)), field='config.devices[].platform', code='admin-platform')
    require(isinstance(data["host_key_fingerprint"], str) and PIN.fullmatch(data["host_key_fingerprint"]) is not None,
             "device %s host_key_fingerprint must be an OpenSSH SHA256 pin" % name, field='config.devices[].host_key_fingerprint', code='ssh-pin')


def network_text(value, label, *, require, field, code="text"):
    """A host, address or URL that may reach the resolver: a non-empty string without NUL or control characters."""
    require(isinstance(value, str) and value.strip() != "", "%s must be a non-empty string" % label, field=field, code=code)
    problem = unprintable_character(value)
    require(problem is None, "%s must not contain %s" % (label, problem), field=field, code="control-character")
    return value


def integer(value, label, low, high, *, require, field=None):
    require(isinstance(value, int) and not isinstance(value, bool) and low <= value <= high,
             "%s must be an integer in %d..%d" % (label, low, high), field=field or "config." + label.replace(" ", "."), code='integer')
    return value


def checked_source(where: str, channel: str, value, *, rest_channel: str):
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
    if channel == rest_channel and not value.startswith(REST_SCHEME):
        raise InventoryError(
            "%s: source must name the device as %shost[:port] for channel %s, got %s"
            % (where, REST_SCHEME, rest_channel, _shape(value))
        , field='inventory.devices[].auditor.source', code='https')
    problem = unprintable_character(value) if channel == rest_channel else None
    if problem is not None:
        raise InventoryError(
            "%s: source must not contain %s for channel %s" % (where, problem, rest_channel)
        , field='inventory.devices[].auditor.source', code='control-character')
    return value


def checked_tls_fingerprint(where: str, channel: str, value, *, rest_channel: str):
    if channel != rest_channel:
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
            % (where, rest_channel, TLS_FINGERPRINT_LENGTH, _shape(value))
        , field='inventory.devices[].auditor.tls_fingerprint', code='tls-pin')
    return value.lower()
