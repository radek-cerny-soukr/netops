"""Inventory file loading and compatibility exports for the device model."""

from __future__ import annotations

import json
from pathlib import Path

from . import jsontext, platforms  # platforms: compatibility export (netops_helper.inventory)
from .domain_model import (
    CONSUMERS,
    DEVICE_FIELDS,
    DNS_LABEL,
    DNS_NAME_MAX_LENGTH,
    DOCUMENT_FIELDS,
    FILE_VERSION,
    INVENTORY_MAX_BYTES,
    OPTIONAL_DEVICE_FIELDS,
    PORT_MAX,
    PORT_MIN,
    ROLES,
    SECRET_MARKERS,
    Device,
    InputError,
    InventoryError,
    ValidationError,
    check_secret_fields,
    checked_device,
    device,
    for_consumer,
    read_regular,
    unprintable_character,
)


def _document(path: Path) -> dict:
    try:
        data = read_regular(path, INVENTORY_MAX_BYTES)
    except (OSError, InputError) as error:
        raise InventoryError("cannot read inventory file %s: %s" % (path, error), field='inventory', code='read') from None
    try:
        raw = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InventoryError("inventory file %s is not valid UTF-8" % path, field='inventory', code='utf8') from None
    try:
        document = jsontext.decode(raw)
    except UnicodeEncodeError:
        raise InventoryError("inventory file %s holds an unpaired surrogate escape" % path, field='inventory', code='utf8') from None
    except ValueError as error:
        raise InventoryError("inventory file %s is not valid JSON: %s" % (path, error), field='inventory', code='json') from None
    except RecursionError:
        raise InventoryError("inventory file %s is nested too deeply" % path, field='inventory', code='depth') from None
    if not isinstance(document, dict):
        raise InventoryError(
            "inventory file %s must hold an object, got %s" % (path, type(document).__name__)
        , field='inventory', code='object')
    check_secret_fields("inventory file %s" % path, document)
    missing = [name for name in DOCUMENT_FIELDS if name not in document]
    if missing:
        raise InventoryError(
            "inventory file %s: missing document fields: %s" % (path, ", ".join(missing))
        , field='inventory.' + missing[0], code='required')
    unknown = sorted(set(document) - set(DOCUMENT_FIELDS))
    if unknown:
        raise InventoryError(
            "inventory file %s: unknown document fields: %s" % (path, ", ".join(unknown))
        , field='inventory', code='unknown-fields')
    version = document["version"]
    if isinstance(version, bool) or version != FILE_VERSION:
        raise InventoryError(
            "inventory file %s: unknown inventory file version %s, expected %d"
            % (path, version if type(version) is int else type(version).__name__, FILE_VERSION)
        , field='inventory.version', code='version2')
    if not isinstance(document["devices"], list):
        raise InventoryError(
            "inventory file %s: devices must be a list, got %s"
            % (path, type(document["devices"]).__name__)
        , field='inventory.devices', code='list')
    return document


def load(path) -> tuple:
    location = Path(path)
    try:
        document = _document(location)
        devices, seen = [], {}
        for index, item in enumerate(document["devices"]):
            try:
                entry = checked_device(index, item)
                if entry.name in seen:
                    raise InventoryError(
                        "device %d: duplicate name %r, already used by device %d"
                        % (index, entry.name, seen[entry.name])
                    , field='inventory.devices[].name', code='duplicate')
                seen[entry.name] = index
                devices.append(entry)
            except InventoryError as error:
                error.diagnostic_index = index
                raise
        return tuple(devices)
    except RecursionError:
        raise InventoryError("inventory file %s is nested too deeply" % location, field='inventory', code='depth') from None
