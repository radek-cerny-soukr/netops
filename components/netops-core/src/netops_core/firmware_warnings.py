"""Collect connection-level firmware warnings for a single tool result."""

import re
from typing import Callable, Collection, NamedTuple

from . import cisco_identity, nxos_config, platforms, support, tested
from .support import (  # noqa: F401
    DOCS, firmware_context, firmware_result, observed_identity, observed_model, observed_version,
    with_firmware_warnings,
)


class FirmwareRecords(NamedTuple):
    """What a plugin declares about the version answers of one OS (its FIRMWARE_RECORDS, registry.firmware_records)."""

    commands: Collection[str] = ()  # the commands whose answer names the version
    read: Callable | None = None  # their answer -> (version, model)
    model_commands: Collection[str] = ()  # the commands that name only the model
    read_model: Callable | None = None  # their answer -> model
    identity: Callable | None = None  # (observation, model) -> DeviceIdentity, when it is not the common one


def _records(platform):
    """The declaration of the plugin, through the registry on first use: importing this module loads no plugin."""
    from .registry import firmware_records

    return firmware_records(platform)


_VERSION_TOKEN = r"[0-9][A-Za-z0-9_.()+:-]{0,95}"
_VERSION = "(" + _VERSION_TOKEN + ")"
_MODEL = r"([A-Za-z0-9][A-Za-z0-9_.()+:-]{0,95})"
_VERSION_RECORDS = {
    "arista_eos": r"^Software image version:[ \t]+" + _VERSION + r"(?:[ \t]+\(engineering build\))?[ \t]*$",
    "juniper_junos": r"^Junos:[ \t]+" + _VERSION + r"[ \t]*$",
    "juniper_junos_els": r"^Junos:[ \t]+" + _VERSION + r"[ \t]*$",
}
_MODEL_RECORDS = {
    "cisco_ios": r"^cisco[ \t]+" + _MODEL + r"[ \t]+\(",
    "cisco_xe": r"^cisco[ \t]+" + _MODEL + r"[ \t]+\(",
    "arista_eos": r"^Arista[ \t]+" + _MODEL + r"(?:[ \t].*)?$",
    "juniper_junos": r"^Model:[ \t]*" + _MODEL + r"[ \t]*$",
    "juniper_junos_els": r"^Model:[ \t]*" + _MODEL + r"[ \t]*$",
}
_IDENTITY_COMMANDS = {
    "cisco_ios": {"show version"}, "cisco_xe": {"show version"},
    "cisco_nxos": {"show version"}, "arista_eos": {"show version"},
    "juniper_junos": {"show version", "show version | no-more"},
    "juniper_junos_els": {"show version", "show version | no-more"},
}


def catalog_platform(profile):
    """The Core inventory platform for an inventory or Admin profile name, when known."""
    if not isinstance(profile, str):
        return None
    try:
        return platforms.normalize(platforms.ADMIN_PROFILES.get(profile, profile))
    except platforms.PlatformError:
        return None


def _identity(result, model):
    platform, version = result["platform"], result["device_version"]
    records = _records(platform)
    if records is not None and records.identity is not None:
        return records.identity(result, model)
    return platforms.device_identity(platform, version, model)


def observe(target, platform, version=None, model=None):
    """Record the result of reading firmware identity."""
    if target and support.collecting():
        observe_tested(target, tested.device_firmware(catalog_platform(platform), version, model))


def observe_tested(target, result):
    support.observe_tested(target, result, identity=_identity)


def _one(pattern, text):
    if pattern:
        values = set(re.findall(pattern, text, re.MULTILINE | re.IGNORECASE))
        if len(values) == 1:
            return values.pop()
    return None


def observe_cli(target, profile, command, status, output):
    """Use a response from the existing transport. Only identity commands supply a version."""
    if not support.collecting() or not target or status == 255:
        return
    platform = catalog_platform(profile)
    records = _records(platform)
    if records is not None and command in records.model_commands:
        if status in (0, None):
            if isinstance(output, bytes):
                output = output.decode("utf-8", "replace")
            model = records.read_model(output.replace("\r", ""))
            if model is not None:
                support.observe_model(target, platform, model)
        return
    commands = _IDENTITY_COMMANDS.get(platform, ()) if records is None else records.commands
    if platform not in tested.VERIFIED_FIRMWARE or command not in commands:
        return
    version = model = None
    if status in (0, None):
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        output = output.replace("\r", "")
        if records is not None:
            version, model = records.read(output)
        elif platform == "cisco_nxos":
            try:
                model, version = nxos_config.version_identity(output, require_model=False)
            except ValueError:
                pass
        elif platform in {"cisco_ios", "cisco_xe"}:
            version = cisco_identity.release(output, xe=platform == "cisco_xe")
            model = _one(_MODEL_RECORDS[platform], output)
        else:
            version = _one(_VERSION_RECORDS.get(platform), output)
            if platform.startswith("juniper_junos") and version is None:
                version = _one(r"^JUNOS (?:Software Release|Base OS boot)[ \t]+\[" + _VERSION + r"\]", output)
            model = _one(_MODEL_RECORDS.get(platform), output)
    observe(target, platform, version, model)
