"""Collect connection-level firmware warnings for a single tool result."""

import re

from . import cisco_identity, fabric_engine, fortios, nxos_config, platforms, prompt, support, tested
from .support import (  # noqa: F401
    DOCS, firmware_context, firmware_result, observed_identity, observed_model, observed_version,
    with_firmware_warnings,
)

_VERSION_TOKEN = r"[0-9][A-Za-z0-9_.()+:-]{0,95}"
_VERSION = "(" + _VERSION_TOKEN + ")"
_MODEL = r"([A-Za-z0-9][A-Za-z0-9_.()+:-]{0,95})"
_VERSION_RECORDS = {
    "arista_eos": r"^Software image version:[ \t]+" + _VERSION + r"(?:[ \t]+\(engineering build\))?[ \t]*$",
    "exos": (r"^[ \t]*Image[ \t]*:[ \t]*(?:ExtremeXOS|Extreme Networks Switch Engine) version[ \t]+"
             r"([0-9]+(?:\.[0-9]+){3})(?:[ \t]+\1-(patch[0-9]+-[0-9]+))?[ \t]+by\b"),
    "juniper_junos": r"^Junos:[ \t]+" + _VERSION + r"[ \t]*$",
    "juniper_junos_els": r"^Junos:[ \t]+" + _VERSION + r"[ \t]*$",
    "ruckus_unleashed": r"^[ \t]*Version[ \t]*=[ \t]+(" + _VERSION_TOKEN + r"[ \t]+build[ \t]+[0-9]{1,8})[ \t]*$",
}
_MODEL_RECORDS = {
    "cisco_ios": r"^cisco[ \t]+" + _MODEL + r"[ \t]+\(",
    "cisco_xe": r"^cisco[ \t]+" + _MODEL + r"[ \t]+\(",
    "arista_eos": r"^Arista[ \t]+" + _MODEL + r"(?:[ \t].*)?$",
    "exos": r"^[ \t]*(?:System Type|Platform|Switch Model)[ \t]*:[ \t]*" + _MODEL + r"[ \t]*$",
    "juniper_junos": r"^Model:[ \t]*" + _MODEL + r"[ \t]*$",
    "juniper_junos_els": r"^Model:[ \t]*" + _MODEL + r"[ \t]*$",
    "ruckus_unleashed": r"^[ \t]*Model[ \t]*=[ \t]*" + _MODEL + r"[ \t]*$",
}
_IDENTITY_COMMANDS = {
    "fortios": {"get system status"}, "fortiadc": {"get system status"},
    "ruckus_unleashed": {"show sysinfo"}, "exos": {"show version"},
    "cisco_ios": {"show version"}, "cisco_xe": {"show version"},
    "cisco_nxos": {"show version"}, "arista_eos": {"show version"},
    "juniper_junos": {"show version", "show version | no-more"},
    "juniper_junos_els": {"show version", "show version | no-more"},
}
# Commands that name only the model: EXOS show version has no model line, show switch (read by every role) names it
# in System Type. The model completes a version observation of the same result; it never makes a warning by itself.
_MODEL_COMMANDS = {"exos": {"show switch"}}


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
    if platform == fabric_engine.PLATFORM:
        return platforms.device_identity(platform, result.get("fabric_release"), model, build=version)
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


def exos_version(output):
    """The unique release including its patch as reported by show version."""
    parts = _one(_VERSION_RECORDS["exos"], output)
    return "-".join(part for part in parts if part) if parts else None


def observe_cli(target, profile, command, status, output):
    """Use a response from the existing transport. Only identity commands supply a version."""
    if not support.collecting() or not target or status == 255:
        return
    platform = catalog_platform(profile)
    if platform in _MODEL_COMMANDS and command in _MODEL_COMMANDS[platform]:
        if status in (0, None):
            if isinstance(output, bytes):
                output = output.decode("utf-8", "replace")
            model = _one(_MODEL_RECORDS[platform], output.replace("\r", ""))
            if model is not None:
                support.observe_model(target, platform, model)
        return
    if platform not in tested.VERIFIED_FIRMWARE or command not in _IDENTITY_COMMANDS.get(platform, ()):
        return
    version = model = None
    if status in (0, None):
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        output = output.replace("\r", "")
        if platform in platforms.PRODUCT_HARDWARE:
            if platform == "fortiadc":
                output = prompt.cleaned(output, prompt.PLATFORM_FORTIADC)
                output = re.sub(r"(?m)^Version:[ \t]+n/a[ \t]*$", "", output)
            try:
                hardware, release, build = platforms.version_record(output)
            except platforms.VersionRecordError:
                pass
            else:
                if hardware.startswith(platforms.PRODUCT_HARDWARE[platform]):
                    model, version = hardware, f"{release} build{build}"
        elif platform == "cisco_nxos":
            try:
                model, version = nxos_config.version_identity(output, require_model=False)
            except ValueError:
                pass
        elif platform in {"cisco_ios", "cisco_xe"}:
            version = cisco_identity.release(output, xe=platform == "cisco_xe")
            model = _one(_MODEL_RECORDS[platform], output)
        else:
            version = exos_version(output) if platform == "exos" else _one(_VERSION_RECORDS.get(platform), output)
            if platform.startswith("juniper_junos") and version is None:
                version = _one(r"^JUNOS (?:Software Release|Base OS boot)[ \t]+\[" + _VERSION + r"\]", output)
            if platform == "ruckus_unleashed" and version is not None:
                version = " ".join(version.split())
            model = _one(_MODEL_RECORDS.get(platform), output)
    observe(target, platform, version, model)


def fortios_config_identity(text):
    """Keep the difference between a missing header and a malformed first header."""
    for line in text.lstrip("\ufeff").splitlines():
        header = line.strip()
        if header.startswith("#config-version="):
            match = fortios.CONFIG_HEADER.match(header)
            if match is None:
                return platforms.device_identity("fortios")
            return platforms.device_identity("fortios", match["version"], match["model"], build=match["build"])
    return None


def observe_fortios_config(target, text):
    """Use the firmware header of an existing FortiOS configuration read."""
    identity = fortios_config_identity(text)
    if identity is not None:
        version = f"{identity.version} build{identity.build}" if identity.version else None
        observe(target, "fortios", version, identity.model)


def observe_fortios_api(target, document):
    """Use only the firmware fields of an existing FortiOS REST response."""
    if not isinstance(document, dict) or not ({"version", "build"} & document.keys()):
        return
    version, build = document.get("version"), document.get("build")
    if type(build) is int and 0 <= build <= 999999:
        build = f"{build:04d}"
    if (isinstance(version, str) and re.fullmatch(r"v?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}", version)
            and isinstance(build, str) and re.fullmatch(r"[0-9]{4,6}", build)):
        observe(target, "fortios", f"{version.removeprefix('v')} build{build}")
    else:
        observe(target, "fortios")


def observe_fabric_engine(target, identity: fabric_engine.Identity | None):
    # Call after reading SOFTWARE, which can establish the image build.
    if target and support.collecting():
        result = tested.device_firmware(fabric_engine.PLATFORM, identity.build if identity else None,
                                        identity.model if identity else None)
        if result is not None:
            # Keep SysDescr alongside the selected image, including when SOFTWARE was inconclusive.
            if identity:
                result["fabric_release"] = identity.version
            observe_tested(target, result)
