"""The firmware version of FortiOS and FortiADC in the answers that a connection reads
(``netops_core.firmware_warnings``)."""

from __future__ import annotations

from functools import partial
import re

from netops_core import firmware_warnings, platforms, prompt


PROMPTS = {"fortios": (prompt.STANDARD_PREFIX, False), "fortiadc": (prompt.STANDARD_PREFIX, False)}

VERSION_RECORD = re.compile(r"Version:\s+([A-Za-z0-9_.+-]+)\s+v(\d+\.\d+\.\d+),\s*build(\d{4,6})(?:,|\s|$)")


def version_record(status_output):
    if isinstance(status_output, str):
        candidates = [line for line in status_output.split("\n") if line.startswith("Version:")]
        if len(candidates) == 1:
            found = VERSION_RECORD.match(candidates[0])
            if found:
                return found.groups()
    raise platforms.VersionRecordError("the status output does not contain exactly one well-formed Version record")


def require_identity(selected, status_output):
    try:
        hardware = version_record(status_output)[0]
    except platforms.VersionRecordError:
        raise platforms.PlatformError("the device did not return one exact Version record") from None
    if not hardware.startswith(platforms.PRODUCT_HARDWARE[selected]):
        raise platforms.PlatformError("the live device is not a %s product" % selected)
    return selected


def comparison_fields(version, name):
    if name:
        # Full product names in status and the corresponding codes in configuration headers.
        match = re.fullmatch(r"(FORTIGATE-VM|FORTIGATE-|FORTIWIFI-)([A-Z0-9]+(?:-[A-Z0-9]+)*)", name)
        if match:
            name = {"FORTIGATE-VM": "FGVM", "FORTIGATE-": "FGT", "FORTIWIFI-": "FWF"}[match[1]] + match[2]
        if re.fullmatch(r"FGT[0-9]+[A-Z]-POE", name):
            name = name.replace("-POE", "POE")
    return version, name


def split_version(version):
    match = re.fullmatch(r"v?([0-9]+\.[0-9]+\.[0-9]+)(?:[,\s]+build\s*([0-9]+))?", version, re.I)
    return match.groups() if match else (version, None)


def _read_status(platform, output):
    """(version, model) of the one Version record of get system status, (None, None) without it."""
    version = model = None
    if platform == "fortiadc":
        output = prompt.cleaned(output, prompt.PLATFORM_FORTIADC)
        output = re.sub(r"(?m)^Version:[ \t]+n/a[ \t]*$", "", output)
    try:
        hardware, release, build = version_record(output)
    except platforms.VersionRecordError:
        pass
    else:
        if hardware.startswith(platforms.PRODUCT_HARDWARE[platform]):
            model, version = hardware, f"{release} build{build}"
    return version, model


def observe_fortios_config(target, text):
    """Use the firmware header of an existing FortiOS configuration read."""
    from netops_core.registry import snapshot_parser

    identity = snapshot_parser("fortios", "identity")(text)
    if identity is not None:
        version = f"{identity.version} build{identity.build}" if identity.version else None
        firmware_warnings.observe(target, "fortios", version, identity.model)


def observe_fortios_api(target, document):
    """Use only the firmware fields of an existing FortiOS REST response."""
    if not isinstance(document, dict) or not ({"version", "build"} & document.keys()):
        return
    version, build = document.get("version"), document.get("build")
    if type(build) is int and 0 <= build <= 999999:
        build = f"{build:04d}"
    if (isinstance(version, str) and re.fullmatch(r"v?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}", version)
            and isinstance(build, str) and re.fullmatch(r"[0-9]{4,6}", build)):
        firmware_warnings.observe(target, "fortios", f"{version.removeprefix('v')} build{build}")
    else:
        firmware_warnings.observe(target, "fortios")


# OS -> its version command and reader, read by registry.firmware_records.
FIRMWARE_RECORDS = {
    platform: firmware_warnings.FirmwareRecords(commands={"get system status"}, read=partial(_read_status, platform))
    for platform in ("fortios", "fortiadc")
}
