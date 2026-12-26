"""The firmware version of FortiOS and FortiADC in the answers that a connection reads
(``netops_core.firmware_warnings``)."""

from __future__ import annotations

from functools import partial
import re

from netops_core import firmware_warnings, platforms, prompt


def _read_status(platform, output):
    """(version, model) of the one Version record of get system status, (None, None) without it."""
    version = model = None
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
