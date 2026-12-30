"""The firmware version of Switch Engine (EXOS) and Fabric Engine in the answers that a connection reads
(``netops_core.firmware_warnings``)."""

from __future__ import annotations

from netops_core import firmware_warnings, identity, platforms, prompt, support, tested
from netops_core.firmware_warnings import _MODEL, _one

PROMPTS = {"exos": (prompt.STANDARD_PREFIX, False)}

_MODEL_RECORD = r"^[ \t]*(?:System Type|Platform|Switch Model)[ \t]*:[ \t]*" + _MODEL + r"[ \t]*$"
# Commands that name only the model: EXOS show version has no model line, show switch (read by every role) names it
# in System Type. The model completes a version observation of the same result; it never makes a warning by itself.
_MODEL_COMMANDS = {"exos": {"show switch"}}


def _fabric_engine():
    """The Fabric Engine identity module of P/xt through the registry, on first use: importing this Core module
    (as the Fortinet plugin does) loads no other plugin."""
    from netops_core.api import Family
    from netops_core.registry import layer

    return layer(Family.EXTREME, "identity.fabric_engine")


def comparison_fields(version, model):
    return version.lower() if version else version, model


def exos_version(output):
    """The unique release including its patch as reported by show version (the image banner through the Core
    identity interface)."""
    from netops_core.api import Family

    releases = {banner.release for banner in identity.image_banners(Family.EXTREME, output)} - {None}
    return releases.pop() if len(releases) == 1 else None


def _read_model(output):
    return _one(_MODEL_RECORD, output)


def _read_version(output):
    return exos_version(output), _read_model(output)


def _fabric_engine_identity(result, model):
    """The release of SysDescr with the image build of SOFTWARE (observe_fabric_engine)."""
    return platforms.device_identity(result["platform"], result.get("fabric_release"), model,
                                     build=result["device_version"])


def observe_fabric_engine(target, identity):
    # Call after reading SOFTWARE, which can establish the image build. `identity` is the Identity of the Fabric
    # Engine identity module of P/xt, or None.
    if target and support.collecting():
        result = tested.device_firmware(_fabric_engine().PLATFORM, identity.build if identity else None,
                                        identity.model if identity else None)
        if result is not None:
            # Keep SysDescr alongside the selected image, including when SOFTWARE was inconclusive.
            if identity:
                result["fabric_release"] = identity.version
            firmware_warnings.observe_tested(target, result)


# OS -> its version commands and readers, read by registry.firmware_records. Fabric Engine is observed by
# observe_fabric_engine, never from a single command.
FIRMWARE_RECORDS = {
    "exos": firmware_warnings.FirmwareRecords(
        commands={"show version"}, read=_read_version,
        model_commands=_MODEL_COMMANDS["exos"], read_model=_read_model),
    "fabric_engine": firmware_warnings.FirmwareRecords(identity=_fabric_engine_identity),
}
