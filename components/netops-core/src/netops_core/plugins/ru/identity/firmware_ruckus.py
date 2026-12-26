"""The firmware version of Ruckus Unleashed in the answers that a connection reads
(``netops_core.firmware_warnings``)."""

from __future__ import annotations

from netops_core.firmware_warnings import _MODEL, _VERSION_TOKEN, FirmwareRecords, _one

_VERSION_RECORD = r"^[ \t]*Version[ \t]*=[ \t]+(" + _VERSION_TOKEN + r"[ \t]+build[ \t]+[0-9]{1,8})[ \t]*$"
_MODEL_RECORD = r"^[ \t]*Model[ \t]*=[ \t]*" + _MODEL + r"[ \t]*$"


def _read_sysinfo(output):
    version = _one(_VERSION_RECORD, output)
    if version is not None:
        version = " ".join(version.split())
    return version, _one(_MODEL_RECORD, output)


# OS -> its version command and reader, read by registry.firmware_records.
FIRMWARE_RECORDS = {"ruckus_unleashed": FirmwareRecords(commands={"show sysinfo"}, read=_read_sysinfo)}
