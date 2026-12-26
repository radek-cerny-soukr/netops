"""The identity of Switch Engine (EXOS) and the exit status of its complete show commands."""
from __future__ import annotations

import re

from netops_core.api import Family
from netops_core.identity import image_banners
from netops_core.read.normalization import IdentityError, _optional

# The catalogue query that completes the identity.
IDENTITY_SUPPLEMENTS = ("switch",)
# Device refusal patterns search the complete output at line boundaries, as in 1fad86c.
# Table data with parsed records is handled separately by tables.parse.
_EXOS_ERROR_MARKS = re.compile(r'(?m)^[ \t]*(?:%% |Error:|Invalid input|Incomplete command)')


def read_identity(record, output, warnings):
    # The image banner through the Core identity interface: the one word after "version" of every banner line.
    versions = {banner.version for banner in image_banners(Family.EXTREME, output)}
    if len(versions) > 1:
        raise IdentityError("identity_ambiguous")
    record.update(
        os_version=next(iter(versions), None),
        serial_number=_optional(output, r"^Switch[ \t]*:[ \t]*\S+[ \t]+(\S+)[ \t]+Rev\b", "serial_number", warnings),
        model=_optional(output, r"^[ \t]*(?:System Type|Platform|Switch Model)[ \t]*:[ \t]*(\S+)", "model", warnings),
    )
    if not record["os_version"]:
        raise IdentityError("identity_os_mismatch")


def exos_exit_250(profile: str | None, rc: int | None, output: str, command: str | None = None) -> bool:
    """ExtremeXOS ends some complete, successful show commands with exit status 250."""
    return (profile == 'exos' and rc == 250 and bool(output.strip())
            and _EXOS_ERROR_MARKS.search(output) is None)
