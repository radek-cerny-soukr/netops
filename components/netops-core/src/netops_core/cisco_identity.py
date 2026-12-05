"""Cisco IOS and IOS XE firmware identity from show version."""

import re


_IOS_XE = re.compile(
    r"^Cisco IOS (?:XE Software,|Software, IOS[ -]XE\b|Software \[IOSXE\],"
    r"|Software(?: \[[A-Za-z0-9]+\])?, [^\r\n()]+ Software "
    r"\([A-Za-z0-9_-]+_IOSXE\),)",
    re.IGNORECASE | re.MULTILINE,
)
_TRAIN = re.compile(
    r"^Cisco IOS Software(?:,| \[[^\]\r\n]+\],)[^\r\n]*?\bVersion[ \t]+"
    r"([0-9][A-Za-z0-9_.()+:-]{0,95})(?=[,\s]|$)",
    re.IGNORECASE | re.MULTILINE,
)
_XE_BANNER = re.compile(
    r"^Cisco IOS XE Software,[ \t]+Version[ \t]+([0-9][A-Za-z0-9_.()+:-]{0,95})(?=[,\s]|$)",
    re.IGNORECASE | re.MULTILINE,
)


def is_ios_xe(output: str) -> bool:
    return bool(_IOS_XE.search(output))


def release(output: str, *, xe: bool) -> str | None:
    """Prefer the IOS train record used by the configuration adapters."""
    if is_ios_xe(output) != xe:
        return None
    versions = set(_TRAIN.findall(output))
    if xe and not versions:
        versions = set(_XE_BANNER.findall(output))
    return versions.pop() if len(versions) == 1 else None
