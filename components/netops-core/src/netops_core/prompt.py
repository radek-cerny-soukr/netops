from __future__ import annotations

import re

from . import platforms

MARKERS = "#$"
PATTERN = r"^([^%s\n]+ [%s] )" % (MARKERS, MARKERS)
PLATFORM_FORTIOS = "fortios"
PLATFORM_EXOS = "exos"
PLATFORM_FORTIADC = "fortiadc"
PLATFORM_FABRIC_ENGINE = "fabric_engine"
PLATFORM_RUCKUS_ZONEFLEX = "ruckus_zoneflex"
RUCKUS_ZONEFLEX_PROMPT = r"(?:\r?\x1b\[J)?rkscli:[ \t]*"
FABRIC_ENGINE_PROMPT = (
    r"(?P<host>[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}):(?P<slot>[0-9]{1,4})"
    r"(?:\((?P<context>config(?:-[A-Za-z0-9_.:/ -]{1,96})?|router-[a-z0-9-]+|"
    r"mgmt:(?:clip|oob|vlan)|(?:elan(?:-tp)?|vxlan):[0-9]+|route-map|mka-(?:profile|keychain))\)#"
    r"|(?P<exec>[>#]))"
    r"[ \t]{0,8}"
)
PREFIXES = {
    PLATFORM_FORTIOS: re.compile(PATTERN),
    PLATFORM_EXOS: re.compile(PATTERN),
    PLATFORM_FORTIADC: re.compile(PATTERN),
    PLATFORM_RUCKUS_ZONEFLEX: re.compile("^(" + RUCKUS_ZONEFLEX_PROMPT + ")"),
}
PLATFORMS = tuple(PREFIXES)
_FABRIC_ENGINE_PREFIX = re.compile("^(" + FABRIC_ENGINE_PROMPT + ")")


def prefix(platform):
    try:
        name = platforms.normalize(platform)
    except platforms.PlatformError:
        return None
    if name == PLATFORM_FABRIC_ENGINE:
        return _FABRIC_ENGINE_PREFIX
    return PREFIXES.get(name)


def cleaned(text, platform) -> str:
    pattern = prefix(platform)
    if pattern is None or not text:
        return text
    found = pattern.match(text.split("\n", 1)[0])
    if found is None:
        return text
    marker = found.group(1)
    lines = text.split("\n")
    ending = ""
    if lines[-1] == "":
        lines.pop()
        ending = "\n"
    lines[0] = lines[0][len(marker):]
    bare = marker.rstrip()
    while lines and (lines[-1].rstrip() == bare or (
        pattern is PREFIXES[PLATFORM_RUCKUS_ZONEFLEX] and pattern.fullmatch(lines[-1].rstrip())
    )):
        lines.pop()
        ending = "\n"
    return "\n".join(lines) + (ending if lines else "")
