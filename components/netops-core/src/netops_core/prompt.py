from __future__ import annotations

import re

from . import platforms, transport_session
from .api import Family

MARKERS = "#$"
PATTERN = r"^([^%s\n]+ [%s] )" % (MARKERS, MARKERS)
PLATFORM_FORTIOS = "fortios"
PLATFORM_EXOS = "exos"
PLATFORM_FORTIADC = "fortiadc"
PLATFORM_FABRIC_ENGINE = "fabric_engine"
PLATFORM_RUCKUS_ZONEFLEX = "ruckus_zoneflex"
STANDARD_PREFIX = re.compile(PATTERN)
# Preserve the public prefix table's order. Other platforms may also supply a prompt.
PLATFORMS = tuple(spec.os for spec in sorted(platforms.MANIFEST.values(), key=lambda spec: spec.prompt_order)
                  if spec.prompt_order)


def __getattr__(name):
    provider = dict(
        FABRIC_ENGINE_PROMPT=lambda: platforms._constant_layer(Family.EXTREME)("identity.fabric_engine"),
        RUCKUS_ZONEFLEX_PROMPT=lambda: platforms._constant_layer(Family.RUCKUS)("identity.ruckus_zoneflex"),
    ).get(name)
    if provider is not None:
        return getattr(provider(), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _rule(platform):
    try:
        name = platforms.normalize(platform)
    except platforms.PlatformError:
        return None, False
    provider = platforms.MANIFEST[name].prompt_layer
    return provider().PROMPTS[name] if provider else (None, False)


def prefix(platform):
    return _rule(platform)[0]


def cleaned(text, platform) -> str:
    pattern, trailing = _rule(platform)
    return transport_session.cleaned(text, pattern, match_trailing_prompt=trailing)
