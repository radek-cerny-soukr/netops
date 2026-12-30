"""Identity from the Ruckus ZoneFlex standalone CLI."""

from __future__ import annotations

import re
from dataclasses import dataclass

PLATFORM = "ruckus_zoneflex"
VERSION = "get version"
READ_PROBE = "get wlanlist"

RUCKUS_ZONEFLEX_PROMPT = r"(?:\r?\x1b\[J)?rkscli:[ \t]*"
PROMPTS = {PLATFORM: (re.compile("^(" + RUCKUS_ZONEFLEX_PROMPT + ")"), True)}

_MODEL = r"Ruckus (?P<model>[A-Z0-9][A-Z0-9-]*) (?![^\r\n]*\bUnleashed\b)[^\r\n]+? AP"
_PRODUCT = re.compile(r"^" + _MODEL + r"[ \t]*$", re.I | re.M)
_VERSION = re.compile(r"^Version:[ \t]*(\d+(?:\.\d+){4})[ \t]*$", re.M)
_BANNER = re.compile(r"^\*\*[ \t]+" + _MODEL + r":[ \t]*(?P<serial>[A-Z0-9-]+)[ \t]*$", re.I | re.M)


@dataclass(frozen=True)
class Identity:
    model: str
    version: str
    serial: str | None
    platform: str = PLATFORM


def _text(data):
    if isinstance(data, bytes):
        data = data.decode("utf-8", "replace")
    return "\n".join(data.splitlines()) if isinstance(data, str) else ""


def banner_identity(banner) -> tuple[str, str] | None:
    records = list(_BANNER.finditer(_text(banner)))
    if len(records) != 1:
        return None
    return records[0]["model"].upper(), records[0]["serial"]


def identity(version_output, banner=None) -> Identity | None:
    text = _text(version_output)
    models = list(_PRODUCT.finditer(text))
    versions = _VERSION.findall(text)
    if len(models) != 1 or len(versions) != 1:
        return None
    model = models[0]["model"].upper()
    observed = banner_identity(banner)
    if observed is not None and observed[0] != model:
        return None
    return Identity(model, versions[0], observed[1] if observed else None)
