"""The image banner of Switch Engine (EXOS) show version: the one parser behind the Core identity interface.

Roles and Core read it through `netops_core.identity.image_banners` (the registry layer "identity.banner"), never
by importing this module. The Fabric Engine (VOSS) banner is a different record and stays in fabric_engine.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

# Older switches print ``Image : ExtremeXOS version <release> [<release>-<patch>] by <builder>``; universal hardware
# (5320, 4220) names the same image ``Extreme Networks Switch Engine version``. Group 1 is the word after "version",
# group 2 the rest of the line.
_IMAGE = re.compile(r"^[ \t]*Image[ \t]*:[ \t]*(?:ExtremeXOS|Extreme Networks Switch Engine) version"
                    r"[ \t]+(\S+)(.*)$", re.MULTILINE)
_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+){3}")
_PATCH = re.compile(r"patch[0-9]+-[0-9]+")


@dataclass(frozen=True, slots=True)
class ImageBanner:
    """One banner line. `version` is the word after "version"; `build` the patch of ``<version>-patchN-M`` that
    follows it, '' when the next word is "by" or there is none, None for any other word; `signed` whether
    ``by <builder>`` follows the version and its build."""

    version: str
    build: str | None
    signed: bool

    @property
    def number(self) -> str | None:
        """The release when the version is four numbers (33.7.1.6), else None."""
        return self.version if _NUMBER.fullmatch(self.version) else None

    @property
    def release(self) -> str | None:
        """The release with its patch (33.7.1.6-patch1-32, or 33.6.1.14 without a patch) of a complete banner:
        four numbers, a patch of the same release or none, and the builder. None for anything else."""
        if self.number is None or self.build is None or not self.signed:
            return None
        return f"{self.version}-{self.build}" if self.build else self.version


def _banner(version: str, rest: str) -> ImageBanner:
    words = rest.split()
    build = ""
    if words and words[0] != "by":
        token = words.pop(0)
        patch = token.removeprefix(version + "-")
        build = patch if patch != token and _PATCH.fullmatch(patch) else None
    return ImageBanner(version, build, len(words) > 1 and words[0] == "by")


def image_banners(text: str) -> tuple[ImageBanner, ...]:
    """Every image banner line of `text`, in order (none when there is no banner)."""
    return tuple(_banner(*found.groups()) for found in _IMAGE.finditer(text))
