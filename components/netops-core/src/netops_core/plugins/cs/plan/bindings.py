"""Cisco profile sources in release order."""

from collections.abc import Iterable
from pathlib import Path

from .. import MANIFEST


def profile_files(os: str) -> Iterable[tuple[str, Path]]:
    spec = MANIFEST[os]
    if spec.vendor != "cisco":
        raise KeyError(os)
    directory = Path(__file__).with_name("profiles")
    # The dash keeps the IOS XE files out of the IOS catalogue.
    for path in sorted(directory.glob(f"{spec.admin}-*.json"), key=lambda item: item.name):
        yield path.name, path
