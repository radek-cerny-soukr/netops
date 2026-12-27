"""EOS profile sources in release order."""

from collections.abc import Iterable
from pathlib import Path

from .. import OS


def profile_files(os: str) -> Iterable[tuple[str, Path]]:
    if os != OS:
        raise KeyError(os)
    directory = Path(__file__).with_name("profiles")
    for path in sorted(directory.glob("*.json"), key=lambda item: item.name):
        yield path.name, path
