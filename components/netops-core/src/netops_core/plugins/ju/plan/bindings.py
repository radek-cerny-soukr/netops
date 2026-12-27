"""Profile sources for the Junos Admin catalogue."""

from collections.abc import Iterable
from pathlib import Path


def profile_files(os: str) -> Iterable[tuple[str, Path]]:
    if os != "juniper_junos":
        return
    for path in sorted(Path(__file__).with_name("profiles").glob("*.json")):
        yield path.name, path
