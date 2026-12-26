"""What Linux adds to the `collect` command of the Auditor.

The shared order of the command is in the role (`netops_auditor.cli`), which asks here at its steps. `platform` is the
catalogue key."""
from __future__ import annotations

PLATFORM_LINUX = "linux"

# The collection takes the platform of the inventory entry.
inventory_platform = frozenset({PLATFORM_LINUX})
# An incomplete read keeps its captured bytes.
raw_when_incomplete = frozenset({PLATFORM_LINUX})


def identity_fields(platform, snapshot):
    """The identity of the device in the report of a collection."""
    return snapshot.metadata.auxiliary.get("identity", {}) if snapshot.metadata is not None else {}
