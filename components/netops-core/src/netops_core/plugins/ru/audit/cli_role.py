"""What Ruckus adds to the `run` and `collect` commands of the Auditor.

The shared order of both commands is in the role (`netops_auditor.cli`), which asks here at its steps. `platform` is
the catalogue key. A refusal is an :class:`netops_core.api.PluginError`; the role reports its text."""
from __future__ import annotations

import hashlib

from netops_core.api import PluginError

from . import l1_ruckus

PLATFORM_RUCKUS = "ruckus"

# The collection takes the platform of the inventory entry.
inventory_platform = frozenset({PLATFORM_RUCKUS})
# The policy is evaluated over the tree of the collection.
tree_policy = frozenset({PLATFORM_RUCKUS})
# The sections are those of the snapshot, not the sections of a configuration parser.
collected_sections = frozenset({PLATFORM_RUCKUS})
# The report of a collection lists the state of every section.
reported_sections = frozenset({PLATFORM_RUCKUS})
# A delegated collection also needs complete metadata.
delegated_complete = frozenset({PLATFORM_RUCKUS})


def normalized(platform, text, digest, serial):
    """The normalized text of the file and its digest."""
    try:
        text = l1_ruckus.parse(text).text()
    except l1_ruckus.ParseError as error:
        raise PluginError(str(error)) from None
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return text, digest


def identity_fields(platform, snapshot):
    """The identity of the device in the report of a collection."""
    return snapshot.metadata.tree.section("identity") if snapshot.metadata is not None else None
