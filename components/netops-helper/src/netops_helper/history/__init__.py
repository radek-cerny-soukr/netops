"""Snapshot history of normalized device tables (tools history_capture and history_changes) and its store.

The store (store.py) is shared by every snapshot user: history, topology snapshots and the client inventory.

Registration seam: the Helper server publishes, and the proxy accepts, a tool of this package only when TOOLS
maps its name to the implementation. A multi-target tool also needs PLANNERS[name], which lists the device reads
of one target before the proxy authorizes and reserves them (kinds.plan: one switch_read step per unit).

Interfaces (see registry.py for the exact signatures):
    TOOLS["history_capture"](plan, arguments, cancelled, deadline) -> dict
    TOOLS["history_changes"](plan, arguments, cancelled, deadline) -> dict
    PLANNERS["history_capture"](scope, arguments) -> list[dict]
"""

from __future__ import annotations

from typing import Any, Callable

from . import store  # noqa: F401  the shared snapshot store is part of every build
from . import capture, changes, kinds

TOOLS: dict[str, Callable[..., dict[str, Any]]] = {"history_capture": capture.run, "history_changes": changes.run}
PLANNERS: dict[str, Callable[..., list[dict[str, Any]]]] = {"history_capture": kinds.plan}
