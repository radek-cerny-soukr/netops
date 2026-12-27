"""The Junos step of the Admin return by the safeguard."""

from __future__ import annotations


def adopts_change_head(runtime, adapter, budget, due):
    """The change commit is the head of the timer, and the time left covers the budget of the immediate return."""
    return (getattr(adapter, "adopt_change_head", None) is not None and budget is not None
            and due - runtime.monotonic() >= budget)
