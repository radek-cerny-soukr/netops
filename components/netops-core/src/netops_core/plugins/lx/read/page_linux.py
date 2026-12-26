"""Linux in an SSH read page of the Helper: the page step.

The step function takes the state `p` of the read at a fixed point of the page."""

from __future__ import annotations

from ..disclosure import sanitize_linux


def vendor_text(p):
    if p.normalized == "linux":
        # A RADIUS clients record is Linux file syntax; network devices print facts in its shape (`show ip cef`).
        p.output = sanitize_linux.redact_linux_radius_clients(p.output)
