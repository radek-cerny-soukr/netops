"""Linux in an SSH read page of the Helper: the page step.

The step function takes the state `p` of the read at a fixed point of the page."""

from __future__ import annotations

from ..disclosure import sanitize_linux

PLATFORMS = frozenset({"linux"})


def _journal_failure(p):
    if p.holder.get("journal_denied"):
        # A successful exit with no entries does not establish access to the journal.
        from .read_policy_linux import JOURNAL_DENIED_ERROR

        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc, "status": "permission_denied", "complete": False,
            "error_code": "permission_denied", "error": JOURNAL_DENIED_ERROR,
        }


def vendor_text(p):
    if p.normalized == "linux":
        # A RADIUS clients record is Linux file syntax; network devices print facts in its shape (`show ip cef`).
        p.output = sanitize_linux.redact_linux_radius_clients(p.output)
