"""Section visibility and fixed SSH step types shared by the platform registry and the collectors.

They live apart from :mod:`platforms` so that a parser registered there (``l1_fortiswitch``, whose
step contract ``fortiswitch_audit`` builds on these types) can import them without importing the
registry itself. :mod:`platforms` re-exports every name.
"""
from __future__ import annotations

from dataclasses import dataclass

VISIBLE = "visible"
HIDDEN = "hidden"
UNPROVEN = "unproven"
INCOMPLETE = "incomplete"
NOT_SUPPORTED = "not-supported"

REASONS = {
    VISIBLE: frozenset({"content", "verified-profile", "auxiliary-output"}),
    HIDDEN: frozenset({"access-denied", "permission-denied"}),
    UNPROVEN: frozenset({"visibility-unproven", "inheritance-unresolved", "admin-visibility-unproven"}),
    INCOMPLETE: frozenset({"pager", "timeout", "output-limit", "truncated", "invalid-utf8", "admin-profile-mismatch",
                           "authentication-failed", "transport-error", "command-rejected", "unrecognized-output"}),
    NOT_SUPPORTED: frozenset({"command-unavailable", "platform-not-supported"}),
}


@dataclass(frozen=True)
class SectionVisibility:
    state: str
    reason: str

    def __post_init__(self):
        if self.reason not in REASONS.get(self.state, ()):
            raise ValueError("invalid section visibility or reason")


@dataclass(frozen=True)
class SSHStep:
    command: str
    field: str = ""
    expect: str = ""
    known: tuple = ()
    remedy: str = ""
    snapshot: bool = False
    prompt: bool = False
    section: str = ""
    # A required first step whose answer must prove the device identity before any further command.
    identity: bool = False
