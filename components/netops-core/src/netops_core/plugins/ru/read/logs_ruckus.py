"""Which Helper results hold version 2 Ruckus text, whose secrets the engine has already classified.

The role redacts and strips the text; these functions only answer for the structured result of one tool call.
"""

from __future__ import annotations

from . import ruckus_profile as _profile


LOG_QUERIES = {"ruckus_unleashed": {"events", "events_activities", "client_detail"}}


def ruckus_profile():
    """The redaction profiles of the Ruckus reads (`ruckus_profile` of this package)."""
    return _profile


def _versioned(structured):
    return structured.get("redaction_version") == _profile.REDACTION_VERSION


def versioned_configuration(structured):
    """An Unleashed `config_read`, `config_diff` or `config_drift` result."""
    return (_versioned(structured) and structured.get("ok") is True
            and structured.get("platform") == "ruckus_unleashed")


def versioned_read(structured):
    """A scoped `ssh_read` result; ZoneFlex text counts also when the read failed."""
    platform = structured.get("platform")
    return (_versioned(structured) and (structured.get("ok") is True or platform == "ruckus_zoneflex")
            and _profile.uses_scoped_ssh_redaction(platform, structured.get("query")))
