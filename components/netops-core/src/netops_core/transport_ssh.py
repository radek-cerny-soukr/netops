"""SSH collection: argument checks and the field reader of a device answer.

Pure functions without state of their own. The caller (a plugin or a role) owns the locks, the
credential store, the clock source and the channel events. Every refusal is an
:class:`netops_core.api.CollectError` with the text the Auditor collector used in 1.0.23; the role
translates it into its own error and keeps the events it carries.

The command lists of a device family are not here: the caller passes them to
:func:`checked_platform`.
"""
from __future__ import annotations

from . import ssh
from .api import CollectError

SSH_PORT = 22
SSH_TIMEOUT_SECONDS = 120.0
# SSH collection limits, set from a measured FortiOS configuration dump rather than copied from the
# REST body cap. The byte budget is shared by all commands of one collection; the idle limit ends a
# command after that long without output.
SSH_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
SSH_IDLE_TIMEOUT_SECONDS = 15.0


def checked_command(value) -> str:
    return ssh._checked_command(value, CollectError)


def checked_platform(value, steps_by_platform) -> tuple:
    """The step tuple of ``value`` in ``steps_by_platform``; a refusal names the platforms in its key order."""
    steps = steps_by_platform.get(value) if isinstance(value, str) else None
    if steps is None:
        raise CollectError(
            "platform must be one of %s, got %s" % (", ".join(tuple(steps_by_platform)), type(value).__name__)
        )
    return steps


def field(text, name):
    """The stripped value of the first ``name: value`` line of ``text``, or ``None``."""
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if separator and key.strip() == name:
            return value.strip()
    return None
