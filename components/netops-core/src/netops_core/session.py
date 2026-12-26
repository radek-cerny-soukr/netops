"""Fixed entry of the Fortinet dialog and compatibility imports for the shared SSH transport."""

from __future__ import annotations

from .transport_session import (
    KILL_AFTER_SECONDS, LAUNCHER, LAUNCHER_VARIABLE, POLL_SECONDS, READ_BYTES, REAP_STEP_SECONDS,
    TTY_OPTION, Session, SessionError, argv,
)


def _dialog():
    """The dialog module of the Fortinet plugin, through the registry on first use."""
    from .api import Family
    from .registry import layer

    return layer(Family.FORTINET, "identity.dialog")


def fortinet_session(device, credential, **options):
    """Open one pinned, interactive Fortinet SSH connection for sequential commands (options: the plugin's dialog)."""
    return _dialog().fortinet_session(device, credential, **options)
