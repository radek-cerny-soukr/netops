"""Fortinet snapshot refusals and transport probe bindings."""

from netops_core.api import PluginError
from netops_core.transport_probe import _pin_match as _pin_match, _sftp_entry as _sftp_entry


class SnapshotIncomparable(PluginError, ValueError):
    """config_diff of two snapshots taken with other section, firmware, profile or options (verification).

    Also snapshots of another scope (target, platform or credential; verification) or different
    FortiADC account visibility. A restart at offset 0 cannot repair the mismatch.
    """

    restartable = False

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
