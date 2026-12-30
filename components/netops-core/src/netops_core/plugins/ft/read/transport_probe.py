"""Fortinet snapshot refusals and transport probe bindings."""

import re
from types import MappingProxyType

from netops_core.api import PluginError
from netops_core.transport_lanes import TRANSPORT_EXEC
from netops_core.transport_probe import _pin_match as _pin_match, _sftp_entry as _sftp_entry

from ..identity.scope import IDENTITY_COMMAND as IDENTITY_COMMAND, IDENTITY_PLATFORMS
from .connection_spacing import CONNECTION_SPACING_SECONDS as CONNECTION_SPACING_SECONDS


class SnapshotIncomparable(PluginError, ValueError):
    """config_diff of two snapshots taken with other section, firmware, profile or options (verification).

    Also snapshots of another scope (target, platform or credential; verification) or different
    FortiADC account visibility. A restart at offset 0 cannot repair the mismatch.
    """

    restartable = False

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


# The inventory categories that a target lists itself, by platform.
LISTED_CATEGORIES = MappingProxyType({"fortinet": ("wtp_ids",)})
# The platforms whose host key line is built from the enrolled pin, without a scan.
PINNED_KEY_PLATFORMS = frozenset({"fortinet", "fortiadc", "fortios"})


def require_output_standard(auth, platform: str, *, call) -> None:
    if platform == "fortinet":
        call("scope.require_output_standard", auth, platform, verified=auth.fortios_output_standard_verified)


def identity_refusal(platform: str, reason: str) -> str | None:
    """The text for an identity command that FortiOS refused, None for another reason or platform."""
    if platform == "fortinet" and reason == "identity_refused":
        from ..identity.scope import ProductIdentityRefused
        return str(ProductIdentityRefused(platform, None, reason))
    return None


def product_name(platform: str) -> str:
    return "fortios" if platform == "fortinet" else platform


SSH_TRANSPORTS = {"fortinet": TRANSPORT_EXEC}
ADC_TRANSPORTS = {"fortiadc": TRANSPORT_EXEC}
LINE_END_PLATFORMS = frozenset(SSH_TRANSPORTS)
CLI_REFUSALS = {
    "fortinet": re.compile(
        r"(?mi)^[ \t]*(?:Command fail\.(?:[ \t]+Return code[ \t]+-?[0-9]+)?"
        r"|command parse error before[^\r\n]*+|Unknown action[ \t]+[0-9]+"
        r"|(?:%[ \t]+)?Inbound soft reconfiguration not enabled)[ \t]*\r?$"
    ),
    "fortiadc": re.compile(
        r"(?m)^[ \t]*Command fail\. Return code is [+-]?[0-9]+ \((?:[^()\r\n]+|\(null\))\)[ \t]*\r?$"
    ),
}


def uses_session(platform):
    return platform in IDENTITY_PLATFORMS


def requires_pin(platform):
    return platform in PINNED_KEY_PLATFORMS


def prompt_read(auth, platform, command, stdout_consumer, *, call, read, platforms=IDENTITY_PLATFORMS):
    if platform in platforms and call(
            "scope.uses_prompt_read", auth, platform, platform=platform, stdout_consumer=stdout_consumer):
        return read(auth, platform, command)
    return None


def observed_ids(category, serials, pattern):
    checked = {"wtp_ids": pattern}[category]
    return frozenset(item for item in serials if isinstance(item, str) and checked.fullmatch(item))
