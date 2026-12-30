"""The Ruckus part of the Helper transport: refusals of the CLI and of reads outside the catalogue.

The role keeps the shared order of the read and asks these at fixed points; `platform` is the catalogue name."""

from types import MappingProxyType

from netops_core.transport_lanes import TRANSPORT_PTY

# The inventory categories that a target lists itself, by platform.
LISTED_CATEGORIES = MappingProxyType({"ruckus_unleashed": ("wtp_ids", "wlan_names")})


def refuse_direct_read(platform):
    if platform == "ruckus_zoneflex":
        raise ValueError("ZoneFlex reads require an authorized catalogue query")


def cli_refused(platform, output):
    # Unleashed 200.15 also refuses an object read (ap/wlan/performance by MAC or name) of an absent object.
    if platform != "ruckus_unleashed":
        return False
    from . import ssh_ruckus, wifi_parse_ruckus

    return bool(ssh_ruckus._RUCKUS_CLI_UNRECOGNIZED.search(output) or wifi_parse_ruckus.RUCKUS_NOT_FOUND.search(output))


SSH_TRANSPORTS = {"ruckus_unleashed": TRANSPORT_PTY, "ruckus_zoneflex": TRANSPORT_PTY}


def uses_terminal(transport):
    return transport == TRANSPORT_PTY


def observed_ids(category, serials):
    if category != "wlan_names":
        return None
    from .ssh_ruckus import _RUCKUS_WLAN_NAME
    return frozenset(item for item in serials if isinstance(item, str)
                     and _RUCKUS_WLAN_NAME.fullmatch(item) and item.casefold() != "all")
