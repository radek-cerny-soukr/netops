"""Configured speed, duplex and interface MTU of a physical Cisco port."""
import re

from netops_admin.errors import Rejected

LINK = "link-profile"
ROUTED_LINK = "routed-link-profile"
TABLES = (LINK, ROUTED_LINK)

SPEED = re.compile(r"(?:auto|[1-9][0-9]{0,5})")
DUPLEX = re.compile(r"(?:auto|full|half)")
MTU = re.compile(r"[1-9][0-9]{1,4}")


def validate(after):
    # A CLI can silently change the other setting when presented with an invalid pair.
    # Media-specific combinations still depend on the port capability and the device.
    speed, duplex = after.get("speed"), after.get("duplex")
    if speed and speed != "auto" and int(speed) >= 1000 and duplex == "half":
        raise Rejected(["half duplex is unavailable at 1 Gbit/s or above"],
                       reason_codes=["cisco_port_request_invalid"])
