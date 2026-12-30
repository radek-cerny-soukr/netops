"""FortiSwitch selectors use the serial number and port as one key."""

import re

from netops_core.domain_ports import PortRules

FORTIOS_PORT = r"(?ai:S[A-Z0-9]{11,15}:port[1-9][0-9]{0,2})"
PATTERNS = {"fortios": re.compile(FORTIOS_PORT)}


def port_rules(platform):
    return PortRules()
