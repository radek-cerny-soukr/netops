"""Switch Engine and Fabric Engine port selectors."""

import re

from netops_core.domain_ports import PortRules

EXOS_PORT = r"[1-9][0-9]{0,3}(?::[1-9][0-9]{0,3})?"
FABRIC_ENGINE_PORT = r"(?:0|[1-9][0-9]{0,3})/[1-9][0-9]{0,3}(?:/[1-9][0-9]{0,3})?"
PATTERNS = {"exos": re.compile(EXOS_PORT), "fabric_engine": re.compile(FABRIC_ENGINE_PORT)}


def port_rules(platform):
    physical = PATTERNS[platform] if platform == "fabric_engine" else None
    return PortRules(physical=physical)
