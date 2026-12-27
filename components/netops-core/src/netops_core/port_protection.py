"""Port selectors shared by audit policy validation and Admin prechecks."""

import re

from . import domain_ports, registry
from .api import Family
from .domain_ports import PHYSICAL_PORT, PORT_NAME, PORT_RANGE, PortRules, vlan_identifier


NXOS_PORT_NAMES = (("Ethernet", "Eth"),)
IOS_PORT_NAMES = (("TenGigabitEthernet", "Te"), ("TwentyFiveGigE", "Twe"), ("FortyGigabitEthernet", "Fo"),
               ("HundredGigE", "Hu"), ("TwoGigabitEthernet", "Tw"), ("FiveGigabitEthernet", "Fi"),
               ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"), ("Ethernet", "Et"), ("Port-channel", "Po"),
               ("Vlan", "Vl"), ("Loopback", "Lo"), ("Serial", "Se"))

CLI_PORT_NAMES = {"nxos": NXOS_PORT_NAMES, "ios": IOS_PORT_NAMES, "iosxe": IOS_PORT_NAMES}
_PORT_FAMILIES = {"eos": Family.ARISTA, "junos": Family.JUNIPER}
EXOS_PORT = r"[1-9][0-9]{0,3}(?::[1-9][0-9]{0,3})?"
FORTIOS_PORT = r"(?ai:S[A-Z0-9]{11,15}:port[1-9][0-9]{0,2})"
FABRIC_ENGINE_PORT = r"(?:0|[1-9][0-9]{0,3})/[1-9][0-9]{0,3}(?:/[1-9][0-9]{0,3})?"
_FABRIC_ENGINE_PHYSICAL = re.compile(FABRIC_ENGINE_PORT)

CLI_PORT = re.compile(r"[A-Za-z-]+[0-9]{1,3}(?:/[0-9]{1,3}){0,2}(?:\.[0-9]{1,4})?")
NXOS_PORT = re.compile(r"Ethernet[1-9][0-9]{0,2}(?:/[1-9][0-9]{0,2}){1,2}(?:\.[0-9]{1,4})?")


def _rules(platform):
    if platform in _PORT_FAMILIES:
        return registry.layer(_PORT_FAMILIES[platform], "identity.ksys").port_rules()
    return PortRules(
        aliases=CLI_PORT_NAMES.get(platform, ()),
        physical=_FABRIC_ENGINE_PHYSICAL if platform == "fabric_engine" else None,
    )


def port_name(platform, name) -> str:
    return domain_ports.port_name(_rules(platform), name)


def port_protected(platform, key, names) -> bool:
    return domain_ports.port_protected(_rules(platform), key, names)


def valid_protected_port(platform, name):
    """Whether the platform can interpret a port selector from an audit policy."""
    if platform == "junos":
        junos = registry.layer(Family.JUNIPER, "identity.ksys")
        return domain_ports.valid_protected_port(junos.port_rules(), name, junos.port_pattern())
    if platform not in CLI_PORT_NAMES and platform != "eos":
        pattern = {"exos": EXOS_PORT, "fortios": FORTIOS_PORT, "fabric_engine": FABRIC_ENGINE_PORT}[platform]
        return domain_ports.valid_protected_port(_rules(platform), name, re.compile(pattern))

    pattern = NXOS_PORT if platform == "nxos" else CLI_PORT
    return domain_ports.valid_protected_port(_rules(platform), name, pattern)
