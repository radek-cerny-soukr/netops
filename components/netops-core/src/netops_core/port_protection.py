"""Port selectors shared by audit policy validation and Admin prechecks."""

import re


EOS_PORT_NAMES = (("Ethernet", "Et"), ("Management", "Ma"), ("Port-Channel", "Po"))
NXOS_PORT_NAMES = (("Ethernet", "Eth"),)
IOS_PORT_NAMES = (("TenGigabitEthernet", "Te"), ("TwentyFiveGigE", "Twe"), ("FortyGigabitEthernet", "Fo"),
               ("HundredGigE", "Hu"), ("TwoGigabitEthernet", "Tw"), ("FiveGigabitEthernet", "Fi"),
               ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"), ("Ethernet", "Et"), ("Port-channel", "Po"),
               ("Vlan", "Vl"), ("Loopback", "Lo"), ("Serial", "Se"))

CLI_PORT_NAMES = {"eos": EOS_PORT_NAMES, "nxos": NXOS_PORT_NAMES, "ios": IOS_PORT_NAMES, "iosxe": IOS_PORT_NAMES}
EXOS_PORT = r"[1-9][0-9]{0,3}(?::[1-9][0-9]{0,3})?"
FORTIOS_PORT = r"(?ai:S[A-Z0-9]{11,15}:port[1-9][0-9]{0,2})"
JUNOS_PORT = r"(?ai:(?:ge|xe|et|fe|mge)-[0-9]{1,2}/[0-9]{1,2}/[0-9]{1,3}(?:\.[0-9]{1,5})?)"
FABRIC_ENGINE_PORT = r"(?:0|[1-9][0-9]{0,3})/[1-9][0-9]{0,3}(?:/[1-9][0-9]{0,3})?"
_FABRIC_ENGINE_PHYSICAL = re.compile(FABRIC_ENGINE_PORT)

CLI_PORT = re.compile(r"[A-Za-z-]+[0-9]{1,3}(?:/[0-9]{1,3}){0,2}(?:\.[0-9]{1,4})?")
NXOS_PORT = re.compile(r"Ethernet[1-9][0-9]{0,2}(?:/[1-9][0-9]{0,2}){1,2}(?:\.[0-9]{1,4})?")
PORT_NAME = re.compile(r"([A-Za-z][A-Za-z-]*)[ \t]*([0-9][0-9/:.]*)")
PORT_RANGE = re.compile(r"([A-Za-z][A-Za-z-]*[ \t]*\d+(?:/\d+)*)[ \t]*-[ \t]*(\d+(?:/\d+)*)")
PHYSICAL_PORT = re.compile(r"([a-z-]+)(\d+(?:/\d+)*)")


def _long_name(platform, name):
    """Expand a known CLI abbreviation or an unambiguous prefix."""
    match = PORT_NAME.fullmatch(name)
    if match is None:
        return None
    pairs = CLI_PORT_NAMES[platform]
    prefix = match[1].casefold()
    known = [long for long, short in pairs if prefix in (long.casefold(), short.casefold())]
    if not known and (len(prefix) >= 2 or (platform == "eos" and prefix == "e")):
        known = [long for long, _short in pairs if long.casefold().startswith(prefix)]
    return known[0] + match[2] if len(known) == 1 else None


def port_name(platform, name) -> str:
    """The comparison form of a port name: aliases and letter case of one platform give one name. A logical unit
    or subinterface protects its physical port, which the one-shot action takes down."""
    name = str(name).strip()
    if platform in CLI_PORT_NAMES:
        name = (_long_name(platform, name) or name).split(".", 1)[0]
    elif platform == "junos":
        name = name.split(".", 1)[0]
    return name.casefold()


def port_protected(platform, key, names) -> bool:
    """Compare the whole physical port name, including the switch serial for FortiOS."""
    wanted = port_name(platform, key)
    for name in names or ():
        selected = port_name(platform, name)
        if selected == wanted:
            return True
        if platform == "fabric_engine" and _FABRIC_ENGINE_PHYSICAL.fullmatch(wanted) and (
            _FABRIC_ENGINE_PHYSICAL.fullmatch(selected) and (
                selected.startswith(wanted + "/") or wanted.startswith(selected + "/")
            )
        ):
            return True
        if platform in CLI_PORT_NAMES and _in_port_range(platform, wanted, str(name).strip()):
            return True
    return False


def _port_span(platform, name):
    span = PORT_RANGE.fullmatch(name)
    if span is None:
        return None
    first = PHYSICAL_PORT.fullmatch(port_name(platform, span[1]))
    if first is None:
        return None
    start, end = first[2].split("/"), span[2].split("/")
    if len(end) == 1:
        end = start[:-1] + end
    return first[1], start, end


def _in_port_range(platform, wanted, name):
    span = _port_span(platform, name)
    target = PHYSICAL_PORT.fullmatch(wanted)
    if span is None or target is None or span[0] != target[1]:
        return False
    _, start, end = span
    port = target[2].split("/")
    return start[:-1] == port[:-1] == end[:-1] and int(start[-1]) <= int(port[-1]) <= int(end[-1])


def valid_protected_port(platform, name):
    """Whether the platform can interpret a port selector from an audit policy."""
    if platform not in CLI_PORT_NAMES:
        pattern = {"exos": EXOS_PORT, "fortios": FORTIOS_PORT, "junos": JUNOS_PORT,
                   "fabric_engine": FABRIC_ENGINE_PORT}[platform]
        return re.fullmatch(pattern, name) is not None

    pattern = NXOS_PORT if platform == "nxos" else CLI_PORT
    if (canonical := _long_name(platform, name)) is not None:
        return pattern.fullmatch(canonical) is not None

    span = _port_span(platform, name)
    if span is None:
        return False
    prefix, start, end = span
    if start[:-1] != end[:-1] or int(start[-1]) > int(end[-1]):
        return False
    return all((canonical := _long_name(platform, prefix + "/".join(port))) is not None
               and pattern.fullmatch(canonical) is not None for port in (start, end))


def vlan_identifier(value):
    """Compare VLAN names case-insensitively and VLAN IDs without leading zeros."""
    identifier = str(value).strip().casefold()
    if identifier.isdecimal():
        return identifier.lstrip("0") or "0"
    return identifier
