"""Cisco login records, firmware readers and protected port selectors."""

import re
from functools import partial

from netops_core.domain_ports import PortRules
from netops_core.failed_login import LinePattern, _PAM_AUTHENTICATION_FAILURE, _PAM_ILLEGAL_USER, _USERNAME, _prefixed
from netops_core.firmware_warnings import FirmwareRecords, _MODEL, _one
from netops_core.port_protection import CLI_PORT


_NXOS = (_PAM_ILLEGAL_USER, _PAM_AUTHENTICATION_FAILURE)
IOS_NAME_LENGTH = 15


def _cisco(truncated):
    return (
        LinePattern("cisco-sec-login-failed", "failed", re.compile(
            r"%SEC_LOGIN-4-LOGIN_FAILED: Login failed \[user: (?P<name>[^\]]*)\]\s*\[Source:"),
            truncated=truncated),
        LinePattern("cisco-sec-login-success", "success", re.compile(
            r"%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success \[user: (?P<name>[^\]]*)\]")),
    )


# Only IOS cuts the name (its fixture); the IOS XE fixture logs the whole name, so it matches exactly.
_CISCO_IOS = _cisco(IOS_NAME_LENGTH)
_CISCO_XE = _cisco(None)


_ACCOUNTS = {
    "cisco_ios": _prefixed(_USERNAME),
    "cisco_xe": _prefixed(_USERNAME),
    "cisco_nxos": _prefixed(_USERNAME),
}
LOGIN_PATTERNS = {
    "cisco_nxos": (_NXOS, _ACCOUNTS["cisco_nxos"]),
    "cisco_ios": (_CISCO_IOS, _ACCOUNTS["cisco_ios"]),
    "cisco_xe": (_CISCO_XE, _ACCOUNTS["cisco_xe"]),
}


_MODEL_RECORDS = {
    "cisco_ios": r"^cisco[ \t]+" + _MODEL + r"[ \t]+\(",
    "cisco_xe": r"^cisco[ \t]+" + _MODEL + r"[ \t]+\(",
}


def read_version_model(platform: str, output: str) -> tuple[str | None, str | None]:
    version = model = None
    if platform == "cisco_nxos":
        from . import nxos_config

        try:
            model, version = nxos_config.version_identity(output, require_model=False)
        except ValueError:
            pass
    elif platform in {"cisco_ios", "cisco_xe"}:
        from . import cisco_identity

        version = cisco_identity.release(output, xe=platform == "cisco_xe")
        model = _one(_MODEL_RECORDS[platform], output)
    return version, model


_IDENTITY_COMMANDS = {
    "cisco_ios": {"show version"}, "cisco_xe": {"show version"},
    "cisco_nxos": {"show version"},
}
FIRMWARE_RECORDS = {
    os: FirmwareRecords(commands=commands, read=partial(read_version_model, os))
    for os, commands in _IDENTITY_COMMANDS.items()
}


NXOS_PORT_NAMES = (("Ethernet", "Eth"),)
IOS_PORT_NAMES = (("TenGigabitEthernet", "Te"), ("TwentyFiveGigE", "Twe"), ("FortyGigabitEthernet", "Fo"),
               ("HundredGigE", "Hu"), ("TwoGigabitEthernet", "Tw"), ("FiveGigabitEthernet", "Fi"),
               ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"), ("Ethernet", "Et"), ("Port-channel", "Po"),
               ("Vlan", "Vl"), ("Loopback", "Lo"), ("Serial", "Se"))

CLI_PORT_NAMES = {"nxos": NXOS_PORT_NAMES, "ios": IOS_PORT_NAMES, "iosxe": IOS_PORT_NAMES}
NXOS_PORT = re.compile(r"Ethernet[1-9][0-9]{0,2}(?:/[1-9][0-9]{0,2}){1,2}(?:\.[0-9]{1,4})?")
PORT_PROTECTION_PLATFORMS = frozenset({"ios", "iosxe", "nxos"})


def port_rules(platform: str) -> PortRules:
    return PortRules(aliases=CLI_PORT_NAMES.get(platform, ()))


def port_pattern(platform: str) -> re.Pattern[str]:
    return NXOS_PORT if platform == "nxos" else CLI_PORT
