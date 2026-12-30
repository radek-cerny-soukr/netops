"""Arista EOS connection evidence, login patterns and port selectors."""

from netops_core.domain_ports import PortRules
from netops_core.port_protection import CLI_PORT
from netops_core.failed_login import _OPENSSH, _USERNAME, _prefixed
from netops_core.firmware_warnings import FirmwareRecords, _MODEL, _VERSION, _one


CONNECTION = {
    "arista_eos": (("cEOSLab", "4.36.1F"), ("cEOSLab", "4.36.1F-48405728.4361F")),
}

LOGIN_PATTERNS = {
    "arista_eos": (_OPENSSH, _prefixed(_USERNAME)),
}

VERSION_PATTERN = r"^Software image version:[ \t]+" + _VERSION + r"(?:[ \t]+\(engineering build\))?[ \t]*$"
MODEL_PATTERN = r"^Arista[ \t]+" + _MODEL + r"(?:[ \t].*)?$"


def read_version_model(text: str) -> tuple[str | None, str | None]:
    version = _one(VERSION_PATTERN, text)
    model = _one(MODEL_PATTERN, text)
    return version, model


FIRMWARE_RECORDS = {
    "arista_eos": FirmwareRecords(commands={"show version"}, read=read_version_model),
}

EOS_PORT_NAMES = (("Ethernet", "Et"), ("Management", "Ma"), ("Port-Channel", "Po"))


def port_aliases() -> tuple[tuple[str, str], ...]:
    return EOS_PORT_NAMES


def port_rules() -> PortRules:
    return PortRules(aliases=port_aliases(), single_prefix="e")


def port_pattern():
    return CLI_PORT
