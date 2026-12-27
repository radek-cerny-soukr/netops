"""Junos connection evidence, login patterns, selectors and configuration prompt."""

import re

from netops_core.domain_ports import PortRules
from netops_core.failed_login import LinePattern, _SSHD, _SSHD_ACCEPTED, _unquote
from netops_core.firmware_warnings import FirmwareRecords, _MODEL, _VERSION, _one


CONNECTION = {
    "juniper_junos": ("26.2R1.7",),
    "juniper_junos_els": ("26.2R1.7",),
}

# Junos sshd accepts every name for PAM: its lines are the same for an existing and a missing account.
_JUNOS = (
    LinePattern("junos-sshd-pam-auth-error", "failed", re.compile(
        _SSHD + r"error: PAM: Authentication error for (?P<name>\S+)\s+from\s")),
    LinePattern("junos-sshd-login-failed", "failed", re.compile(
        r"\bSSHD_LOGIN_FAILED: Login failed for user '(?P<name>[^']*)'\s+from host\s")),
    LinePattern("junos-sshd-failed", "failed", re.compile(
        _SSHD + r"Failed \S+ for (?P<name>\S+)\s+from\s")),
    LinePattern("junos-sshd-closed-authenticating-user", "failed", re.compile(
        _SSHD + r"Connection closed by authenticating user (?P<name>\S+)\s+\S+\s+port\s")),
    _SSHD_ACCEPTED,
)
_JUNOS_SET = re.compile(r'set\s+system\s+login\s+user\s+("(?:[^"\\]|\\.)*"|\S+)')
_JUNOS_USER = re.compile(r'user\s+("(?:[^"\\]|\\.)*"|[^\s{]+)\s*\{')


def _junos_accounts(lines):
    path = []
    for line in lines:
        words = line.split("##", 1)[0].strip()
        found = _JUNOS_SET.match(words)
        if found:
            yield _unquote(found.group(1))
            continue
        if words.endswith("{"):
            if path[-2:] == ["system", "login"]:
                user = _JUNOS_USER.fullmatch(words)
                if user:
                    yield _unquote(user.group(1))
            path.append(words[:-1].strip())
        elif words.startswith("}") and path:
            path.pop()


LOGIN_PATTERNS = {
    "juniper_junos": (_JUNOS, _junos_accounts),
    "juniper_junos_els": (_JUNOS, _junos_accounts),
}

VERSION_PATTERN = r"^Junos:[ \t]+" + _VERSION + r"[ \t]*$"
MODEL_PATTERN = r"^Model:[ \t]*" + _MODEL + r"[ \t]*$"


def read_version_model(text: str) -> tuple[str | None, str | None]:
    version = _one(VERSION_PATTERN, text)
    if version is None:
        version = _one(r"^JUNOS (?:Software Release|Base OS boot)[ \t]+\[" + _VERSION + r"\]", text)
    model = _one(MODEL_PATTERN, text)
    return version, model


FIRMWARE_RECORDS = {
    "juniper_junos": FirmwareRecords(commands={"show version", "show version | no-more"}, read=read_version_model),
    "juniper_junos_els": FirmwareRecords(commands={"show version", "show version | no-more"}, read=read_version_model),
}

JUNOS_PORT = r"(?ai:(?:ge|xe|et|fe|mge)-[0-9]{1,2}/[0-9]{1,2}/[0-9]{1,3}(?:\.[0-9]{1,5})?)"
JUNOS_PROMPT = re.compile(r"[\w.-]+@[\w.:-]+>")


def port_rules() -> PortRules:
    return PortRules(strip_unit=True)


def port_pattern() -> re.Pattern[str]:
    return re.compile(JUNOS_PORT)


def management_vlan_name(value: object) -> bool:
    return bool(isinstance(value, str)
                and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,62}", value)
                and value.casefold() not in {"all", "none"})


def strip_config_prompt(command: str, stdout: list[str], answer: str) -> str:
    if command.startswith("show configuration |") and stdout and JUNOS_PROMPT.fullmatch(stdout[-1]):
        answer = answer.rstrip().rpartition("\n")[0] + "\n"
    return answer
