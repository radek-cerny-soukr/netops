"""Junos in the device access of the Admin (access.DeviceAccess calls these functions with itself)."""

from __future__ import annotations

import re

SHARED_SSH_PLATFORMS = ("junos",)
MULTIPLEXED_SSH_PLATFORMS = ("junos",)
SNAPSHOT_PLATFORMS = ("junos",)
# A lost shared connection of these platforms is replaced, at most JUNOS_SSH_REPLACEMENTS times in an operation.
REPLACED_SSH_PLATFORMS = ("junos",)
# The platforms whose answers and errors can hold an encrypted value.
REDACTED_PLATFORMS = ("junos",)
# vJunos under load answered ssh exec reads in more than 60 s (verification; the measurement of verification saw 121 s until
# the SSH banner), the same limit as a collected snapshot
JUNOS_QUERY_TIMEOUT_SECONDS = 180.0
JUNOS_SSH_REPLACEMENTS = 3
JUNOS_SNAPSHOT = "show configuration | display set"
JUNOS_AAA_QUERY = re.compile(r"show configuration system (?:radius|tacplus)-server(?: |$)")
JUNOS_ENCRYPTED_VALUE = re.compile(r"""\$[0-9][A-Za-z0-9]*\$[^\s"'<>]+""")
JUNOS_AAA_SECRET = re.compile(r"(?m)^([ \t]*set system (?:radius|tacplus)-server \S+ secret[ \t]+)[^\r\n]*")


def query_seconds(platform, command, limit):
    """The time limit of one exec read; `limit` is the common one."""
    return JUNOS_QUERY_TIMEOUT_SECONDS if platform == "junos" else limit


def snapshot(access) -> str:
    # one ssh exec command of the write account (measured on vJunos-switch 26.2R1.7: the answer has no pager,
    # starts with "set version" and its status is 0 even for an error); the plan adapter refuses anything else
    return access._query(access.credential, JUNOS_SNAPSHOT)


def replace_ssh_connection(access) -> bool:
    """Take one of the replacements left in the operation; False when none is left."""
    if access._ssh_replacements_left == 0:
        return False
    access._ssh_replacements_left -= 1
    return True


def public_error(detail):
    return JUNOS_ENCRYPTED_VALUE.sub("<redacted>", detail)


def public_answer(command, text, error_text):
    # Scoped AAA reads use only server settings. The full snapshot stays in memory for configuration hashes.
    if JUNOS_AAA_QUERY.match(command):
        text = JUNOS_ENCRYPTED_VALUE.sub("<redacted>", text)
        text = JUNOS_AAA_SECRET.sub(r"\1<redacted>", text)
        error_text = JUNOS_AAA_SECRET.sub(r"\1<redacted>", error_text)
    error_text = JUNOS_ENCRYPTED_VALUE.sub("<redacted>", error_text)
    return text, error_text
