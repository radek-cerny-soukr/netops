"""Cisco IOS, IOS XE and NX-OS in the device access of the Admin (access.DeviceAccess calls it with itself)."""

from __future__ import annotations

import re

from netops_core import vault

SHARED_SSH_PLATFORMS = ("ios", "iosxe", "nxos")
# NX-OS keeps the SSH connection for further channels, IOS and IOS XE close it after the first one.
MULTIPLEXED_SSH_PLATFORMS = ("nxos",)
HELD_READ_PLATFORMS = ("ios", "iosxe", "nxos")
# Page length and width of the kept session (netops_admin.access._HeldSession); nothing is configured.
HELD_SETUP = {"ios": ("terminal length 0", "terminal width 0"), "iosxe": ("terminal length 0", "terminal width 0"),
              "nxos": ("terminal length 0", "terminal width 511")}
SESSION_LISTINGS = ("show users",)
# The platforms where a kept session names itself in the session list (own_session), so the sessions of the operation
# are left out of the list instead of logged out, and where a login of the kept session (1.2-1.7 s) takes longer than one
# more exec channel (measured on NX-OS 9.3(12)).
SELF_NAMING_PLATFORMS = ("nxos",)
SESSION_ROW = re.compile(r"(?m)^(\S+[ \t]+\S+)[ \t].*[ \t]([0-9]+)[ \t]+\([^()\r\n]*\)[ \t]*(?:session=\S+)?[ \t]*(\*?)[ \t]*$")
IOS_REFUSED = re.compile(rb"% (?:Invalid input detected at '\^' marker\.|Incomplete command\.|Ambiguous command:[^\r\n]*)")
# NX-OS words a refusal differently in an exec channel, writes it there partly to stderr and ends with a nonzero
# status (measured on 9.3(12): "Error: entry not found", "Invalid context x", "Invalid range at '^' marker.").
NXOS_REFUSED = re.compile(
    rb"(?im)^[ \t]*(?:%|\^[ \t]*$|(?:cmd exec |syntax )?(?:error|warning)\b|(?:invalid|incomplete|ambiguous|unknown"
    rb"|unable|failed|cannot|could not|permission denied|no such)\b)")
SNAPSHOT_PLATFORMS = ("nxos", "ios", "iosxe")
# The platforms whose interactive read holds the echoed command.
ECHOED_READ_PLATFORMS = ("nxos",)
NXOS_IMPACT_TIMEOUT_SECONDS = 300.0
NXOS_SNAPSHOT = "show running-config"
IOS_SNAPSHOT = "show running-config"


def query_seconds(platform, command, limit):
    """The time limit of one exec read; `limit` is the common one."""
    if platform == "nxos" and command.startswith("show install all impact nxos "):
        return NXOS_IMPACT_TIMEOUT_SECONDS
    return limit


def exec_only(command) -> bool:
    """The terminal of NX-OS expands tabs, which a banner of the configuration can hold; the installer shows its
    progress and must not run twice."""
    return command == NXOS_SNAPSHOT or command.startswith("show install ")


def exec_answer(platform, command, body):
    """(status, answer) of an exec channel for the answer of the interactive session, None when only the exec channel
    can tell. Measured on IOL XE 17.18.2 and NX-OS 9.3(12): IOS leaves out the last line end and reports its refusal
    of a command as an invalid autocommand (status 0); NX-OS has bare line ends. The empty lines that IOS prints in
    front of an exec answer (two or three, it varies) are left out."""
    if platform == "nxos":
        text = body.replace(b"\r\n", b"\n")
        if NXOS_REFUSED.search(text) or re.search(rb"[\r\x08\x1b]", text):
            return None
        return 0, text
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    if len(lines) <= 3 and lines and IOS_REFUSED.fullmatch(lines[-1]):
        return 0, b'Line has invalid autocommand "%s"' % command.encode("utf-8")
    return 0, body.removesuffix(b"\r\n")


def own_session(text):
    """(account and line, process) of the one row that show users marks as the asking session, None when it is unclear."""
    own = [(" ".join(name.split()), process) for name, process, mark in SESSION_ROW.findall(text) if mark]
    return own[0] if len(own) == 1 else None


def without_sessions(text, sessions) -> str:
    """The session list without the rows of the given sessions; a row that is not recognised stays."""
    kept = []
    for line in text.splitlines(keepends=True):
        row = SESSION_ROW.match(line.rstrip("\r\n"))
        if row is None or (" ".join(row[1].split()), row[2]) not in sessions:
            kept.append(line)
    return "".join(kept)


def snapshot(access) -> str:
    if access.device.platform == "nxos":
        # one ssh exec command of the write account (network-admin); NX-OS prints no "end", so the plan
        # adapter refuses an answer without its header or without interface mgmt0, line vty and boot nxos
        return access._query(access.credential, NXOS_SNAPSHOT)
    # one ssh exec command of the write account (privilege 15 at login, measured on IOSv, IOSvL2, IOL XE and
    # IOL-L2 XE); the plan adapter refuses an answer without "Building configuration..." and the configuration
    # size or without its last line "end", and an exec answer "Line has invalid autocommand" (exit status 0)
    text = access._query(access.credential, IOS_SNAPSHOT)
    if " switchport" in text or "vlan internal allocation" in text:
        from netops_admin import ios
        text = ios.with_vlan_database(text, access._query(access.credential, "show vlan brief"))
    if re.search(r"^(?:ip|ipv6) access-list ", text, re.MULTILINE):
        # ios access control: the running configuration of IOS 15.9 omits the sequence numbers of ACL rules, so the
        # ACL listings (the answers of the check account too) are part of the snapshot
        from netops_admin import ios_acl
        text = ios_acl.with_listing(text, access._query(access.credential, ios_acl.LISTING_COMMANDS["ipv4"]),
                                    access._query(access.credential, ios_acl.LISTING_COMMANDS["ipv6"]))
    return text


def cisco_password_query(access, login, password, command):
    """Verify a newly written local account using a fresh, pinned SSH connection."""
    credential = vault.Credential("cisco-local-readback", "password", password, login=login)
    return access._query(credential, command, any_status=True, with_status=True)


def without_echo(text, command, spec):
    # The terminal read includes both the echoed command and the matched prompt anchor.
    text = text.removesuffix(spec.anchor.decode("ascii"))
    echo, separator, body = text.lstrip("\r\n").partition("\n")
    if separator and echo.strip() == command:
        text = body
    return text
