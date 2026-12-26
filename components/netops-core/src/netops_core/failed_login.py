"""Names from failed logins to device management, and the decision which of them stay visible.

Scope is the management plane only (SSH, HTTPS GUI, API, console). User-plane authentication (VPN,
802.1X/NetLogin, captive portal, firewall authentication) is not recognized and stays unchanged.

The catalog holds a line pattern only for platforms with a real captured fixture of that line. A
platform without one keeps its output unchanged. Each pattern says whether its line tells that the
account exists (``True``), that it does not exist (``False``) or neither (``None``: the account list
decides). Failed lines (``kind="failed"``) are every line of a login attempt that carries the name,
not only the final failure, so no line of the attempt keeps a name that gets a pseudonym elsewhere.

- OpenSSH on Linux and Arista EOS (``/var/log/secure``): ``Invalid user X from``, ``Failed <method>
  for invalid user X``, ``Postponed <method> for invalid user X``, ``Connection closed by invalid user
  X`` and ``error: PAM: ... for illegal user X`` (``False``); ``Failed <method> for X``, ``Connection
  closed by authenticating user X`` and ``error: PAM: Authentication failure for X`` (``True``);
  ``pam_succeed_if ... met by user "X"`` (``None``); success ``Accepted <method> for X``.
- NX-OS (sshd lines forwarded to the logfile): ``error: PAM: Authentication failure for illegal user
  X`` (``False``) and ``... for X`` (``True``); a successful login is not logged.
- IOS and IOS XE: ``%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: X]`` (``None``); success
  ``%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: X]``. IOS (not IOS XE) cuts the name to 15
  characters, so a name of exactly 15 characters also matches every listed name that starts with it.
- Junos (sshd and ``SSHD_LOGIN_FAILED`` in ``messages``): ``error: PAM: Authentication error for
  X``, ``SSHD_LOGIN_FAILED: Login failed for user 'X'``, ``Failed <method> for X`` and ``Connection
  closed by authenticating user X`` are written for a non-existent account too (``None``); success
  ``Accepted <method> for X``.

``account_names(platform, text)`` reads the local accounts of a saved configuration: IOS, IOS XE, NX-OS and
EOS ``username X`` and Junos ``system login user X`` (set and hierarchical form).

This module holds the platform part only: the catalog of line patterns and the account readers. A platform
whose plugin declares them (``registry.login_patterns``) is answered by the plugin, asked at every use.
Which name stays visible and the replacement are the common ``netops_core.disclosure.failed_logins``
(1.0.24); its names stay importable from here.
"""
from __future__ import annotations

import re
from typing import Callable, Iterable, Optional

from . import registry
from .disclosure import failed_logins
from .disclosure.failed_logins import (  # noqa: F401  (names of this module before 1.0.24)
    COMMON_NAMES, PLACEHOLDERS, PSEUDONYM, REASONS, VISIBLE, Decision, LinePattern, Result, is_placeholder)
from .platforms import PlatformError, normalize


# The anonymized fixtures widen the spaces after replaced tokens, so no pattern relies on one space.
_SSHD = r"\bsshd(?:-session)?\[\d+\]:\s+"
_SSHD_ACCEPTED = LinePattern("sshd-accepted", "success", re.compile(
    _SSHD + r"Accepted \S+ for (?P<name>\S+)\s+from\s"))
# OpenSSH logs "PAM: <message> for [illegal user ]X from"; NX-OS forwards it with the process at the end.
_PAM_ILLEGAL_USER = LinePattern("sshd-pam-illegal-user", "failed", re.compile(
    r"\berror: PAM: (?:Authentication failure|User not known to the underlying authentication module)"
    r" for illegal user (?P<name>\S+)\s+from\s"), account_exists=False)
_PAM_AUTHENTICATION_FAILURE = LinePattern("sshd-pam-auth-failure", "failed", re.compile(
    r"\berror: PAM: Authentication failure for (?P<name>\S+)\s+from\s"), account_exists=True)
_OPENSSH = (
    LinePattern("sshd-invalid-user", "failed", re.compile(
        _SSHD + r"Invalid user (?P<name>\S+)\s+from\s"), account_exists=False),
    LinePattern("sshd-failed-invalid-user", "failed", re.compile(
        _SSHD + r"Failed \S+ for invalid user (?P<name>\S+)\s+from\s"), account_exists=False),
    LinePattern("sshd-postponed-invalid-user", "failed", re.compile(
        _SSHD + r"Postponed \S+ for invalid user (?P<name>\S+)\s+from\s"), account_exists=False),
    LinePattern("sshd-closed-invalid-user", "failed", re.compile(
        _SSHD + r"Connection closed by invalid user (?P<name>\S+)\s+\S+\s+port\s"), account_exists=False),
    _PAM_ILLEGAL_USER,
    LinePattern("sshd-failed", "failed", re.compile(
        _SSHD + r"Failed \S+ for (?P<name>\S+)\s+from\s"), account_exists=True),
    LinePattern("sshd-closed-authenticating-user", "failed", re.compile(
        _SSHD + r"Connection closed by authenticating user (?P<name>\S+)\s+\S+\s+port\s"), account_exists=True),
    _PAM_AUTHENTICATION_FAILURE,
    LinePattern("sshd-pam-succeed-if", "failed", re.compile(
        _SSHD + r'pam_succeed_if\(sshd:auth\): requirement "[^"]*" was met by user "(?P<name>[^"]*)"')),
    _SSHD_ACCEPTED,
)
_NXOS = (_PAM_ILLEGAL_USER, _PAM_AUTHENTICATION_FAILURE)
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


CATALOG = {
    "linux": _OPENSSH,
    "arista_eos": _OPENSSH,
    "cisco_nxos": _NXOS,
    "cisco_ios": _CISCO_IOS,
    "cisco_xe": _CISCO_XE,
    "juniper_junos": _JUNOS,
    "juniper_junos_els": _JUNOS,
}


def _platform(platform) -> Optional[str]:
    try:
        return normalize(platform)
    except PlatformError:
        return None


def patterns(platform) -> tuple:
    os = _platform(platform)
    declared = registry.login_patterns(os)
    return declared[0] if declared is not None else CATALOG.get(os, ())


def successful_logins(platform, text: str) -> frozenset:
    """Casefolded names with a successful management login in ``text``."""
    return failed_logins.successful_logins(patterns(platform), text)


def _unquote(name: str) -> str:
    if len(name) >= 2 and name[0] == name[-1] == '"':
        return re.sub(r'\\(.)', r"\1", name[1:-1])
    return name


_USERNAME = re.compile(r"username\s+(\S+)")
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


def _prefixed(pattern):
    def accounts(lines):
        for line in lines:
            found = pattern.match(line)
            if found:
                yield _unquote(found.group(1))
    return accounts


_ACCOUNTS = {
    "cisco_ios": _prefixed(_USERNAME),
    "cisco_xe": _prefixed(_USERNAME),
    "cisco_nxos": _prefixed(_USERNAME),
    "arista_eos": _prefixed(_USERNAME),
    "juniper_junos": _junos_accounts,
    "juniper_junos_els": _junos_accounts,
}


def account_names(platform, text: str) -> frozenset:
    """Local account names of a saved configuration (casefolded); empty for unknown platforms."""
    os = _platform(platform)
    declared = registry.login_patterns(os)
    return failed_logins.account_names(declared[1] if declared is not None else _ACCOUNTS.get(os), text)


def pseudonymize_failed_logins(text: str, platform, *, pseudonym: Callable[[str], str],
                               known_accounts: Iterable[str] = (), netops_logins: Iterable[str] = (),
                               successful: Optional[Iterable[str]] = None,
                               common_names: Iterable[str] = COMMON_NAMES,
                               placeholders: Iterable[str] = PLACEHOLDERS) -> Result:
    """Replace names of failed management logins that are not accounts of the target by pseudonyms
    (``netops_core.disclosure.failed_logins.pseudonymize_failed_logins`` with the line patterns of ``platform``).
    """
    return failed_logins.pseudonymize_failed_logins(
        text, patterns(platform), pseudonym=pseudonym, known_accounts=known_accounts, netops_logins=netops_logins,
        successful=successful, common_names=common_names, placeholders=placeholders)
