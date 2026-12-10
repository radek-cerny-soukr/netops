"""Names from failed logins to device management, and the decision which of them stay visible.

Scope is the management plane only (SSH, HTTPS GUI, API, console). User-plane authentication (VPN,
802.1X/NetLogin, captive portal, firewall authentication) is not recognized and stays unchanged.

The catalog holds a line pattern only for platforms with a real captured fixture of that line. A
platform without one keeps its output unchanged. Each pattern says whether its line tells that the
account exists (``True``), that it does not exist (``False``) or neither (``None``: the account list
decides). Failed lines (``kind="failed"``) are every line of a login attempt that carries the name,
not only the final failure, so no line of the attempt keeps a name that gets a pseudonym elsewhere.

- Switch Engine (EXOS): ``<Warn:AAA.authFail> Login failed ... for user X through ssh`` and
  ``<Warn:exsshd.KeyAuthFail> Key authentication failed for user X from`` (``None``); success
  ``Login passed for user X through``.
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
- FortiOS event log: ``logdesc="Admin login failed"`` with ``reason="name_invalid"`` (``False``) or
  ``reason="passwd_invalid"`` (``True``), the name in ``user=`` and in ``msg``; success
  ``logdesc="Admin login successful"``.

``account_names(platform, text)`` reads the local accounts of a saved configuration: FortiOS
``config system admin`` / ``edit "X"``, IOS, IOS XE, NX-OS and EOS ``username X``, Junos
``system login user X`` (set and hierarchical form) and EXOS ``create account <level> X``.

A name stays visible (compared with ``str.casefold``) when it is a placeholder or already a pseudonym,
when a line of the same text says the account exists, when it is a NetOps login of the target, an
account of the saved configuration, logged in successfully in the same text, or a common name. Every
other name is replaced by its pseudonym, in every place of the line that carries it. Decisions carry
the line number, pattern and reason, never the name.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

from .platforms import PlatformError, normalize
from .pseudonym import is_pseudonym

REASONS = ("existing-by-log", "netops-login", "snapshot-account", "success-in-answer", "common",
           "placeholder", "pseudonym")
VISIBLE = "visible"
PSEUDONYM = "pseudonym"
COMMON_NAMES = frozenset(name.casefold() for name in (
    "root", "admin", "administrator", "user", "guest", "test", "support", "operator", "manager",
    "monitor", "cisco", "ubuntu", "pi", "oracle", "postgres", "ftp"))
PLACEHOLDERS = frozenset(name.casefold() for name in ("", "-", "N/A", "unknown"))
_MASK = re.compile(r"\*+|<[^<>]*>|\[[^\[\]]*\]")


@dataclass(frozen=True)
class LinePattern:
    id: str
    kind: str  # "failed" or "success"
    regex: re.Pattern
    # True: the line says the account exists; False: it says the account does not exist;
    # None: the line does not say, the account list decides.
    account_exists: Optional[bool] = None
    # The device cuts the name to this many characters (a name of this length matches by prefix).
    truncated: Optional[int] = None


_EXOS = (
    LinePattern("exos-aaa-auth-fail", "failed", re.compile(
        r"<Warn:AAA\.authFail> Login failed due to invalid username/password for user (?P<name>\S+)\s+through \S")),
    LinePattern("exos-ssh-key-auth-fail", "failed", re.compile(
        r"<Warn:exsshd\.KeyAuthFail> Key authentication failed for user (?P<name>\S+)\s+from \S")),
    LinePattern("exos-login-passed", "success", re.compile(
        r"<Info:AAA\.(?:authPass|LogSsh)> (?:Msg from Master : )?Login passed for user (?P<name>\S+)\s+through \S")),
)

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


def _fortios_failed(reason):
    return re.compile(r'\blogdesc="Admin login failed"\s.*?\buser="(?P<name>[^"]*)"\s.*?\breason="' + reason
                      + r'"\s+msg="Administrator (?P<name_msg>\S+)\s+login failed from\s*\S')


_FORTIOS = (
    LinePattern("fortios-admin-login-failed-name-invalid", "failed", _fortios_failed("name_invalid"),
                account_exists=False),
    LinePattern("fortios-admin-login-failed-passwd-invalid", "failed", _fortios_failed("passwd_invalid"),
                account_exists=True),
    LinePattern("fortios-admin-login-successful", "success", re.compile(
        r'\blogdesc="Admin login successful"\s.*?\buser="(?P<name>[^"]*)"')),
)
CATALOG = {
    "exos": _EXOS,
    "linux": _OPENSSH,
    "arista_eos": _OPENSSH,
    "cisco_nxos": _NXOS,
    "cisco_ios": _CISCO_IOS,
    "cisco_xe": _CISCO_XE,
    "juniper_junos": _JUNOS,
    "juniper_junos_els": _JUNOS,
    "fortios": _FORTIOS,
}


@dataclass(frozen=True)
class Decision:
    line: int
    pattern: str
    decision: str
    reason: str


@dataclass(frozen=True)
class Result:
    text: str
    decisions: tuple


def _platform(platform) -> Optional[str]:
    try:
        return normalize(platform)
    except PlatformError:
        return None


def patterns(platform) -> tuple:
    return CATALOG.get(_platform(platform), ())


def _matches(platform, text: str, kind: str):
    selected = [pattern for pattern in patterns(platform) if pattern.kind == kind]
    if not selected or not isinstance(text, str):
        return
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        for pattern in selected:
            found = pattern.regex.search(line)
            if found:
                yield number, line, pattern, found
                break


def successful_logins(platform, text: str) -> frozenset:
    """Casefolded names with a successful management login in ``text``."""
    return frozenset(found.group("name").casefold() for _, _, _, found in _matches(platform, text, "success"))


def _unquote(name: str) -> str:
    if len(name) >= 2 and name[0] == name[-1] == '"':
        return re.sub(r'\\(.)', r"\1", name[1:-1])
    return name


_FORTIOS_EDIT = re.compile(r'edit\s+("(?:[^"\\]|\\.)*"|\S+)\s*$')
_USERNAME = re.compile(r"username\s+(\S+)")
_JUNOS_SET = re.compile(r'set\s+system\s+login\s+user\s+("(?:[^"\\]|\\.)*"|\S+)')
_JUNOS_USER = re.compile(r'user\s+("(?:[^"\\]|\\.)*"|[^\s{]+)\s*\{')
_EXOS_ACCOUNT = re.compile(r'create\s+account\s+(?:admin|user)\s+("(?:[^"\\]|\\.)*"|\S+)')


def _fortios_accounts(lines):
    depth = 0
    for line in lines:
        words = line.strip()
        if depth == 0:
            if words == "config system admin":
                depth = 1
            continue
        if words.startswith("config "):
            depth += 1
        elif words == "end":
            depth -= 1
        elif depth == 1:
            found = _FORTIOS_EDIT.fullmatch(words)
            if found:
                yield _unquote(found.group(1))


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
    "fortios": _fortios_accounts,
    "cisco_ios": _prefixed(_USERNAME),
    "cisco_xe": _prefixed(_USERNAME),
    "cisco_nxos": _prefixed(_USERNAME),
    "arista_eos": _prefixed(_USERNAME),
    "juniper_junos": _junos_accounts,
    "juniper_junos_els": _junos_accounts,
    "exos": _prefixed(_EXOS_ACCOUNT),
}


def account_names(platform, text: str) -> frozenset:
    """Local account names of a saved configuration (casefolded); empty for unknown platforms."""
    reader = _ACCOUNTS.get(_platform(platform))
    if reader is None or not isinstance(text, str):
        return frozenset()
    return frozenset(name.casefold() for name in reader(text.splitlines()) if name)


def is_placeholder(name: str, placeholders=PLACEHOLDERS) -> bool:
    return name.casefold() in placeholders or _MASK.fullmatch(name) is not None or is_pseudonym(name)


def _folded(names: Iterable[str]) -> frozenset:
    return frozenset(name.casefold() for name in names if isinstance(name, str))


def _listed(folded: str, names: frozenset, truncated: Optional[int]) -> bool:
    if folded in names:
        return True
    return truncated is not None and len(folded) == truncated and any(
        name[:truncated] == folded for name in names)


def _reason(name, pattern, existing, netops, accounts, successes, common, placeholders) -> str:
    folded = name.casefold()
    if is_placeholder(name, placeholders):
        return "placeholder"
    if pattern.account_exists or folded in existing:
        return "existing-by-log"
    if _listed(folded, netops, pattern.truncated):
        return "netops-login"
    if _listed(folded, accounts, pattern.truncated):
        return "snapshot-account"
    if _listed(folded, successes, pattern.truncated):
        return "success-in-answer"
    if _listed(folded, common, pattern.truncated):
        return "common"
    return "pseudonym"


def _replace_name(line: str, found, replacement: str) -> str:
    """``line`` with every group of ``found`` that carries the name (``name``, ``name_*``) replaced."""
    name = found.group("name")
    spans = sorted(found.span(group) for group in found.re.groupindex
                   if (group == "name" or group.startswith("name_")) and found.group(group) == name)
    for start, end in reversed(spans):
        line = line[:start] + replacement + line[end:]
    return line


def pseudonymize_failed_logins(text: str, platform, *, pseudonym: Callable[[str], str],
                               known_accounts: Iterable[str] = (), netops_logins: Iterable[str] = (),
                               successful: Optional[Iterable[str]] = None,
                               common_names: Iterable[str] = COMMON_NAMES,
                               placeholders: Iterable[str] = PLACEHOLDERS) -> Result:
    """Replace names of failed management logins that are not accounts of the target by pseudonyms.

    ``successful`` defaults to the successful logins recognized in ``text`` itself. A name that a line
    of ``text`` reports as an existing account stays visible on every line. The result is idempotent:
    a pseudonym is a placeholder and is never processed again.
    """
    if not isinstance(text, str) or not patterns(platform):
        return Result(text, ())
    netops = _folded(netops_logins)
    accounts = _folded(known_accounts)
    successes = successful_logins(platform, text) if successful is None else _folded(successful)
    common = _folded(common_names)
    placeholder_names = _folded(placeholders)
    failed = list(_matches(platform, text, "failed"))
    existing = frozenset(found.group("name").casefold() for _, _, pattern, found in failed
                         if pattern.account_exists and not is_placeholder(found.group("name"), placeholder_names))
    decisions = []
    replaced = {}
    for number, line, pattern, found in failed:
        name = found.group("name")
        reason = _reason(name, pattern, existing, netops, accounts, successes, common, placeholder_names)
        decision = PSEUDONYM if reason == "pseudonym" else VISIBLE
        decisions.append(Decision(number, pattern.id, decision, reason))
        if decision == PSEUDONYM:
            replaced[number] = _replace_name(line, found, pseudonym(name))
    if not replaced:
        return Result(text, tuple(decisions))
    lines = text.splitlines(keepends=True)
    for number, line in replaced.items():
        lines[number - 1] = line
    return Result("".join(lines), tuple(decisions))
