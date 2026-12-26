"""Management login lines and local accounts of FortiOS for the failed logins (``netops_core.failed_login``).

- FortiOS event log: ``logdesc="Admin login failed"`` with ``reason="name_invalid"`` (``False``) or
  ``reason="passwd_invalid"`` (``True``), the name in ``user=`` and in ``msg``; success
  ``logdesc="Admin login successful"``.

The local accounts of a saved configuration are the entries ``edit "X"`` of ``config system admin``.
"""
from __future__ import annotations

import re

from netops_core.disclosure.failed_logins import LinePattern
from netops_core.failed_login import _unquote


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

_FORTIOS_EDIT = re.compile(r'edit\s+("(?:[^"\\]|\\.)*"|\S+)\s*$')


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


# OS -> (line patterns, account reader), read by registry.login_patterns.
LOGIN_PATTERNS = {"fortios": (_FORTIOS, _fortios_accounts)}
