"""Management login lines and local accounts of Switch Engine (EXOS) for the failed logins (``netops_core.failed_login``).

- Switch Engine (EXOS): ``<Warn:AAA.authFail> Login failed ... for user X through ssh`` and
  ``<Warn:exsshd.KeyAuthFail> Key authentication failed for user X from`` (``None``); success
  ``Login passed for user X through``.

The local accounts of a saved configuration are the lines ``create account <level> X``.
"""
from __future__ import annotations

import re

from netops_core.disclosure.failed_logins import LinePattern
from netops_core.failed_login import _prefixed


_EXOS = (
    LinePattern("exos-aaa-auth-fail", "failed", re.compile(
        r"<Warn:AAA\.authFail> Login failed due to invalid username/password for user (?P<name>\S+)\s+through \S")),
    LinePattern("exos-ssh-key-auth-fail", "failed", re.compile(
        r"<Warn:exsshd\.KeyAuthFail> Key authentication failed for user (?P<name>\S+)\s+from \S")),
    LinePattern("exos-login-passed", "success", re.compile(
        r"<Info:AAA\.(?:authPass|LogSsh)> (?:Msg from Master : )?Login passed for user (?P<name>\S+)\s+through \S")),
)

_EXOS_ACCOUNT = re.compile(r'create\s+account\s+(?:admin|user)\s+("(?:[^"\\]|\\.)*"|\S+)')

# OS -> (line patterns, account reader), read by registry.login_patterns.
LOGIN_PATTERNS = {"exos": (_EXOS, _prefixed(_EXOS_ACCOUNT))}
