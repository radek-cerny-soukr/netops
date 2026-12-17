"""Which names of failed logins to device management stay visible and which get a pseudonym (§83).

Common part of the failed-login pseudonyms, without any syntax of an operating system: the line pattern contract
(``LinePattern``), the decision and its reasons, and the replacement of a name in every place of its line. The line
patterns and the account readers of each platform are supplied by the caller (today ``netops_core.failed_login``,
later the plugin or the adapter of the platform); every function here takes them as an argument.

A name stays visible (compared with ``str.casefold``) when it is a placeholder or already a pseudonym, when a line
of the same text says the account exists, when it is a NetOps login of the target, an account of the saved
configuration, logged in successfully in the same text, or a common name. Every other name is replaced by its
pseudonym, in every place of the line that carries it. Decisions carry the line number, pattern and reason, never
the name.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

from .pseudonyms import is_pseudonym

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


def matches(patterns: Iterable[LinePattern], text: str, kind: str):
    """(line number, line, pattern, match) of every line of ``text`` that the first pattern of ``kind`` matches."""
    selected = [pattern for pattern in patterns if pattern.kind == kind]
    if not selected or not isinstance(text, str):
        return
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        for pattern in selected:
            found = pattern.regex.search(line)
            if found:
                yield number, line, pattern, found
                break


def successful_logins(patterns: Iterable[LinePattern], text: str) -> frozenset:
    """Casefolded names with a successful management login in ``text``."""
    return frozenset(found.group("name").casefold() for _, _, _, found in matches(patterns, text, "success"))


def account_names(reader: Optional[Callable], text: str) -> frozenset:
    """Local account names (casefolded) that ``reader`` finds in the lines of a saved configuration; empty without a
    reader (a platform without an account reader)."""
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


def pseudonymize_failed_logins(text: str, patterns: Iterable[LinePattern], *, pseudonym: Callable[[str], str],
                               known_accounts: Iterable[str] = (), netops_logins: Iterable[str] = (),
                               successful: Optional[Iterable[str]] = None,
                               common_names: Iterable[str] = COMMON_NAMES,
                               placeholders: Iterable[str] = PLACEHOLDERS) -> Result:
    """Replace names of failed management logins that are not accounts of the target by pseudonyms.

    ``patterns`` are the line patterns of the platform of ``text`` (none: the text stays unchanged).
    ``successful`` defaults to the successful logins recognized in ``text`` itself. A name that a line
    of ``text`` reports as an existing account stays visible on every line. The result is idempotent:
    a pseudonym is a placeholder and is never processed again.
    """
    patterns = tuple(patterns)
    if not isinstance(text, str) or not patterns:
        return Result(text, ())
    netops = _folded(netops_logins)
    accounts = _folded(known_accounts)
    successes = successful_logins(patterns, text) if successful is None else _folded(successful)
    common = _folded(common_names)
    placeholder_names = _folded(placeholders)
    failed = list(matches(patterns, text, "failed"))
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
