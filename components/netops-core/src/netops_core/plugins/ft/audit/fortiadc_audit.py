"""Read-only FortiADC audit over one held Fortinet SSH session: identity, export validation and scope.

The two commands run in one pinned session (``netops_core.session.fortinet_session``). The first proves
the device identity before the export is requested; the export body then passes a single validation
that decides the integrity of the snapshot. A live audit context is built only for a valid body.
Nothing here returns or raises device text: failures carry fixed codes only.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field

from netops_core import platforms as core_platforms
from netops_core import prompt
from netops_core.domain_schema import SSHStep
from netops_core.host import AuditorHost

from ..identity import fortios as l1_fortios
from . import checks_fortiadc

SSH_STEPS = (
    SSHStep("get system status", identity=True),
    SSHStep("show full-configuration", snapshot=True),
)
STATUS, EXPORT = (step.command for step in SSH_STEPS)

# Budget of one collection (docs/channels.md, "FortiADC"): the login and both commands share it.
TOTAL_SECONDS = 120.0
LOGIN_SECONDS = 20.0
IDLE_SECONDS = 30.0
MAX_BYTES = 8 * 1024 * 1024
# Pager continuations per command. The identity answer must fit one terminal page. The export runs
# through the terminal pager of the account (the Auditor never changes the console output mode): on
# FortiADC-KVM 7.6.7 build0676 256 continuations were too few and 512 enough for the 232 130 B export
# (L0, 2026-11-25); the limit is min(1024, 4 x 512) as docs/channels.md derives it.
IDENTITY_PAGES = 0
MAX_PAGES = 1024

# Integrity reasons (platforms.REASONS[INCOMPLETE]).
TRUNCATED = "truncated"
INVALID_UTF8 = "invalid-utf8"
PAGER = "pager"

# Identity codes (no device text is ever carried).
IDENTITY_CODES = ("invalid-utf8", "control-character", "no-version", "ambiguous-version", "prompt-in-data",
                  "malformed-version", "not-fortiadc")
_VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}")
_BUILD = re.compile(r"[0-9]{4,6}")
_NO_VERSION = re.compile(r"Version:\s+n/a\s*")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_PAGER_MARK = re.compile(r"--\s*More\s*--", re.I)

# A complete shape A always includes both load-balancing families. Only the omission of the
# interface table was observed in a restricted export (L2, with no networking permission).
FIRST_BLOCK = "system global"
REQUIRED_BLOCKS = frozenset(("system global", "system admin", "system accprofile", "system vdom",
                             "load-balance pool", "load-balance client-ssl-profile"))
TAIL_BLOCKS = ("security web-vulnerability-scanner task", "security web-vulnerability-scanner integration")
WRAPPERS = frozenset(("global", "vdom"))

ADMIN = "system admin"
ACCPROFILE = "system accprofile"
VDOM = "system vdom"
INTERFACE = "system interface"
POOL_MEMBERS = "pool_member"
AUDIT_TABLES = frozenset((*checks_fortiadc.LIVE_FAMILIES, ACCPROFILE))
ROW_SUBTABLES = {
    ADMIN: frozenset(("gui-dashboard", "global-gui-dashboard")),
    INTERFACE: frozenset(("ha-node-ip-list",)),
    "load-balance pool": frozenset((POOL_MEMBERS,)),
}
RIGHTS = checks_fortiadc.AREAS
L2_HIDDEN_AREAS = frozenset(("networking", "share-resource", "user"))

_MARKS = ("<REDACTED", "<UNVERIFIED")


class IdentityError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Audited:
    """One validated live read. ``text`` and ``context`` never enter repr, logs or exceptions."""

    identity: tuple = field(repr=False)
    sha256: str = field(repr=False)
    size_bytes: int
    integrity_reason: str
    text: str = field(repr=False)
    tree: object | None = field(default=None, repr=False, compare=False)
    context: object | None = field(default=None, repr=False, compare=False)


def check_identity(data):
    """The (model, version, build) of a FortiADC from the transport-confirmed `get system status` body.

    The Core session has consumed the echoed command and the closing prompt, so the body is data: a
    prompt-shaped prefix before `Version:` anywhere in it is ``prompt-in-data``, never stripped.
    """
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        raise IdentityError("invalid-utf8") from None
    if _CONTROL.search(text):
        raise IdentityError("control-character")
    pattern = prompt.prefix(prompt.PLATFORM_FORTIADC)
    lines = text.split("\n")
    for line in lines:
        found = pattern.match(line) if pattern is not None else None
        if found and line[len(found.group(1)):].lstrip().casefold().startswith("version:"):
            raise IdentityError("prompt-in-data")
    records = [line for line in lines if line.startswith("Version:") and not _NO_VERSION.fullmatch(line)]
    if not records:
        raise IdentityError("no-version")
    if len(records) != 1:
        raise IdentityError("ambiguous-version")
    try:
        model, version, build = core_platforms.version_record(records[0])
    except core_platforms.VersionRecordError:
        raise IdentityError("malformed-version") from None
    if len(model) > 64 or not _VERSION.fullmatch(version) or not _BUILD.fullmatch(build):
        raise IdentityError("malformed-version")
    if not model.startswith(core_platforms.PRODUCT_HARDWARE["fortiadc"]):
        raise IdentityError("not-fortiadc")
    return model, version, build


class _Frame:
    __slots__ = ("kind", "shape", "node", "family")

    def __init__(self, kind, shape, node, family=""):
        self.kind, self.shape, self.node, self.family = kind, shape, node, family


def _parse_export(text):
    """Validate frames while building the Core tree and recording duplicates before merging."""
    root = l1_fortios.Node(path=(), line=0)
    stack = [_Frame("root", "", root)]
    order, duplicates = [], set()
    for number, raw in l1_fortios.logical_lines(text):
        if not (line := raw.strip()):
            continue
        command, *arguments = l1_fortios.tokenize(line)
        top = stack[-1]
        node = top.node
        if command in ("config", "edit") and len(stack) > l1_fortios.MAX_DEPTH:
            raise l1_fortios.ParseError
        if command == "config":
            if not arguments or any(not word or any(char.isspace() for char in word) for word in arguments):
                raise l1_fortios.ParseError
            name = " ".join(arguments)
            family, shape = top.family, ""
            if top.kind == "root":
                order.append(name)
            if top.kind == "root" or top.shape in ("global-wrapper", "vdom-row"):
                family = name
                if top.kind == "root" and name in WRAPPERS:
                    shape = name + "-wrapper"
                elif name in AUDIT_TABLES:
                    shape = "table"
                elif name == FIRST_BLOCK:
                    shape = "singleton"
            elif top.shape == "row" and name in ROW_SUBTABLES.get(family, ()):
                if name == POOL_MEMBERS:
                    shape = "table"
            elif top.shape:
                raise l1_fortios.ParseError
            child = node.sub.get(name)
            if child is None:
                child = node.sub[name] = l1_fortios.Node(node.path + (name,), number,
                                                        config_tokens=tuple(arguments))
            else:
                duplicates.add(family)
            stack.append(_Frame("config", shape, child, family))
        elif command == "edit":
            if (len(arguments) != 1 or not arguments[0].strip() or top.kind != "config"
                    or top.shape in ("global-wrapper", "singleton")):
                raise l1_fortios.ParseError
            name = arguments[0]
            child = node.entries.get(name)
            if child is None:
                child = node.entries[name] = l1_fortios.Node(node.path + (name,), number)
            else:
                duplicates.add(top.family)
            shape = {"table": "row", "vdom-wrapper": "vdom-row"}.get(top.shape, "")
            if node.path[-1] == POOL_MEMBERS and top.shape == "table":
                shape = "member-row"
            stack.append(_Frame("edit", shape, child, top.family))
        elif command in ("set", "unset"):
            if (not arguments or not arguments[0] or any(char.isspace() for char in arguments[0])
                    or (command == "unset" and len(arguments) != 1) or top.kind == "root"
                    or top.shape in ("table", "global-wrapper", "vdom-wrapper", "vdom-row")):
                raise l1_fortios.ParseError
            name, *values = arguments
            if name in node.attrs:
                duplicates.add(top.family)
            node.attrs[name] = l1_fortios.Attr(tuple(values), number, unset=command == "unset")
        elif command == "next":
            if arguments or top.kind != "edit":
                raise l1_fortios.ParseError
            stack.pop()
        elif command == "end":
            if arguments or (top.kind != "config" and top.shape != "vdom-row"):
                raise l1_fortios.ParseError
            if top.shape == "vdom-row":
                # The short VDOM closure closes the item and wrapper with one end.
                stack.pop()
            stack.pop()
        else:
            raise l1_fortios.ParseError
    if len(stack) != 1:
        raise l1_fortios.ParseError
    return root, order, frozenset(duplicates)


def _shape(tree, order):
    """True for shape A or a wrapped shape B (only global and vdom at the root)."""
    if not order:
        return False
    if set(order) & WRAPPERS:
        return set(order) <= WRAPPERS
    return (order[0] == FIRST_BLOCK and REQUIRED_BLOCKS <= tree.sub.keys()
            and tuple(order[-2:]) == TAIL_BLOCKS)


def validated(raw):
    """(text, tree, reason, duplicated families) of an export body; the first failure is the reason."""
    data = bytes(raw)
    if not data:
        return "", None, TRUNCATED, frozenset()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "", None, INVALID_UTF8, frozenset()
    if _PAGER_MARK.search(text) or "\x08" in text:
        return text, None, PAGER, frozenset()
    if "\r" in text or _CONTROL.search(text) or not text.endswith("\n"):
        return text, None, TRUNCATED, frozenset()
    try:
        tree, order, duplicates = _parse_export(text)
    except l1_fortios.ParseError:
        return text, None, TRUNCATED, frozenset()
    if not _shape(tree, order):
        return text, None, TRUNCATED, frozenset()
    return text, tree, "", duplicates


def wrapped(tree):
    return tree is not None and any(tree.section(name) is not None for name in WRAPPERS)


def present_sections(tree):
    """Section names present in the export; under a VDOM wrapper the names of every branch."""
    names = set(tree.sub)
    for wrapper in WRAPPERS:
        node = tree.section(wrapper)
        if node is None:
            continue
        names.update(node.sub)
        for entry in node.entries.values():
            names.update(entry.sub)
    return names


def _single(node, attribute):
    attr = node.attrs.get(attribute)
    if attr is None:
        return None
    return () if attr.unset else attr.values


def _profile_limitations(tree, profile, identity, duplicates):
    if (profile is None or len(profile) != 1 or profile[0].startswith(_MARKS)
            or identity not in checks_fortiadc.FULL_READ_VERIFIED or ACCPROFILE in duplicates):
        return None
    profiles = tree.section(ACCPROFILE)
    entry = profiles.entries.get(profile[0]) if profiles is not None else None
    if entry is None or set(entry.attrs) != RIGHTS or entry.sub or entry.entries:
        return None
    rights = {name: _single(entry, name) for name in RIGHTS}
    if all(level == ("read",) for level in rights.values()):
        # L1 compared the catalog's inputs to an administrator export.
        return {checks_fortiadc.ADMIN_ROWS_LIMITATION}
    if identity == checks_fortiadc.TESTED and all(
            level == (("none",) if name in L2_HIDDEN_AREAS else ("read",)) for name, level in rights.items()):
        # L2 proved omission of the interface family for this profile. The other audited areas stay readable.
        return L2_HIDDEN_AREAS | {checks_fortiadc.ADMIN_ROWS_LIMITATION}
    return None


def assess(tree, login, identity, duplicates=frozenset()):
    """Infer visibility from the collecting account's own row and the measured profile."""
    limitations = set()
    vdoms = tree.section(VDOM)
    if vdoms is None or len(vdoms.entries) != 1 or VDOM in duplicates:
        limitations.add("vdom-unverified")
    admins = tree.section(ADMIN)
    account = admins.entries.get(login) if admins is not None and ADMIN not in duplicates else None
    if account is not None:
        system_admin = _single(account, "is-system-admin")
        profile = _single(account, "access-profile")
        if _single(account, "vdom-override") not in (None, ("disable",)):
            limitations.add(checks_fortiadc.VDOM_LIMITATION)
        if _single(account, "accprofile-override") in (None, ("disable",)):
            if system_admin == ("yes",) and profile in (None, ()):
                return sorted(limitations)
            if system_admin in (None, ("no",)):
                scope = _profile_limitations(tree, profile, identity, duplicates)
                if scope is not None:
                    return sorted(limitations | scope)
    return sorted(limitations | {"access-profile-unverified"})


def audited(identity, raw, login):
    """Validate one export body and build its live context when the integrity holds."""
    text, tree, reason, duplicates = validated(raw)
    body = text.encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    context = None
    if not reason and not wrapped(tree):
        limitations = assess(tree, login, identity, duplicates)
        if INTERFACE not in tree.sub and "networking" not in limitations:
            return Audited(identity, digest, len(body), TRUNCATED, text, None, None)
        context = checks_fortiadc.build_live_context(identity, limitations, digest, duplicates)
    elif not reason:
        # Shape B reaches the VDOM gate; its rows are unsupported, so no visibility is claimed.
        context = checks_fortiadc.build_live_context(identity, ["vdom-unverified"], digest, duplicates)
    return Audited(identity, digest, len(body), reason, text, tree, context)


def snapshot_metadata(snapshot, answers, visibility, *, audited, host: AuditorHost):
    """Collector builder: integrity in complete/integrity_reason, the live context in audit_context."""
    if audited.integrity_reason:
        return host.platforms.SnapshotMetadata("fortiadc", integrity_reason=audited.integrity_reason)
    return host.platforms.SnapshotMetadata("fortiadc", complete=True, tree=audited.tree, audit_context=audited.context)


class Budget:
    """One deadline and byte budget for the login and both commands of a collection.

    Bytes are those the transport received (``seen_bytes`` of the Core session), counted from the start
    of this collection - for a borrowed session only the increment since the collection started.
    """

    def __init__(self, seconds, max_bytes, clock=time.monotonic):
        self._clock = clock
        self.deadline = clock() + seconds
        self.max_bytes = max_bytes
        self.base = 0

    def seconds(self):
        return self.deadline - self._clock()

    def remaining_bytes(self, session):
        return self.max_bytes - (session.seen_bytes - self.base)

    def login_seconds(self):
        return min(self.seconds(), LOGIN_SECONDS)


class BudgetSpent(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def run_step(session, budget, command):
    """One command within the remaining budget; per-call limits also bind a borrowed session."""
    seconds = budget.seconds()
    if seconds <= 0:
        raise BudgetSpent("timeout")
    remaining = budget.remaining_bytes(session)
    if remaining <= 0:
        raise BudgetSpent("output_limit")
    return session.run(command, timeout_seconds=seconds, idle_timeout_seconds=min(IDLE_SECONDS, seconds),
                       capture_max_bytes=remaining, max_pages=IDENTITY_PAGES if command == SSH_STEPS[0].command else MAX_PAGES)


def read(run, login):
    """Run both steps through ``run(command) -> bytes`` and return the validated read.

    ``run`` raises for transport failures; IdentityError stops before the export is requested.
    """
    identity_step, snapshot_step = SSH_STEPS
    if not identity_step.identity or not snapshot_step.snapshot:
        raise RuntimeError("invalid FortiADC SSH step sequence")
    identity = check_identity(run(identity_step.command))
    return audited(identity, run(snapshot_step.command), login)
