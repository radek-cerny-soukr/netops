"""Read-only FortiOS audit steps and scope-bound visibility evidence."""
from __future__ import annotations

import re
from copy import deepcopy

from netops_core.host import AuditorHost
from ..identity import fortios as l1_fortios
from netops_core.domain_schema import HIDDEN, INCOMPLETE, UNPROVEN, VISIBLE, SectionVisibility, SSHStep
from .scoped_fortios import PRIMARY_PATHS

ADMIN = "system admin"
INTERFACE = "system interface"
GLOBAL = "system global"
SNMP_INFO = "system snmp sysinfo"
SNMP_USERS = "system snmp user"
NTP = "system ntp"
GROUP = "user group"
AAA_SERVERS = ("user radius", "user tacacs+", "user ldap")
SYSLOG = tuple(
    (f"log syslogd{suffix} setting", f"log syslogd{suffix} filter")
    for suffix in ("", "2", "3", "4")
)
SAFEGUARDS = (
    "system accprofile", "system api-user", "system automation-action",
    "system automation-trigger", "system automation-stitch",
)
READBACKS = {ADMIN: "@admin-readback", SYSLOG[0][0]: "@syslog-readback"}
SECTIONS = (
    ADMIN, GLOBAL, INTERFACE, SNMP_INFO, SNMP_USERS, NTP, GROUP, *AAA_SERVERS, *SAFEGUARDS,
    *(section for pair in SYSLOG for section in pair),
)
# FortiOS show and HTTPS backups can omit these tables and default-only sections.
DEFAULT_OMITTED = frozenset({
    *SAFEGUARDS, SNMP_INFO, SNMP_USERS, NTP, *AAA_SERVERS,
    *(section for pair in SYSLOG for section in pair),
})

# `show` silently omits the tables an access profile does not grant. Every check's
# primary path outside the targeted readbacks is therefore probed once with a line count.
# The probe shows only that the session may read the path: a refusal or a reply other
# than a positive count is a gap. It does not compare the count with the bulk `show`.
# Models without SSL VPN refuse `vpn ssl settings` for every profile, so the SSL VPN
# rule's access group is probed through the IPsec phase 1 table instead.
PROBE_PATHS = {"vpn ssl settings": "vpn ipsec phase1-interface"}
PROBES = tuple(sorted({PROBE_PATHS.get(path, path) for path in PRIMARY_PATHS.values()} - set(SECTIONS)))
PROBE_COUNT = re.compile(r"[1-9][0-9]{0,8}")

# FortiOS answers a path outside the access profile with the same `command parse error`
# as a path the release lacks. A refusal names the access profile only for a path that a
# super_admin session read on the same model, version and build.
RELEASE = re.compile(r"^Version: (FortiGate-[0-9A-Za-z-]{1,40}) v([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}),build([0-9]{1,6})\b", re.M)
# The paths of the 60F read on 7.6.8 build3744 with super_admin; on 7.6.9 build3752 every one of them was present in
# `show full-configuration` of the same 60F (2026-12-05), so the release has them as well.
_PROVEN_60F = frozenset({
    "system admin", "system global", "system interface", "system snmp sysinfo", "system snmp user",
    "system ntp", "user group", "user radius", "user tacacs+", "user ldap", "system accprofile",
    "system api-user", "system automation-action", "system automation-trigger", "system automation-stitch",
    *(section for pair in SYSLOG for section in pair),
    "antivirus settings", "application list", "dnsfilter profile", "firewall address", "firewall addrgrp",
    "firewall policy", "log eventfilter", "log fortianalyzer setting", "system auto-install",
    "system dhcp server", "system password-policy", "system snmp community", "vpn ipsec phase1-interface",
})
PROVEN_PATHS = {
    ("FortiGate-60F", "7.6.8", "3744"): _PROVEN_60F,
    ("FortiGate-60F", "7.6.9", "3752"): _PROVEN_60F,
}

SSH_STEPS = (
    SSHStep("get system status", section="system status"),
    SSHStep("get system console", section="system console"),
    SSHStep("show", snapshot=True, prompt=True),
    SSHStep("show system admin", section="@admin-readback"),
    SSHStep("show log syslogd setting", section="@syslog-readback"),
    *(SSHStep(f"show full-configuration {name}", section=name) for name in SECTIONS),
    *(SSHStep(f"show {name} | grep -c config", section=name) for name in PROBES),
)

VERIFIED = SectionVisibility(VISIBLE, "verified-profile")
UNVERIFIED = SectionVisibility(UNPROVEN, "visibility-unproven")
ADMIN_UNVERIFIED = SectionVisibility(UNPROVEN, "admin-visibility-unproven")
ADMIN_PROFILE_MISMATCH = SectionVisibility(INCOMPLETE, "admin-profile-mismatch")
TRUNCATED = SectionVisibility(INCOMPLETE, "truncated")
REJECTED = SectionVisibility(INCOMPLETE, "command-rejected")
DENIED = SectionVisibility(HIDDEN, "permission-denied")


def _release(answers):
    match = RELEASE.search(answers.get("system status") or "")
    return match.groups() if match else None


def _refusal_causes(answers, visibility):
    """A refused path that the same release demonstrably has is withheld by the access profile."""
    proven = PROVEN_PATHS.get(_release(answers), frozenset())
    paths = {readback: name for name, readback in READBACKS.items()}
    return {name: DENIED if state == REJECTED and paths.get(name, name) in proven else state
            for name, state in visibility.items()}


def _same_objects_and_fields(original, effective):
    """The full rendering may add default fields and default-only sub-blocks."""
    return (
        original.entries.keys() == effective.entries.keys()
        and original.attrs.keys() <= effective.attrs.keys()
        and original.sub.keys() <= effective.sub.keys()
        and all(_same_objects_and_fields(node, effective.entries[name])
                for name, node in original.entries.items())
        and all(_same_objects_and_fields(node, effective.sub[name])
                for name, node in original.sub.items())
    )


def _admin_profile_mismatch(original, effective):
    return any("accprofile" in entry.attrs and entry.values("accprofile") != effective.entries[name].values("accprofile")
               for name, entry in original.entries.items())


def _merge(original, effective):
    """Keep original line numbers and fields. Add demonstrated effective fields."""
    original.attrs = {**effective.attrs, **original.attrs}
    for family in ("entries", "sub"):
        children = getattr(original, family)
        for name, node in getattr(effective, family).items():
            if name in children:
                _merge(children[name], node)
            else:
                children[name] = node


def _targeted(text, name):
    try:
        parsed = l1_fortios.parse(text)
    except l1_fortios.ParseError:
        return None
    if set(parsed.sub) == {name} and not (parsed.attrs or parsed.entries):
        return parsed.section(name)
    return None


def _integrity(text, collect):
    if collect.PAGER.search(collect.ANSI.sub("", text)) or "\x08" in text:
        return "pager", None
    try:
        tree = l1_fortios.parse(text)
    except l1_fortios.TruncatedError:
        return "truncated", None
    except l1_fortios.ParseError:
        return "", None  # Preserve the parser's existing diagnostic for malformed input.
    if not tree.sub or tree.attrs or tree.entries:
        return "truncated", None
    return "", tree


def snapshot_metadata(snapshot, answers, visibility, *, host: AuditorHost):
    integrity, original = _integrity(snapshot.text, host.collect)
    if original is None:
        return host.platforms.SnapshotMetadata("fortios", integrity_reason=integrity)

    # A root table proves visibility only for its own scope. Wrapped exports
    # retain their scopes for the existing FortiOS gate and scoped audit.
    if original.section("global") is not None or original.section("vdom") is not None:
        return host.platforms.SnapshotMetadata("fortios", complete=True, tree=original)

    admin = original.section(ADMIN)
    verified = admin is not None and any(
        account.value("accprofile") == "super_admin" for account in admin.entries.values()
    )
    tree = deepcopy(original)
    visibility = _refusal_causes(answers, visibility)
    sections = dict(visibility)
    for name in SECTIONS:
        base = original.section(name)
        state = visibility.get(name)
        response = answers.get(name)
        full = _targeted(response, name) if response is not None else None
        readback = READBACKS.get(name)
        check = _targeted(answers[readback], name) if readback in answers else None
        populated = base is not None and bool(base.attrs or base.entries or base.sub)
        mismatch = base is not None and (
            (full is not None and not _same_objects_and_fields(base, full))
            or (check is not None and not _same_objects_and_fields(base, check))
            or populated and (response == "" or answers.get(readback) == "")
        )
        # FortiOS frames even an empty AAA server table as `config ... end`, so
        # a successful read without that frame is incomplete, not an empty table.
        unframed = full is None and (bool(response) or name in AAA_SERVERS and response is not None)
        if mismatch or unframed or (
                readback in answers and answers[readback] and check is None):
            sections[name] = TRUNCATED
            if name in SAFEGUARDS and base is not None and full is not None:
                _merge(tree.section(name), full)
            continue
        if name == ADMIN and base is not None and any(
                _admin_profile_mismatch(base, answer) for answer in (full, check) if answer is not None):
            sections[name] = ADMIN_PROFILE_MISMATCH
            continue
        if state is not None and state.state != VISIBLE:
            sections[name] = state
            continue
        if readback in visibility and visibility[readback].state != VISIBLE:
            sections[name] = visibility[readback]
            continue
        if base is None and full is None and name not in DEFAULT_OMITTED:
            if state is not None:
                sections[name] = TRUNCATED
            continue
        if full is not None:
            if base is None:
                tree.sub[name] = full
            else:
                _merge(tree.section(name), full)
        if verified:
            sections[name] = VERIFIED
        else:
            sections[name] = ADMIN_UNVERIFIED if name == ADMIN else UNVERIFIED
    for name in PROBES:
        state = sections.get(name)
        if state is not None and state.state == VISIBLE and not PROBE_COUNT.fullmatch(answers.get(name, "").strip()):
            sections[name] = TRUNCATED
    return host.platforms.SnapshotMetadata("fortios", sections, {"effective-tree": tree, "evidence-gaps": evidence_gaps(sections)},
                                           complete=True, tree=original)


def evidence_gaps(sections):
    """Checks whose primary path the session showed to be hidden or incompletely read."""
    gaps = {}
    for check, path in PRIMARY_PATHS.items():
        state = sections.get(PROBE_PATHS.get(path, path))
        if state is not None and state.state in (HIDDEN, INCOMPLETE):
            gaps[check] = state
    return gaps


def effective_tree(tree, context):
    if context.snapshot is None:
        return tree
    return context.snapshot.auxiliary.get("effective-tree", tree)


def live_admin_gap(tree, context):
    if not (context.live and context.snapshot is not None and tree.section(ADMIN) is not None):
        return ""
    visibility = context.visibility(ADMIN)
    if visibility == ADMIN_PROFILE_MISMATCH:
        return visibility.reason
    return ADMIN_UNVERIFIED.reason if visibility.state != VISIBLE else ""
