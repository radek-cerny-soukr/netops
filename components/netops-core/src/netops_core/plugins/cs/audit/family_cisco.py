"""Cisco IOS and NX-OS in the SSH collection of the Auditor: the steps and what their answers prove.

The shared order of a collection is in `collect_exec`; `platform` is the catalogue key, cisco-ios or cisco-nxos."""
from __future__ import annotations

import re

from netops_core import completeness
from netops_core.domain_schema import VISIBLE, SectionVisibility, SSHStep
from netops_core.formats import SECTIONS


def ssh_steps(RUNNING, SNMP_USERS):
    SSH_STEPS = {
        "cisco-ios": (
            SSHStep(RUNNING, snapshot=True), SSHStep("show privilege", section="privilege"),
            SSHStep("show parser view", section="cli view"), SNMP_USERS,
            SSHStep("show ip ssh", section="ip ssh"),
        ),
        "cisco-nxos": (
            SSHStep(RUNNING, snapshot=True), SNMP_USERS, SSHStep("show nxapi", section="nxapi listener"),
            SSHStep("show user-account", section="session role"),
        ),
    }
    return SSH_STEPS


# The original collection entry point reads this mapping before the role supplies its steps.
RUNNING = "show running-config"
SNMP_USERS = SSHStep("show snmp user", section="snmp users")
SSH_STEPS = ssh_steps(RUNNING, SNMP_USERS)
IOS_HEADER = re.compile(r"Building configuration\.\.\.\s*\n\s*Current configuration\s*:\s*[1-9][0-9]* bytes[ \t]*\n")
NXOS_FULL_ROLES = frozenset({"network-admin", "vdc-admin"})
NXOS_VERSION = re.compile(r"[0-9]+\.[0-9]+\([0-9A-Za-z.]+\)\S*")
# The observed Nexus 9000v footer includes boot and OSPF records after line vty.
# Whitespace after an arbitrary stanza is insufficient: it also occurs inside the dump.
NXOS_END = re.compile(
    r"^line vty[ \t]*\n(?:[ \t]+[^\n]*\n|\n)*"
    r"boot nxos \S+[ \t]*\n(?:[ \t]*\n)*"
    r"router ospf \S+[ \t]*\n[ \t]+router-id (?:[0-9]{1,3}\.){3}[0-9]{1,3}[ \t]*"
    r"\n(?:[ \t]*\n){3,}\Z", re.M,
)


def frame(platform, data, tree):
    if platform == "cisco-ios":
        header = IOS_HEADER.match(data)
        return (header is not None and data[header.end():].startswith("!\n")
                and data.rstrip().endswith("\nend") and completeness.has(tree, "version") and completeness.has(tree, "hostname"))
    return (bool(data) and data.splitlines()[0].rstrip() == "!Command: show running-config"
            and all(completeness.has(tree, word) for word in ("version", "hostname", "interface")))


def known_end(platform, text):
    """Whether the snapshot has the documented end of the output; an IOS end is part of its frame."""
    return platform != "cisco-nxos" or NXOS_END.search(text) is not None


def auxiliary(step, tree, answers):
    if step.section == "ip ssh":
        return not tree.matching("ip", "ssh", "version")
    if step.section == "cli view":
        return "privilege" in answers
    if step.section == "nxapi listener":
        return completeness.has(tree, "feature", "nxapi") and not any(
            item.tokens[1:3] == ("http", "port") or item.tokens == ("nxapi", "http") and item.mode == "no"
            for item in tree.matching("nxapi")
        )
    return True


def session_full(answer, login):
    """The role of the NX-OS account; an IOS session has no such answer (see visibility)."""
    user, records = None, []
    for line in answer.splitlines():
        line = line.strip()
        if line.startswith("user:"):
            user = line[len("user:"):].strip()
            if user == login:
                records.append([])
        elif user == login:
            records[-1].append(line)
    if len(records) != 1 or any("remote" in line.lower() for line in records[0]):
        return False
    roles = [line[len("roles:"):].split() for line in records[0] if line.startswith("roles:")]
    return len(roles) == 1 and bool(NXOS_FULL_ROLES.intersection(roles[0]))


def verified(platform, tree, text):
    if platform != "cisco-nxos":
        return False
    version = [item for item in tree.matching("version") if item.mode == "set" and not item.parents]
    # NX-OS 9.3 defaults to local authentication. A local account record
    # cannot prove the session role when authentication or command authorization is overridden.
    local_login = {
        ("aaa", "authentication", "login", "default", "local"),
        ("aaa", "authentication", "login", "default", "fallback", "error", "local"),
    }
    local = all(item.tokens in local_login and item.mode == "set"
                for item in tree.matching("aaa") if item.tokens[1:2] in (("authentication",), ("authorization",)))
    return (local and len(version) == 1 and len(version[0].tokens) > 1
            and NXOS_VERSION.fullmatch(version[0].tokens[1]))


def _privilege(privilege, view):
    return ios_full_privilege(privilege, view)


def visibility(platform, tree, answers, proven, sections, *, ios_full_privilege=_privilege):
    if platform == "cisco-ios":
        privilege = answers.get("privilege", "")
        view = answers.get("cli view", "")
        if ios_full_privilege(privilege, view):
            sections.update(dict.fromkeys(SECTIONS - sections.keys(),
                                          SectionVisibility(VISIBLE, "verified-profile")))


def ios_full_privilege(privilege, view):
    """Recognize a privilege 15 IOS session in root view or privilege-level context."""
    return bool(
        re.search(r"(?m)^Current privilege level is 15[ \t]*$", privilege)
        and re.search(r"""(?mi)^Current view is ['"]?root['"]?[ \t]*$|^No view is active[ \t]*!""", view)
    )
