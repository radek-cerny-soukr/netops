"""Juniper Junos in the SSH collection of the Auditor: the steps and what their answers prove.

The shared order of a collection is in `collect_exec`; `platform` is the catalogue key."""
from __future__ import annotations

import re

from netops_core.domain_schema import HIDDEN, UNPROVEN, VISIBLE, SectionVisibility, SSHStep

from . import l1_junos

JUNOS_CONFIG = "show configuration | display set | no-more"
JUNOS_INHERITANCE = "show configuration | display inheritance | display set | no-more"
SSH_STEPS = {
    "juniper-junos": (
        SSHStep(JUNOS_CONFIG, snapshot=True), SSHStep(JUNOS_INHERITANCE, section="inheritance"),
        SSHStep("show cli authorization", section="session role"),
    ),
}
JUNOS_VERSION = re.compile(r"[0-9]+\.[0-9]+[A-Z][0-9][0-9A-Za-z.-]*")
JUNOS_AUTHORIZATION = re.compile(r"Current user: '([^']*)' class '([^']*)'")
# The last hierarchy of a Junos switch configuration; its own last lines are not proven.
JUNOS_LAST_SECTION = "vlans"
# A display-set statement has no mode and no parent block.
FLAT_STATEMENTS = True


def unterminated(tree):
    return tree.malformed


def frame(platform, data, tree):
    return bool(tree.statements or tree.hidden)


def auxiliary(step, tree, answers):
    if step.section == "inheritance":
        return bool(tree.inheritance)
    return True


def joined(tree, answer, complete):
    """The tree with the statements of the inheritance answer; None when that answer is not complete."""
    inherited = l1_junos.parse(answer)
    return l1_junos.with_inheritance(tree, inherited) if complete(answer, inherited) else None


def session_full(answer, login):
    found = JUNOS_AUTHORIZATION.match(answer.lstrip())
    return found is not None and found.group(1).strip() == login and found.group(2) == "super-user"


def documented_end(text):
    lines = [line.strip() for line in text.split("\n")]
    last = next((line for line in reversed(lines)
                 if line and not line.startswith("##") and not l1_junos.SCOPE.fullmatch(line)), "")
    return last.split()[:2] in (["set", JUNOS_LAST_SECTION], ["deactivate", JUNOS_LAST_SECTION])


def verified(platform, tree, text):
    version = [item.tokens[1:] for item in tree.matching("version")]
    return (not tree.hidden and not tree.denied and tree.malformed is None
            and len(version) == 1 and len(version[0]) == 1 and JUNOS_VERSION.fullmatch(version[0][0]))


def visibility(platform, tree, answers, proven, sections):
    if proven:
        sections[JUNOS_LAST_SECTION] = SectionVisibility(VISIBLE, "content")
    sections.update(dict.fromkeys(tree.inheritance, SectionVisibility(UNPROVEN, "inheritance-unresolved")))
    sections.update(dict.fromkeys(tree.hidden, SectionVisibility(HIDDEN, "access-denied")))
