"""The SSH collection of the platforms that print their configuration by one command, step by step.

The shared order is here: the snapshot, its frame and end, the channel event before any decision about an error,
the auxiliary steps by the previous answers, the visibility of the sections and the identity. What differs by vendor
is in the module of the family (FAMILY). Every family has SSH_STEPS, frame, auxiliary, session_full and verified;
the other names are optional and the shared answer holds without them."""
from __future__ import annotations

import hashlib
import re

from netops_core.completeness import auxiliary_visibility as _auxiliary_visibility
from netops_core.platforms import MANIFEST, device_identity
from netops_core.ssh_collection import (
    CHANNEL_SSH, OUTCOME_FAILED, OUTCOME_OK, Snapshot, finished, incomplete_ssh, moment, read_exec,
)

from . import platforms
from .platforms import VISIBLE, SectionVisibility, SnapshotMetadata
from .plugin_host import CollectError, cisco_collection

family_cisco = cisco_collection()
FAMILY = {platform: family for family in (family_cisco, platforms.eos_audit.FAMILY, platforms.junos_audit.FAMILY)
          if family is not None for platform in family.SSH_STEPS}
EXEC_PLATFORMS = frozenset(FAMILY)


def _optional(platform, name):
    return getattr(FAMILY[platform], name, None)


def unterminated(platform, tree):
    """The line where the parser of the platform found the configuration cut or malformed; None if nowhere."""
    own = _optional(platform, "unterminated")
    return tree.unterminated if own is None else own(tree)


def _frame(platform, text, tree):
    data = text.lstrip("\n \t")
    if not text.endswith("\n"):
        return False
    if unterminated(platform, tree) is not None:
        return False
    return FAMILY[platform].frame(platform, data, tree)


def _run_auxiliary(step, platform, tree, answers):
    if step.section in ("privilege", "session role"):
        return True
    return FAMILY[platform].auxiliary(step, tree, answers)


# A complete snapshot read in a session whose full role the device reports, with a readable
# software version and the documented end of the output, proves the defaults the device does not print.
def _session_full(platform, answers, login):
    """Whether the device reports a full role for the session that read the snapshot."""
    return FAMILY[platform].session_full(answers.get("session role", ""), login)


def _documented_end(platform, text):
    own = _optional(platform, "documented_end")
    return True if own is None else own(text)  # NX-OS and EOS endings are checked at collection.


def _verified_exec(platform, tree, text, login, answers):
    if not isinstance(login, str) or not login:
        return False
    known = FAMILY[platform].verified(platform, tree, text)
    return bool(known) and _documented_end(platform, text) and _session_full(platform, answers, login)


def _section_visibility(platform, tree, auxiliary, answers, text="", login=None):
    sections = dict.fromkeys(tree.sections, SectionVisibility(VISIBLE, "content"))
    proven = _verified_exec(platform, tree, text, login, answers)
    if proven:
        sections = dict.fromkeys(platforms.PLATFORMS[platform].parser.SECTIONS | tree.sections,
                                 SectionVisibility(VISIBLE, "verified-profile"))
    own = _optional(platform, "visibility")
    if own is not None:
        own(platform, tree, answers, proven, sections)
    sections.update(auxiliary)
    return sections


def _exec_identity(platform, inventory_platform, tree, text):
    # A shared catalog name alone cannot distinguish IOS from XE or Junos from ELS.
    spec = MANIFEST.get(inventory_platform)
    if spec is None and inventory_platform == platform:
        aliases = platforms.PLATFORMS[platform].aliases
        spec = MANIFEST.get(aliases[0]) if len(aliases) == 1 else None
    if spec is None or spec.auditor != platform:
        return None
    own = _optional(platform, "identity")
    if own is not None:
        return own(spec, text)
    versions = [item.tokens[1] for item in tree.matching("version") if len(item.tokens) > 1
                and (_optional(platform, "FLAT_STATEMENTS") or (item.mode == "set" and not item.parents))]
    version = versions[0] if len(versions) == 1 and re.fullmatch(r"[0-9][A-Za-z0-9_.()+:-]{0,95}", versions[0]) else None
    return device_identity(spec.os, version)


def _collect_exec(device, platform, inventory_platform, steps, source, login, clock, execute):
    parser = platforms.PLATFORMS[platform].parser
    known_end = _optional(platform, "known_end")
    events, auxiliary, answers = [], {}, {}
    tree = None
    for step in steps:
        if not step.snapshot and not _run_auxiliary(step, platform, tree, answers):
            continue
        started = moment(clock)
        data, answer, reason = read_exec(execute, step.command,
                                          configuration=step.snapshot or step.section == "inheritance")
        if not reason and step.snapshot:
            parsed = parser.parse(answer)
            if not _frame(platform, answer, parsed):
                reason = "truncated"
            elif known_end is not None and not known_end(platform, answer):
                reason = "unknown-end-format"
            else:
                tree, text = parsed, answer
        if not reason and step.section == "inheritance":
            joined = FAMILY[platform].joined(tree, answer, lambda text, inherited: _frame(platform, text, inherited))
            if joined is None:
                reason = "truncated"
            else:
                tree = joined
        event = finished(device, "%s %s" % (source, step.command), started, clock,
                          hashlib.sha256(data).hexdigest(), len(data),
                          OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH)
        events.append(event)
        if step.snapshot:
            if reason in ("pager", "truncated", "unknown-end-format"):
                snapshot = incomplete_ssh(device, platform, inventory_platform, source, login, reason, event)
                return snapshot, tuple(events)
            if reason:
                raise CollectError("%s: %s" % (step.command, reason), event, events)
            collected_at = event.finished_at
        else:
            if not reason:
                answers[step.section] = answer
            auxiliary[step.section] = _auxiliary_visibility(reason)
    sections = _section_visibility(platform, tree, auxiliary, answers, text, login)
    identity = _exec_identity(platform, inventory_platform, tree, text)
    metadata = SnapshotMetadata(inventory_platform, sections, answers, complete=True, tree=tree, identity=identity)
    body = text.encode("utf-8")
    return Snapshot(device, platform, CHANNEL_SSH, source, hashlib.sha256(body).hexdigest(),
                    len(body), collected_at, login, text, metadata), tuple(events)
