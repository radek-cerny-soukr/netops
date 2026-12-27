"""Linux steps of the Auditor's SSH collector: the fixed read sequence and the redacted snapshot built from its answers.

The Auditor's collector (collect.collect_ssh) reaches this module through the registry (lx_layer("audit.linux_collect"))
and passes its platform key at call time; a failed collection is an api.CollectError (the Auditor converts it).
"""
from __future__ import annotations

import hashlib

from netops_core import ssh
from netops_core.api import CollectError
from netops_core.domain_schema import SSHStep
from netops_core.platforms import device_identity
from netops_core.rules import SnapshotMetadata
from netops_core.session import SessionError
from netops_core.ssh_collection import (
    CHANNEL_SSH, EMPTY_SHA256, OUTCOME_FAILED, OUTCOME_OK, Snapshot, finished, incomplete_ssh, moment, ssh_failure,
)

from . import l1_linux

# One fixed read-only command per source (l1_linux.SOURCES), run in the C locale; none of them is a
# configuration dump.
SSH_STEPS = tuple(SSHStep(l1_linux.remote_command(name), section=name) for name in l1_linux.SOURCES)


def _read_order(steps):
    """Sample the clock after DNF metadata, keeping the approved steps and snapshot order intact."""
    order = list(steps)
    names = [step.section for step in order]
    if "clock" in names and "dnf-lists" in names:
        clock = order.pop(names.index("clock"))
        names.remove("clock")
        order.insert(names.index("dnf-lists") + 1, clock)
    return order


def _collect_linux(device, inventory_platform, steps, source, login, clock, execute, platform) -> tuple:
    """Run the fixed Linux reads and build a redacted snapshot (l1_linux).

    A non-zero exit status is part of the answer: the snapshot keeps it with the class of the
    standard error, never its text. A refused required read creates no audit; a timeout or the
    byte budget leaves an incomplete snapshot.
    """
    events, blocks = [], {}
    fedora = False
    for step in _read_order(steps):
        if step.section in l1_linux.FEDORA_SOURCES and not fedora:
            continue
        started = moment(clock)
        request = "%s %s" % (source, step.command)
        try:
            result = execute(step.command)
        except (ssh.SshError, SessionError) as error:
            reason = ssh_failure(error)
            event = finished(device, request, started, clock, EMPTY_SHA256, 0, OUTCOME_FAILED, CHANNEL_SSH)
            events.append(event)
            if reason in ("output-limit", "timeout"):
                return incomplete_ssh(device, platform, inventory_platform, source, login, reason,
                                       event), tuple(events)
            raise CollectError("%s: %s" % (request, reason), event, events) from None
        try:
            text = result.stdout.decode("utf-8").replace("\r\n", "\n")
        except UnicodeDecodeError:
            event = finished(device, request, started, clock, EMPTY_SHA256, 0, OUTCOME_FAILED, CHANNEL_SSH)
            events.append(event)
            return incomplete_ssh(device, platform, inventory_platform, source, login, "invalid-utf8",
                                   event), tuple(events)
        accepted = result.rc in l1_linux.SOURCES[step.section][1]
        stderr = l1_linux.classify_stderr(result.rc, getattr(result, "stderr", b""))
        block = l1_linux.block(step.section, result.rc, stderr, text)
        body = block.partition("\n")[2].encode("utf-8")
        event = finished(device, request, started, clock, hashlib.sha256(body).hexdigest(), len(body),
                          OUTCOME_OK if accepted else OUTCOME_FAILED, CHANNEL_SSH)
        events.append(event)
        if step.section in l1_linux.REQUIRED and not accepted:
            raise CollectError("%s: the host refused a required read (exit status %s, %s); no audit was recorded"
                               % (request, result.rc, stderr), event, events)
        if l1_linux.has_marker(text):
            raise CollectError("%s: the answer holds a line that reads like a snapshot section header" % request,
                               event, events)
        blocks[step.section] = block
        if step.section == "os-release":
            fedora = l1_linux.os_release(text).get("ID") == "fedora"
    text = l1_linux.compose(blocks[step.section] for step in steps if step.section in blocks)
    try:
        tree = l1_linux.parse(text)
    except l1_linux.ParseError as error:
        raise CollectError("the Linux snapshot cannot be read: %s" % error, events[-1], events) from None
    identity = tree.identity
    auxiliary = {"identity": {"distribution": identity.distribution, "version": identity.version,
                              "family": identity.family, "kernel": identity.kernel}}
    metadata = SnapshotMetadata(inventory_platform, {}, auxiliary, complete=True, tree=tree,
                                identity=device_identity("linux", identity.version))
    body = text.encode("utf-8")
    return Snapshot(device, platform, CHANNEL_SSH, source, hashlib.sha256(body).hexdigest(), len(body),
                    events[-1].finished_at, login, text, metadata), tuple(events)
