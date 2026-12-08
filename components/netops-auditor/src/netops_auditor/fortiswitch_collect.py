"""One SSH session on the FortiLink controller collects the fixed steps of one FortiSwitch.

The switch has no address and no pin of its own: the session is opened against the controller
(FortiGate) with the controller's pinned host key. The steps are :func:`fortiswitch_audit.ssh_steps`
in their order (identity and HA, the managed-switch record and the controller tables, then the
operational ``diagnose`` reads). Every step keeps the device's refusal text, so that
``Unknown action 0``, ``-61`` and ``-160`` stay apart, and no ``--More--`` marker is ever answered:
FortiOS 8.0.3 relays the switch's own pager inside ``diagnose`` answers and erases it itself.

Only the typed projection (:mod:`l1_fortiswitch`) leaves this module: ``Snapshot.text``,
``Snapshot.sha256`` and every :class:`collect.ChannelEvent` digest are computed from it (for an
event, from the part of the projection that its step contributes), never from a wire answer,
which carries ``ENC`` values and SNMP community names.

The builds of the controller (FortiOS, against the Core list of tested FortiOS builds) and of the
switch (against :data:`fortiswitch_audit.TESTED_SWITCH_FIRMWARE`) are reported as firmware
warnings of the collection result only; they never change findings, rule status or the score.
"""
from __future__ import annotations

import hashlib
import time
from contextlib import ExitStack

from netops_core import firmware_warnings, hostkey, ssh, tested
from netops_core.session import FORTINET_LOGIN_SECONDS, SessionError, fortinet_session

from . import fortiswitch_audit as audit
from . import l1_fortiswitch as l1
from .collect import (
    CHANNEL_SSH, EMPTY_SHA256, OUTCOME_FAILED, OUTCOME_OK, PLATFORM_FORTISWITCH, SSH_IDLE_TIMEOUT_SECONDS,
    ChannelEvent, CollectError, Snapshot, _finished, _moment, _ssh_failure, _ssh_source,
)
from .platforms import SnapshotMetadata


def _observe_firmware(device, controller, snapshot):
    """Firmware warnings of the collection: the controller build and the switch build, when untested."""
    if all(snapshot.fact(f"controller.{name}") is not None for name in ("model", "version", "build")):
        firmware_warnings.observe(controller or device, "fortios",
                                  "%s build%s" % (snapshot.fact("controller.version"), snapshot.fact("controller.build")),
                                  snapshot.fact("controller.model"))
    found = snapshot.fact("switch.firmware")
    version = None if found is None else "%s build%s" % (found["version"], found["build"])
    firmware_warnings.observe_tested(device, tested.support(
        "fortiswitch", version, audit.TESTED_SWITCH_FIRMWARE, model=None if found is None else found["model"]))


def collect_fortiswitch(device, target, credential, serial, *, known_switches=(), timeout, budget, clock,
                        before_open=None, session=None, inventory_platform=PLATFORM_FORTISWITCH, controller=None):
    """Collect one switch through its controller; returns ``(Snapshot, events)``.

    ``target`` is the controller (``platform`` fortios, address, port and its pin), ``serial``
    the validated FortiSwitch serial and ``known_switches`` the serials of the other switches
    of the inventory behind the same controller (LLDP evidence of inter-switch links).
    ``controller`` is the inventory name of the controller, the target of its firmware warning.
    """
    steps = audit.ssh_steps(serial)
    login = getattr(credential, "login", None)
    source = _ssh_source(login, target.address, target.port)
    deadline = time.monotonic() + timeout
    answers, trace = {}, []

    def events():
        snapshot = l1.project(answers, serial, known_switches=known_switches)
        classes = l1.steps(answers, serial)
        result = []
        for step, began, finished in trace:
            answer = classes.get(step.section)
            data = l1.step_projection(snapshot, step.section).text().encode("ascii")
            result.append(ChannelEvent(device, CHANNEL_SSH, "%s %s" % (source, step.command),
                                       hashlib.sha256(data).hexdigest(), len(data), began, max(began, finished),
                                       OUTCOME_OK if answer is not None and answer.complete else OUTCOME_FAILED))
        return snapshot, result

    def refused(message):
        _snapshot, collected = events()
        raise CollectError("%s: %s" % (source, message), collected[-1] if collected else None, collected)

    interrupted = ""
    with ExitStack() as stack:
        started = _moment(clock)
        try:
            if session is None:
                if before_open is not None:
                    before_open()
                session = stack.enter_context(fortinet_session(
                    target, credential, connect_timeout_seconds=min(timeout, FORTINET_LOGIN_SECONDS),
                    timeout_seconds=timeout, idle_timeout_seconds=min(timeout, SSH_IDLE_TIMEOUT_SECONDS),
                    capture_max_bytes=budget, max_pages=0,
                ))
        except (hostkey.HostKeyError, SessionError, ssh.SshError, OSError) as error:
            failed = _finished(device, "%s login" % source, started, clock, EMPTY_SHA256, 0, OUTCOME_FAILED,
                               CHANNEL_SSH)
            reason = "host-key-pin" if isinstance(error, hostkey.HostKeyError) else _ssh_failure(error)
            raise CollectError("%s login: %s" % (source, reason), failed, (failed,)) from None
        base = session.seen_bytes
        release = None
        for step in steps:
            if interrupted:
                break
            began = _moment(clock)
            left = deadline - time.monotonic()
            remaining = budget - (session.seen_bytes - base)
            try:
                if left <= 0:
                    raise SessionError("FortiSwitch collection timeout", code="timeout")
                if remaining <= 0:
                    raise SessionError("FortiSwitch collection byte budget", code="output_limit")
                result = session.run(step.command, timeout_seconds=left,
                                     idle_timeout_seconds=min(left, SSH_IDLE_TIMEOUT_SECONDS),
                                     capture_max_bytes=remaining, max_pages=0, respect_session_limits=True,
                                     keep_refusal=True, relayed_pager=True)
            except (SessionError, ssh.SshError) as error:
                reason = _ssh_failure(error)
                interrupted = reason if reason in audit.SESSION_REASONS else "transport-error"
                answers[step.section] = audit.failed(step.section, interrupted)
                trace.append((step, began, _moment(clock)))
                if step.identity:
                    # A session that ends in the identity step proves no controller: no audit.
                    refused("the controller identity is unverified (%s); no audit was recorded" % interrupted)
                continue
            # The session strips the echoed command; the transcript ends with the closing prompt.
            answers[step.section] = bytes(result.stdout) + (result.prompt or b"")
            trace.append((step, began, _moment(clock)))
            if result.prompt is None:
                interrupted = "truncated"
            answer = audit.classify(step.section, answers[step.section], serial=serial, controller_release=release)
            if step.identity:
                release = audit.release(answer.body) if answer.complete else None
                if release is None:
                    refused("the controller identity is unverified (%s); no audit was recorded"
                            % (answer.visibility.reason if not answer.complete else "no FortiGate version"))
            if step.section == audit.MANAGED_SWITCH and answer.complete and answer.empty:
                refused("the controller does not manage switch %s (switch-not-managed); no audit was recorded"
                        % serial)
    snapshot, collected = events()
    _observe_firmware(device, controller, snapshot)
    text = snapshot.text()
    data = text.encode("ascii")
    sections = {section: answer.visibility for section, answer in l1.steps(answers, serial).items()}
    metadata = SnapshotMetadata(inventory_platform, sections, complete=not interrupted, tree=snapshot)
    return Snapshot(device, PLATFORM_FORTISWITCH, CHANNEL_SSH, source, hashlib.sha256(data).hexdigest(), len(data),
                    collected[-1].finished_at if collected else _moment(clock), login, text, metadata), tuple(collected)
