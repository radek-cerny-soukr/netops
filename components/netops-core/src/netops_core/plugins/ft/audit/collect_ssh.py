"""FortiOS configuration backup over SSH (one pinned Fortinet session, fixed read-only steps).

The argument checks and the field reader are the Core module :mod:`netops_core.transport_ssh`; the
session is :func:`netops_core.session.fortinet_session`. This module adds the FortiOS steps, the
rules for an incomplete answer (output limit, timeout, pager) and the snapshot with its metadata.
Every refusal is an :class:`netops_core.api.CollectError` carrying the channel events recorded so
far; the Auditor translates it into its own error with the same events. Snapshot, channel event,
the event clock and the SSH bookkeeping come from the host services (``host.collect``), the typed
metadata from :mod:`fortios_audit`. The reads of the auxiliary sections are done by the callables
the role passes in (``read_exec``, ``auxiliary_visibility``, ``described``): they serve every
device family and stay in the role.
"""
from __future__ import annotations

import hashlib
import time
import types
from contextlib import ExitStack
from dataclasses import replace

from ..identity import firmware_fortinet
from ..identity.fortios import fortios_config_identity
from netops_core import firmware_warnings, hostkey, prompt, ssh, transport_rest as rest, transport_ssh as tssh
from netops_core import legacy_ssh as legacy
from netops_core.api import CollectError
from netops_core.host import AuditorHost
from netops_core.transport_session import SessionError

from ..identity.dialog import FORTINET_LOGIN_SECONDS, fortinet_session
from . import fortios_audit

PLATFORM_FORTIOS = "fortios"
SOFT_REASONS = ("output-limit", "timeout", "pager")


def fortios_delegated_target_allowed(record, section, credential, channel_ssh) -> bool:
    """Delegation uses fixed SSH commands and a directly enrolled key (the FortiOS case of the check).

    The refusal text names every supported family, so the role that knows them builds it.
    """
    return not (section.channel != channel_ssh or not record.host_key or record.legacy_ssh or credential is None)


def incomplete_ssh(host: AuditorHost, device, platform, inventory_platform, source, login, reason, event):
    collect = host.collect
    return collect.Snapshot(device, platform, collect.CHANNEL_SSH, source, event.response_sha256,
                            event.response_bytes, event.finished_at, login, "",
                            host.platforms.SnapshotMetadata(inventory_platform, integrity_reason=reason))


def fortios_ssh_step(host: AuditorHost, device, request, command, clock, required, execute) -> tuple:
    """One command of a FortiOS snapshot read: (data, event, reason); a soft reason ends the read incomplete."""
    collect = host.collect
    started_at = collect.moment(clock)

    def failed(digest=collect.EMPTY_SHA256, size=0):
        return collect.finished(
            device, request, started_at, clock, digest, size, collect.OUTCOME_FAILED, collect.CHANNEL_SSH
        )

    try:
        result = execute(command)
    except (ssh.SshError, SessionError) as error:
        reason = collect.ssh_failure(error)
        if reason in SOFT_REASONS:
            return b"", failed(), reason
        raise CollectError("%s: %s" % (request, error), failed()) from None
    data = bytes(result.stdout)
    if result.rc != 0:
        raise CollectError(
            "%s ended with exit status %s; the auditor reads a snapshot only from a command"
            " that reported success" % (request, result.rc),
            failed(),
        )
    digest = hashlib.sha256(data).hexdigest()
    if required and not data:
        raise CollectError("%s returned an empty answer" % request, failed(digest, len(data)))
    return data, collect.finished(
        device, request, started_at, clock, digest, len(data), collect.OUTCOME_OK, collect.CHANNEL_SSH
    ), ""


def collect_fortios_steps(host: AuditorHost, device, platform, steps, source, login, clock, failed, execute,
                          read_exec, auxiliary_visibility, described) -> tuple:
    """Run the FortiOS steps, build the snapshot and its metadata (the FortiOS branch of the step loop)."""
    collect = host.collect
    events, payload, taken, marked = [], b"", None, False
    answers, visibility = {}, {}
    for step in steps:
        request = "%s %s" % (source, tssh.checked_command(step.command))
        if step.section and not step.snapshot:
            started = collect.moment(clock)
            data, answer, reason = read_exec(execute, step.command)
            events.append(collect.finished(
                device, request, started, clock, hashlib.sha256(data).hexdigest(), len(data),
                collect.OUTCOME_FAILED if reason else collect.OUTCOME_OK, collect.CHANNEL_SSH))
            if not reason:
                answers[step.section] = answer
            visibility[step.section] = auxiliary_visibility(reason)
            continue
        try:
            data, event, reason = fortios_ssh_step(host, device, request, step.command, clock, step.snapshot,
                                                   execute)
        except CollectError as error:
            raise CollectError(str(error), error.event, tuple(events) + (error.event,)) from None
        if reason:
            snapshot = incomplete_ssh(host, device, platform, platform, source, login, reason, event)
            events.append(event)
            return snapshot, tuple(events)
        if step.field:
            answer = data.decode("utf-8", "replace")
            if step.prompt:
                answer = prompt.cleaned(answer, platform)
            seen = tssh.field(answer, step.field)
            refused = replace(event, outcome=collect.OUTCOME_FAILED)
            if seen is None:
                raise CollectError(
                    "cannot read %s of %s from %r" % (step.field, source, step.command),
                    refused,
                    tuple(events) + (refused,),
                )
            if seen != step.expect:
                raise CollectError(
                    "%s reports %s %s instead of %r; the auditor does not change device"
                    " configuration - %s"
                    % (source, step.field, described(seen, step.field), step.expect, step.remedy),
                    refused,
                    tuple(events) + (refused,),
                )
        events.append(event)
        if step.snapshot:
            payload, taken, marked = data, event, step.prompt
    if taken is None:
        marker = failed()
        raise CollectError(
            "platform %r has no step that takes a snapshot" % (platform,), marker, tuple(events) + (marker,)
        )
    try:
        text = payload.decode("utf-8")
        if marked:
            text = prompt.cleaned(text, platform)
    except UnicodeDecodeError as error:
        refused = replace(taken, outcome=collect.OUTCOME_FAILED)
        raise CollectError(
            "snapshot is not valid UTF-8 (%s): %s" % (source, error.reason),
            refused,
            tuple(refused if item is taken else item for item in events),
        )
    firmware_fortinet.observe_fortios_config(device, text)
    body = text.encode("utf-8")
    snapshot = collect.Snapshot(
        device=device,
        platform=platform,
        channel=collect.CHANNEL_SSH,
        source=source,
        sha256=hashlib.sha256(body).hexdigest(),
        size_bytes=len(body),
        collected_at=taken.finished_at,
        profile=login,
        text=text,
    )
    metadata = fortios_audit.snapshot_metadata(snapshot, answers, visibility, host=host)
    snapshot = replace(snapshot, metadata=replace(metadata, identity=fortios_config_identity(text)))
    return snapshot, tuple(events)


def collect_fortios_ssh(
    device,
    address,
    port,
    credential,
    host_key_fingerprint,
    legacy_ssh=None,
    timeout=tssh.SSH_TIMEOUT_SECONDS,
    now=None,
    *,
    host: AuditorHost,
    read_exec,
    auxiliary_visibility,
    described,
    host_key=None,
    session=None,
    inventory_platform=None,
    max_response_bytes=tssh.SSH_MAX_RESPONSE_BYTES,
    before_open=None,
) -> tuple:
    """Collect a FortiOS snapshot over SSH, optionally borrowing the caller's pinned FortiOS session.

    The caller retains ownership of an open session and supplies the matching target and credential
    metadata. Otherwise Core verifies the enrolled key before opening a FortiOS session. The caller
    has checked ``device`` and the platform.
    """
    collect = host.collect
    platform = PLATFORM_FORTIOS
    steps = fortios_audit.SSH_STEPS
    remaining = rest.checked_budget(max_response_bytes)
    seconds = rest.checked_timeout(timeout)
    rest.checked_credential(credential)
    try:
        profile = legacy.checked(legacy_ssh)
    except legacy.LegacySshError as error:
        raise CollectError(str(error)) from None
    login = getattr(credential, "login", None)
    source = collect.ssh_source(login, address, port)
    clock = rest.clock(now)
    started_at = collect.moment(clock)

    def failed():
        return collect.finished(
            device,
            "%s %s" % (source, steps[0].command),
            started_at,
            clock,
            collect.EMPTY_SHA256,
            0,
            collect.OUTCOME_FAILED,
            collect.CHANNEL_SSH,
        )

    deadline = time.monotonic() + seconds
    with ExitStack() as stack:
        try:
            if session is None:
                target = types.SimpleNamespace(
                    platform=platform, address=address, port=port, legacy_ssh=profile,
                    host_key_fingerprint=host_key_fingerprint, host_key=host_key,
                )
                if before_open is not None:
                    before_open()
                session = stack.enter_context(fortinet_session(
                    target, credential, connect_timeout_seconds=min(seconds, FORTINET_LOGIN_SECONDS),
                    timeout_seconds=seconds, idle_timeout_seconds=min(seconds, collect.SSH_IDLE_TIMEOUT_SECONDS),
                    capture_max_bytes=remaining,
                ))
        except hostkey.HostKeyError as error:
            raise CollectError(str(error), failed()) from None
        except SessionError as error:
            raise CollectError("%s %s: %s" % (source, steps[0].command, error), failed()) from None

        def execute(command):
            nonlocal remaining
            if remaining <= 0:
                raise ssh.OutputLimitError()
            available = deadline - time.monotonic()
            if available <= 0:
                raise ssh.SshError("SSH collection timeout")
            idle = min(available, collect.SSH_IDLE_TIMEOUT_SECONDS)
            try:
                result = session.run(command, timeout_seconds=available, idle_timeout_seconds=idle,
                                     capture_max_bytes=remaining, respect_session_limits=True)
            except SessionError as error:
                remaining -= error.transcript_bytes
                raise
            except ssh.SshError as error:
                remaining -= error.response_bytes
                raise
            used = getattr(result, "transcript_bytes", None)
            if used is None:
                used = len(result.stdout)
            remaining -= used
            if remaining < 0:
                raise ssh.OutputLimitError()
            if result.rc != 255:
                firmware_warnings.observe_cli(device, inventory_platform or platform, command, result.rc, result.stdout)
            return result

        return collect_fortios_steps(host, device, platform, steps, source, login, clock, failed, execute,
                                     read_exec, auxiliary_visibility, described)
