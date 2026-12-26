"""The SSH collection shared by the Auditor and the Admin: one read-only session, its commands and the snapshot.

A role supplies the access (address, port, credential, host key) and the collection layer of the plugin, which
holds the order of the commands and the meaning of their answers. This module imports neither. Every refusal is a
:class:`netops_core.api.CollectError` with the channel events recorded so far; each role translates it into its own
error.
"""
from __future__ import annotations

import hashlib
import re
import sys
import time
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from functools import partial

from . import firmware_warnings, hostkey, legacy_ssh, prompt, ssh, transport_rest as rest, transport_ssh
from .api import CollectError, Family
from .audit_events import ChannelEvent
from .completeness import auxiliary_visibility
from .identity import image_banners
from .rules import SnapshotMetadata
from .session import SessionError
from .transport_ssh import (SSH_IDLE_TIMEOUT_SECONDS, SSH_MAX_RESPONSE_BYTES, SSH_PORT, SSH_TIMEOUT_SECONDS,
                            field as answer_field)

CHANNEL_FILE = "file"
CHANNEL_SSH = "ssh"
OUTCOME_OK = "ok"
OUTCOME_FAILED = "failed"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
EXOS = "exos"
# The platforms of the SSH collection in the order a refusal names them.
SSH_PLATFORMS = ("fortios", EXOS, "cisco-ios", "cisco-nxos", "arista-eos", "fortiadc", "fortiswitch",
                 "fabric-engine", "ruckus", "juniper-junos", "linux")


@dataclass(frozen=True)
class Snapshot:
    device: str
    platform: str
    channel: str
    source: str
    sha256: str = field(repr=False)
    size_bytes: int
    collected_at: str
    profile: str
    text: str = field(repr=False)
    metadata: SnapshotMetadata | None = field(default=None, repr=False)


def moment(clock):
    return rest.moment(clock)


def finished(
    device: str,
    request: str,
    started_at: str,
    clock,
    digest: str,
    size: int,
    outcome: str,
    channel: str = CHANNEL_FILE,
) -> ChannelEvent:
    finished_at = moment(clock)
    if finished_at < started_at:
        finished_at = started_at
    return ChannelEvent(
        device=device,
        channel=channel,
        request=request,
        response_sha256=digest,
        response_bytes=size,
        started_at=started_at,
        finished_at=finished_at,
        outcome=outcome,
    )


ANSI = re.compile(r"\[[0-9;]*[A-Za-z]")
PAGER = re.compile(r"(?:^|[\r\n]) *--[ \t]*More[ \t]*--(?=[ \t]*(?:[\r\n\x08]|$))", re.I | re.M)
UNAVAILABLE = re.compile(r"^(?:% (?:Invalid input|Incomplete command|Ambiguous command|Invalid command)"
                         r"|(?:syntax error|unknown command|invalid command)\b)", re.I)
DENIED = re.compile(r"^(?:(?:% )?(?:permission denied|access denied|authorization failed"
                    r"|command authorization failed|not authorized)|Cmd exec error\.|"
                    r"Line has invalid autocommand|error: (?:permission|access) denied)", re.I)
JUNOS_PROMPT = re.compile(r"[\w.-]+@[\w.:-]+>")


def described(value, field) -> str:
    if field == "output" and value == "more":
        return "'more'"
    return "an unrecognized value (%d bytes)" % len(value.encode("utf-8", "replace"))


def ssh_source(login, address, port) -> str:
    if port == SSH_PORT:
        return "%s@%s" % (login, address)
    return "%s@%s:%s" % (login, address, port)


def _ssh_step(device, request, command, clock, required, execute, *, exos_read_only=False) -> tuple:
    started_at = moment(clock)

    def failed(digest=EMPTY_SHA256, size=0):
        return finished(
            device, request, started_at, clock, digest, size, OUTCOME_FAILED, CHANNEL_SSH
        )

    try:
        result = execute(command)
    except (ssh.SshError, SessionError) as error:
        raise CollectError("%s: %s" % (request, error), failed()) from None
    data = bytes(result.stdout)
    # EXOS may put the SSH login banner on stderr, separately from this device reply.
    if (exos_read_only and result.rc == 254
            and data.strip() == b"This user does not have permissions for this command."):
        return data, failed(hashlib.sha256(data).hexdigest(), len(data)), "permission-denied"
    if result.rc != 0:
        raise CollectError(
            "%s ended with exit status %s; the auditor reads a snapshot only from a command"
            " that reported success" % (request, result.rc),
            failed(),
        )
    digest = hashlib.sha256(data).hexdigest()
    if required and not data:
        raise CollectError("%s returned an empty answer" % request, failed(digest, len(data)))
    return data, finished(
        device, request, started_at, clock, digest, len(data), OUTCOME_OK, CHANNEL_SSH
    ), ""


def incomplete_ssh(device, platform, inventory_platform, source, login, reason, event):
    return Snapshot(device, platform, CHANNEL_SSH, source, event.response_sha256,
                    event.response_bytes, event.finished_at, login, "",
                    SnapshotMetadata(inventory_platform, integrity_reason=reason))


def ssh_failure(error):
    if isinstance(error, SessionError):
        return {"output_limit": "output-limit", "page_limit": "pager", "idle_timeout": "timeout",
                "command_timeout": "timeout", "timeout": "timeout", "auth": "authentication-failed"
                }.get(error.code, "transport-error")
    if isinstance(error, ssh.OutputLimitError):
        return "output-limit"
    if error.rc == ssh.CLIENT_FAILURE_CODE and ssh.reason(error.final) in (ssh.AUTH_REFUSED, ssh.AUTH_UNSUPPORTED):
        return "authentication-failed"
    return "timeout" if re.search(r"timeout|within|idle", str(error), re.I) else "transport-error"


def read_exec(execute, command, *, configuration=False, clean_stderr=False):
    try:
        result = execute(command)
    except (ssh.SshError, SessionError) as error:
        return b"", "", ssh_failure(error)
    data = result.stdout
    if getattr(result, "refusal", None) == "device_cli_error":
        # The Fortinet session drops the refusal text; only its class is kept. FortiOS words a
        # path outside the access profile like a path the device lacks, so the cause is open.
        return data, "", "command-rejected"
    try:
        answer = data.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    except UnicodeDecodeError:
        return data, "", "invalid-utf8"
    stdout = [line.strip() for line in answer.split("\n") if line.strip()]
    # Device diagnostics may echo arbitrary secrets. Only classify their shape.
    error_lines = result.stderr.decode("utf-8", "replace").splitlines()
    first = next((line for line in stdout if line != "> " + command), "")
    if not configuration or not first.startswith(("Building configuration", "!", "set ", "## ", "inactive:")):
        error_lines.extend(stdout)
    if PAGER.search(ANSI.sub("", answer)) or "\x08" in answer:
        return data, "", "pager"
    if any(DENIED.match(line.strip()) for line in error_lines):
        return data, "", "permission-denied"
    if any(UNAVAILABLE.match(line.strip()) for line in error_lines):
        return data, "", "command-unavailable"
    if result.rc or clean_stderr and result.stderr.strip():
        return data, "", "transport-error"
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r", answer):
        return data, "", "truncated"
    if command.startswith("show configuration |") and stdout and JUNOS_PROMPT.fullmatch(stdout[-1]):
        answer = answer.rstrip().rpartition("\n")[0] + "\n"
    return data, answer, ""


@dataclass(frozen=True)
class Channel:
    """An open collection: `execute` runs one command within the shared time and byte budget."""

    execute: Callable
    source: str
    login: str | None
    clock: Callable
    failed: Callable


@contextmanager
def open_channel(device, platform, address, port, credential, host_key_fingerprint, first_command, *,
                 legacy_ssh_profile=None, timeout=SSH_TIMEOUT_SECONDS, max_response_bytes=SSH_MAX_RESPONSE_BYTES,
                 run=None, keyscan=None, now=None, host_key=None, separate_log=False, before_open=None, session=None):
    """Verify the pinned host key and yield the Channel. `platform` names the device in firmware warnings; an
    enrolled `host_key` replaces the key scan; `separate_log` keeps client messages apart from the answers; every
    command runs in the connection of `session` (ssh.command_session) when the caller has one."""
    remaining = rest.checked_budget(max_response_bytes)
    seconds = rest.checked_timeout(timeout)
    rest.checked_credential(credential)
    try:
        profile = legacy_ssh.checked(legacy_ssh_profile)
    except legacy_ssh.LegacySshError as error:
        raise CollectError(str(error)) from None
    login = getattr(credential, "login", None)
    source = ssh_source(login, address, port)
    clock = rest.clock(now)
    started_at = moment(clock)

    def failed():
        return finished(
            device,
            "%s %s" % (source, first_command),
            started_at,
            clock,
            EMPTY_SHA256,
            0,
            OUTCOME_FAILED,
            CHANNEL_SSH,
        )

    deadline = time.monotonic() + seconds
    with ExitStack() as stack:
        readback_session = None
        try:
            if host_key is not None:
                # ExtremeXOS too: the scan asks one key type per ssh-keyscan connection, and a switch with only an
                # RSA host key logs every other type as a failed key exchange (exsshd.RejctConnKeyExchgFail,
                # measured on X435-8P-4S); the enrolled key builds the known-hosts line without contacting it.
                host_key_line = hostkey.pinned_line(address, port, host_key_fingerprint, host_key)
            else:
                host_key_line = hostkey.scan(
                    address, port, host_key_fingerprint, seconds, run=keyscan, legacy=profile
                )
        except hostkey.HostKeyError as error:
            raise CollectError(str(error), failed()) from None

        def execute(command, *, readback=False):
            nonlocal remaining, readback_session
            if remaining <= 0:
                raise ssh.OutputLimitError()
            available = deadline - time.monotonic()
            if available <= 0:
                raise ssh.SshError("SSH collection timeout")
            idle = min(available, SSH_IDLE_TIMEOUT_SECONDS)
            try:
                if before_open is not None:
                    before_open()
                if readback and readback_session is None:
                    try:
                        readback_session = stack.enter_context(ssh.command_session(
                            remaining=lambda: deadline - time.monotonic(),
                        ))
                    except OSError:
                        raise ssh.SshError("cannot open SSH readback session") from None
                result = ssh.run_command(
                    address, port, login, credential, host_key_line, command, legacy_ssh=profile,
                    timeout_seconds=available, idle_timeout_seconds=idle, capture_max_bytes=remaining,
                    suppress_login_banner=separate_log or readback,
                    separate_client_log=separate_log or readback, session=readback_session if readback else session,
                    run=run,
                )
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
                firmware_warnings.observe_cli(device, platform, command, result.rc, result.stdout)
            return result

        yield Channel(execute, source, login, clock, failed)


def _collect_steps(layer, device, platform, opened, exos_intent) -> tuple:
    source, login, clock, execute = opened.source, opened.login, opened.clock, opened.execute
    execute_readback = partial(execute, readback=True)
    services = sys.modules[__name__]
    events, payload, taken, marked = [], b"", None, False
    answers, visibility = {}, {}
    exos_operational_readbacks = platform == EXOS and (
        exos_intent.get("compare_saved") is True or bool(layer.exos_readback.poe_ports(exos_intent))
    )
    for step in layer.SSH_STEPS:
        if platform == EXOS and step.section == "model":
            version = answers.get("version", "")
            # the release numbers of the image banners (the Core identity interface): one, and no model in them
            releases = {banner.number for banner in image_banners(Family.EXTREME, version) if banner.number}
            if len(releases) != 1 or layer.MODEL.search(version):
                continue
        request = "%s %s" % (source, transport_ssh.checked_command(step.command))
        if step.section and not step.snapshot:
            started = moment(clock)
            data, answer, reason = read_exec(execute, step.command)
            events.append(finished(device, request, started, clock, hashlib.sha256(data).hexdigest(), len(data),
                                    OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH))
            if not reason:
                answers[step.section] = answer
            visibility[step.section] = auxiliary_visibility(reason)
            continue
        exos_read_only = step.snapshot and exos_operational_readbacks
        try:
            data, event, reason = _ssh_step(device, request, step.command, clock, step.snapshot, execute,
                                            exos_read_only=exos_read_only)
        except CollectError as error:
            raise CollectError(str(error), error.event, tuple(events) + (error.event,)) from None
        if reason:
            snapshot = incomplete_ssh(device, platform, platform, source, login, reason, event)
            events.append(event)
            if exos_read_only and reason == "permission-denied":
                auxiliary = {}
                layer.readbacks(device, source, clock, execute_readback, exos_intent, answers, visibility,
                                auxiliary, events, services)
                snapshot = replace(snapshot, metadata=replace(snapshot.metadata, sections=visibility,
                                                               auxiliary=auxiliary))
            return snapshot, tuple(events)
        if step.field:
            answer = data.decode("utf-8", "replace")
            if step.prompt:
                answer = prompt.cleaned(answer, platform)
            seen = answer_field(answer, step.field)
            refused = replace(event, outcome=OUTCOME_FAILED)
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
        marker = opened.failed()
        raise CollectError(
            "platform %r has no step that takes a snapshot" % (platform,), marker, tuple(events) + (marker,)
        )
    try:
        text = payload.decode("utf-8")
        if marked:
            text = prompt.cleaned(text, platform)
    except UnicodeDecodeError as error:
        refused = replace(taken, outcome=OUTCOME_FAILED)
        raise CollectError(
            "snapshot is not valid UTF-8 (%s): %s" % (source, error.reason),
            refused,
            tuple(refused if item is taken else item for item in events),
        )
    body = text.encode("utf-8")
    snapshot = Snapshot(
        device=device,
        platform=platform,
        channel=CHANNEL_SSH,
        source=source,
        sha256=hashlib.sha256(body).hexdigest(),
        size_bytes=len(body),
        collected_at=taken.finished_at,
        profile=login,
        text=text,
    )
    if platform == EXOS:
        metadata = layer.metadata(text, answers, services, EXOS)
        auxiliary = {}
        if metadata.complete:
            layer.readbacks(device, source, clock, execute_readback, exos_intent, answers, visibility,
                            auxiliary, events, services)
        snapshot = replace(snapshot, metadata=replace(metadata, sections={**metadata.sections, **visibility},
                                                       auxiliary=auxiliary))
    return snapshot, tuple(events)


def collect_ssh(layers, device, platform, address, port, credential, host_key_fingerprint, *, legacy_ssh=None,
                timeout=SSH_TIMEOUT_SECONDS, run=None, keyscan=None, now=None, host_key=None, inventory_platform=None,
                max_response_bytes=SSH_MAX_RESPONSE_BYTES, exos_intent=None, session=None) -> tuple:
    """Collect a snapshot with the steps of the platform's plugin layer (`layers`: platform -> layer module), in the
    connection of `session` when the caller already has one."""
    rest.checked_text("device", device)
    transport_ssh.checked_platform(platform, dict.fromkeys(SSH_PLATFORMS, ()))
    layer = layers.get(platform)
    if layer is None:
        raise CollectError("platform %r has no step that takes a snapshot" % (platform,))
    with open_channel(device, inventory_platform or platform, address, port, credential, host_key_fingerprint,
                      layer.SSH_STEPS[0].command, legacy_ssh_profile=legacy_ssh, timeout=timeout,
                      max_response_bytes=max_response_bytes, run=run, keyscan=keyscan, now=now,
                      host_key=host_key, session=session, separate_log=session is not None) as opened:
        return _collect_steps(layer, device, platform, opened, exos_intent or {})
