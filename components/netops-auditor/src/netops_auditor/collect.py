from __future__ import annotations

import hashlib
import json
import re
import sys
import time
import types
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from functools import partial

from netops_core import completeness, exos_config, fabric_engine, firmware_warnings, hostkey, prompt, ssh
from netops_core import transport_rest as rest, transport_ssh
from netops_core.audit_events import ChannelEvent
from netops_core.completeness import COMPLETENESS_SECTION, auxiliary_visibility as _auxiliary_visibility
from netops_core.transport_ssh import (SSH_PORT, SSH_TIMEOUT_SECONDS, SSH_MAX_RESPONSE_BYTES, SSH_IDLE_TIMEOUT_SECONDS,
                                       field as _field)
from netops_core import legacy_ssh as legacy
from netops_core.ruckus_zoneflex import PLATFORM as ZONEFLEX_PLATFORM
from netops_core.platforms import MANIFEST, device_identity
from netops_core.port_protection import EXOS_PORT
from netops_core.session import SessionError

from . import exos_readback, l1_cli, l1_exos, l1_fabric_engine, l1_junos, l1_linux, l1_ruckus, platforms
from .platforms import (
    HIDDEN, INCOMPLETE, UNPROVEN, VISIBLE,
    SectionVisibility, SnapshotMetadata, SSHStep,
)
from .inputs import InputError, read_regular
from .plugin_host import CollectError, bind_collection, capability, converting, plugin_call

CHANNEL_FILE = "file"
CHANNEL_REST = "fortios-rest"
CHANNEL_SSH = "ssh"
PLATFORM_FORTIOS = "fortios"
PLATFORM_EXOS = "exos"
PLATFORM_FABRIC_ENGINE = "fabric-engine"
PLATFORM_FORTIADC = "fortiadc"
PLATFORM_FORTISWITCH = "fortiswitch"
PLATFORM_LINUX = "linux"
PLATFORM_RUCKUS = "ruckus"
OUTCOME_OK = "ok"
OUTCOME_FAILED = "failed"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
FORTIADC_MODULE_REQUIRED = "platform fortiadc needs its audit module, which is not installed"


def _plugin_query(platform, name, device, **request):
    return plugin_call(name, platform, dict(device=device, **request), target=device.strip(),
                       device=device, session=request.get("session"))


def fortiadc_failure(error, login):
    return plugin_call("fortiadc_failure", PLATFORM_FORTIADC, dict(error=error, login=login))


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


@converting()
def collect_file(device, platform, source, profile, now=None) -> tuple:
    rest.checked_text("device", device)
    rest.checked_text("platform", platform)
    rest.checked_text("source", source)
    rest.checked_text("profile", profile)
    clock = rest.clock(now)
    started_at = moment(clock)
    try:
        data = read_regular(source, MAX_SNAPSHOT_BYTES)
    except OSError as error:
        raise CollectError(
            "cannot read snapshot: %s" % error,
            finished(device, source, started_at, clock, EMPTY_SHA256, 0, OUTCOME_FAILED),
        )
    except InputError as error:
        raise CollectError(
            "cannot read snapshot %s: %s" % (source, error),
            finished(device, source, started_at, clock, EMPTY_SHA256, 0, OUTCOME_FAILED),
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CollectError(
            "snapshot is not valid UTF-8 (%s): %s" % (source, error.reason),
            finished(device, source, started_at, clock,
                      EMPTY_SHA256 if platform == PLATFORM_RUCKUS else hashlib.sha256(data).hexdigest(),
                      0 if platform == PLATFORM_RUCKUS else len(data), OUTCOME_FAILED),
        )
    if platform == PLATFORM_RUCKUS:
        try:
            text = l1_ruckus.parse(text).text()
        except l1_ruckus.ParseError as error:
            raise CollectError(str(error), finished(device, source, started_at, clock,
                                                     EMPTY_SHA256, 0, OUTCOME_FAILED)) from None
        data = text.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    event = finished(device, source, started_at, clock, digest, len(data), OUTCOME_OK)
    snapshot = Snapshot(
        device=device,
        platform=platform,
        channel=CHANNEL_FILE,
        source=source,
        sha256=digest,
        size_bytes=len(data),
        collected_at=event.finished_at,
        profile=profile,
        text=text,
    )
    return snapshot, event


@converting()
def collect_fortios_rest(device, host, credential, profile, tls_fingerprint=None,
                         timeout=rest.REST_TIMEOUT_SECONDS, max_response_bytes=rest.REST_MAX_BODY_BYTES,
                         opener=None, now=None) -> tuple:
    rest.checked_text("device", device)
    return _plugin_query(
        PLATFORM_FORTIOS, "collect_rest", device, address=host, credential=credential, profile=profile,
        tls_fingerprint=tls_fingerprint, timeout=timeout, max_response_bytes=max_response_bytes, opener=opener, now=now,
    )


RUNNING = "show running-config"
SNMP_USERS = SSHStep("show snmp user", section="snmp users")
JUNOS_CONFIG = "show configuration | display set | no-more"
JUNOS_INHERITANCE = "show configuration | display inheritance | display set | no-more"


SSH_STEPS = {
    PLATFORM_FORTIOS: capability("ssh_steps", PLATFORM_FORTIOS),
    PLATFORM_EXOS: (
        SSHStep(command="show configuration", snapshot=True, prompt=True),
        SSHStep("show version", section="version"),
        SSHStep("show switch", section="model"),
    ),
    "cisco-ios": (
        SSHStep(RUNNING, snapshot=True), SSHStep("show privilege", section="privilege"),
        SSHStep("show parser view", section="cli view"), SNMP_USERS,
        SSHStep("show ip ssh", section="ip ssh"),
    ),
    "cisco-nxos": (
        SSHStep(RUNNING, snapshot=True), SNMP_USERS, SSHStep("show nxapi", section="nxapi listener"),
        SSHStep("show user-account", section="session role"),
    ),
    "arista-eos": (SSHStep(RUNNING, snapshot=True), SNMP_USERS,
                   SSHStep("show users detail | json", section="session role")),
    # The FortiADC steps live in the mandatory fortiadc_audit module (identity, then the export).
    PLATFORM_FORTIADC: (),
    # The FortiSwitch steps live in fortiswitch_audit (one session on the FortiLink controller).
    PLATFORM_FORTISWITCH: (),
    PLATFORM_FABRIC_ENGINE: (),
    PLATFORM_RUCKUS: (),
    "juniper-junos": (
        SSHStep(JUNOS_CONFIG, snapshot=True), SSHStep(JUNOS_INHERITANCE, section="inheritance"),
        SSHStep("show cli authorization", section="session role"),
    ),
    # One fixed read-only command per source (l1_linux.SOURCES), run in the C locale; none of them is a
    # configuration dump.
    PLATFORM_LINUX: tuple(SSHStep(l1_linux.remote_command(name), section=name) for name in l1_linux.SOURCES),
}

SSH_PLATFORMS = tuple(SSH_STEPS)


def _described(value, field) -> str:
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


def _incomplete_ssh(device, platform, inventory_platform, source, login, reason, event):
    return Snapshot(device, platform, CHANNEL_SSH, source, event.response_sha256,
                    event.response_bytes, event.finished_at, login, "",
                    SnapshotMetadata(inventory_platform, integrity_reason=reason))


def check_delegated_target(record, section, credential) -> None:
    """Delegation uses fixed SSH commands and a directly enrolled key."""
    platform = platforms.catalog_key(record.platform)
    if platform == PLATFORM_RUCKUS:
        allowed_profiles = (None,) if record.platform == ZONEFLEX_PLATFORM else (None, "rsa-sha1")
        if (section.channel != CHANNEL_SSH or not record.host_key or record.legacy_ssh not in allowed_profiles
                or getattr(credential, "kind", None) != "password"):
            raise CollectError("Ruckus delegation requires pinned SSH, a supported SSH profile and an enrolled password")
        return
    if platform == PLATFORM_FORTIOS:
        allowed = plugin_call("fortios_delegated_target_allowed", platform,
                              dict(record=record, section=section, credential=credential, channel_ssh=CHANNEL_SSH))
    else:
        allowed = (platform in (PLATFORM_FABRIC_ENGINE, PLATFORM_LINUX) and section.channel == CHANNEL_SSH
                   and record.host_key and not record.legacy_ssh and credential is not None)
    if not allowed:
        raise CollectError("Delegation requires SSH on FortiOS, Fabric Engine, Linux, Ruckus Unleashed or "
                           "Ruckus ZoneFlex with a pinned public host key and an enrolled credential")


@converting()
def collect_ssh(
    device,
    platform,
    address,
    port,
    credential,
    host_key_fingerprint,
    legacy_ssh=None,
    timeout=SSH_TIMEOUT_SECONDS,
    run=None,
    keyscan=None,
    now=None,
    *,
    host_key=None,
    session=None,
    inventory_platform=None,
    max_response_bytes=SSH_MAX_RESPONSE_BYTES,
    exos_intent=None,
    fortiadc_tls_fingerprint=None,
    before_open=None,
    delegated=False,
    fortilink=None,
) -> tuple:
    """Collect over SSH, optionally borrowing the caller's pinned FortiOS session.

    The caller retains ownership of an open session and supplies the matching
    target and credential metadata. Otherwise Core verifies the enrolled key
    before opening a FortiOS session for the collection.

    Platform ``fortiswitch`` takes ``fortilink`` (``serial`` and ``known_switches``) and the
    address, port and pin of the switch's FortiLink controller, whose pin the switch inherits.
    """
    rest.checked_text("device", device)
    steps = transport_ssh.checked_platform(platform, SSH_STEPS)
    if platform == PLATFORM_FORTIADC:
        if not platforms.has_collector(platform):
            raise CollectError(FORTIADC_MODULE_REQUIRED)
        return _plugin_query(
            platform, "collect_ssh", device, address=address, port=port, credential=credential,
            host_key_fingerprint=host_key_fingerprint, host_key=host_key, legacy_ssh=legacy_ssh, timeout=timeout,
            session=session, max_response_bytes=max_response_bytes, now=now, tls_fingerprint=fortiadc_tls_fingerprint,
        )
    if platform == PLATFORM_FORTISWITCH:
        if fortilink is None:
            raise CollectError("platform fortiswitch is read through its FortiLink controller; name its serial")
        rest.checked_credential(credential)
        try:
            profile = legacy.checked(legacy_ssh)
        except legacy.LegacySshError as error:
            raise CollectError(str(error)) from None
        target = types.SimpleNamespace(platform=PLATFORM_FORTIOS, address=address, port=port, legacy_ssh=profile,
                                       host_key_fingerprint=host_key_fingerprint, host_key=host_key)
        return _plugin_query(
            platform, "collect_ssh", device, target=target, credential=credential, serial=fortilink.serial,
            known_switches=fortilink.known_switches, timeout=rest.checked_timeout(timeout),
            budget=rest.checked_budget(max_response_bytes), clock=rest.clock(now),
            before_open=before_open, session=session, inventory_platform=inventory_platform or PLATFORM_FORTISWITCH,
            controller=fortilink.controller,
        )
    if platform == PLATFORM_FORTIOS:
        return _plugin_query(
            platform, "collect_ssh", device, address=address, port=port, credential=credential,
            host_key_fingerprint=host_key_fingerprint, legacy_ssh=legacy_ssh, timeout=timeout, now=now,
            read_exec=_read_exec, auxiliary_visibility=_auxiliary_visibility, described=_described,
            host_key=host_key, session=session, inventory_platform=inventory_platform,
            max_response_bytes=max_response_bytes, before_open=before_open,
        )
    if platform == PLATFORM_RUCKUS:
        from .ruckus_collect import collect_unleashed
        from .ruckus_zoneflex_collect import collect_zoneflex
        rest.checked_credential(credential)
        inventory_platform = inventory_platform or "ruckus_unleashed"
        target = types.SimpleNamespace(platform=inventory_platform, address=address, port=port, legacy_ssh=legacy_ssh,
                                       host_key_fingerprint=host_key_fingerprint, host_key=host_key)
        adapter = collect_zoneflex if inventory_platform == ZONEFLEX_PLATFORM else collect_unleashed
        snapshot, events = adapter(device, target, credential, rest.checked_timeout(timeout),
                                   rest.checked_budget(max_response_bytes), rest.clock(now), before_open, inventory_platform)
        tree = snapshot.metadata.tree if snapshot.metadata else None
        fields = tree.section("identity") if tree is not None else None
        if not fields or not fields.get("version") or not fields.get("model"):
            return snapshot, events
        os = ZONEFLEX_PLATFORM if inventory_platform == ZONEFLEX_PLATFORM else "ruckus_unleashed"
        identity = device_identity(os, fields["version"], fields["model"])
        return replace(snapshot, metadata=replace(snapshot.metadata, identity=identity)), events
    if platform == PLATFORM_FABRIC_ENGINE:
        from .fabric_engine_collect import collect_fabric_engine
        rest.checked_credential(credential)
        target = types.SimpleNamespace(
            platform=fabric_engine.PLATFORM, address=address, port=port, legacy_ssh=legacy_ssh,
            host_key_fingerprint=host_key_fingerprint, host_key=host_key,
        )
        return collect_fabric_engine(device, target, credential, rest.checked_timeout(timeout),
                                     rest.checked_budget(max_response_bytes), rest.clock(now), before_open, delegated,
                                     inventory_platform or fabric_engine.PLATFORM)
    modern = platform in EXEC_PLATFORMS or platform == PLATFORM_LINUX
    remaining = rest.checked_budget(max_response_bytes)
    seconds = rest.checked_timeout(timeout)
    rest.checked_credential(credential)
    try:
        profile = legacy.checked(legacy_ssh)
    except legacy.LegacySshError as error:
        raise CollectError(str(error)) from None
    login = getattr(credential, "login", None)
    source = ssh_source(login, address, port)
    clock = rest.clock(now)
    started_at = moment(clock)

    def failed():
        return finished(
            device,
            "%s %s" % (source, steps[0].command),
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
            if platform in (PLATFORM_LINUX, PLATFORM_EXOS) and host_key is not None:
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
                if platform == PLATFORM_LINUX and before_open is not None:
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
                    suppress_login_banner=modern or readback,
                    separate_client_log=modern or readback, session=readback_session if readback else None,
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
                firmware_warnings.observe_cli(device, inventory_platform or platform, command, result.rc, result.stdout)
            return result

        if platform == PLATFORM_LINUX:
            return _collect_linux(device, inventory_platform or platform, steps, source, login, clock, execute)
        if modern:
            return _collect_exec(device, platform, inventory_platform or platform, steps,
                                 source, login, clock, execute)
        return _collect_ssh_steps(device, platform, steps, source, login, clock, failed, execute,
                                  exos_intent or {}, partial(execute, readback=True))


def _collect_linux(device, inventory_platform, steps, source, login, clock, execute) -> tuple:
    """Run the fixed Linux reads and build a redacted snapshot (l1_linux).

    A non-zero exit status is part of the answer: the snapshot keeps it with the class of the
    standard error, never its text. A refused required read creates no audit; a timeout or the
    byte budget leaves an incomplete snapshot.
    """
    events, blocks = [], []
    for step in steps:
        started = moment(clock)
        request = "%s %s" % (source, step.command)
        try:
            result = execute(step.command)
        except (ssh.SshError, SessionError) as error:
            reason = ssh_failure(error)
            event = finished(device, request, started, clock, EMPTY_SHA256, 0, OUTCOME_FAILED, CHANNEL_SSH)
            events.append(event)
            if reason in ("output-limit", "timeout"):
                return _incomplete_ssh(device, PLATFORM_LINUX, inventory_platform, source, login, reason,
                                       event), tuple(events)
            raise CollectError("%s: %s" % (request, reason), event, events) from None
        try:
            text = result.stdout.decode("utf-8").replace("\r\n", "\n")
        except UnicodeDecodeError:
            event = finished(device, request, started, clock, EMPTY_SHA256, 0, OUTCOME_FAILED, CHANNEL_SSH)
            events.append(event)
            return _incomplete_ssh(device, PLATFORM_LINUX, inventory_platform, source, login, "invalid-utf8",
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
        blocks.append(block)
    text = l1_linux.compose(blocks)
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
    return Snapshot(device, PLATFORM_LINUX, CHANNEL_SSH, source, hashlib.sha256(body).hexdigest(), len(body),
                    events[-1].finished_at, login, text, metadata), tuple(events)


def _collect_ssh_steps(device, platform, steps, source, login, clock, failed, execute, exos_intent,
                       execute_readback) -> tuple:
    events, payload, taken, marked = [], b"", None, False
    answers, visibility = {}, {}
    exos_operational_readbacks = platform == PLATFORM_EXOS and (
        exos_intent.get("compare_saved") is True or bool(exos_readback.poe_ports(exos_intent))
    )
    for step in steps:
        if platform == PLATFORM_EXOS and step.section == "model":
            version = answers.get("version", "")
            if len(set(EXOS_VERSION.findall(version))) != 1 or EXOS_MODEL.search(version):
                continue
        request = "%s %s" % (source, transport_ssh.checked_command(step.command))
        if step.section and not step.snapshot:
            started = moment(clock)
            data, answer, reason = _read_exec(execute, step.command)
            events.append(finished(device, request, started, clock, hashlib.sha256(data).hexdigest(), len(data),
                                    OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH))
            if not reason:
                answers[step.section] = answer
            visibility[step.section] = _auxiliary_visibility(reason)
            continue
        exos_read_only = step.snapshot and exos_operational_readbacks
        try:
            data, event, reason = _ssh_step(device, request, step.command, clock, step.snapshot, execute,
                                            exos_read_only=exos_read_only)
        except CollectError as error:
            raise CollectError(str(error), error.event, tuple(events) + (error.event,)) from None
        if reason:
            snapshot = _incomplete_ssh(device, platform, platform, source, login, reason, event)
            events.append(event)
            if exos_read_only and reason == "permission-denied":
                auxiliary = {}
                _exos_readbacks(device, source, clock, execute_readback, exos_intent, answers, visibility,
                                auxiliary, events)
                snapshot = replace(snapshot, metadata=replace(snapshot.metadata, sections=visibility,
                                                               auxiliary=auxiliary))
            return snapshot, tuple(events)
        if step.field:
            answer = data.decode("utf-8", "replace")
            if step.prompt:
                answer = prompt.cleaned(answer, platform)
            seen = _field(answer, step.field)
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
                    % (source, step.field, _described(seen, step.field), step.expect, step.remedy),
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
    if platform == PLATFORM_EXOS:
        metadata = _exos_metadata(text, answers)
        auxiliary = {}
        if metadata.complete:
            _exos_readbacks(device, source, clock, execute_readback, exos_intent, answers, visibility,
                            auxiliary, events)
        snapshot = replace(snapshot, metadata=replace(metadata, sections={**metadata.sections, **visibility},
                                                       auxiliary=auxiliary))
    return snapshot, tuple(events)


def _exos_readbacks(device, source, clock, execute, intent, answers, visibility, auxiliary, events):
    def capture(command, decode):
        started = moment(clock)
        data, answer, reason = _read_exec(execute, command, clean_stderr=True)
        value = None
        if not reason:
            value = decode(answer)
            if value is None:
                reason = "truncated"
        events.append(finished(device, f"{source} {command}", started, clock, hashlib.sha256(data).hexdigest(),
                                len(data), OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH))
        return value, reason

    def read(section, command, decode, values=auxiliary):
        value, reason = capture(command, decode)
        if not reason:
            values[section] = value
        visibility[section] = _auxiliary_visibility(reason)

    if intent.get("compare_saved") is True:
        if "model" not in visibility:
            read("model", "show switch", str, answers)
        config = exos_readback.selected_config(answers.get("model", ""))
        if config is None:
            visibility[exos_readback.SAVED] = visibility.get("model", _auxiliary_visibility("truncated"))
            if visibility[exos_readback.SAVED].state == VISIBLE:
                visibility[exos_readback.SAVED] = _auxiliary_visibility("truncated")
        else:
            read(exos_readback.SAVED, exos_config.counted_comparison_command(config),
                 lambda answer: exos_readback.saved_diff(answer, config))
    ports = [port for port in exos_readback.poe_ports(intent) if re.fullmatch(EXOS_PORT, port)]
    for port in sorted(ports)[:32]:
        read(exos_readback.poe_section(port), f"show inline-power info detail ports {port}",
             lambda answer: exos_readback.poe_admin_state(answer, port))


_EXOS_TERMINAL_MODULES = {
    "X435-8P-4S": "upm",
    "X440G2-12P-10G4": "vpex",
    # X670G2-48x-4q, ExtremeXOS 31.7.1.4-patch1-56: the live dump ends with the vpex header like X440-G2.
    "X670G2-48X-4Q": "vpex",
    "EXOS-VM": "vpex",
    # Universal hardware with Switch Engine 33.7.1.6-patch1-32: the 5320 dump ends with vpex, the 4220 dump with vsm.
    "5320-48T-8XE-SWITCHENGINE": "vpex",
    "4220-12P-4X-SWITCHENGINE": "vsm",
}


def _exos_metadata(text, answers):
    """A terminal module header proves that the preceding modules were printed to their ends."""
    if PAGER.search(text):
        return SnapshotMetadata(PLATFORM_EXOS, integrity_reason="pager")
    incomplete = SnapshotMetadata(PLATFORM_EXOS, integrity_reason="truncated")
    if not text.endswith("\n") or re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text):
        return incomplete
    try:
        tree = l1_exos.parse(text)
    except l1_exos.ParseError:
        return incomplete
    if (tree.unterminated_upm or tree.modules[:1] != ("devmgr",)
            or any(command.module == l1_exos.NO_MODULE for command in tree.commands)
            or any(EXOS_ERROR.match(command.text) or DENIED.match(command.text) for command in tree.active)):
        return incomplete
    version = answers.get("version", "")
    unknown_end = SnapshotMetadata(PLATFORM_EXOS, integrity_reason="unknown-end-format")
    if len(set(EXOS_VERSION.findall(version))) != 1:
        return unknown_end
    names = EXOS_MODEL.findall(version) or EXOS_MODEL.findall(answers.get("model", ""))
    if len({model.upper() for model in names}) != 1:
        return unknown_end
    last_module = _EXOS_TERMINAL_MODULES.get(names[0].upper())
    if last_module is None:
        return unknown_end
    if tree.last_module != last_module:
        return incomplete
    finished = (module for module in tree.modules if module != last_module)
    sections = dict.fromkeys(finished, SectionVisibility(VISIBLE, "verified-profile"))
    identity = device_identity(PLATFORM_EXOS, firmware_warnings.exos_version(version), names[0])
    return SnapshotMetadata(PLATFORM_EXOS, sections, complete=True, tree=tree, identity=identity)


EXEC_PLATFORMS = frozenset({"cisco-ios", "cisco-nxos", "arista-eos", "juniper-junos"})
ANSI = re.compile(r"\[[0-9;]*[A-Za-z]")
PAGER = re.compile(r"(?:^|[\r\n]) *--[ \t]*More[ \t]*--(?=[ \t]*(?:[\r\n\x08]|$))", re.I | re.M)
UNAVAILABLE = re.compile(r"^(?:% (?:Invalid input|Incomplete command|Ambiguous command|Invalid command)"
                         r"|(?:syntax error|unknown command|invalid command)\b)", re.I)
DENIED = re.compile(r"^(?:(?:% )?(?:permission denied|access denied|authorization failed"
                    r"|command authorization failed|not authorized)|Cmd exec error\.|"
                    r"Line has invalid autocommand|error: (?:permission|access) denied)", re.I)
JUNOS_PROMPT = re.compile(r"[\w.-]+@[\w.:-]+>")
IOS_HEADER = re.compile(r"Building configuration\.\.\.\s*\n\s*Current configuration\s*:\s*[1-9][0-9]* bytes[ \t]*\n")
EOS_HEADER = re.compile(r"! Command: show running-config(?: at line 1)?")


def _frame(platform, text, tree):
    data = text.lstrip("\n \t")
    if not text.endswith("\n"):
        return False
    if platform == "juniper-junos":
        return tree.malformed is None and bool(tree.statements or tree.hidden)
    if tree.unterminated is not None:
        return False
    if platform == "cisco-ios":
        header = IOS_HEADER.match(data)
        return (header is not None and data[header.end():].startswith("!\n")
                and data.rstrip().endswith("\nend") and completeness.has(tree, "version") and completeness.has(tree, "hostname"))
    if platform == "cisco-nxos":
        return (bool(data) and data.splitlines()[0].rstrip() == "!Command: show running-config"
                and all(completeness.has(tree, word) for word in ("version", "hostname", "interface")))
    data = data.removeprefix("> show running-config\n")
    return bool(data and EOS_HEADER.fullmatch(data.splitlines()[0].rstrip()) and data.rstrip().endswith("\nend"))


def _run_auxiliary(step, platform, tree, answers):
    if step.section in ("privilege", "session role"):
        return True
    if step.section == "ip ssh":
        return not tree.matching("ip", "ssh", "version")
    if step.section == "cli view":
        return "privilege" in answers
    if step.section == "nxapi listener":
        return completeness.has(tree, "feature", "nxapi") and not any(
            item.tokens[1:3] == ("http", "port") or item.tokens == ("nxapi", "http") and item.mode == "no"
            for item in tree.matching("nxapi")
        )
    if platform == "arista-eos":
        return any(item.mode == "set" and item.tokens[1:2] in (("user",), ("group",))
                   for item in tree.matching("snmp-server"))
    if step.section == "inheritance":
        return bool(tree.inheritance)
    return True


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


def _read_exec(execute, command, *, configuration=False, clean_stderr=False):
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


# A complete snapshot read in a session whose full role the device reports, with a readable
# software version and the documented end of the output, proves the defaults the device does not print.
NXOS_FULL_ROLES = frozenset({"network-admin", "vdc-admin"})
NXOS_VERSION = re.compile(r"[0-9]+\.[0-9]+\([0-9A-Za-z.]+\)\S*")
EOS_DEVICE = re.compile(r"! device: \S+ \(.*\bEOS-[0-9]+\.[0-9]+\.[0-9]+.*\)")
JUNOS_VERSION = re.compile(r"[0-9]+\.[0-9]+[A-Z][0-9][0-9A-Za-z.-]*")
JUNOS_AUTHORIZATION = re.compile(r"Current user: '([^']*)' class '([^']*)'")
# The last hierarchy of a Junos switch configuration; its own last lines are not proven.
JUNOS_LAST_SECTION = "vlans"
# The observed Nexus 9000v footer includes boot and OSPF records after line vty.
# Whitespace after an arbitrary stanza is insufficient: it also occurs inside the dump.
NXOS_END = re.compile(
    r"^line vty[ \t]*\n(?:[ \t]+[^\n]*\n|\n)*"
    r"boot nxos \S+[ \t]*\n(?:[ \t]*\n)*"
    r"router ospf \S+[ \t]*\n[ \t]+router-id (?:[0-9]{1,3}\.){3}[0-9]{1,3}[ \t]*"
    r"\n(?:[ \t]*\n){3,}\Z", re.M,
)
EXOS_ERROR = re.compile(r"^(?:Error:|%|\^)")
EXOS_VERSION = re.compile(r"^Image\s*:\s*(?:ExtremeXOS|Extreme Networks Switch Engine) version ([0-9]+(?:\.[0-9]+){3})(?![0-9.])", re.M)
EXOS_MODEL = re.compile(r"^(?:System Type|Model|Switch)[ \t]*:[ \t]*(EXOS-VM|X[0-9][A-Z0-9]*-[A-Z0-9-]+|[0-9]{4}[A-Z]{0,2}-[A-Z0-9-]+-SwitchEngine)(?=[ \t]|$)",
                        re.M | re.I)


def _session_full(platform, answers, login):
    """Whether the device reports a full role for the session that read the snapshot."""
    answer = answers.get("session role", "")
    if platform == "arista-eos":
        try:
            sessions = json.loads(answer)
        except (ValueError, RecursionError):
            return False
        vtys = sessions.get("vtys") if isinstance(sessions, dict) else None
        if not isinstance(vtys, dict) or not all(isinstance(row, dict) for row in vtys.values()):
            return False
        matching = [row for row in vtys.values() if row.get("username") == login]
        if len(matching) != 1:
            return False
        row = matching[0]
        return (row.get("service") == "sshd" and row.get("state") == "established"
                and row.get("role") == "network-admin")
    if platform == "juniper-junos":
        found = JUNOS_AUTHORIZATION.match(answer.lstrip())
        return found is not None and found.group(1).strip() == login and found.group(2) == "super-user"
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


def _documented_end(platform, tree, text):
    if platform == "juniper-junos":
        lines = [line.strip() for line in text.split("\n")]
        last = next((line for line in reversed(lines)
                     if line and not line.startswith("##") and not l1_junos.SCOPE.fullmatch(line)), "")
        return last.split()[:2] in (["set", JUNOS_LAST_SECTION], ["deactivate", JUNOS_LAST_SECTION])
    return True  # NX-OS and EOS endings are checked at collection.


def _verified_exec(platform, tree, text, login, answers):
    if not isinstance(login, str) or not login:
        return False
    if platform == "juniper-junos":
        version = [item.tokens[1:] for item in tree.matching("version")]
        known = (not tree.hidden and not tree.denied and tree.malformed is None
                 and len(version) == 1 and len(version[0]) == 1 and JUNOS_VERSION.fullmatch(version[0][0]))
    elif platform == "cisco-nxos":
        version = [item for item in tree.matching("version") if item.mode == "set" and not item.parents]
        # NX-OS 9.3 defaults to local authentication. A local account record
        # cannot prove the session role when authentication or command authorization is overridden.
        local_login = {
            ("aaa", "authentication", "login", "default", "local"),
            ("aaa", "authentication", "login", "default", "fallback", "error", "local"),
        }
        local = all(item.tokens in local_login and item.mode == "set"
                    for item in tree.matching("aaa") if item.tokens[1:2] in (("authentication",), ("authorization",)))
        known = (local and len(version) == 1 and len(version[0].tokens) > 1
                 and NXOS_VERSION.fullmatch(version[0].tokens[1]))
    elif platform == "arista-eos":
        head = text.lstrip("\n \t").removeprefix("> show running-config\n").splitlines()[1:2]
        known = bool(head) and EOS_DEVICE.fullmatch(head[0].rstrip()) is not None
    else:
        return False
    return bool(known) and _documented_end(platform, tree, text) and _session_full(platform, answers, login)


def _section_visibility(platform, tree, auxiliary, answers, text="", login=None):
    present = SectionVisibility(VISIBLE, "content")
    verified = SectionVisibility(VISIBLE, "verified-profile")
    sections = dict.fromkeys(tree.sections, present)
    if platform == "cisco-ios":
        privilege = answers.get("privilege", "")
        view = answers.get("cli view", "")
        if l1_cli.ios_full_privilege(privilege, view):
            sections.update(dict.fromkeys(l1_cli.SECTIONS - sections.keys(), verified))
    elif _verified_exec(platform, tree, text, login, answers):
        families = l1_junos.SECTIONS if platform == "juniper-junos" else l1_cli.SECTIONS
        sections = dict.fromkeys(families | tree.sections, verified)
        if platform == "juniper-junos":
            sections[JUNOS_LAST_SECTION] = present
    if platform == "juniper-junos":
        sections.update(dict.fromkeys(tree.inheritance, SectionVisibility(UNPROVEN, "inheritance-unresolved")))
        sections.update(dict.fromkeys(tree.hidden, SectionVisibility(HIDDEN, "access-denied")))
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
    if platform == "arista-eos":
        header = text.lstrip("\n \t").removeprefix("> show running-config\n").splitlines()[1:2]
        if header and EOS_DEVICE.fullmatch(header[0].rstrip()):
            found = re.fullmatch(r"! device: \S+ \(([A-Za-z0-9._-]+), EOS-([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9]*)(?:-.*)?\)", header[0].rstrip())
            if found:
                return device_identity(spec.os, found[2], found[1])
        return device_identity(spec.os)
    versions = [item.tokens[1] for item in tree.matching("version") if len(item.tokens) > 1
                and (platform == "juniper-junos" or (item.mode == "set" and not item.parents))]
    version = versions[0] if len(versions) == 1 and re.fullmatch(r"[0-9][A-Za-z0-9_.()+:-]{0,95}", versions[0]) else None
    return device_identity(spec.os, version)


def _collect_exec(device, platform, inventory_platform, steps, source, login, clock, execute):
    parser = platforms.PLATFORMS[platform].parser
    events, auxiliary, answers = [], {}, {}
    tree = None
    for step in steps:
        if not step.snapshot and not _run_auxiliary(step, platform, tree, answers):
            continue
        started = moment(clock)
        data, answer, reason = _read_exec(execute, step.command,
                                          configuration=step.snapshot or step.section == "inheritance")
        if not reason and step.snapshot:
            parsed = parser.parse(answer)
            if not _frame(platform, answer, parsed):
                reason = "truncated"
            elif platform == "cisco-nxos" and NXOS_END.search(answer) is None:
                reason = "unknown-end-format"
            else:
                tree, text = parsed, answer
        if not reason and step.section == "inheritance":
            inherited = parser.parse(answer)
            if not _frame(platform, answer, inherited):
                reason = "truncated"
            else:
                tree = l1_junos.with_inheritance(tree, inherited)
        event = finished(device, "%s %s" % (source, step.command), started, clock,
                          hashlib.sha256(data).hexdigest(), len(data),
                          OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH)
        events.append(event)
        if step.snapshot:
            if reason in ("pager", "truncated", "unknown-end-format"):
                snapshot = _incomplete_ssh(device, platform, inventory_platform, source, login, reason, event)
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


SECTION_PARSERS = {
    "cisco-ios": l1_cli.parse,
    "cisco-nxos": l1_cli.parse,
    "arista-eos": l1_cli.parse,
    "juniper-junos": l1_junos.parse,
    PLATFORM_LINUX: l1_linux.parse,
    PLATFORM_FABRIC_ENGINE: l1_fabric_engine.parse,
    PLATFORM_RUCKUS: l1_ruckus.parse,
}
SECTION_HEADERS = {
    PLATFORM_FORTIOS: capability("section_header", PLATFORM_FORTIOS),
    PLATFORM_EXOS: ("# Module ", " configuration."),
    PLATFORM_FORTIADC: capability("section_header", PLATFORM_FORTIADC),
}
SECTION_PLATFORMS = (*SECTION_PARSERS, *SECTION_HEADERS)


def _checked_header(value) -> tuple:
    header = SECTION_HEADERS.get(value) if isinstance(value, str) else None
    if header is None:
        raise CollectError(
            "the completeness check knows a section header for %s, got platform %s"
            % (", ".join(SECTION_PLATFORMS), type(value).__name__)
        )
    return header


def _exos_statements(text) -> list:
    try:
        configuration = l1_exos.parse(text)
    except l1_exos.ParseError as error:
        raise CollectError("the snapshot cannot be split into statements: %s" % error) from None
    inside = {number for first, last in configuration.upm_bodies for number in range(first, last + 1)}
    return [line for number, line in enumerate(l1_exos.split_lines(text), 1) if number not in inside]


def unterminated_line(text, platform):
    if platform in EXEC_PLATFORMS:
        tree = SECTION_PARSERS[platform](text)
        return tree.malformed if platform == "juniper-junos" else tree.unterminated
    if platform in (PLATFORM_FORTIOS, PLATFORM_FORTIADC):
        return plugin_call("fortios_unterminated_line", platform, dict(text=text))
    return None


@converting()
def missing_sections(text, required_sections, platform) -> tuple:
    if not isinstance(text, str):
        raise CollectError("text must be a string, got %s" % ("None" if text is None else type(text).__name__))
    parser = SECTION_PARSERS.get(platform) if isinstance(platform, str) else None
    if parser is not None:
        sections = parser(text).sections
        return tuple(dict.fromkeys(name for name in required_sections if name not in sections))
    prefix, suffix = _checked_header(platform)
    if platform in (PLATFORM_FORTIOS, PLATFORM_FORTIADC):
        return plugin_call("fortios_missing_sections", platform,
                           dict(text=text, required_sections=required_sections, platform=platform))
    return completeness.missing_by_header(_exos_statements(text), required_sections, platform, prefix, suffix)


completeness_finding = converting()(completeness.completeness_finding)


# Only a process that imports collection supplies device services to the plugin.
bind_collection(sys.modules[__name__])
