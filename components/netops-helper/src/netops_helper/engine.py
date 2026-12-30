"""Network operations. Sensitive values remain in process memory only."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import replace
from functools import cache, partial, wraps
import ftplib
import fcntl
import ipaddress
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import socket
import subprocess
import stat
import sys
import tempfile
import threading
import ssl
import time
from collections.abc import Iterable
from types import SimpleNamespace
from typing import Any

from icmplib import ping
from netops_core import api, firmware_warnings
from netops_core import tested as core_tested
from netops_core import audit_fields as audit_fields_core, pages, schema_report, transport as core_transport, transport_lanes
from netops_core.disclosure_channels import secret_forms
from netops_core.read import sources as core_sources
from netops_core.pages import (
    SCHEMA_PAGE_CUT_TRIES as SCHEMA_PAGE_CUT_TRIES, bounded_int as _bounded_int, bounded_timeout as _bounded_timeout,
    named_snapshot as _named_snapshot, page_text as _page_text, validate_pagination as _validate_pagination,
)
from netops_core.read.capture import chassis_page as _chassis_page, optics_payload
from netops_core.transport_read import (
    EMPTY_READ_STDERR_ERROR as _EMPTY_READ_STDERR_ERROR, OPENSSH_KNOWN_HOST_ADDED as _OPENSSH_KNOWN_HOST_ADDED,
    OPENSSH_STDERR_NOTICES as _OPENSSH_STDERR_NOTICES, PlannedCostExceeded, erase_backspaces as _erase_backspaces,
    pty_body as _pty_body,
)
from netops_core import hostkey as core_hostkey
from netops_core import legacy_ssh as core_legacy_ssh
from netops_core import platforms as core_platforms
from netops_core import prompt as core_prompt
from netops_core import session as core_session
from netops_core import transport_sftp as core_sftp
from netops_core import ssh as core_ssh
from netops_core import transport_probe, transport_read
from netops_core.transport_probe import (
    FtpsPinError as FtpsPinError, PLAIN_FTP_WARNING, _CONFIG_SCOPE_MISMATCH,
    _FTPBudget, _FTP_CONTROL_MAX_BYTES as _FTP_CONTROL_MAX_BYTES, _FTP_LIST_MAX_BYTES as _FTP_LIST_MAX_BYTES,
    _FTP_LIST_MAX_NAMES as _FTP_LIST_MAX_NAMES,
    _bounded_ftp_names, _install_ftp_control_budget,
    _install_ftps_data_pin, _name_tuple, _require_pinned_peer,
)
from netops_core.config_snapshot import RedactionVersionChanged
from netops_core.read.config_read import (
    CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE, ConfigurationTransportFailed, RedactionChanged,
    admit_snapshot, config_read as read_configuration, diff_profile, filtered_view as read_filtered_view,
    raise_transport,
)

from . import plugin_host
from . import derived_visibility, progress
from .audit import AuditPostOperationError, AuditPreflightError, record
from .auth import (
    LEGACY_SSH_PROFILES, AuthenticationContextError, EgressScopeError,
    LegacySshProfileRequired, PolicyScopeError, TargetAuth,
)
from .inventory import unique_object
from netops_core.read.policy import normalize_platform
from .query_catalog import READ_QUERIES
from . import login_pseudonyms, normalization
from .device_logs import is_log_query, uses_scoped_ssh_redaction
from .sanitize import (
    digest_text, nxos_management_output, redact,
    redact_cisco_sa_keys, redact_device_log, redact_ios_management,
    redact_log_secrets, redact_nxos_snmp_communities, strip_terminal_controls,
)
from . import wifi_parse
from .switch_dhcp import (fortios_leases as fortios_leases_summarize,
                          summarize as dhcp_bindings_summarize)
from .triage_routing import bgp_neighbors as bgp_neighbors_summarize, route_database as route_database_summarize
from . import triage_health as health_rules
from .triage_health import crash_log as crash_log_summarize, \
    hardware_sensors as hardware_sensors_summarize


if tuple(core_legacy_ssh.PROFILES) != LEGACY_SSH_PROFILES:
    raise RuntimeError("SSH legacy profile mapping is incomplete or invalid")
_TRANSPORT_EXEC = transport_lanes.TRANSPORT_EXEC
_TRANSPORT_PTY = transport_lanes.TRANSPORT_PTY
_PLATFORM_PREAMBLE: dict[str, tuple[str, ...]] = {}
_ft_transport = lambda: plugin_host.family_layer("fortinet", "read.transport_probe")
_xt_transport = lambda: plugin_host.xt_layer("read.transport_exos")
_xt_steps = lambda: plugin_host.xt_layer("read.session_steps")
_SSH_READ_TIMEOUT_SECONDS = transport_lanes.SSH_READ_TIMEOUT_SECONDS
_SSH_LOGIN_TIMEOUT_SECONDS = transport_lanes.SSH_LOGIN_TIMEOUT_SECONDS
_HOST_KEY_SCAN_TIMEOUT_SECONDS = transport_lanes.HOST_KEY_SCAN_TIMEOUT_SECONDS
_HOST_KEY_PROBE_TIMEOUT_SECONDS = transport_lanes.HOST_KEY_PROBE_TIMEOUT_SECONDS
_SSH_CACHE_TTL_SECONDS = 120.0
_SSH_CACHE_MAX_ENTRIES = 8
_SSH_CAPTURE_MAX_BYTES = 2_000_000
_SSH_CACHE_SECRET_KEY = secrets.token_bytes(32)
# Entry: expiry, rc, redacted text, secret fingerprints, identity response, labels, EOS log metadata.
_SSH_PAGE_CACHE: dict[
    tuple[Any, ...], tuple[float, int | None, str, frozenset[bytes], dict | None, dict | None, tuple[str, int] | None]
] = {}
_SSH_CACHE_LOCK = threading.Lock()

_now = time.monotonic
_sleep = time.sleep


class _ConnectionLane:
    """One device's SSH-family connection queue: a lock plus the last start time."""

    __slots__ = ("lock", "last_started")

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.last_started: float | None = None


_CONNECTION_LANES: dict[tuple[str, int], _ConnectionLane] = {}
_CONNECTION_LANES_LOCK = threading.Lock()


def _lane_for(address: str, port: int) -> _ConnectionLane:
    key = (address, port)
    with _CONNECTION_LANES_LOCK:
        lane = _CONNECTION_LANES.get(key)
        if lane is None:
            lane = _ConnectionLane()
            _CONNECTION_LANES[key] = lane
        return lane


@cache
def _lane_directory() -> Path:
    """Resolve the shared lane path only when an SSH connection needs it."""
    return Path(tempfile.gettempdir()) / transport_lanes.lane_directory_name("netops-helper-ssh-lanes", os.geteuid())


@contextmanager
def _process_connection_lane(address: str, port: int, deadline: float | None = None):
    """Private, persistent lock inode shared by Helper and its locate workers."""
    if deadline is None:
        deadline = time.monotonic() + _LANE_WAIT_SECONDS
    lane_directory = _lane_directory()
    try:
        lane_directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    directory = os.open(lane_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    descriptor = None
    try:
        info = os.fstat(directory)
        transport_lanes.check_lane_directory(info.st_uid, stat.S_IMODE(info.st_mode), os.geteuid())
        name = transport_lanes.lane_file_name(address, port)
        descriptor = os.open(name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                             0o600, dir_fd=directory)
        info = os.fstat(descriptor)
        transport_lanes.check_lane_file(stat.S_ISREG(info.st_mode), info.st_nlink, info.st_uid,
                                        stat.S_IMODE(info.st_mode), os.geteuid())
        while True:
            _lane_wait(deadline, 1)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                pause = _lane_wait(deadline, 0.05)
                # Only the overview paces its waits through _sleep; other callers wait in real time.
                (_sleep if _OVERVIEW_BUDGET.get() is not None else time.sleep)(pause)
        yield descriptor
    finally:
        if descriptor is not None:
            os.close(descriptor)  # closing also releases flock after cancellation
        os.close(directory)


# Leave one full SSH read and five seconds for the response under the stdio proxy's 300-second limit.
_SSH_READ_CALL_SECONDS = transport_lanes.SSH_READ_CALL_SECONDS
_LANE_WAIT_SECONDS = _SSH_READ_CALL_SECONDS - _SSH_READ_TIMEOUT_SECONDS


def _lane_wait(deadline: float, seconds: float) -> float:
    """The next wait step for a busy lane: bounded by the call budget (overview, locate) and the lane deadline."""
    return transport_lanes.wait_step(deadline, seconds, time.monotonic(), _read_timeout)


@contextmanager
def _connection_lock(lock, deadline):
    while not lock.acquire(timeout=_lane_wait(deadline, 0.05)):
        pass
    try:
        yield
    finally:
        lock.release()


@contextmanager
def _paced_connection(address: str, port: int, platform: str | None):
    """Serialize connections per (address, port), including independent locate workers.

    The lock is held for the whole connection. The private file retains the last
    monotonic start, so FortiOS/FortiADC starts remain at least five seconds apart
    even when consecutive reads happen in different processes.
    """
    spacing = sys.modules[__name__]._CONNECTION_SPACING_SECONDS.get(platform, 0.0)
    deadline = time.monotonic() + _LANE_WAIT_SECONDS
    lane = _lane_for(address, port)
    with _connection_lock(lane.lock, deadline), _process_connection_lane(address, port, deadline) as descriptor:
        previous = transport_lanes.stored_start(os.pread(descriptor, 9, 0))
        wait = transport_lanes.spacing_wait(previous, spacing, _now()) if previous is not None else 0.0
        if wait > 0:
            allowed = _lane_wait(deadline, wait)
            transport_lanes.check_spacing_fits(wait, allowed)
            _sleep(allowed)
        _lane_wait(deadline, 1)
        lane.last_started = _now()
        if os.pwrite(descriptor, transport_lanes.encoded_start(lane.last_started), 0) != 8:
            raise OSError("SSH lane timestamp write failed")
        yield


_HOST_KEY_CACHE_TTL_SECONDS = transport_lanes.HOST_KEY_CACHE_TTL_SECONDS
_HOST_KEY_CACHE_MAX_ENTRIES = transport_lanes.HOST_KEY_CACHE_MAX_ENTRIES
_HOST_KEY_LINE_CACHE: dict[tuple[str, int, str], tuple[float, str]] = {}
_HOST_KEY_CACHE_LOCK = threading.Lock()


def _cached_host_key_line(key: tuple[str, int, str]) -> str | None:
    with _HOST_KEY_CACHE_LOCK:
        entry = _HOST_KEY_LINE_CACHE.get(key)
        if entry is None:
            return None
        expires, line = entry
        if transport_lanes.host_key_entry_expired(expires, _now()):
            _HOST_KEY_LINE_CACHE.pop(key, None)
            return None
        return line


def _cache_host_key_line(key: tuple[str, int, str], line: str) -> None:
    with _HOST_KEY_CACHE_LOCK:
        oldest = transport_lanes.host_key_eviction(_HOST_KEY_LINE_CACHE, key, _HOST_KEY_CACHE_MAX_ENTRIES)
        if oldest is not None:
            _HOST_KEY_LINE_CACHE.pop(oldest, None)
        _HOST_KEY_LINE_CACHE[key] = (transport_lanes.host_key_expiry(_now(), _HOST_KEY_CACHE_TTL_SECONDS), line)


def _forget_host_key_line(address: str, port: int) -> None:
    with _HOST_KEY_CACHE_LOCK:
        stale = [
            key for key in _HOST_KEY_LINE_CACHE if key[0] == address and key[1] == port
        ]
        for key in stale:
            _HOST_KEY_LINE_CACHE.pop(key, None)


DeviceCredential = transport_lanes.DeviceCredential


def host_key_line(
    auth: TargetAuth, address: str | None = None, platform: str | None = None,
) -> str:
    """Build a Fortinet pin locally, or use the cached scan for other platforms."""
    target = _resolve_target_ipv4(auth)[0] if address is None else address
    effective_platform = auth.ssh_platform if platform is None else platform
    if _ft_transport().requires_pin(effective_platform) or _xt_transport().enrolled_key(effective_platform, auth):
        # An enrolled ExtremeXOS host_key is used without a scan: ssh-keyscan asks one key type per connection, and
        # a switch with only an RSA host key logs every other type as a failed key exchange (measured on X435-8P-4S).
        return core_hostkey.pinned_line(target, auth.port, auth.host_key_fingerprint, getattr(auth, "host_key", None))
    cache_key = (target, auth.port, auth.host_key_fingerprint)
    cached = _cached_host_key_line(cache_key)
    if cached is not None:
        return cached
    try:
        with _paced_connection(target, auth.port, effective_platform):
            try:
                line = core_hostkey.scan(
                    target, auth.port, auth.host_key_fingerprint, _read_timeout(_HOST_KEY_SCAN_TIMEOUT_SECONDS),
                    legacy=auth.legacy_ssh,
                )
            except core_hostkey.HostKeyUnavailable as exc:
                # ssh-keyscan is silent about why no key came; one credential-free probe tells an
                # unreachable, refusing or silent host from one that answered without a usable key.
                said = core_hostkey.unavailable_said(
                    target, auth.port, _read_timeout(_HOST_KEY_PROBE_TIMEOUT_SECONDS), legacy=auth.legacy_ssh,
                )
                cause = _marked_cause(said)
                code = (cause if cause in _UNANSWERED_CAUSES
                        else "host_key_unavailable" if said else "transport_failure")
                raise _classified(AuthenticationContextError(
                    f'SSH host-key verification unavailable for target "{auth.alias}": {_TRANSPORT_ADVICE[code]}'
                ), code) from exc
    except core_hostkey.HostKeyError as exc:
        raise _classified(AuthenticationContextError(
            f'target "{auth.alias}" did not offer the pinned SSH host key'
        ), "host_key_mismatch") from exc
    _cache_host_key_line(cache_key, line)
    return line


def _overview_getaddrinfo(host):
    # Killing the subprocess on timeout also stops its blocking system resolver.
    program = ("import json,socket,sys; "
               "print(json.dumps(socket.getaddrinfo(sys.argv[1], None, "
               "family=socket.AF_INET, type=socket.SOCK_STREAM)))")
    result = subprocess.run(
        [sys.executable, "-I", "-c", program, host], stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=_read_timeout(_SSH_READ_TIMEOUT_SECONDS),
    )
    if result.returncode:
        raise socket.gaierror("system resolver failed")
    return json.loads(result.stdout)


def _lookup_host(host):
    if _OVERVIEW_BUDGET.get() is not None:
        return _overview_getaddrinfo(host)
    return socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)


def _resolve_target_ipv4(auth: TargetAuth) -> tuple[str, ...]:
    return transport_lanes.resolve_target_ipv4(
        auth.host, refuse=EgressScopeError, allows_address=lambda address: auth.egress.allows_address(address),
        require_dns=lambda: auth.require_dns(), lookup=_lookup_host)


def _read_endpoint(auth, platform):
    cached = _OVERVIEW_ENDPOINT.get()
    if cached is not None and "pin" in cached:
        return cached["pin"]
    address = _resolve_target_ipv4(auth)[0]
    endpoint = address, host_key_line(auth, address, platform)
    if cached is not None:
        cached["pin"] = endpoint
    return endpoint


def _refused_host_key_algorithms(auth: TargetAuth) -> list[str]:
    return transport_lanes.refused_host_key_algorithms(auth.legacy_ssh)


def _legacy_ssh_required(auth: TargetAuth) -> LegacySshProfileRequired:
    return LegacySshProfileRequired(transport_lanes.legacy_ssh_required_message(auth.alias, auth.legacy_ssh))


def _exec_failure(auth: TargetAuth, exc: core_ssh.SshError) -> BaseException:
    # Only the client's own verdict tells a refused negotiation; a banner naming "no matching" is device text.
    if auth.legacy_ssh is None and _client_verdict(exc) == "negotiation":
        return _legacy_ssh_required(auth)
    return exc


def _exec_command(
    auth: TargetAuth,
    address: str,
    known_hosts_line: str,
    credential: DeviceCredential,
    command: str,
    platform: str,
    stdout_consumer=None,
) -> core_ssh.Result:
    if _ft_transport().uses_session(platform):
        return _fortinet_exec(auth, platform, command, stdout_consumer)
    page = plugin_host.cs_page()

    limits = auth.configuration_limits
    stream_options = ({"stdout_consumer": stdout_consumer, "idle_timeout_seconds": limits.idle_seconds, "capture_max_bytes": limits.all_bytes}
                      if stdout_consumer is not None else {})
    timeout = _SSH_READ_TIMEOUT_SECONDS
    trace_output = None
    if stdout_consumer is not None:
        timeout = limits.total_seconds
    else:
        trace_output = page.engine___exec_command(
            auth, address, known_hosts_line, credential, command, platform, stdout_consumer, stream_options=stream_options)
        timeout = plugin_host.ju_page()._exec_command(platform, command, stream_options, timeout)
    page.exec_options(platform, stream_options, _READ_SCOPE=_READ_SCOPE)
    if normalization.states_not_configured(platform, command):
        # The client prints a login banner to stderr, which must hold nothing but errors of this read.
        stream_options["suppress_login_banner"] = True
    try:
        with ExitStack() as command_stack:
            planned_exec = _xt_transport().planned_exec(platform, _PLANNED_EXOS_EXEC)
            budget = _OVERVIEW_BUDGET.get()
            new_connection = planned_exec is None or "session" not in planned_exec
            if planned_exec is None:
                command_stack.enter_context(_paced_connection(address, auth.port, platform))
            else:
                if new_connection:
                    step_stack = planned_exec["stack"]
                    step_stack.enter_context(_paced_connection(address, auth.port, platform))
                    cancelled = getattr(budget, "cancelled", None)
                    planned_exec["session"] = step_stack.enter_context(core_ssh.command_session(
                        remaining=getattr(budget, "remaining", None),
                        cancelled=cancelled.is_set if cancelled is not None else None))
                stream_options["session"] = planned_exec["session"]
                credential = planned_exec["credential"]
            if budget is not None and getattr(budget, "cancel_io", False):
                stream_options["cancelled"] = budget.cancelled.is_set
            timeout = _read_timeout(timeout)

            def opened():
                if budget is not None and new_connection:
                    budget.sessions += 1

            with transport_read.sending(_charge_command, sent=transport_read.was_sent, opened=opened):
                result = core_ssh.run_command(
                    address,
                    auth.port,
                    auth.login,
                    credential,
                    known_hosts_line,
                    command,
                    legacy_ssh=auth.legacy_ssh,
                    timeout_seconds=timeout,
                    **stream_options,
                )
            return replace(result, stdout=bytes(trace_output)) if trace_output is not None else result
    except (core_ssh.OutputLimitError, core_ssh.OutputConsumerError):
        raise
    except core_ssh.SshError as exc:
        _forget_host_key_line(address, auth.port)
        page.trace_timeout(trace_output, exc, _transport_status=_transport_status, _engine=sys.modules[__name__])
        raise _exec_failure(auth, exc) from exc


# FortiOS and the normalized switch/router profiles: known secret literals are replaced
# before and after CRLF-to-LF normalization (switch_read and locate_endpoint read here too).
_IDENTITY_PROBE = ContextVar("helper_identity_probe", default=False)


def _exec_read(auth: TargetAuth, platform: str, command: str, stdout_consumer=None) -> tuple[int | None, str]:
    if _ft_transport().uses_session(platform):
        def execute(address, pinned_line, command, platform, **options):
            return _exec_command(auth, address, pinned_line, DeviceCredential(auth), command, platform, **options)

        with _fortinet_operation(auth) as reader:
            try:
                return _ft_call("exec.exec_read", auth, platform, reader=reader, platform=platform, command=command,
                                stdout_consumer=stdout_consumer, execute=execute, identity_probe=_IDENTITY_PROBE.get(),
                                secret_forms=lambda: _redaction_secret_forms(auth), identity_command=sys.modules[__name__]._IDENTITY_COMMAND)
            except _ProductIdentityError:
                firmware_warnings.observe(auth.alias, platform)
                raise
    page = plugin_host.cs_page()

    options = {'stdout_consumer': stdout_consumer} if stdout_consumer is not None else {}
    address, known_hosts_line = _read_endpoint(auth, platform)
    credential = DeviceCredential(auth)
    for preamble in _PLATFORM_PREAMBLE.get(platform, ()):
        _exec_command(auth, address, known_hosts_line, credential, preamble, platform)
    result = _exec_command(auth, address, known_hosts_line, credential, command, platform, **options)
    if stdout_consumer is not None:
        if result.stdout:
            raise ValueError('streaming transport returned unexpected accumulated output')
        return result.rc, ''
    text = result.stdout.decode("utf-8", "replace")
    unexpected_stderr = page.engine___exec_read(
        auth, platform, command, stdout_consumer, result=result, text=text, address=address)
    if (result.stderr and (scope := _READ_SCOPE.get()) is not None and not _IDENTITY_PROBE.get()
            and normalization.states_not_configured(platform, command)):
        scope["not_configured_stderr"] = unexpected_stderr(scope, not_configured=True)
    text = plugin_host.ju_page()._exec_read(platform, command, text, result.stderr)
    plugin_host.lx_layer("read.transport_linux").note_journal_denied(
        platform, command, result.stderr, _READ_SCOPE.get())
    if result.stderr and (page.stderr_platform(platform)
                          or platform in plugin_host.xt_layer("read.transport_exos").STDERR_PLATFORMS):
        # Keep recognized refusals for redaction and classification. Other stderr stays private.
        stderr = result.stderr.decode("utf-8", "replace").replace("\r\n", "\n")
        device_stderr = core_prompt.cleaned(stderr, platform)
        holder = _READ_SCOPE.get()
        management_read = page.management_read(holder, _IDENTITY_PROBE)
        refusals = "\n".join(
            line for line in device_stderr.split("\n")
            if _cli_refused(platform, line, command=command)
            or management_read and normalization.output_status(
                strip_terminal_controls(line), profile=platform, command=command
            ) in {"permission_denied", "unsupported"}
        )
        if holder is not None and not _IDENTITY_PROBE.get():
            unexpected = page.banner_stderr(platform, refusals)
            if unexpected is None:
                unexpected = unexpected_stderr(holder)
            holder["unexpected_stderr"] = unexpected
        if refusals:
            text = refusals + "\n" + text
    if platform in sys.modules[__name__]._LINE_END_PLATFORMS:
        # schema_read and the table parsers read this text: pattern rules could destroy CLI syntax.
        secrets = () if _IDENTITY_PROBE.get() else _redaction_secret_forms(auth)
        for value in secrets:
            text = text.replace(value, "<REDACTED>")
        text = text.replace("\r\n", "\n")
        for value in secrets:
            text = text.replace(value, "<REDACTED>")
    return result.rc, core_prompt.cleaned(text, platform)


def _pty_read(auth: TargetAuth, platform: str, command: str) -> tuple[int | None, str]:
    return plugin_host.ru_layer("read.ssh_ruckus").pty_read(
        auth, command, endpoint=lambda: _read_endpoint(auth, platform),
        connect=partial(_RUCKUS.connect, auth, platform), on_open=_RUCKUS.on_open,
        login_timeout=lambda: _read_timeout(_SSH_LOGIN_TIMEOUT_SECONDS),
        read_timeout=lambda: _read_timeout(_SSH_READ_TIMEOUT_SECONDS),
        sending=lambda: transport_read.sending(_charge_command),
        forget=lambda address: _forget_host_key_line(address, auth.port), pty_body=_pty_body,
        discard=lambda session, seen: session.discard(seen))


_LOCATE_BUDGET = ContextVar("helper_locate_budget", default=None)
_OVERVIEW_BUDGET = ContextVar("helper_overview_budget", default=None)
_PLANNED_SOURCES = ContextVar("helper_planned_sources", default=None)
_SSH_READ_DEADLINE = ContextVar("helper_ssh_read_deadline", default=None)
_OVERVIEW_ENDPOINT = ContextVar("helper_overview_endpoint", default=None)


def _read_timeout(seconds):
    budget = _OVERVIEW_BUDGET.get() or _LOCATE_BUDGET.get()
    if (remaining := getattr(budget, "remaining", None)) is not None:
        seconds = min(seconds, remaining())
    if (deadline := _SSH_READ_DEADLINE.get()) is not None:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("SSH read deadline elapsed")
        seconds = min(seconds, left)
    return seconds


_TRIAGE_READ_ATTEMPT = ContextVar("helper_triage_read_attempt", default=None)


_PLANNED_COMMANDS = ContextVar("helper_planned_commands", default=None)


def _charge_command():
    """Charge one device command to the running planned step, if any (raises before the command is sent).

    Answers the callable that takes a command which did not leave back from the reported count, or None."""
    counter = _PLANNED_COMMANDS.get()
    return None if counter is None else counter.charge()


def _optional_command() -> bool:
    """Has the step's reservation room for an optional verification command? The caller charges it."""
    counter = _PLANNED_COMMANDS.get()
    return counter is None or counter.charged < counter.limit


def read_from_device(
    auth: TargetAuth, platform: str, command: str, *, stdout_consumer=None, prompt=False,
) -> tuple[int | None, str]:
    normalized = normalize_platform(platform)
    extreme = _xt_transport()
    page = plugin_host.cs_page()
    captured = (page.engine__read_from_device(auth, platform, command, stdout_consumer=stdout_consumer,
                                             prompt=prompt, normalized=normalized)
                or plugin_host.ar_page().read_from_device(normalized) or plugin_host.ju_page().read_from_device(normalized))
    plugin_host.cs_layer("read.family_cisco_transport").validate_stream(
        normalized, command, stdout_consumer, captured,
        streams=lambda profile: _ft_transport().uses_session(profile) or extreme.streams(profile),
        capture_consumer=lambda *args: sys.modules[__name__]._ios_capture_consumer(*args))
    _ft_transport().require_output_standard(auth, normalized, call=_ft_call)
    _mark_read_attempt()
    if prompt:
        result = page.prompt_read(auth, normalized, command, stdout_consumer, probe=sys.modules[__name__]._ios_probe_prompt)
        if result is None:
            result = _ft_transport().prompt_read(
                auth, normalized, command, stdout_consumer, call=_ft_call, read=_prompt_read)
        if result is None:
            raise ValueError("prompt reads require a supported CLI catalogue query")
    else:
        extreme.refuse_direct_read(normalized)
        plugin_host.ru_layer("read.transport_ruckus").refuse_direct_read(normalized)
        if plugin_host.ru_layer("read.transport_ruckus").uses_terminal(sys.modules[__name__]._SSH_TRANSPORTS[normalized]):
            result = _RUCKUS.pty_read(auth, normalized, command)
        else:
            options = {"stdout_consumer": stdout_consumer} if stdout_consumer is not None else {}
            # A diagnostic of Switch Engine over one login reads through its own function.
            execute = (_PLANNED_EXOS_EXEC.get() or {}).get("read", _exec_read)
            result = execute(auth, normalized, command, **options)
    firmware_warnings.observe_cli(auth.alias, normalized, command, *result)
    return result


def _cli_refused(platform: str, output: str, *, command: str | None = None) -> bool:
    """Detect device refusal lines anywhere; command is compatibility metadata only."""
    if (plugin_host.cs_page().engine___cli_refused(platform, output, command=command)
            or plugin_host.ru_layer("read.transport_ruckus").cli_refused(platform, output)):
        return True
    pattern = sys.modules[__name__]._CLI_REFUSALS.get(platform)
    return ((pattern is not None and pattern.search(output) is not None)
            or normalization.permission_refused(platform, output)
            or normalization.template_refused(platform, output))


def _control_refused(platform: str, output: str) -> bool:
    """Control reads use exactly the same refusal rules as other reads."""
    return _cli_refused(platform, output)


class _ProductIdentityError(Exception):
    def __init__(self, platform: str, rc: int | None, reason: str = "identity_os_mismatch") -> None:
        message = _ft_transport().identity_refusal(platform, reason)
        if message is None:
            message = ("The live device did not identify itself as the selected product "
                       f"({_ft_transport().product_name(platform)}); no query output was returned")
        super().__init__(message)
        self.rc = rc
        self.reason = reason


def _check_identity(auth: TargetAuth, platform: str, read) -> tuple[str, int | None, str]:
    """One identity read through `read`, checked as the selected product; returns (command, rc, output).

    The single place that decides "this is the OS the alias says": normalized reads and
    endpoint location share it, so both classify refusals and report reasons alike.
    `read` is read_from_device or a wrapper that counts the read against a budget.
    The live product is checked before each fresh read; a confirmed identity is never cached.
    """
    from .sources import identity_query
    if (query := identity_query(platform)) is not None:
        _check_planned_source(platform, query, {}, used=False)

    def answered(command):
        reply = read(auth, platform, command)
        if query is not None:
            _check_planned_source(platform, query, {})  # a refused login leaves no evidence of this read
        return reply

    token = _IDENTITY_PROBE.set(True)
    try:
        if platform in normalization.IDENTITY_PROFILES:
            command = READ_QUERIES[platform]["version"].command
            rc, status = answered(command)
            try:
                state = normalization.output_status(status, rc=rc, truncated=len(status.encode("utf-8")) > _SSH_CAPTURE_MAX_BYTES, profile=platform, command=command)
                if state != "ok" or _cli_refused(platform, status, command=command):
                    raise normalization.IdentityError("identity_" + (state if state != "ok" else "refused"))
                identity = normalization.parse_identity(platform, status)
                holder = _READ_SCOPE.get()
                extreme = _xt_transport()
                if holder is not None:
                    version = extreme.identity_version(platform, identity["os_version"], status)
                    holder["device_identity"] = core_platforms.device_identity(platform, version, identity.get("model"))
                plugin_host.cs_page().engine___check_identity(auth, platform, read, holder=holder, identity=identity)
                extreme.keep_identity(platform, holder, identity, status, health=health_rules,
                                      warning_model=lambda: _exos_warning_model(auth, read))
            except normalization.IdentityError as exc:
                raise _ProductIdentityError(platform, rc, exc.reason) from None
            return command, rc, _redact_output(status, auth)
        rc, status = answered(sys.modules[__name__]._IDENTITY_COMMAND)
        _ft_call("scope.confirm_identity", auth, platform, platform=platform, rc=rc, status=status,
                 holder=_READ_SCOPE.get(), refused=_cli_refused(platform, status))
        return sys.modules[__name__]._IDENTITY_COMMAND, rc, _redact_output(status, auth)
    finally:
        _IDENTITY_PROBE.reset(token)


# The VDOM scope of the last FortiOS read in this context: callers that label results open a holder with
# _scope_capture(); _verified_read and _verified_sequence fill it (scope, VDOM index, extra answers).
_READ_SCOPE = ContextVar("helper_read_scope", default=None)


@contextmanager
def _scope_capture(extra: tuple[str, ...] = ()):
    holder: dict[str, Any] = {"extra": tuple(extra)}
    token = _READ_SCOPE.set(holder)
    try:
        yield holder
    finally:
        _READ_SCOPE.reset(token)


def _verified_read(auth: TargetAuth, platform: str, command: str, prompt: bool = False) -> tuple[int | None, str]:
    if platform in normalization.IDENTITY_PROFILES:
        identity_command, rc, status = _check_identity(auth, platform, read_from_device)
        holder = _READ_SCOPE.get()
        plugin_host.ju_page()._verified_read(platform, command, holder, rc, status, refusal=_ProductIdentityError,
                           clock=lambda: _triage_read(auth, platform, "uptime"), parse_identity=normalization.parse_identity)
        plugin_host.cs_page().engine___verified_read(auth, platform, command, prompt, holder=holder, _triage_read=_triage_read)
        answered = _xt_transport().log_history_read(
            auth, platform, command, holder, read=lambda command: read_from_device(auth, platform, command),
            refused=lambda output: _cli_refused(platform, output, command=command),
            evidence=partial(_exos_log_evidence, auth), health=health_rules)
        if answered is not None:
            return answered
        return ((rc, status) if command == identity_command else
                read_from_device(auth, platform, command, **({"prompt": True} if prompt else {})))
    if not _ft_transport().uses_session(platform):
        return read_from_device(auth, platform, command)
    return _ft_call(
        "scope.verified_read", auth, platform, platform=platform, command=command, prompt=prompt,
        operation=partial(_fortinet_operation, auth), check_identity=partial(_check_identity, auth, platform, read_from_device),
        scope_of=partial(_session_scope, auth), vdom_read=partial(_context_read, auth, platform),
        read=lambda prompt: read_from_device(auth, platform, command, **({"prompt": True} if prompt else {})),
        unverified_commands=_vdom_unverified_operational_commands())


def _mark_read_attempt():
    attempt = _TRIAGE_READ_ATTEMPT.get()
    if attempt is not None:
        attempt[0] = True


_WTP_SEEN: dict[tuple[Any, ...], dict[str, float]] = {}
_WTP_SEEN_LOCK = threading.Lock()


def _observed_wtp_ids(auth: TargetAuth, category: str = "wtp_ids") -> frozenset[str]:
    observations = plugin_host.capability("scope.observations", "fortinet")
    key = observations.key(auth.alias, auth.host, auth.port, auth.login, category)
    now = time.monotonic()
    with _WTP_SEEN_LOCK:
        return observations.ids(_WTP_SEEN, key, now)


def _remember_wtp_ids(auth: TargetAuth, serials: list[str], category: str = "wtp_ids") -> None:
    """Remember only identifiers the target itself listed."""
    observations = plugin_host.capability("scope.observations", "fortinet")
    clean = plugin_host.ru_layer("read.transport_ruckus").observed_ids(category, serials)
    if clean is None:
        clean = _ft_transport().observed_ids(category, serials, observations.pattern)
    if clean:
        key = observations.key(auth.alias, auth.host, auth.port, auth.login, category)
        with _WTP_SEEN_LOCK:
            observations.remember(_WTP_SEEN, key, clean, time.monotonic())


def _read_inventory(auth: TargetAuth) -> dict[str, tuple[str, ...]]:
    """Enrolled inventory plus the access point ids (and Ruckus WLAN names) this target listed earlier."""
    inventory = dict(auth.read_inventory)
    categories = {**_ft_transport().LISTED_CATEGORIES,
                  **plugin_host.ru_layer("read.transport_ruckus").LISTED_CATEGORIES}
    for category in categories.get(auth.ssh_platform, ()):
        inventory[category] = tuple(sorted(set(inventory.get(category, ())) | _observed_wtp_ids(auth, category)))
    return inventory


def _safe_error(exc: Exception, auth: TargetAuth) -> str:
    return redact(f"{type(exc).__name__}: {exc}", auth.secrets)


def _redaction_secret_forms(auth: TargetAuth, extra: Iterable[str] = ()) -> tuple[str, ...]:
    return secret_forms((*auth.redaction_secrets, *extra), line_endings=True)


def _redact_output(output: str, auth: TargetAuth, *, extra_secrets: Iterable[str] = ()) -> str:
    """Canonical SSH text: the bytes the client receives, hashed and paged by the caller."""
    from .sanitize import redact_response

    return pages.redact_output(output, auth.redaction_secrets, extra_secrets, redact_response=redact_response,
                               record_redacted=derived_visibility.record_redacted)


_SCHEMA_REDACTION_UNVERIFIED = schema_report.SCHEMA_REDACTION_UNVERIFIED


def _redact_schema_report(report: Any, auth: TargetAuth) -> str:
    """Redact JSON values before serialization; text rules never edit JSON punctuation (`K/schema_report`)."""
    from netops.redaction import redact as product_redact
    from .page_metadata import json_object
    from .proxy_sanitize import sanitize_object, sanitize_text

    return schema_report.redact_schema_report(report, auth.redaction_secrets, schema_report.SchemaRules(
        text_redact=redact, product_redact=product_redact, sanitize_object=sanitize_object,
        sanitize_text=sanitize_text, json_object=json_object, refuse=_pagination_refused))


def _schema_page(text: str, offset: int, max_bytes: int, auth: TargetAuth) -> dict[str, Any]:
    """A page of the schema document that the response layers of proxy and worker leave unchanged."""
    from netops.redaction import redact as product_redact
    from .proxy_sanitize import sanitize_object

    secrets = auth.redaction_secrets

    def cleaned(fragment: str) -> str:
        return product_redact(sanitize_object(fragment, secrets), secrets)[0]

    return pages.schema_page(text, offset, max_bytes, cleaned)


@cache
def _audit_rules() -> audit_fields_core.AuditRules:
    from .read_policy import read_query_definition

    rules = plugin_host.read_catalogue()

    recipes = plugin_host.family_layer("fortinet", "read.diagnostic_recipes")
    return audit_fields_core.AuditRules(
        normalize_platform=lambda value: normalize_platform(value),
        query_known=lambda platform, query: read_query_definition(platform, query, catalogue=READ_QUERIES) is not None,
        recipe_known=partial(recipes.recipe_known, rules=rules), probe_target=lambda address: _fortios_probe_target()(address),
        wireless_paths=rules.wireless_paths, wireless_log=rules.wireless_log, log_mac=rules.log_mac,
        transport_error_codes=_TRANSPORT_ERROR_CODES, digest_text=lambda text: digest_text(text),
        probe_recorded=_probe_recorded)


INVALID_AUDIT_VALUE = audit_fields_core.INVALID_AUDIT_VALUE


def _audit_fields(arguments: dict[str, Any], result: dict[str, Any],
                  ssh_platform: str | None = None,
                  diagnostic_names: tuple[str, ...] = ()) -> dict[str, Any]:
    return audit_fields_core.audit_fields(arguments, result, _audit_rules(), ssh_platform, diagnostic_names)


def _label_preserving_ssh_read(platform: object, query: object) -> bool:
    """Whether an `ssh_read` is a version 2 Ruckus read whose text keeps its labels."""
    return audit_fields_core.label_preserving_ssh_read(
        platform, query, normalize_platform=lambda value: normalize_platform(value),
        uses_scoped_ssh_redaction=lambda name, query: uses_scoped_ssh_redaction(name, query))


def _continuation_rules() -> audit_fields_core.ContinuationRules:
    return audit_fields_core.ContinuationRules(
        continuations=_CONTINUATIONS, load=lambda *args, **kwargs: _load_continuation(*args, **kwargs),
        normalize_platform=lambda value: normalize_platform(value),
        is_log_query=lambda platform, query: is_log_query(platform, query),
        label_preserving=lambda platform, query: _label_preserving_ssh_read(platform, query))


def _missing_continuation(
    event: str, auth: TargetAuth, arguments: dict[str, Any],
) -> str | None:
    return audit_fields_core.missing_continuation(event, auth, arguments, _continuation_rules())


def _audit_after(event: str, arguments: dict[str, Any], result: dict[str, Any]) -> None:
    if event == "normalized_query" and _PLANNED_SOURCES.get() is not None:
        _record_planned_scope(arguments["platform"], arguments["query"], arguments.get("parameters"), result)


def _audit_device_call(function: Any) -> Any:
    return audit_fields_core.audit_device_call(function, audit_fields_core.AuditHooks(
        record=lambda event, **fields: record(event, **fields),
        fields_of=lambda arguments, result, auth: _audit_fields(
            arguments, result, auth.ssh_platform, auth.read_inventory.get("diagnostic_names", ())),
        device_name=lambda event, auth: _overview_redact(auth.alias, auth) if event == "network_overview" else auth.alias,
        missing=lambda event, auth, arguments: _missing_continuation(event, auth, arguments),
        refuse=lambda message: _pagination_refused(message),
        cause=lambda exc: _transport_cause(exc),
        operation=lambda auth: _RUCKUS.audited(auth) or _fortinet_operation(auth),
        after=_audit_after,
        preflight_error=AuditPreflightError, post_error=AuditPostOperationError))


def _ssh_cache_key(
    auth: TargetAuth, platform: str, query: str, parameters: dict[str, str] | None,
) -> tuple[Any, ...]:
    key = (
        auth.alias, auth.host, auth.port, auth.login,
        hashlib.sha256(auth.secret.encode("utf-8", "replace")).hexdigest(),
        platform, query, tuple(sorted((parameters or {}).items())),
    )
    if _label_preserving_ssh_read(platform, query):
        return (*key, plugin_host.ru_layer("read.logs_ruckus").ruckus_profile().REDACTION_VERSION)
    return key


def _ssh_cache_secret_fingerprint(secret: str) -> bytes:
    return hmac.digest(_SSH_CACHE_SECRET_KEY, secret.encode("utf-8", "surrogatepass"), "sha256")


def _load_cached_ssh_record(key: tuple[Any, ...]) -> tuple[int | None, str, frozenset[bytes]] | None:
    now = time.monotonic()
    with _SSH_CACHE_LOCK:
        for candidate, entry in list(_SSH_PAGE_CACHE.items()):
            if entry[0] <= now:
                _SSH_PAGE_CACHE.pop(candidate, None)
        cached = _SSH_PAGE_CACHE.get(key)
        return cached[1:4] if cached else None


def _load_cached_ssh_output(key: tuple[Any, ...]) -> tuple[int | None, str] | None:
    record = _load_cached_ssh_record(key)
    return None if record is None else record[:2]


def _store_cached_ssh_output(
    key: tuple[Any, ...], rc: int | None, output: str, redacted_with: Iterable[str] = (), *,
    normalized: dict | None = None, labels: dict | None = None,
    eos_log_metadata: tuple[str, int] | None = None,
) -> None:
    """Store redacted text and the metadata that belongs to this snapshot."""
    fingerprints = frozenset(map(_ssh_cache_secret_fingerprint, redacted_with))
    with _SSH_CACHE_LOCK:
        if len(_SSH_PAGE_CACHE) >= _SSH_CACHE_MAX_ENTRIES:
            oldest = min(_SSH_PAGE_CACHE, key=lambda item: _SSH_PAGE_CACHE[item][0])
            _SSH_PAGE_CACHE.pop(oldest, None)
        _SSH_PAGE_CACHE[key] = (
            time.monotonic() + _SSH_CACHE_TTL_SECONDS, rc, output, fingerprints, normalized,
            dict(labels) if labels else None, eos_log_metadata,
        )


def _load_continuation(key: tuple[Any, ...], auth: TargetAuth, *, device_log=False,
                       known_secrets_only=False) -> tuple[int | None, str] | None:
    """The stored result of a paged read, if the current secrets leave its text as it is.

    The stored text was redacted with the secrets known at the first page; later calls of the
    session can know more (another target was used). The text is still served, with its hash,
    when the added secrets neither occur in it nor are changed by the response rules, which
    apply a known secret only as a substring. Otherwise the result counts as expired.
    Device logs and the version 2 Ruckus reads (`known_secrets_only`) recheck the added secrets
    with the label-preserving rule that produced their first page.
    """
    record = _load_cached_ssh_record(key)
    if record is None:
        return None
    rc, text, stored = record
    added = {fingerprint: secret for secret in auth.redaction_secrets
             if (fingerprint := _ssh_cache_secret_fingerprint(secret)) not in stored}
    if added:
        if device_log or known_secrets_only:
            cleaned = redact_log_secrets(text, _redaction_secret_forms(auth))
        else:
            from netops.redaction import redact as product_redact
            from .proxy_sanitize import sanitize_object

            added_secrets = tuple(added.values())
            cleaned = product_redact(sanitize_object(text, added_secrets), added_secrets)[0]
        if cleaned != text:
            return None
        # The log coverage stored with the page (`log_history`, the EOS log metadata) lists device
        # lines that are not in the text (`unparsed_lines_text`), redacted with the same secrets as the text. An
        # added secret that one of them carries expires the result like a secret in the text.
        with _SSH_CACHE_LOCK:
            entry = _SSH_PAGE_CACHE.get(key)
        labels, eos_log_metadata = entry[5:7] if entry is not None else (None, None)
        lines = [line for coverage in (labels or {}).values() if isinstance(coverage, dict)
                 for line in coverage.get("unparsed_lines_text") or () if isinstance(line, str)]
        lines += plugin_host.ar_page()._load_continuation(eos_log_metadata)
        forms = _redaction_secret_forms(auth)
        if any(redact_log_secrets(line, forms) != line for line in lines):
            return None
        with _SSH_CACHE_LOCK:
            entry = _SSH_PAGE_CACHE.get(key)
            if entry is not None and entry[1:3] == (rc, text):
                _SSH_PAGE_CACHE[key] = (*entry[:3], entry[3].union(added), *entry[4:])
    return rc, text


def _ssh_read_state(
    auth: TargetAuth, platform: str, query: str, parameters: dict[str, str] | None,
    inventory: Any = None,
) -> tuple[str, str, tuple[Any, ...]]:
    from .read_policy import is_read_sequence, render_read_query, render_read_sequence

    normalized = auth.require_ssh_query(platform, query)
    _check_planned_source(normalized, query, parameters)
    inventory = _read_inventory(auth) if inventory is None else inventory
    _xt_transport().require_snapshot_access(
        normalized, query, auth, refusal=PolicyScopeError)
    plugin_host.ju_page()._ssh_read_state(normalized, query, auth, refusal=PolicyScopeError)
    plugin_host.cs_page().engine___ssh_read_state(auth, platform, query, parameters, inventory, normalized=normalized)
    if is_read_sequence(normalized, query):
        normalized, commands, _ = render_read_sequence(normalized, query, parameters, inventory)
        return normalized, "\n".join(commands), _ssh_cache_key(auth, normalized, query, parameters)
    normalized, command = render_read_query(normalized, query, parameters, inventory)
    return normalized, command, _ssh_cache_key(auth, normalized, query, parameters)

# Only these constants and their fixed advice may leave the transport diagnostic boundary (`K/transport`).
_TRANSPORT_ADVICE = core_transport.TRANSPORT_ADVICE
_TRANSPORT_ERROR_CODES = core_transport.TRANSPORT_ERROR_CODES
_UNANSWERED_CAUSES = core_transport.UNANSWERED_CAUSES
_marked_cause = core_transport.marked_cause
_classified = core_transport.classified
_client_verdict = core_transport.client_verdict
_TRANSPORT_EXCEPTIONS = (core_ssh.SshError, core_session.SessionError, core_hostkey.HostKeyError, ConnectionError,
                         TimeoutError, socket.gaierror, socket.herror, EOFError, subprocess.TimeoutExpired,
                         LegacySshProfileRequired)


def _transport_error_code(exc):
    return core_transport.transport_error_code(exc, legacy_required=LegacySshProfileRequired)


def _transport_cause(exc):
    return core_transport.transport_cause(exc, legacy_required=LegacySshProfileRequired)


def _transport_failure(code, auth):
    platform = getattr(auth, "ssh_platform", None)
    if _ft_transport().uses_session(platform):
        return _ft_call("fortios.transport_failure", auth, platform, code=code, auth=auth)
    return core_transport.transport_failure(code)


def _read_failure(exc, auth):
    """A transport failure as its class and advice; a local refusal keeps ssh_unavailable and its own text."""
    return core_transport.read_failure(exc, auth, legacy_required=LegacySshProfileRequired, safe_error=_safe_error,
                                       failure=_transport_failure)


def _transport_status(exc):
    return core_transport.transport_status(exc, legacy_required=LegacySshProfileRequired)


def _transport_result(profile, table, query, exc, auth):
    from . import tables
    return core_transport.transport_result(profile, table, query, exc, auth, legacy_required=LegacySshProfileRequired,
                                           parse=tables.parse, failure=_transport_failure)


def _diagnostic_services(auth, started=None):
    """The per-call bindings of the plugin's diagnostics: the role's lock, operation, failures and redaction."""
    from netops_core.target_lock import target_lock
    from . import plugin_host

    @contextmanager
    def read_deadline(end):
        from netops_core.read.overview import Budget

        # Use the same bounded resolver, pacing and login path as a composed read.
        with ExitStack() as stack:
            if _OVERVIEW_BUDGET.get() is None:
                budget = Budget(end, threading.Event())
                stack.callback(_bind_read_context(_OVERVIEW_BUDGET, budget))
            else:
                parent = _SSH_READ_DEADLINE.get()
                limit = min(parent, end) if parent is not None else end
                stack.callback(_bind_read_context(_SSH_READ_DEADLINE, limit))
            yield

    host = plugin_host.host()
    family = plugin_host.capability("proxy.family", "fortinet")
    return plugin_host.capability("diagnostic_reads.DiagnosticServices", "fortinet")(
        started=started, read_deadline=read_deadline,
        host=host, recipes=family.diagnostics(host), shell=_shell_services(),
        locked=lambda: target_lock(auth.host_key_fingerprint),
        operation=lambda: _fortinet_operation(auth, finish=True),
        transport_cause=_transport_cause, transport_failure=_diagnostic_transport_failure,
        diagnostic_reason=_diagnostic_reason, firmware_fields=_firmware_fields,
        config_firmware_fields=_config_firmware_fields, digest_text=digest_text,
        redact_device_log=lambda text, target, platform: redact_device_log(
            text, _redaction_secret_forms(target), platform=platform),
        pseudonymize=login_pseudonyms.pseudonymize, strip_terminal_controls=strip_terminal_controls)


def _diagnostic_transport_failure(auth, recipe, code, platform=None):
    """A diagnostic that could not reach or keep its SSH session: the class and fixed advice, no device text."""
    return {"ok": False, "target": auth.alias, **({"platform": platform} if platform else {}), "recipe": recipe,
            **_transport_failure(code, auth)}


def _firmware_fields(support: dict[str, Any]) -> dict[str, Any]:
    """The startup result fields: firmware_support only. A version outside the tested ones adds no warning.
    The data are returned either way. See the documentation for firmware qualification."""
    return {"firmware_support": support}


def _diagnostic_reason(error: BaseException, module: Any) -> str | None:
    """The fixed text of a ValueError that the diagnostic recipe module raised itself (never device output)."""
    if type(error) is not ValueError or not error.args or not isinstance(error.args[0], str):
        return None
    trace = error.__traceback__
    while trace is not None and trace.tb_next is not None:
        trace = trace.tb_next
    if trace is None or trace.tb_frame.f_globals.get("__name__") != module.__name__:
        return None
    return error.args[0]


@_audit_device_call
def fortios_diagnostics(auth: TargetAuth, recipe: str, address: str, interface: str,
                        count: int = 3, timeout: int | None = None, max_bytes: int = 16000, vdom: str | None = None,
                        health_check: str | None = None,
                        source_address: str | None = None, source_port: int | None = None,
                        destination_port: int | None = None, protocol: int | None = None,
                        since: str | None = None, until: str | None = None, log_category: str | None = None,
                        log_subtype: str | None = None, log_action: str | None = None,
                        policy_id: int | None = None, sniffer_filter: str | None = None,
                        start_line: int | None = None, real_server: str | None = None, *,
                        _started: float | None = None) -> dict[str, Any]:
    started = time.monotonic() if _started is None else _started
    from . import plugin_host
    return plugin_host.plugin_call("diagnostic_reads.fortios_diagnostics", auth.ssh_platform, dict(
        auth=auth, recipe=recipe, address=address, interface=interface, count=count, timeout=timeout,
        max_bytes=max_bytes, vdom=vdom, health_check=health_check, source_address=source_address,
        source_port=source_port, destination_port=destination_port, protocol=protocol, since=since, until=until,
        log_category=log_category, log_subtype=log_subtype, log_action=log_action, policy_id=policy_id,
        sniffer_filter=sniffer_filter, start_line=start_line, real_server=real_server),
        services=_diagnostic_services(auth, started))


def _bind_read_context(variable, value):
    token = variable.set(value)
    return lambda: variable.reset(token)


def _schema_cache_key(
    auth: TargetAuth, library: Any, path: str, view: str, vdom: str | None, keys: list[str],
) -> tuple[Any, ...]:
    from . import plugin_host
    return plugin_host.plugin_call("schema_operation.schema_cache_key", "fortinet", dict(
        auth=auth, library=library, path=path, view=view, vdom=vdom, keys=keys, ssh_cache_key=_ssh_cache_key))


def _schema_capture_text(captured, auth):
    from . import plugin_host
    return plugin_host.plugin_call("schema_operation.schema_capture_text", "fortinet", dict(
        captured=captured, auth=auth, secret_forms=_redaction_secret_forms))


def _drop_cached_ssh_output(key):
    with _SSH_CACHE_LOCK:
        _SSH_PAGE_CACHE.pop(key, None)


@_audit_device_call
def schema_read(
    auth: TargetAuth, path: str, view: str, vdom: str | None,
    owners: list[str] | None, offset: int, max_bytes: int, content_sha256: str | None = None,
) -> dict[str, Any]:
    from . import configuration, plugin_host
    ops = plugin_host.capability("schema_operation.SchemaOps", "fortinet")(
        ssh_cache_key=_ssh_cache_key, secret_forms=_redaction_secret_forms, schema_page=_schema_page,
        redact_report=_redact_schema_report, transport_cause=_transport_cause, transport_failure=_transport_failure,
        read_from_device=read_from_device, cli_refused=_cli_refused, bounded_consumer=configuration.bounded_consumer,
        load_continuation=_load_continuation, store_cached=_store_cached_ssh_output,
        drop_cached=_drop_cached_ssh_output,
        unnamed_refusal=lambda: _pagination_refused(_SCHEMA_SNAPSHOT_UNNAMED),
        expired_refusal=lambda: _pagination_refused(_SCHEMA_SNAPSHOT_EXPIRED), capture_limit=_SSH_CAPTURE_MAX_BYTES)
    return plugin_host.plugin_call("schema_operation.schema_read", "fortinet", dict(
        auth=auth, path=path, view=view, vdom=vdom, owners=owners, offset=offset, max_bytes=max_bytes,
        content_sha256=content_sha256, ops=ops))


def _schema_continuation_key(auth: TargetAuth, arguments: dict[str, Any]) -> tuple[Any, ...]:
    from . import plugin_host
    return plugin_host.plugin_call("schema_operation.schema_continuation_key", "fortinet", dict(
        auth=auth, arguments=arguments, ssh_cache_key=_ssh_cache_key))


_SSH_SNAPSHOT_UNNAMED = (
    "SSH pagination needs the content_sha256 of its first page; restart at offset 0"
)
_SCHEMA_SNAPSHOT_UNNAMED = (
    "schema pagination needs the content_sha256 of its first page; restart at offset 0"
)
_SSH_SNAPSHOT_EXPIRED = "SSH pagination state expired; restart at offset 0"
_SCHEMA_SNAPSHOT_EXPIRED = "schema pagination state expired; restart at offset 0"
_CONFIG_REDACTION_CHANGED = (
    "configuration snapshot does not match the current redaction policy. "
    "Please take a new config_read capture at offset 0 without "
    "snapshot_id, and for config_diff compare two new captures"
)
_PAGINATION_CODES = {
    _CONFIG_REDACTION_CHANGED: "config_snapshot_redaction_changed",
    _SSH_SNAPSHOT_UNNAMED: "ssh_pagination_snapshot_required",
    _SSH_SNAPSHOT_EXPIRED: "ssh_pagination_expired",
    _SCHEMA_SNAPSHOT_UNNAMED: "schema_pagination_snapshot_required",
    _SCHEMA_SNAPSHOT_EXPIRED: "schema_pagination_expired",
    _SCHEMA_REDACTION_UNVERIFIED: "schema_redaction_unverified",
}


class _ReadRefusal(ValueError):
    """Expected refusal with a fixed code and text safe to show."""

    restartable = False

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class PaginationRefused(_ReadRefusal):
    """A restart at offset 0 repairs a refused continuation."""

    restartable = True


class RedactionUnverified(PaginationRefused):
    """The report was withheld on purpose; reading it again produces the same refusal."""

    restartable = False


class SnapshotIncomparable(_ReadRefusal):
    """A snapshot mismatch cannot be repaired by restarting pagination."""


class ConfigurationRefusal(PaginationRefused):
    """A config_read/config_diff refusal with a fixed machine code and fixed safe text (verification).

    ``config_platform_not_supported``: the identity of an ExtremeXOS, Cisco IOS, IOS XE, NX-OS or Arista EOS
    target cannot be read conclusively (identity-unverifiable); the text stays the engine text, only the
    machine code is new.  An identity that is read but is not the tested one is no refusal: the read
    runs and the reply carries ``firmware_support`` (no warning).
    ``config_diff_limit_exceeded``: the line diff of two snapshots exceeds its fixed bound.  A restart at
    offset 0 repairs neither.
    """

    restartable = False


def _pagination_refused(message: str) -> PaginationRefused:
    kind = RedactionUnverified if message == _SCHEMA_REDACTION_UNVERIFIED else PaginationRefused
    return kind(_PAGINATION_CODES[message], message)


_CONTINUATIONS = transport_probe.continuation_handlers(
    _ssh_read_state, _SSH_SNAPSHOT_EXPIRED, _SSH_SNAPSHOT_UNNAMED,
    _schema_continuation_key, _SCHEMA_SNAPSHOT_EXPIRED, _SCHEMA_SNAPSHOT_UNNAMED,
)


# The query names of the Fortinet plugin that the engine hands out, by the layer that holds them.
_FORTINET_VALUES = {"DHCP_BINDINGS_QUERY": "read.dhcp_fortinet", "FORTIOS_LEASES_QUERY": "read.dhcp_fortinet",
                    "BGP_NEIGHBOR_QUERIES": "read.routing_parsers", "ROUTE_DATABASE_QUERIES": "read.routing_parsers",
                    "SENSORS_QUERY": "read.health_parsers"}


def __getattr__(name):
    if name in ("_IDENTITY_COMMAND", "_IDENTITY_PLATFORMS", "_CONNECTION_SPACING_SECONDS"):
        return getattr(_ft_transport(), name[1:])
    if name == "_SSH_TRANSPORTS":
        transports = {
            **plugin_host.lx_layer("read.transport_linux").SSH_TRANSPORTS,
            **_ft_transport().SSH_TRANSPORTS,
            **_xt_transport().SSH_TRANSPORTS,
            **plugin_host.cs_page().engine____getattr__(name),
            **plugin_host.ar_page()._SSH_TRANSPORTS,
            **plugin_host.ju_page()._SSH_TRANSPORTS,
            **plugin_host.ru_layer("read.transport_ruckus").SSH_TRANSPORTS,
            **_ft_transport().ADC_TRANSPORTS,
        }
        transport_lanes.check_transport_mapping(
            READ_QUERIES, transports, _PLATFORM_PREAMBLE, sys.modules[__name__]._CONNECTION_SPACING_SECONDS)
        return transports
    if name == "_CLI_REFUSALS":
        return {
            **_ft_transport().CLI_REFUSALS,
            **_xt_transport().CLI_REFUSALS,
            **plugin_host.cs_page().engine____getattr__(name),
            **plugin_host.ar_page()._CLI_REFUSALS(),
            **plugin_host.ju_page()._CLI_REFUSALS,
            **plugin_host.cs_page().remaining_refusals(),
        }
    if name in ("_OTHER_DIFF_PLATFORMS", "_MARKER_DIFF_PLATFORMS"):
        from . import engine_config
        return getattr(engine_config, name)
    if name == "_HOSTNAME_SUPPLEMENTS":
        from . import engine_locate
        return engine_locate._HOSTNAME_SUPPLEMENTS
    if name == "_DIFF_PLATFORMS":
        return _diff_platforms()
    # Values of the plugins, read at each use.
    if name in ("_EXOS_BLANK_STATUS_250_QUERIES", "_EXOS_LOG_QUERIES", "_EXOS_TRACEROUTE_QUERIES"):
        return getattr(plugin_host.xt_layer("read.page_exos"), name)
    if name in _FORTINET_VALUES:
        return getattr(plugin_host.family_layer("fortinet", _FORTINET_VALUES[name]), name)
    if name == "_LINE_END_PLATFORMS":
        return _ft_transport().LINE_END_PLATFORMS | normalization.IDENTITY_PROFILES
    if name == "_TRIAGE_VANTAGE":
        from . import engine_triage
        return engine_triage._TRIAGE_VANTAGE
    if name == "_cs_services":
        return plugin_host.cs_services
    return plugin_host.resolve_engine_name(name)


# The rest of the engine. These modules read this one through `_engine`, so they are imported last; every name
# stays available here.
from importlib import import_module
from netops_core import target_lock
from . import configuration, inventory, tool_visibility, wifi_common, wifi_relevance

_ruckus_ssh = lambda: plugin_host.ru_layer("read.ssh_ruckus")
_ruckus_parse = lambda: plugin_host.ru_layer("read.wifi_parse_ruckus")


def _redact_ruckus_read(auth, query, output):
    from .sanitize import redact_ruckus_secrets
    cleaned = redact_ruckus_secrets(output, _redaction_secret_forms(auth))
    return plugin_host.ru_layer("disclosure.ruckus_redaction").redact_read(query, cleaned, is_log=is_log_query)


def _cached_capture(key):
    with _SSH_CACHE_LOCK:
        return _SSH_PAGE_CACHE.get(key)


class _RuckusServices:
    """The `services` of `_ruckus_ssh()`: what those reads need of this engine, looked up at each use.

    A name is the engine's own without the leading underscore; `host` is the Helper host and `configuration` supplies
    the bound snapshot services."""

    _PUBLIC = frozenset({"DeviceCredential", "PolicyScopeError", "READ_QUERIES", "triage_wifi_read"})
    _PRIVATE = frozenset({
        "CONFIG_REDACTION_CHANGED", "SSH_CAPTURE_MAX_BYTES",
        "SSH_READ_TIMEOUT_SECONDS", "SSH_SNAPSHOT_EXPIRED", "SSH_SNAPSHOT_UNNAMED", "TRANSPORT_EXCEPTIONS",
        "charge_command", "cli_refused", "filtered_view", "firmware_fields", "label_preserving_ssh_read",
        "load_continuation", "named_snapshot", "paced_connection", "page_text", "pagination_refused", "read_failure",
        "read_timeout", "redact_output", "redaction_secret_forms", "remember_wtp_ids", "resolve_target_ipv4",
        "run_triage", "ssh_read_state", "store_cached_ssh_output", "transport_error_code", "transport_failure",
        "transport_status", "validate_pagination", "verified_read",
    })

    def __getattr__(self, name):
        if name in self._PRIVATE:
            return globals()["_" + name]
        if name in self._PUBLIC:
            return globals()[name]
        if name == "host":
            return plugin_host.host()
        if name == "configuration":
            return _snapshot_services()
        raise AttributeError(name)

    def __init__(self):
        self._identities = {}
        self._lock = threading.Lock()

    cached_capture = staticmethod(_cached_capture)
    operation = staticmethod(lambda auth: _ruckus_ssh().operation(auth))
    audited = staticmethod(lambda auth: _ruckus_ssh().audited(auth))

    @staticmethod
    def connect(auth, platform, stack, address, known_hosts_line):
        stack.enter_context(_paced_connection(address, auth.port, platform))
        session = core_session.Session(
            address, auth.port, auth.login, DeviceCredential(auth), known_hosts_line,
            legacy_ssh=auth.legacy_ssh, timeout_seconds=_read_timeout(_SSH_READ_TIMEOUT_SECONDS))
        stack.callback(session.close)
        return session

    @staticmethod
    def on_open():
        budget = _active_read_budget() if _PLANNED_SOURCES.get() is not None else None

        def opened():
            budget.sessions += 1

        return opened if budget is not None else None

    def pty_read(self, auth, platform, command):
        return _ruckus_ssh().read_terminal(auth, platform, command, read=_pty_read,
                                          remember=self._remember_identity, commands=READ_QUERIES, redact=_redact_output)

    def _remember_identity(self, auth, model, version):
        rules = _ruckus_ssh()
        with self._lock:
            for key in [key for key in self._identities if rules.same_target(key, auth)]:
                del self._identities[key]
            record = rules.identity_record(model, version, lambda: datetime.now(timezone.utc), _now)
            if record is not None:
                self._identities[rules.identity_key(auth)] = record

    def remembered_identity(self, auth):
        rules = _ruckus_ssh()
        with self._lock:
            known = self._identities.get(rules.identity_key(auth))
        return rules.remembered_identity(known, _now)


_RUCKUS = _RuckusServices()


def _snapshot_services():
    from . import configuration
    fields = (
        "ConfigurationBudgetError ConfigurationRedactionError ConfigurationRefusedError _budget bounded_consumer "
        "capture content_digest discard_snapshot filter_digest filtered_snapshot get_full_snapshot get_snapshot "
        "page_arguments payload profile_redaction_version response_content retain_backup scope snapshot_metadata "
        "snapshot_redaction_current store")
    return SimpleNamespace(**{name: getattr(configuration, name) for name in fields.split()})


def _xt_services():
    """Bind the existing page and configuration interfaces for this read only."""
    from contextlib import nullcontext
    fields = (
        "ConfigurationRefusal DeviceCredential READ_QUERIES _CONFIG_REDACTION_CHANGED _PLANNED_COMMANDS "
        "_SSH_CAPTURE_MAX_BYTES _SSH_LOGIN_TIMEOUT_SECONDS _SSH_READ_TIMEOUT_SECONDS _SSH_SNAPSHOT_EXPIRED "
        "_SSH_SNAPSHOT_UNNAMED _TRANSPORT_EXCEPTIONS _active_read_budget _charge_command _check_planned_source "
        "_cli_refused _config_firmware_fields _filtered_view _identity_refused _load_continuation _paced_connection "
        "_pagination_refused _raise_transport _read_timeout _redact_output _redaction_secret_forms _resolve_target_ipv4 "
        "_scope_capture _ssh_read_state _store_cached_ssh_output _transport_error_code _transport_failure "
        "_transport_status _validate_pagination host_key_line is_log_query read_from_device redact_device_log")
    # The Fabric page expects a context around get(). Only the role takes the real lock and sees the cache.
    return SimpleNamespace(
        **{name: globals()[name] for name in fields.split()},
        _SSH_CACHE_LOCK=nullcontext(), _SSH_PAGE_CACHE=SimpleNamespace(get=_cached_capture),
        normalization=SimpleNamespace(output_status=normalization.output_status, normalize_mac=normalization.normalize_mac,
                                      source_record=normalization.source_record,
                                      response_envelope=normalization.response_envelope))


_PLANNED_EXOS_EXEC = ContextVar("helper_planned_exos_exec", default=None)
_exos_warning_model = lambda auth, read: _xt_steps()._exos_warning_model(_xt_services(), auth, read)
_exos_log_evidence = lambda auth, command, parse: _xt_steps()._exos_log_evidence(_xt_services(), auth, command, parse)
_fabric_engine_capture = lambda *a, **kw: _xt_steps()._fabric_engine_capture(_xt_services(), *a, **kw)
_fabric_engine_ssh_read = lambda *a, **kw: _xt_steps()._fabric_engine_ssh_read(_xt_services(), *a, **kw)
_fabric_engine_table = lambda *a, **kw: _xt_steps()._fabric_engine_table(_xt_services(), *a, **kw)
_exos_config_read = lambda *a, **kw: _xt_steps()._exos_config_read(_xt_services(), _snapshot_services(), *a, **kw)
_exos_identity = lambda *a, **kw: _xt_steps()._exos_identity(_xt_services(), *a, **kw)
_exos_dirty = lambda *a, **kw: _xt_steps()._exos_dirty(_xt_services(), *a, **kw)
_exos_live_diff = lambda *a, **kw: _xt_steps()._exos_live_diff(_xt_services(), *a, **kw)
_exos_capture = lambda *a, **kw: _xt_steps()._exos_capture(_xt_services(), _snapshot_services(), *a, **kw)


_FORTINET_READER = ContextVar("helper_fortinet_reader", default=None)


def _reader_services(auth):
    def resolve(platform):
        address = _resolve_target_ipv4(auth)[0]
        return address, host_key_line(auth, address, platform)

    @contextmanager
    def open_session(address, platform, capture_max_bytes):
        device = SimpleNamespace(platform=platform, port=auth.port, address=address,
                                 legacy_ssh=auth.legacy_ssh, host_key=getattr(auth, "host_key", None),
                                 host_key_fingerprint=auth.host_key_fingerprint)
        with _paced_connection(address, auth.port, platform):
            options = {}
            if (budget := _OVERVIEW_BUDGET.get()) is not None:
                if getattr(budget, "cancel_io", False):
                    options["cancelled"] = budget.cancelled.is_set
            with core_session.fortinet_session(
                device, DeviceCredential(auth), connect_timeout_seconds=_read_timeout(_SSH_LOGIN_TIMEOUT_SECONDS),
                capture_max_bytes=_SSH_CAPTURE_MAX_BYTES if capture_max_bytes is None else capture_max_bytes,
                **options,
            ) as cli:
                if budget is not None:
                    budget.sessions += 1
                yield cli

    return dict(resolve=resolve, open_session=open_session, shell=_FortiosDiagnosticShell)


# Resolve layers at use time. Cache only declarations that never contain a target.
_steps = lambda: plugin_host.family_layer("fortinet", "read.session_steps")
_exec = lambda: plugin_host.family_layer("fortinet", "read.exec")
_vdom = lambda: plugin_host.family_layer("fortinet", "read.fortios_vdom")
_adc = lambda: plugin_host.family_layer("fortiadc", "read.fortiadc_catalogue")

_ft_call = lambda name, device, profile, **request: _steps().call(
    partial(plugin_host.plugin_call, name, profile, request, target=device.alias, device=device),
    plugin_host.session_services(device, profile).current, health_rules.UnsupportedPlatform)

_fortinet_operation = lambda auth, *, finish=False: _steps().operation(
    auth, finish, services_for=partial(plugin_host.session_services, auth),
    bind=partial(_bind_read_context, _FORTINET_READER),
    start=partial(_ft_call, "exec.fortinet_operation", auth))
_fortinet_exec = lambda auth, platform, command, stdout_consumer=None: _exec().execute(
    plugin_host.session_services(auth, platform), platform, command, stdout_consumer,
    run=partial(_ft_call, "exec.fortinet_exec", auth, platform))
_prompt_read = lambda auth, platform, command: _exec().prompt(
    plugin_host.session_services(auth, platform), platform, command,
    run=partial(_ft_call, "exec.prompt_read", auth, platform))

_fortiadc_diagnose_refused = lambda command, output: _steps().diagnose_refused(
    command, output, diagnose=partial(plugin_host.plugin_call, "adc.diagnose_refused", "fortiadc"))
_fortiadc_diagnose_advice = lambda: plugin_host.capability("adc.DIAGNOSE_NOT_PERMITTED_ADVICE", "fortiadc")

_session_scope = lambda auth, status, identity: _ft_call(
    "scope.session_scope", auth, "fortinet", holder=_READ_SCOPE.get(),
    inventory=auth.read_inventory, status=status, identity=identity)
_context_read = lambda auth, platform, found, commands, sequence=False: _steps().context_read(
    plugin_host.session_services(auth, platform), _READ_SCOPE.get(), found, commands, sequence,
    read=partial(_ft_call, "scope.context_read", auth, platform))

_vdom_admin_refused_commands = cache(lambda: _vdom()._admin_refused_commands(READ_QUERIES))
_vdom_unverified_operational_commands = cache(lambda: _vdom()._unverified_operational_commands(READ_QUERIES))
_context_shell = lambda auth, platform: _steps().context_shell(plugin_host.session_services(auth, platform), platform)
_require_sequence = lambda commands: plugin_host.plugin_call(
    "read.commands.require_fortinet_sequence", "fortinet", {"commands": commands})
_vdom_context_read = lambda auth, platform, vdom, commands, *, sequence=False, extra=(): _steps().vdom_context_read(
    plugin_host.session_services(auth, platform), platform, vdom, commands, sequence, extra,
    standard_verified=auth.fortios_output_standard_verified, require_sequence=_require_sequence,
    admin_refused=_vdom_admin_refused_commands, read=partial(_ft_call, "scope.vdom_context_read", auth, "fortinet"))
_global_context_read = lambda auth, platform, command, vdom=None: _steps().global_context_read(
    plugin_host.session_services(auth, platform), platform, command, vdom,
    standard_verified=auth.fortios_output_standard_verified,
    read=partial(_ft_call, "scope.global_context_read", auth, "fortinet"))
_sequence_read = lambda auth, platform, commands: _steps().sequence_read(
    plugin_host.session_services(auth, platform), platform, commands, require_sequence=_require_sequence,
    read=partial(_ft_call, "scope.sequence_read", auth, "fortinet"))
_verified_sequence = lambda auth, platform, commands: _steps().verified_sequence(
    plugin_host.session_services(auth, platform), platform, commands,
    verify=partial(_ft_call, "scope.verified_sequence", auth), plain_read=partial(_sequence_read, auth, platform))
_verified_fortiadc_interface_summary = lambda auth, commands: _adc().verified_interface_summary(
    plugin_host.session_services(auth, "fortiadc"), commands, capture_max_bytes=_SSH_CAPTURE_MAX_BYTES,
    verify=partial(_ft_call, "scope.verified_fortiadc_interface_summary", auth, "fortiadc"))

_probe_recorded = lambda ssh_platform, recipe: _steps().probe_recorded(
    ssh_platform, recipe, family=partial(plugin_host.capability, "proxy.family", "fortinet"))
_fortios_probe_target = cache(lambda: plugin_host.capability(
    "proxy.family", "fortios").diagnostics(plugin_host.host()).probe_target)
_fortigate_interface_samples = lambda auth: _steps().interface_samples(
    plugin_host.session_services(auth, "fortinet"), read=partial(_verified_read, auth, "fortinet"),
    transport_cause=_transport_cause,
    sample=lambda **request: _ft_call("ssh_result.fortigate_interface_samples", auth, "fortinet", **request))

_ft_page_parsers = cache(lambda: _steps().page_parsers(
    bindings=dhcp_bindings_summarize, leases=fortios_leases_summarize, sensors=hardware_sensors_summarize,
    crash_log=crash_log_summarize, routes=route_database_summarize, neighbors=bgp_neighbors_summarize))

_certificate_services = lambda auth: plugin_host.capability("fortiadc_catalogue.CertificateServices", "fortiadc")(
    verified_read=_adc().certificate_reader(lambda *args: _verified_read(*args), _ProductIdentityError),
    validate_pagination=_validate_pagination, ssh_read_state=_ssh_read_state,
    operation=lambda: _fortinet_operation(auth), read_failure=_read_failure,
    cli_refused=_cli_refused, login=lambda client: client.login(auth.login, auth.secret),
    observe=firmware_warnings.observe, now=lambda: datetime.now(timezone.utc),
    sanitize_entries=lambda entries, session: plugin_host.rest_services(auth).sanitize_object(
        entries, (*auth.secrets, session.token, *session.cookies.values())),
    config_firmware_fields=_config_firmware_fields)
_adc_certificate_inventory = lambda auth, platform, query, parameters, offset, max_bytes, content_sha256: (
    plugin_host.plugin_call("fortiadc_catalogue.certificate_inventory", "fortiadc", dict(
        auth=auth, platform=platform, query=query, parameters=parameters, offset=offset, max_bytes=max_bytes,
        content_sha256=content_sha256), services=_certificate_services(auth)))

_shell_services = lambda: plugin_host.capability("diagnostic_reads.ShellServices", "fortinet")(
    _overview_read_timeout, _charge_command, PlannedCostExceeded, _pty_body, _cli_refused)
_FortiosDiagnosticShell = lambda session, platform="fortinet", answer_refusal_raises=True: (
    plugin_host.capability("diagnostic_reads.shell", "fortinet")(
        session, platform, answer_refusal_raises, services=_shell_services()))


_reads = lambda: plugin_host.family_layer("fortinet", "read.engine_steps")
_live = lambda: plugin_host.family_layer("fortinet", "read.wifi_live")
_wifi = lambda: plugin_host.family_layer("fortinet", "read.wifi_reads")
_slb = lambda: plugin_host.family_layer("fortiadc", "read.triage_slb_run")

# Bind the platform here and resolve the requested operation only at use time.
_operation = lambda prefix, name, request: _reads().operation(
    prefix, name, request, invoke=partial(plugin_host.plugin_call, platform="fortinet"))
_triage_plan = lambda name, **request: _operation("triage_plan", name, request)
_fortinet_configuration = lambda name, **request: _operation("config_read", name, request)
_vdom_tables = lambda name, **request: _operation("vdom_tables", name, request)
_planned_ft = lambda name, **request: _operation("planned", name, request)

_flow_session_text = lambda auth, flow, interface: _reads().flow_session_text(
    auth, flow, interface, run=partial(plugin_host.plugin_call, "triage_plan.flow_session_text", "fortinet"),
    diagnostics=plugin_host.capability("proxy.family", "fortinet").diagnostics(plugin_host.host()),
    scope_error=PolicyScopeError, lock=target_lock.target_lock, operation=lambda: _fortinet_operation(auth),
    shell=_FortiosDiagnosticShell, transport_cause=_transport_cause,
    transport_failure=lambda code: _transport_failure(code, auth),
    redact_output=lambda text: _redact_output(text, auth), capture_max=_SSH_CAPTURE_MAX_BYTES,
    digest=digest_text, record=lambda platform, recipe, text: derived_visibility.record(
        platform, None, text, kind=tool_visibility.recipe_visibility(platform, recipe)))

triage_vpn_read = lambda auth, platform, query, parameters=None: _triage_read(auth, platform, query, parameters)
triage_vpn = lambda auth, tunnel: _reads().vpn(
    auth, tunnel, plan=partial(_triage_plan, "triage_vpn_plan"), services=_triage_services(auth),
    read=lambda *args: triage_vpn_read(auth, *args))

_transport_fields = lambda auth: dict(
    checked_rest_port=inventory.checked_rest_port, checked_tls_ca=inventory._checked_tls_ca,
    unique_object=inventory.unique_object, sanitize_object=plugin_host.rest_services(auth).sanitize_object,
    observe_fortios_api=plugin_host.family_layer("fortinet", "identity.firmware_fortinet").observe_fortios_api,
    phy_band=wifi_common.phy_band, event_record=wifi_parse.event_record, undated_event=wifi_parse.UndatedEvent)
_wifi_services = lambda auth: plugin_host.family_layer("fortinet", "read.wifi_rest").bind_transport(
    auth, rest_error=plugin_host.capability("wifi_rest.RestError", "fortinet"),
    policy_hits=plugin_host.capability("table.gate.policy_hits", "fortinet"), converting=plugin_host.converting,
    make=plugin_host.capability("wifi_rest.Services", "fortinet"), **_transport_fields(auth))
_overview_rest_document = lambda auth, monitor, budget: _reads().overview_rest_document(
    plugin_host.rest_services(auth), monitor, budget,
    transport=plugin_host.capability("triage_plan.RestServices", "fortinet")(
        auth=auth, **_transport_fields(auth), policy_hits=_wifi_services(auth).policy_hits),
    fetch=partial(plugin_host.plugin_call, "triage_plan.overview_rest_document", "fortinet", target=auth.alias))

# Resolve the active reservation for one request. The transport can only signal
# its stages, never change the limit or access another target's budget.
_rest_reservation = lambda budget: (
    (counter.unsent, lambda: setattr(budget, "sessions", budget.sessions - 1))
    if budget is not None and (counter := _PLANNED_COMMANDS.get()) is not None else None)
_rest_budget = lambda planned: _active_read_budget() if planned else None
_rest_get = lambda auth, endpoint, seconds, planned, budget: _reads().monitor_get(
    endpoint, seconds, planned=planned, cancellation=lambda: None if budget is None else budget.cancelled,
    reservation=_rest_reservation(budget), transport=partial(_wifi_services, auth), digest=digest_text,
    get=partial(plugin_host.plugin_call, "wifi_reads.wifi_get", "fortinet"))
fortios_wifi_get = lambda auth, endpoint, budget_seconds=None: _rest_get(
    auth, endpoint, budget_seconds, (planned := _PLANNED_SOURCES.get() is not None), _rest_budget(planned))
_wifi_rest_result = lambda auth, reads, before_read=None: _reads().rest_result(
    plugin_host.rest_services(auth, before_read), auth, reads, before_read,
    assemble=partial(plugin_host.plugin_call, "wifi_reads.rest_result", "fortinet"),
    audited_get=lambda *args, **kwargs: fortios_wifi_get(auth, *args, **kwargs),
    preflight_error=AuditPreflightError, egress_denied=EgressScopeError,
    reservation=lambda: _rest_reservation(_rest_budget(_PLANNED_SOURCES.get() is not None)))

_wifi_clients_result = lambda auth, ssid=None, ap=None, mac=None, ip=None, name=None, before_read=None: (
    _reads().clients_result(plugin_host.rest_services(auth, before_read), auth, ssid, ap, mac, ip, name, before_read,
                            join=partial(plugin_host.plugin_call, "wifi_reads.clients_result", "fortinet")))

_wifi_station_sample = lambda auth: _live()._wifi_station_sample(plugin_host.rest_services(auth))
wifi_clients = lambda auth, ssid=None, ap=None, mac=None, limit=100, offset=0, max_bytes=16_000, name=None: (
    _live().wifi_clients(plugin_host.rest_services(auth), ssid, ap, mac, limit, offset, max_bytes, name))
wifi_aps_live = lambda auth, summary=False, limit=100, offset=0, max_bytes=16_000: _live().wifi_aps_live(
    plugin_host.rest_services(auth), summary, limit, offset, max_bytes)
firewall_policy_hits = lambda auth, unused_only=False, limit=100, offset=0, max_bytes=16_000: _wifi().policy_page(
    plugin_host.rest_services(auth), auth, unused_only, limit, offset, max_bytes,
    run=partial(plugin_host.plugin_call, "wifi_reads.firewall_policy_hits", "fortinet"))
fortiswitch_overview = lambda auth: _wifi().switch_overview(
    plugin_host.rest_services(auth), auth, run=partial(plugin_host.plugin_call, "wifi_reads.fortiswitch_overview", "fortinet"))
wifi_rogue = lambda auth, limit=100, min_signal=None, offset=0, max_bytes=16_000, mac=None, ap=None, full=False: (
    _wifi().rogue_page(
        plugin_host.rest_services(auth), auth, limit, min_signal, offset, max_bytes, mac, ap, full,
        run=partial(plugin_host.plugin_call, "wifi_reads.wifi_rogue", "fortinet"),
        relevance=SimpleNamespace(relevant_contexts=wifi_relevance.relevant_contexts,
                                  group_bssid=wifi_relevance.group_bssid, context_status=wifi_relevance.context_status,
                                  observation_signal=wifi_relevance.observation_signal,
                                  scoped_observation=wifi_relevance.scoped_observation)))

_adc_step_permitted = lambda auth, arguments: _slb().adc_step_permitted(
    auth, arguments, check=partial(plugin_host.plugin_call, "triage_slb.adc_step_permitted", "fortiadc"))
triage_slb = lambda auth, virtual_server, vdom="root": _slb().triage_slb(
    auth, virtual_server, vdom, require=partial(configuration.require, auth, "fortiadc"),
    now=_triage_now, steps_for=progress.Steps, vantage=partial(_triage_vantage, auth),
    is_transport=lambda code: code in _TRANSPORT_ERROR_CODES, transport_cause=_transport_cause,
    transport_advice=lambda code: _TRANSPORT_ADVICE[code],
    transport_failure=lambda code: _transport_failure(code, auth),
    status_read=lambda: read_from_device(auth, "fortiadc", sys.modules[__name__]._IDENTITY_COMMAND),
    cli_refused=partial(_cli_refused, "fortiadc"), record_status=partial(derived_visibility.record, "fortiadc"),
    verify_identity=partial(plugin_host.plugin_call, "config.verify_identity", "fortiadc"),
    firmware_support=lambda *args: plugin_host.read_catalogue().adc_firmware_support(*args),
    converting=plugin_host.converting, unsupported=configuration.UnsupportedConfigurationFirmware,
    bind_attempt=partial(_bind_read_context, _TRIAGE_READ_ATTEMPT),
    config_read=partial(config_read, auth, "fortiadc"), ssh_read=partial(ssh_read, auth, "fortiadc"),
    failure=_triage_failure, record_config=partial(derived_visibility.record, "fortiadc", None,
                                                         kind=derived_visibility.CONFIG),
    parse_error=partial(plugin_host.capability, "triage_slb.TriageParseError", "fortiadc"),
    missing_reasons=partial(plugin_host.capability, "triage_slb.MISSING_REASONS", "fortiadc"),
    read_chain=partial(plugin_host.plugin_call, "triage_slb.read_chain", "fortiadc"),
    evaluate=partial(plugin_host.plugin_call, "triage_slb", "fortiadc"), permitted=partial(_adc_step_permitted, auth),
    support_function=lambda chain: plugin_host.capability("triage_slb.support_function", "fortiadc")(chain),
    verdict=lambda *args: plugin_host.capability("triage_slb.verdict", "fortiadc")(*args),
    firmware_fields=_firmware_fields)

# The audit hook takes the event from the function name and binds the public
# arguments before opening a session. Preserve both on these lazy forwards.
for _event, _forward in (
    ("triage_vpn_read", triage_vpn_read), ("fortios_wifi_get", fortios_wifi_get),
    ("triage_vpn", triage_vpn), ("wifi_clients", wifi_clients), ("wifi_aps_live", wifi_aps_live),
    ("firewall_policy_hits", firewall_policy_hits), ("fortiswitch_overview", fortiswitch_overview),
    ("wifi_rogue", wifi_rogue), ("triage_slb", triage_slb),
):
    _forward.__name__ = _forward.__qualname__ = _event
del _event, _forward

triage_vpn_read = _audit_device_call(triage_vpn_read)
triage_vpn = _audit_device_call(triage_vpn)
fortios_wifi_get = _audit_device_call(fortios_wifi_get)
wifi_clients = _audit_device_call(wifi_clients)
wifi_aps_live = _audit_device_call(wifi_aps_live)
firewall_policy_hits = _audit_device_call(firewall_policy_hits)
fortiswitch_overview = _audit_device_call(fortiswitch_overview)
wifi_rogue = _audit_device_call(wifi_rogue)
triage_slb = _audit_device_call(triage_slb)


_fortiswitch_configuration_output = lambda profile, query, parameters, text, scoped=None, *, table=None: _vdom_tables(
    "fortiswitch_configuration_output", profile=profile, query=query, parameters=parameters, text=text,
    scoped=scoped, table=table, cli_refused=_cli_refused, output_status=normalization.output_status)
_membership_commands = lambda auth, profile, query, table: _vdom_tables(
    "membership_commands", profile=profile, query=query, table=table, enabled_queries=auth.enabled_queries)
# Tables pull in the catalogue. Resolve the parser on demand for the current read.
_table_parser = lambda: import_module(".tables", __package__).parse
_vdom_refused_table = lambda profile, table, query, refused: _vdom_tables(
    "vdom_refused_table", profile=profile, table=table, query=query, refused=refused, parse=_table_parser())
_vdom_scoped_table = lambda auth, result, holder, profile, table, query, command, cleaned: (
    plugin_host.family_layer("fortinet", "read.vdom_tables").scoped_read(
        auth, result, holder, profile, table, query, command, cleaned, scoped=partial(_vdom_tables, "vdom_scoped_table"),
        parse=_table_parser(), cli_refused=_cli_refused, redact=lambda text: _redact_output(text, auth),
        check_planned_source=_check_planned_source, record_planned_scope=_record_planned_scope,
        source_record=normalization.source_record))


from .engine_page import (
    _wifi_payload, _ssh_read, _ssh_read_page, _optics_payload, _normalized_identity, ssh_read, ssh_read_capture,
)
from .engine_triage import (
    triage_health_read, triage_flow_read, triage_wifi_read, _TRIAGE_SCOPE, _triage_read, _scoped_triage,
    _triage_services, _triage_vantage, _run_triage, triage_health, triage_routing, triage_flow,
    triage_wifi, _triage_now, _triage_failure, triage_port,
)

from .engine_overview import (
    _check_planned_source, _record_planned_scope, _active_read_budget, _overview_read_timeout, _overview_redact,
    _overview_identity, _overview_transport, _overview_ssh, _overview_audit_skipped, network_overview, planned_reads,
    _read_planned_ssh, _execute_planned_read, read_planned_step, config_backup,
)
from .engine_probes import (
    dns_probe, tcp_probe, icmp_probe, _pin_match, _certificate_details, tls_probe, snmp_walk, snmp_get, _sftp_entry,
    sftp_stat, _safe_remote_path, TLS_PINS_PATH, TLS_CERT_DIR, _ftps_context, _install_ftp_passive_guard, ftp_list,
)
from .engine_config import (
    config_read, _config_read, _ConfigurationBindings, _raise_transport, _filtered_view, _config_firmware_fields,
    _identity_refused, _diff_platforms, _diff_platform, config_diff,
)
from .engine_tables import (
    normalized_query, switch_read, _switch_table, _switch_table_data, _table_preflight, _table_claim, _table_join_early,
    _table_join_late, _table_narrow, _ROLE_TABLE_FAMILY, check_intent,
)
from .engine_locate import (
    _locate_firmware, _locate_endpoint_run, _locate_endpoint_correlate, locate_endpoint,
)

plugin_host.declare_engine(sys.modules[__name__])
plugin_host.deferred.declare(sys.modules[__name__], ("_IDENTITY_COMMAND", "_IDENTITY_PLATFORMS", "_CONNECTION_SPACING_SECONDS"))
