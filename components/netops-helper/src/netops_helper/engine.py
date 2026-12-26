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

from . import junos_poe, junos_redundancy, plugin_host
from . import derived_visibility, progress
from .audit import AuditPostOperationError, AuditPreflightError, record
from .auth import (
    LEGACY_SSH_PROFILES, AuthenticationContextError, EgressScopeError,
    LegacySshProfileRequired, PolicyScopeError, TargetAuth,
)
from .family_cisco_transport import _CISCO_AUTOCOMMAND_REFUSAL
from .family_junos_transport import _JUNOS_REFUSAL
from .inventory import unique_object
from .query_catalog.arista import LOG_WINDOW_QUERIES as EOS_LOG_WINDOW_QUERIES
from .query_catalog.cisco import (
    IOS_SECURITY_QUERIES,
    IOS_QOS_NAT_VPN_QUERIES,
    IOS_MANAGEMENT_QUERIES,
    XE_SECURITY_QUERIES,
    IOS_XE_PORT_QUERIES, IOS_XE_PROBE_QUERIES, XE_LOG_HISTORY,
    NXOS_OPERATIONAL_QUERIES,
    NXOS_FORWARDING_QUERIES,
    NXOS_MANAGEMENT_QUERIES,
    NXOS_QOS_HARDWARE_QUERIES,
    NXOS_OVERLAY_QUERIES,
    NXOS_LOG_HISTORY,
)
from .query_catalog.junos import (
    CONFIG_COMMANDS as JUNOS_CONFIG_COMMANDS, CONFIG_READ_QUERIES as JUNOS_CONFIG_READS,
    FILTER_BINDING_QUERY, JUNOS_PLATFORM_QUERIES, JUNOS_SECURITY_QUERIES,
    LOG_HISTORY_COMMAND, LOG_HISTORY_QUERY,
    PROFILES as JUNOS_PROFILES, TESTED_JUNOS_PLATFORM, TRACEROUTE_MAX_HOPS,
)
from netops_core.read.policy import normalize_platform
from .query_catalog import READ_QUERIES
from . import login_pseudonyms, normalization
from .device_logs import is_log_query, uses_scoped_ssh_redaction
from .sanitize_cisco_mgmt import redact_access_session_redirect
from .sanitize import (
    digest_text, eos_management_status, nxos_management_output, redact,
    redact_cisco_sa_keys, redact_device_log, redact_ios_management,
    redact_log_secrets, redact_nxos_snmp_communities, strip_terminal_controls,
)
from . import wifi_parse
from .switch_dhcp import (eos_relay_counters, fortios_leases as fortios_leases_summarize,
                          summarize as dhcp_bindings_summarize)
from .triage_routing import bgp_neighbors as bgp_neighbors_summarize, route_database as route_database_summarize
from . import triage_health as health_rules
from .triage_health import crash_log as crash_log_summarize, \
    hardware_sensors as hardware_sensors_summarize
from .switch_mlag_eos import payload as mlag_eos_payload
from .switch_vpc import summarize as vpc_summarize


if tuple(core_legacy_ssh.PROFILES) != LEGACY_SSH_PROFILES:
    raise RuntimeError("SSH legacy profile mapping is incomplete or invalid")
_TRANSPORT_EXEC = transport_lanes.TRANSPORT_EXEC
_TRANSPORT_PTY = transport_lanes.TRANSPORT_PTY
_SSH_TRANSPORTS = {
    "linux": _TRANSPORT_EXEC,
    "fortinet": _TRANSPORT_EXEC,
    "exos": _TRANSPORT_EXEC,
    "fabric_engine": _TRANSPORT_PTY,
    "cisco_ios": _TRANSPORT_EXEC,
    "cisco_xe": _TRANSPORT_EXEC,
    "cisco_nxos": _TRANSPORT_EXEC,
    "arista_eos": _TRANSPORT_EXEC,
    "juniper_junos": _TRANSPORT_EXEC,
    "juniper_junos_els": _TRANSPORT_EXEC,
    "ruckus_unleashed": _TRANSPORT_PTY,
    "ruckus_zoneflex": _TRANSPORT_PTY,
    "fortiadc": _TRANSPORT_EXEC,
}
_PLATFORM_PREAMBLE: dict[str, tuple[str, ...]] = {}
_CONNECTION_SPACING_SECONDS: dict[str, float] = {"fortinet": 5.0, "fortiadc": 5.0}
transport_lanes.check_transport_mapping(READ_QUERIES, _SSH_TRANSPORTS, _PLATFORM_PREAMBLE, _CONNECTION_SPACING_SECONDS)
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
    spacing = _CONNECTION_SPACING_SECONDS.get(platform, 0.0)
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
    from . import family_fortinet_transport
    if effective_platform in family_fortinet_transport.PINNED_KEY_PLATFORMS or (
            getattr(auth, "host_key", None)
            and effective_platform in plugin_host.xt_layer("read.transport_exos").ENROLLED_KEY_PLATFORMS):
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
    if platform in _IDENTITY_PLATFORMS:
        return _fortinet_exec(auth, platform, command, stdout_consumer)
    from . import family_cisco_transport, family_junos_transport

    limits = auth.configuration_limits
    stream_options = ({"stdout_consumer": stdout_consumer, "idle_timeout_seconds": limits.idle_seconds, "capture_max_bytes": limits.all_bytes}
                      if stdout_consumer is not None else {})
    timeout = _SSH_READ_TIMEOUT_SECONDS
    trace_output = None
    if stdout_consumer is not None:
        timeout = limits.total_seconds
    else:
        trace_output = family_cisco_transport.trace_output(platform, command, stream_options)
        timeout = family_junos_transport.trace_timeout(
            _is_junos_traceroute(platform, command), stream_options, timeout,
            trace_seconds=_JUNOS_TRACEROUTE_TIMEOUT_SECONDS)
    family_cisco_transport.exec_options(platform, _READ_SCOPE.get() or {}, stream_options)
    try:
        with ExitStack() as command_stack:
            planned_exec = _PLANNED_EXOS_EXEC.get() if platform == "exos" else None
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
            _charge_command()
            if budget is not None:
                if getattr(budget, "cancel_io", False):
                    stream_options["cancelled"] = budget.cancelled.is_set
                if new_connection:
                    budget.sessions += 1
            result = core_ssh.run_command(
                address,
                auth.port,
                auth.login,
                credential,
                known_hosts_line,
                command,
                legacy_ssh=auth.legacy_ssh,
                timeout_seconds=_read_timeout(timeout),
                **stream_options,
            )
            return replace(result, stdout=bytes(trace_output)) if trace_output is not None else result
    except (core_ssh.OutputLimitError, core_ssh.OutputConsumerError):
        raise
    except core_ssh.SshError as exc:
        _forget_host_key_line(address, auth.port)
        if trace_output and _transport_status(exc) == "timeout":
            raise _NxosTraceTimeout(bytes(trace_output)) from exc
        raise _exec_failure(auth, exc) from exc


# FortiOS and the normalized switch/router profiles: known secret literals are replaced
# before and after CRLF-to-LF normalization (switch_read and locate_endpoint read here too).
_IDENTITY_PROBE = ContextVar("helper_identity_probe", default=False)
_LINE_END_PLATFORMS = frozenset({"fortinet"}) | normalization.IDENTITY_PROFILES

_IOSV_SSH_LICENSE = re.compile(
    r"(?m)^\*{20,}[ \t]*\n\* IOSv is strictly limited to use for evaluation,[^\r\n]*\*[ \t]*\n"
    r"(?:\* [^*\r\n]+\*[ \t]*\n){4}\* Cisco in writing\.[ \t]+\*[ \t]*\n"
    r"\*{20,}[ \t]*(?:\n|$)"
)


def _exec_read(auth: TargetAuth, platform: str, command: str, stdout_consumer=None) -> tuple[int | None, str]:
    if platform in _IDENTITY_PLATFORMS:
        def execute(address, pinned_line, command, platform, **options):
            return _exec_command(auth, address, pinned_line, DeviceCredential(auth), command, platform, **options)

        with _fortinet_operation(auth) as reader:
            try:
                return _ft_call("exec.exec_read", auth, platform, reader=reader, platform=platform, command=command,
                                stdout_consumer=stdout_consumer, execute=execute, identity_probe=_IDENTITY_PROBE.get(),
                                secret_forms=lambda: _redaction_secret_forms(auth), identity_command=_IDENTITY_COMMAND)
            except _ProductIdentityError:
                firmware_warnings.observe(auth.alias, platform)
                raise
    from . import family_cisco_transport, family_junos_transport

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
    text = family_junos_transport.trace_text(_is_junos_traceroute(platform, command), text, result.stderr)
    plugin_host.lx_layer("read.transport_linux").note_journal_denied(
        platform, command, result.stderr, _READ_SCOPE.get())
    if result.stderr and (platform in family_cisco_transport.STDERR_PLATFORMS
                          or platform in plugin_host.xt_layer("read.transport_exos").STDERR_PLATFORMS):
        # Keep recognized refusals for redaction and classification. Other stderr stays private.
        stderr = result.stderr.decode("utf-8", "replace").replace("\r\n", "\n")
        device_stderr = core_prompt.cleaned(stderr, platform)
        holder = _READ_SCOPE.get()
        management_read = holder is not None and holder.get("ios_management") and not _IDENTITY_PROBE.get()
        refusals = "\n".join(
            line for line in device_stderr.split("\n")
            if _cli_refused(platform, line, command=command)
            or management_read and normalization.output_status(
                strip_terminal_controls(line), profile=platform, command=command
            ) in {"permission_denied", "unsupported"}
        )
        if holder is not None and not _IDENTITY_PROBE.get():
            unexpected = family_cisco_transport.banner_stderr(platform, refusals)
            if unexpected is None:
                blank_only = not stderr.strip()
                stderr, notices = family_cisco_transport.expected_stderr(
                    platform, command, holder, result, text, stderr, _OPENSSH_STDERR_NOTICES,
                    address=address, port=auth.port, license_text=_IOSV_SSH_LICENSE)
                unexpected = blank_only or any(
                    line and line not in notices and not _OPENSSH_KNOWN_HOST_ADDED.fullmatch(line)
                    for line in map(str.strip, stderr.split("\n"))
                )
            holder["unexpected_stderr"] = unexpected
        if refusals:
            text = refusals + "\n" + text
    if platform in _LINE_END_PLATFORMS:
        # schema_read and the table parsers read this text: pattern rules could destroy CLI syntax.
        secrets = () if _IDENTITY_PROBE.get() else _redaction_secret_forms(auth)
        for value in secrets:
            text = text.replace(value, "<REDACTED>")
        text = text.replace("\r\n", "\n")
        for value in secrets:
            text = text.replace(value, "<REDACTED>")
    return result.rc, core_prompt.cleaned(text, platform)


def _pty_read(auth: TargetAuth, platform: str, command: str) -> tuple[int | None, str]:
    """Answer a device without an exec channel, discarding every byte of the login.

    The reads of one audited call share one login. A login that failed is not opened again: the later reads of that
    call raise the same failure and send nothing."""
    ruckus = _ruckus_ssh()
    with _RUCKUS.operation(auth) as login:
        login.check()
        if login.endpoint is None:
            login.endpoint = _read_endpoint(auth, platform)
        address, known_hosts_line = login.endpoint
        try:
            if login.session is None:
                with login.guarded() as stack:
                    stack.enter_context(_paced_connection(address, auth.port, platform))
                    session = core_session.Session(
                        address,
                        auth.port,
                        auth.login,
                        DeviceCredential(auth),
                        known_hosts_line,
                        legacy_ssh=auth.legacy_ssh,
                        timeout_seconds=_read_timeout(_SSH_READ_TIMEOUT_SECONDS),
                    )
                    stack.callback(session.close)
                    if _PLANNED_SOURCES.get() is not None and (budget := _active_read_budget()) is not None:
                        budget.sessions += 1
                    for prompt, answer in (
                        (ruckus._RUCKUS_LOGIN_PROMPT, auth.login),
                        (ruckus._RUCKUS_PASSWORD_PROMPT, auth.secret),
                        (ruckus._RUCKUS_USER_PROMPT, ruckus._RUCKUS_ENABLE_COMMAND),
                    ):
                        _, seen = session.expect([prompt], _read_timeout(_SSH_LOGIN_TIMEOUT_SECONDS))
                        session.discard(seen)
                        _read_timeout(_SSH_LOGIN_TIMEOUT_SECONDS)
                        session.send(answer)
                    refused, seen = session.expect([ruckus._RUCKUS_ENABLE_PROMPT, ruckus._RUCKUS_ENABLE_BUSY],
                                                   _read_timeout(_SSH_LOGIN_TIMEOUT_SECONDS))
                    session.discard(seen)
                    if refused:
                        raise ruckus.PrivilegedUserActive()
                    login.session = session
            _read_timeout(_SSH_READ_TIMEOUT_SECONDS)
            _charge_command()
            with login.guarded():
                login.session.send(command)
                _, answered = login.session.expect([ruckus._RUCKUS_ANSWER_END],
                                                   _read_timeout(_SSH_READ_TIMEOUT_SECONDS))
                ruckus.require_echo(answered, command)
        except core_session.SessionError:
            _forget_host_key_line(address, auth.port)
            raise
    return None, _pty_body(answered.rstrip(b" \t"), command, ruckus._RUCKUS_ENABLE_PROMPT)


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


def _charge_command() -> None:
    """Charge one device command to the running planned step, if any (raises before the command is sent)."""
    if (counter := _PLANNED_COMMANDS.get()) is not None:
        counter.charge()


def _optional_command() -> bool:
    """Charge an optional verification command only while the step's reservation has room for it."""
    counter = _PLANNED_COMMANDS.get()
    if counter is None:
        return True
    if counter.sent >= counter.limit:
        return False
    counter.sent += 1
    return True


def read_from_device(
    auth: TargetAuth, platform: str, command: str, *, stdout_consumer=None, prompt=False,
) -> tuple[int | None, str]:
    from . import family_cisco_transport, family_fortinet_transport, family_junos_transport

    normalized = normalize_platform(platform)
    extreme = plugin_host.xt_layer("read.transport_exos")
    # The platforms with the fixed configuration capture; the adapter choice of `_ios_capture_consumer` covers EOS too.
    captured = (normalized in family_cisco_transport.CAPTURE_PLATFORMS or normalized == "arista_eos"
                or normalized in family_junos_transport.CAPTURE_PLATFORMS)
    if stdout_consumer is not None and (not (captured or normalized in _IDENTITY_PLATFORMS
                                             or normalized in extreme.STREAMING_PLATFORMS)
                                        or not callable(stdout_consumer)
                                        or captured and not _ios_capture_consumer(command, stdout_consumer, normalized)):
        raise ValueError('streaming is supported only for FortiOS, FortiADC and Extreme Switch Engine (EXOS) exec reads '
                         'and the fixed Cisco IOS configuration capture')
    family_fortinet_transport.require_output_standard(auth, normalized, call=_ft_call)
    _mark_read_attempt()
    if prompt:
        result = family_cisco_transport.prompt_read(auth, normalized, command, stdout_consumer, probe=_ios_probe_prompt)
        if result is None:
            result = family_fortinet_transport.prompt_read(
                auth, normalized, command, stdout_consumer, platforms=_IDENTITY_PLATFORMS, call=_ft_call, read=_prompt_read)
        if result is None:
            raise ValueError("prompt reads require a supported CLI catalogue query")
    else:
        extreme.refuse_direct_read(normalized)
        plugin_host.ru_layer("read.transport_ruckus").refuse_direct_read(normalized)
        if _SSH_TRANSPORTS[normalized] == _TRANSPORT_PTY:
            result = _RUCKUS.pty_read(auth, normalized, command)
        else:
            options = {"stdout_consumer": stdout_consumer} if stdout_consumer is not None else {}
            # A diagnostic of Switch Engine over one login reads through its own function.
            execute = (_PLANNED_EXOS_EXEC.get() or {}).get("read", _exec_read)
            result = execute(auth, normalized, command, **options)
    firmware_warnings.observe_cli(auth.alias, normalized, command, *result)
    return result


_CLI_REFUSALS = {
    "fortinet": re.compile(
        r"(?mi)^[ \t]*(?:Command fail\.(?:[ \t]+Return code[ \t]+-?[0-9]+)?"
        r"|command parse error before[^\r\n]*+|Unknown action[ \t]+[0-9]+"
        r"|(?:%[ \t]+)?Inbound soft reconfiguration not enabled)[ \t]*\r?$"
    ),
    "fortiadc": re.compile(
        r"(?m)^[ \t]*Command fail\. Return code is [+-]?[0-9]+ \((?:[^()\r\n]+|\(null\))\)[ \t]*\r?$"
    ),
    "exos": re.compile(
        r"(?mi)^[ \t]*(?:This user does not have permissions for this command\."
        r"|Error:[ \t]+Permission denied\.?"
        r"|Method is not implemented on this platform\."
        r"|%%[ \t]+(?:Invalid input detected|Unrecognized command|Incomplete command|Ambiguous command)[^\r\n]*+)[ \t]*\r?$"
    ),
    "cisco_ios": _CISCO_AUTOCOMMAND_REFUSAL,
    "cisco_xe": _CISCO_AUTOCOMMAND_REFUSAL,
    "arista_eos": re.compile(
        r"(?mi)^[ \t]*(?:% Invalid input(?: \([^)\r\n]*\))? at line [0-9]+|"
        + normalization.EOS_UNAVAILABLE_LINE + r")[ \t]*\r?$"
    ),
    "juniper_junos": _JUNOS_REFUSAL,
    "juniper_junos_els": _JUNOS_REFUSAL,
    "cisco_nxos": re.compile(
        r"(?m)^[ \t]*(?:Syntax error while parsing '[^'\r\n]*'"
        r"|% Permission denied for the role)[ \t]*\r?$"
    ),
}


def _cli_refused(platform: str, output: str, *, command: str | None = None) -> bool:
    """Detect device refusal lines anywhere; command is compatibility metadata only."""
    from . import family_cisco_transport

    if (family_cisco_transport.cli_refused(platform, output, command)
            or plugin_host.ru_layer("read.transport_ruckus").cli_refused(platform, output)):
        return True
    pattern = _CLI_REFUSALS.get(platform)
    return ((pattern is not None and pattern.search(output) is not None)
            or normalization.permission_refused(platform, output)
            or normalization.template_refused(platform, output))


def _control_refused(platform: str, output: str) -> bool:
    """Control reads use exactly the same refusal rules as other reads."""
    return _cli_refused(platform, output)


_IDENTITY_COMMAND = "get system status"
_IDENTITY_PLATFORMS = frozenset({"fortinet", "fortiadc"})


class _ProductIdentityError(Exception):
    def __init__(self, platform: str, rc: int | None, reason: str = "identity_os_mismatch") -> None:
        from . import family_fortinet_transport

        message = family_fortinet_transport.identity_refusal(platform, reason)
        if message is None:
            message = ("The live device did not identify itself as the selected product "
                       f"({family_fortinet_transport.product_name(platform)}); no query output was returned")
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
    from . import family_cisco_transport
    from .sources import identity_query
    if (query := identity_query(platform)) is not None:
        _check_planned_source(platform, query, {})
    token = _IDENTITY_PROBE.set(True)
    try:
        if platform in normalization.IDENTITY_PROFILES:
            command = READ_QUERIES[platform]["version"].command
            rc, status = read(auth, platform, command)
            try:
                state = normalization.output_status(status, rc=rc, truncated=len(status.encode("utf-8")) > _SSH_CAPTURE_MAX_BYTES, profile=platform, command=command)
                if state != "ok" or _cli_refused(platform, status, command=command):
                    raise normalization.IdentityError("identity_" + (state if state != "ok" else "refused"))
                identity = normalization.parse_identity(platform, status)
                holder = _READ_SCOPE.get()
                extreme = plugin_host.xt_layer("read.transport_exos")
                if holder is not None:
                    version = extreme.identity_version(platform, identity["os_version"], status)
                    holder["device_identity"] = core_platforms.device_identity(platform, version, identity.get("model"))
                family_cisco_transport.keep_identity(platform, holder, identity)
                extreme.keep_identity(platform, holder, identity, status, health=health_rules,
                                      warning_model=lambda: _exos_warning_model(auth, read))
            except normalization.IdentityError as exc:
                raise _ProductIdentityError(platform, rc, exc.reason) from None
            return command, rc, _redact_output(status, auth)
        rc, status = read(auth, platform, _IDENTITY_COMMAND)
        _ft_call("scope.confirm_identity", auth, platform, platform=platform, rc=rc, status=status,
                 holder=_READ_SCOPE.get(), refused=_cli_refused(platform, status))
        return _IDENTITY_COMMAND, rc, _redact_output(status, auth)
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
        from . import family_cisco_transport, family_junos_transport

        identity_command, rc, status = _check_identity(auth, platform, read_from_device)
        holder = _READ_SCOPE.get()
        family_junos_transport.confirm_identity(platform, command, holder, rc, status, refusal=_ProductIdentityError,
                                                clock=lambda: _triage_read(auth, platform, "uptime"))
        family_cisco_transport.log_clock(holder, clock=lambda: _triage_read(auth, platform, "clock"))
        answered = plugin_host.xt_layer("read.transport_exos").log_history_read(
            auth, platform, command, holder, read=lambda command: read_from_device(auth, platform, command),
            refused=lambda output: _cli_refused(platform, output, command=command),
            evidence=partial(_exos_log_evidence, auth), health=health_rules)
        if answered is not None:
            return answered
        return ((rc, status) if command == identity_command else
                read_from_device(auth, platform, command, **({"prompt": True} if prompt else {})))
    if platform not in _IDENTITY_PLATFORMS:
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
    pattern = (_ruckus_ssh()._RUCKUS_WLAN_NAME if category == "wlan_names"
               else {"wtp_ids": observations.pattern}[category])
    clean = frozenset(item for item in serials if isinstance(item, str) and pattern.fullmatch(item)
                      and not (category == "wlan_names" and item.casefold() == "all"))
    if clean:
        key = observations.key(auth.alias, auth.host, auth.port, auth.login, category)
        with _WTP_SEEN_LOCK:
            observations.remember(_WTP_SEEN, key, clean, time.monotonic())


def _read_inventory(auth: TargetAuth) -> dict[str, tuple[str, ...]]:
    """Enrolled inventory plus the access point ids (and Ruckus WLAN names) this target listed earlier."""
    from . import family_fortinet_transport

    inventory = dict(auth.read_inventory)
    categories = {**family_fortinet_transport.LISTED_CATEGORIES,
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

    def recipe_known(value, ssh_platform):
        if value in {"ping", "traceroute", "sniffer", "sessions", "flow", "nslookup", "http_probe",
                     "health_check_verify", "logs"}:
            return True
        return ssh_platform == "fortiadc" and (
            value in rules.adc_log_recipes or value in rules.adc_state_recipes
            or value in {"disk_usage", "ntp_status", "admin_sessions", rules.packet_capture})

    return audit_fields_core.AuditRules(
        normalize_platform=lambda value: normalize_platform(value),
        query_known=lambda platform, query: read_query_definition(platform, query, catalogue=READ_QUERIES) is not None,
        recipe_known=recipe_known, probe_target=lambda address: _fortios_probe_target()(address),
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
        lines += getattr(eos_log_metadata[1], "lines", ()) if eos_log_metadata else ()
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
    from . import family_cisco_transport, family_junos_transport
    from .read_policy import is_read_sequence, render_read_query, render_read_sequence

    normalized = auth.require_ssh_query(platform, query)
    _check_planned_source(normalized, query, parameters)
    inventory = _read_inventory(auth) if inventory is None else inventory
    plugin_host.xt_layer("read.transport_exos").require_snapshot_access(
        normalized, query, auth, refusal=PolicyScopeError)
    family_junos_transport.require_read_access(normalized, query, auth, refusal=PolicyScopeError)
    family_cisco_transport.require_log_clock(normalized, query, auth)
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
    if platform in _IDENTITY_PLATFORMS:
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


def _diagnostic_services(auth):
    """The per-call bindings of the plugin's diagnostics: the role's lock, operation, failures and redaction."""
    from netops_core.target_lock import target_lock
    from . import plugin_host
    host = plugin_host.host()
    family = plugin_host.capability("proxy.family", "fortinet")
    return plugin_host.capability("diagnostic_reads.DiagnosticServices", "fortinet")(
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
                        start_line: int | None = None) -> dict[str, Any]:
    from . import plugin_host
    return plugin_host.plugin_call("diagnostic_reads.fortios_diagnostics", auth.ssh_platform, dict(
        auth=auth, recipe=recipe, address=address, interface=interface, count=count, timeout=timeout,
        max_bytes=max_bytes, vdom=vdom, health_check=health_check, source_address=source_address,
        source_port=source_port, destination_port=destination_port, protocol=protocol, since=since, until=until,
        log_category=log_category, log_subtype=log_subtype, log_action=log_action, policy_id=policy_id,
        sniffer_filter=sniffer_filter, start_line=start_line), services=_diagnostic_services(auth))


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
    if name == "_DIFF_PLATFORMS":
        return _diff_platforms()
    # Values of the plugins, read at each use: importing the engine loads no plugin.
    if name in ("_EXOS_BLANK_STATUS_250_QUERIES", "_EXOS_LOG_QUERIES", "_EXOS_TRACEROUTE_QUERIES"):
        from . import family_extreme_engine
        return getattr(family_extreme_engine._PAGE(), name)
    if name in _FORTINET_VALUES:
        return getattr(plugin_host.family_layer("fortinet", _FORTINET_VALUES[name]), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# The rest of the engine. These modules read this one through `_engine`, so they are imported last; every name
# stays available here.
from .family_junos_engine import (
    _JUNOS_TRACEROUTE_TIMEOUT_SECONDS, _JUNOS_LAST_PAGER_MARK, _is_junos_traceroute, _JUNOS_TRACEROUTE_HOP,
    _JUNOS_TRACE_ADDRESS, _JUNOS_TRACE_RTT, _JUNOS_TRACEROUTE_PROBE, _JUNOS_TRACEROUTE_BANNER,
    _JUNOS_TRACEROUTE_FULL_HOP, _junos_traceroute_summary, _junos_traceroute_rows_complete, _junos_count_matches,
    _junos_counter_count_matches, _junos_platform_output, _junos_triage, _JUNOS_LOGIN_PROMPT, _JUNOS_EDIT_FOOTER,
    _junos_candidate_compare, _junos_live_diff,
)
from .family_extreme_engine import (
    _PLANNED_EXOS_EXEC, _exos_warning_model, _exos_log_evidence, _fabric_engine_capture, _fabric_engine_ssh_read,
    _fabric_engine_table, _exos_config_read, _exos_identity, _exos_dirty, _exos_live_diff, _exos_capture,
)
from .family_cisco_engine import (
    _NxosTraceTimeout, _IOS_EXEC_PROMPT, _IOS_LOGIN_PROMPT_QUIET_SECONDS, _IOS_XE_INVALID_PROBE, _ios_probe_prompt,
    _ios_family_adapter, _ios_family_redactor, _adapter_platform, _ios_capture_consumer, _NXOS_PROBES,
    _nxos_probe_complete, _NXOS_LINK_READS, _nxos_firmware, _IOS_SECURITY_QUERIES, _ios_security_firmware,
    _ios_xe_port_firmware, _nxos_ports_read, _ios_ports_read, _IOS_PROBES, _IOS_XE_TRACE_HOP, _IOS_XE_PING_SENT,
    _IOS_XE_PING_TOTAL, _ios_probe_result, _ios_xe_ping, _ios_xe_trace, _ios_xe_probe_result, _ios_routing_read,
    _c9800_triage_read, _cisco_runbook, triage_nxos_path, _ios_config_read, _ios_identity, _ios_capture,
    _startup_live_diff, vpc_compare,
)
from .family_fortinet_engine import (
    _FORTINET_READER, _ft_call, _reader_services, _fortinet_operation, _fortinet_exec, _prompt_read,
    _fortiadc_diagnose_refused, _fortiadc_diagnose_advice, _session_scope, _context_read, _vdom_admin_refused_commands,
    _vdom_unverified_operational_commands, _context_shell, _vdom_context_read, _global_context_read, _sequence_read,
    _verified_sequence, _verified_fortiadc_interface_summary, _fortios_probe_target, _fortigate_interface_samples,
    _ft_page_parsers, _adc_certificate_inventory, _shell_services, _FortiosDiagnosticShell, triage_vpn_read,
    _triage_plan, _flow_session_text, triage_vpn, _overview_rest_document, _wifi_services, fortios_wifi_get,
    _wifi_rest_result, _wifi_clients_result, _wifi_station_sample, wifi_clients, wifi_aps_live, firewall_policy_hits,
    fortiswitch_overview, wifi_rogue, _fortinet_configuration, _adc_step_permitted, triage_slb, _vdom_tables,
    _fortiswitch_configuration_output, _membership_commands, _vdom_refused_table, _vdom_scoped_table, _planned_ft, _probe_recorded,
)
from .engine_page import (
    _wifi_payload, _ssh_read, _ssh_read_page, _optics_payload, _normalized_identity, ssh_read, ssh_read_capture,
)
from .family_eos_engine import _eos_health_routing_payload, _eos_management_payload, _triage_port_eos
from .engine_triage import (
    triage_health_read, triage_flow_read, triage_wifi_read, _TRIAGE_SCOPE, _triage_read, _scoped_triage,
    _triage_services, _TRIAGE_VANTAGE, _triage_vantage, _run_triage, triage_health, triage_routing, triage_flow,
    triage_wifi, _triage_now, _triage_failure, triage_port,
)
from .family_ruckus_engine import _redact_ruckus_read, _ruckus_ssh, _ruckus_parse, _RuckusServices, _RUCKUS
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
    _identity_refused, _OTHER_DIFF_PLATFORMS, _diff_platforms, _diff_platform, _MARKER_DIFF_PLATFORMS, config_diff,
)
from .engine_tables import (
    normalized_query, switch_read, _switch_table, _switch_table_data, _table_preflight, _table_claim, _table_join_early,
    _table_join_late, _table_narrow, _ROLE_TABLE_FAMILY, check_intent,
)
from .engine_locate import (
    _HOSTNAME_SUPPLEMENTS, _locate_firmware, _locate_endpoint_run, _locate_endpoint_correlate, locate_endpoint,
)
