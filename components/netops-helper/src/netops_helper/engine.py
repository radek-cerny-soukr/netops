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
from .device_logs import is_log_query
from .ruckus_profile import REDACTION_VERSION as RUCKUS_REDACTION_VERSION, uses_scoped_ssh_redaction
from .sanitize_cisco_mgmt import redact_access_session_redirect
from .sanitize import (
    digest_text, eos_management_status, nxos_management_output, redact,
    redact_cisco_sa_keys, redact_device_log, redact_ios_management,
    redact_log_secrets, redact_nxos_snmp_communities, strip_terminal_controls,
)
from . import wifi_parse
from .switch_dhcp import (DHCP_BINDINGS_QUERY, FORTIOS_LEASES_QUERY, eos_relay_counters, fortios_leases as fortios_leases_summarize,
                          summarize as dhcp_bindings_summarize)
from .triage_routing import BGP_NEIGHBOR_QUERIES, ROUTE_DATABASE_QUERIES, \
    bgp_neighbors as bgp_neighbors_summarize, route_database as route_database_summarize
from . import triage_health as health_rules
from .triage_health import SENSORS_QUERY, crash_log as crash_log_summarize, \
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
_RUCKUS_LOGIN_PROMPT = b"Please login:"
_RUCKUS_PASSWORD_PROMPT = b"assword"
_RUCKUS_USER_PROMPT = b"ruckus>"
_RUCKUS_ENABLE_PROMPT = b"ruckus#"
_RUCKUS_ENABLE_COMMAND = "enable"
_CONNECTION_SPACING_SECONDS: dict[str, float] = {"fortinet": 5.0, "fortiadc": 5.0}
transport_lanes.check_transport_mapping(READ_QUERIES, _SSH_TRANSPORTS, _PLATFORM_PREAMBLE, _CONNECTION_SPACING_SECONDS)
_SSH_READ_TIMEOUT_SECONDS = transport_lanes.SSH_READ_TIMEOUT_SECONDS
# Three 1 s probes per hop, plus time for SSH and command startup.
_JUNOS_TRACEROUTE_TIMEOUT_SECONDS = 150.0
_SSH_LOGIN_TIMEOUT_SECONDS = transport_lanes.SSH_LOGIN_TIMEOUT_SECONDS
_HOST_KEY_SCAN_TIMEOUT_SECONDS = transport_lanes.HOST_KEY_SCAN_TIMEOUT_SECONDS
_HOST_KEY_PROBE_TIMEOUT_SECONDS = transport_lanes.HOST_KEY_PROBE_TIMEOUT_SECONDS
_SSH_CACHE_TTL_SECONDS = 120.0
_SSH_CACHE_MAX_ENTRIES = 8
_SSH_CAPTURE_MAX_BYTES = 2_000_000
_EXOS_BLANK_STATUS_250_QUERIES = frozenset({"bfd_sessions", "ospf_interfaces", "ospf_lsdb", "ospf_neighbors"})
_EXOS_LOG_QUERIES = frozenset({"log_messages", "log_warnings"})
# Junos `| last 200 | no-more` prints the pager mark of the `last` stage in front of the final line, e.g. "---(more 100%)---  <line>".
_JUNOS_LAST_PAGER_MARK = re.compile(r"(?m)^[ \t]*---\(more 100%\)---[ \t]*\r?\n(?:[ \t]*\r?\n)?|---\(more 100%\)---[ \t]*")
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
    if effective_platform in _IDENTITY_PLATFORMS or effective_platform == "fortios" or (
            effective_platform == "exos" and getattr(auth, "host_key", None)):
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


def _is_junos_traceroute(platform: str, command: str) -> bool:
    return platform in {"juniper_junos", "juniper_junos_els"} and command.startswith("traceroute ")


class _NxosTraceTimeout(TimeoutError):
    def __init__(self, output: bytes):
        super().__init__("NX-OS traceroute timed out")
        self.output = output


_PLANNED_EXOS_EXEC = ContextVar("helper_planned_exos_exec", default=None)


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
    limits = auth.configuration_limits
    stream_options = ({"stdout_consumer": stdout_consumer, "idle_timeout_seconds": limits.idle_seconds, "capture_max_bytes": limits.all_bytes}
                      if stdout_consumer is not None else {})
    timeout = _SSH_READ_TIMEOUT_SECONDS
    trace_output = None
    if stdout_consumer is not None:
        timeout = limits.total_seconds
    elif platform == "cisco_nxos" and command.startswith(("traceroute ", "traceroute6 ")):
        # The SSH runner feeds bounded output before it stops a timed-out process.
        trace_output = bytearray()
        stream_options["stdout_consumer"] = trace_output.extend
    elif _is_junos_traceroute(platform, command):
        timeout = _JUNOS_TRACEROUTE_TIMEOUT_SECONDS
        stream_options["separate_client_log"] = True
    scope = _READ_SCOPE.get() or {}
    if (scope.get("ios_security_read") or scope.get("ios_management") or scope.get("ios_empty_allowed")
            or platform == "cisco_ios" and (scope.get("xe_detail") or scope.get("xe_log_history"))):
        # Keep device-channel stderr so a failed read cannot become an empty success.
        stream_options["suppress_login_banner"] = True
        if platform == "cisco_xe" and scope.get("ios_security_read"):
            # IOL XE can acknowledge a successful read and then close the SSH connection.
            stream_options["separate_client_log"] = True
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


_FORTINET_READER = ContextVar("helper_fortinet_reader", default=None)


def _ft_call(name, device, profile, **request):
    reader = _FORTINET_READER.get()
    session = reader.cli if reader is not None and reader.auth is device else None
    try:
        return plugin_host.plugin_call(name, profile, request, target=device.alias, device=device, session=session)
    except api.Unparsed as exc:
        raise ValueError(*exc.args) from exc
    except api.UnsupportedPlatform as exc:
        raise health_rules.UnsupportedPlatform(*exc.args) from exc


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
                budget.sessions += 1
            with core_session.fortinet_session(
                device, DeviceCredential(auth), connect_timeout_seconds=_read_timeout(_SSH_LOGIN_TIMEOUT_SECONDS),
                capture_max_bytes=_SSH_CAPTURE_MAX_BYTES if capture_max_bytes is None else capture_max_bytes,
                **options,
            ) as cli:
                yield cli

    return dict(resolve=resolve, open_session=open_session, shell=_FortiosDiagnosticShell)


@contextmanager
def _fortinet_operation(auth, *, finish=False):
    """Bind the plugin reader for this caller, including its audited subcalls."""
    platform = getattr(auth, "ssh_platform", None)
    if platform not in _IDENTITY_PLATFORMS and platform != "fortios":
        yield None
        return
    with _ft_call("exec.fortinet_operation", auth, platform, auth=auth, current=_FORTINET_READER.get(),
                  finish=finish, **_reader_services(auth)) as reader:
        token = _FORTINET_READER.set(reader)
        try:
            yield reader
        finally:
            _FORTINET_READER.reset(token)


def _fortinet_exec(auth, platform, command, stdout_consumer=None):
    with _fortinet_operation(auth) as reader:
        return _ft_call("exec.fortinet_exec", auth, platform, reader=reader, platform=platform, command=command,
                        stdout_consumer=stdout_consumer, read_timeout=_read_timeout,
                        timeout_seconds=_SSH_READ_TIMEOUT_SECONDS, charge_command=_charge_command,
                        cli_refused=_cli_refused)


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
    if _is_junos_traceroute(platform, command) and result.stderr:
        # Junos writes the trace header and diagnostics to stderr.
        stderr = result.stderr.decode("utf-8", "replace")
        text = stderr.rstrip("\r\n") + "\n" + text if text else stderr
    if platform in {"cisco_ios", "cisco_xe", "cisco_nxos", "exos"} and result.stderr:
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
            if platform == "cisco_nxos":
                # A successful NX-OS exec can carry any configured login banner on stderr.
                holder["unexpected_stderr"] = bool(refusals)
            else:
                notices = _OPENSSH_STDERR_NOTICES
                blank_only = not stderr.strip()
                if (holder.get("ios_qos_nat_vpn") or holder.get("ios_management") or holder.get("xe_detail")) and result.rc == 0:
                    # IOSv writes its license greeting to stderr. IOL XE can emit a
                    # client disconnect notice after sending a successful exit status.
                    identity = holder.get("product_identity", {})
                    if platform == "cisco_ios" and identity.get("model") == "IOSv":
                        stderr = _IOSV_SSH_LICENSE.sub("", stderr, count=1)
                    if platform == "cisco_xe":
                        notices = notices | {f"Connection to {address} closed by remote host."}
                # IOL-L2 closes a successful empty EtherChannel/LACP exec after two CRLFs.
                # Require successful execution with the measured empty framing.
                xe_empty_channel = (
                    platform == "cisco_xe" and result.rc == 0 and result.stdout == b"\r\n\r\n"
                    and (command == "show lacp internal" or re.fullmatch(r"show etherchannel [0-9]{1,3} detail", command))
                )
                if result.rc == 0 and platform == "cisco_xe" and (
                    xe_empty_channel or (holder.get("xe_detail") and not text.strip())
                    or command in {"show aaa servers", "show tacacs"}
                ):
                    notices = notices | {f"Connection to {address} closed by remote host."}
                xe_empty_table = command in {
                    "show lacp neighbor", "show standby brief", "show spanning-tree root", "show ntp associations",
                } and not text.strip()
                if platform == "cisco_xe" and result.rc == 0 and (holder.get("ios_security_read") or xe_empty_table):
                    # IOL XE can also deliver the close notice on the command channel after
                    # sending exit status 0. Accept only a notice naming this SSH endpoint.
                    notices = notices | {
                        f"Connection to {address} closed by remote host.",
                        f"Connection to {address} port {auth.port} closed by remote host.",
                    }
                holder["unexpected_stderr"] = blank_only or any(
                    line and line not in notices and not _OPENSSH_KNOWN_HOST_ADDED.fullmatch(line)
                    for line in map(str.strip, stderr.split("\n"))
                )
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
    """Answer a device without an exec channel, discarding every byte of the login."""
    address, known_hosts_line = _read_endpoint(auth, platform)
    try:
        with _paced_connection(address, auth.port, platform):
            session = core_session.Session(
                address,
                auth.port,
                auth.login,
                DeviceCredential(auth),
                known_hosts_line,
                legacy_ssh=auth.legacy_ssh,
                timeout_seconds=_read_timeout(_SSH_READ_TIMEOUT_SECONDS),
            )
            try:
                if _PLANNED_SOURCES.get() is not None and (budget := _active_read_budget()) is not None:
                    budget.sessions += 1
                for prompt, answer in (
                    (_RUCKUS_LOGIN_PROMPT, auth.login),
                    (_RUCKUS_PASSWORD_PROMPT, auth.secret),
                    (_RUCKUS_USER_PROMPT, _RUCKUS_ENABLE_COMMAND),
                ):
                    _, seen = session.expect([prompt], _read_timeout(_SSH_LOGIN_TIMEOUT_SECONDS))
                    session.discard(seen)
                    _read_timeout(_SSH_LOGIN_TIMEOUT_SECONDS)
                    session.send(answer)
                _, seen = session.expect([_RUCKUS_ENABLE_PROMPT], _read_timeout(_SSH_LOGIN_TIMEOUT_SECONDS))
                session.discard(seen)
                _read_timeout(_SSH_READ_TIMEOUT_SECONDS)
                _charge_command()
                session.send(command)
                _, answered = session.expect([_RUCKUS_ENABLE_PROMPT], _read_timeout(_SSH_READ_TIMEOUT_SECONDS))
            finally:
                session.close()
    except core_session.SessionError:
        _forget_host_key_line(address, auth.port)
        raise
    return None, _pty_body(answered, command, _RUCKUS_ENABLE_PROMPT)


_IOS_EXEC_PROMPT = re.compile(rb"(?:\A|\n)([A-Za-z0-9_.-]{1,63}[>#])[ \t]*\Z")
_IOS_LOGIN_PROMPT_QUIET_SECONDS = 0.25
_IOS_XE_INVALID_PROBE = re.compile(r"(?m)^[ \t]*% Invalid input detected at '\^' marker\.[ \t]*\Z")


def _ios_probe_prompt(auth: TargetAuth, command: str, *, platform: str = "cisco_ios") -> tuple[int | None, str]:
    """Capture a bounded IOS probe through its final prompt, without terminal settings."""
    address = _resolve_target_ipv4(auth)[0]
    known_hosts_line = host_key_line(auth, address, platform)
    try:
        with _paced_connection(address, auth.port, platform):
            session = core_session.Session(
                address, auth.port, auth.login, DeviceCredential(auth), known_hosts_line,
                legacy_ssh=auth.legacy_ssh, timeout_seconds=_SSH_READ_TIMEOUT_SECONDS,
                capture_max_bytes=_SSH_CAPTURE_MAX_BYTES,
            )
            try:
                # A banner line can look like the prompt at the end of a PTY read.
                _, login = session.expect(
                    [_IOS_EXEC_PROMPT], _SSH_LOGIN_TIMEOUT_SECONDS, quiet_seconds=_IOS_LOGIN_PROMPT_QUIET_SECONDS,
                )
                prompt = _IOS_EXEC_PROMPT.search(login)[1]
                session.discard(login)
                _charge_command()
                session.send(command)
                if platform == "cisco_xe":
                    final_prompt = re.compile(rb"(?:\A|\n)" + re.escape(prompt) + rb"[ \t]*\Z")
                    index, answered = session.expect([final_prompt, b"--More--"], _SSH_READ_TIMEOUT_SECONDS)
                    if index == 1:
                        return None, _erase_backspaces(answered.decode("utf-8", "replace").replace("\r", ""))
                else:
                    _, answered = session.expect([prompt], _SSH_READ_TIMEOUT_SECONDS)
                # IOS can horizontally scroll a long command echo. Discard that first line.
                text = _erase_backspaces(answered.decode("utf-8", "replace").replace("\r", "")).rstrip(" \t")
                marker = prompt.decode("ascii")
                if not text.endswith(marker):
                    raise ValueError("the IOS probe did not reach its final prompt")
                body = "\n".join(text[:-len(marker)].split("\n")[1:]).strip()
                holder = _READ_SCOPE.get()
                if (platform == "cisco_xe" and " source " in command and prompt.endswith(b"#")
                        and holder is not None and holder.get("product_identity") is not None
                        and _IOS_XE_INVALID_PROBE.search(body) and _optional_command()):
                    # A '#' prompt can also belong to a lower privilege level.
                    try:
                        session.send("show privilege")
                        _, privilege = session.expect([final_prompt], _SSH_READ_TIMEOUT_SECONDS)
                        holder["xe_source_privileged"] = (
                            _pty_body(privilege.rstrip(b" \t"), "show privilege", prompt) == "Current privilege level is 15"
                        )
                    except core_session.SessionError:
                        pass  # Preserve the original refusal when privilege cannot be verified.
            finally:
                session.close()
    except core_session.SessionError:
        _forget_host_key_line(address, auth.port)
        raise
    return None, body


def _prompt_read(auth: TargetAuth, platform: str, command: str) -> tuple[int | None, str]:
    with _fortinet_operation(auth) as reader:
        return _ft_call("exec.prompt_read", auth, platform, reader=reader, platform=platform, command=command,
                        read_timeout=_read_timeout, timeout_seconds=_SSH_READ_TIMEOUT_SECONDS)


def _ios_family_adapter(platform):
    """The adapter module of the Cisco IOS, IOS XE, NX-OS, Arista EOS and Junos (junos config) configuration reads."""
    if platform in ('juniper_junos', 'juniper_junos_els'):
        from . import config_junos_adapter as adapter
        return adapter
    if platform == 'cisco_nxos':
        from . import config_cisco_nxos_adapter as adapter
        return adapter
    if platform == 'arista_eos':
        from . import config_arista_eos_adapter as adapter
        return adapter
    if platform == 'cisco_xe':
        from . import config_cisco_xe_adapter as adapter
        return adapter
    if platform == 'cisco_ios':
        from . import config_cisco_ios_adapter as adapter
        return adapter
    raise ValueError('config_platform_not_supported')


def _ios_family_redactor(platform):
    """The running-config stream consumer class of the adapter's redaction profile (POLICY_DESCRIPTOR[1])."""
    if platform == 'cisco_nxos':
        from .config_indented import NxosStreamRedactor
        return NxosStreamRedactor
    if platform == 'arista_eos':
        from .config_indented import EosStreamRedactor
        return EosStreamRedactor
    if platform in ('juniper_junos', 'juniper_junos_els'):
        from .config_junos_adapter import JunosSetRedactor
        return JunosSetRedactor
    from .config_cisco_ios import StreamRedactor
    return StreamRedactor


def _adapter_platform(adapter, platform):
    """The platform an adapter reads for: its single PLATFORM, or the requested one of its PLATFORMS (Junos)."""
    platforms = getattr(adapter, 'PLATFORMS', None)
    return platform if platforms is not None and platform in platforms else adapter.PLATFORM


def _ios_capture_consumer(command, stdout_consumer, platform='cisco_ios') -> bool:
    """Allow only fixed adapter capture commands and a bounded configuration consumer."""
    from . import config_cisco_projection, configuration
    adapter = _ios_family_adapter(platform)
    return ((command in (adapter.COMMAND, getattr(adapter, 'STARTUP_COMMAND', adapter.COMMAND))
             or platform == 'cisco_nxos' and config_cisco_projection.nxos_defaults_command(command))
            and getattr(stdout_consumer, '__module__', None) == configuration.__name__
            and getattr(stdout_consumer, '__qualname__', None) == 'bounded_consumer.<locals>.feed')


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
    normalized = normalize_platform(platform)
    if stdout_consumer is not None and (normalized not in ('fortinet', 'fortiadc', 'exos', 'cisco_ios', 'cisco_xe',
                                                           'cisco_nxos', 'arista_eos', 'juniper_junos',
                                                           'juniper_junos_els')
                                        or not callable(stdout_consumer)
                                        or (normalized in ('cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos',
                                                           'juniper_junos', 'juniper_junos_els')
                                            and not _ios_capture_consumer(command, stdout_consumer, normalized))):
        raise ValueError('streaming is supported only for FortiOS, FortiADC and Extreme Switch Engine (EXOS) exec reads '
                         'and the fixed Cisco IOS configuration capture')
    if normalized == "fortinet":
        _ft_call("scope.require_output_standard", auth, normalized, verified=auth.fortios_output_standard_verified)
    _mark_read_attempt()
    if prompt:
        if normalized in ("cisco_ios", "cisco_xe") and stdout_consumer is None:
            result = (_ios_probe_prompt(auth, command) if normalized == "cisco_ios"
                      else _ios_probe_prompt(auth, command, platform=normalized))
        elif normalized in _IDENTITY_PLATFORMS and _ft_call(
                "scope.uses_prompt_read", auth, normalized, platform=normalized, stdout_consumer=stdout_consumer):
            result = _prompt_read(auth, normalized, command)
        else:
            raise ValueError("prompt reads require a supported CLI catalogue query")
    elif normalized == "fabric_engine":
        raise ValueError("Fabric Engine reads require an authorized catalogue query")
    elif normalized == "ruckus_zoneflex":
        raise ValueError("ZoneFlex reads require an authorized catalogue query")
    elif _SSH_TRANSPORTS[normalized] == _TRANSPORT_PTY:
        result = _pty_read(auth, normalized, command)
    else:
        options = {"stdout_consumer": stdout_consumer} if stdout_consumer is not None else {}
        result = _exec_read(auth, normalized, command, **options)
    firmware_warnings.observe_cli(auth.alias, normalized, command, *result)
    return result


_CISCO_AUTOCOMMAND_REFUSAL = re.compile(
    r'(?m)^[ \t]*Line has invalid autocommand "[^"\r\n]*"[ \t]*\r?$'
)
_JUNOS_REFUSAL = re.compile(
    r"(?m)^[ \t]*error: (?:syntax error, expecting <command>: [^\r\n]*+"
    r"|unknown command: [^\r\n]*+|permission denied: [^\r\n]*+"
    r"|the [a-z0-9-]+ subsystem is not running"
    r"|device [a-z0-9./:-]+ not found"
    # junos routing: an unknown routing instance in `show route table <ri>.inet.0` / `show arp vpn <ri>`.
    r"|No routing tables matching specification\.|Named Route table not found\.)[ \t]*\r?$"
)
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
    # Unleashed 200.15: an object read (ap/wlan/performance by MAC or name) of an absent object.
    "ruckus_unleashed": wifi_parse.RUCKUS_NOT_FOUND,
}


_RUCKUS_CLI_UNRECOGNIZED = re.compile(r"(?mi)^[ \t]*The command is either unrecognized or incomplete\.[^\r\n]*$")


def _cli_refused(platform: str, output: str, *, command: str | None = None) -> bool:
    """Detect device refusal lines anywhere; command is compatibility metadata only."""
    if (platform == "cisco_nxos" and command is not None
            and command.startswith("show radius-server statistics ")
            and output.strip() == "RADIUS server not found"):
        return True
    if platform == "ruckus_unleashed" and _RUCKUS_CLI_UNRECOGNIZED.search(output):
        return True
    pattern = _CLI_REFUSALS.get(platform)
    return ((pattern is not None and pattern.search(output) is not None)
            or normalization.permission_refused(platform, output)
            or normalization.template_refused(platform, output))


def _fortiadc_diagnose_refused(command: str | None, output: str) -> bool:
    return command is not None and plugin_host.plugin_call(
        "adc.diagnose_refused", "fortiadc", dict(command=command, answer=output))


def _fortiadc_diagnose_advice() -> str:
    return plugin_host.capability("adc.DIAGNOSE_NOT_PERMITTED_ADVICE", "fortiadc")


def _control_refused(platform: str, output: str) -> bool:
    """Control reads use exactly the same refusal rules as other reads."""
    return _cli_refused(platform, output)


_IDENTITY_COMMAND = "get system status"
_IDENTITY_PLATFORMS = frozenset({"fortinet", "fortiadc"})


class _ProductIdentityError(Exception):
    def __init__(self, platform: str, rc: int | None, reason: str = "identity_os_mismatch") -> None:
        if reason == "identity_refused" and platform == "fortinet":
            message = ("The live device refused the identity command `get system status` (fortios); the account "
                       "may lack the permission to run it (FortiOS admin profile `cli-get enable`). "
                       "No query output was returned")
        else:
            product = "fortios" if platform == "fortinet" else platform
            message = ("The live device did not identify itself as the selected product "
                       f"({product}); no query output was returned")
        super().__init__(message)
        self.rc = rc
        self.reason = reason


def _exos_warning_model(auth: TargetAuth, read) -> None:
    """Name the model in the firmware warning of an EXOS catalogue read.

    `show version` prints no model; `show switch` (System Type) does, and the Core observation of the read
    completes the warning. Read once per result, only when the firmware is not a tested one and no model is
    known yet; a failed read leaves the warning without a model and never fails the query. A planned read has an
    exact command budget for its sources, so it never adds this read.
    """
    if _PLANNED_COMMANDS.get() is not None:
        return
    version = firmware_warnings.observed_version(auth.alias)
    support = core_tested.device_firmware("exos", version) if version else None
    if support is None or support["status"] == core_tested.TESTED or firmware_warnings.observed_model(auth.alias):
        return
    try:
        read(auth, "exos", READ_QUERIES["exos"]["switch"].command)
    except Exception:
        pass


def _check_identity(auth: TargetAuth, platform: str, read) -> tuple[str, int | None, str]:
    """One identity read through `read`, checked as the selected product; returns (command, rc, output).

    The single place that decides "this is the OS the alias says": normalized reads and
    endpoint location share it, so both classify refusals and report reasons alike.
    `read` is read_from_device or a wrapper that counts the read against a budget.
    The live product is checked before each fresh read; a confirmed identity is never cached.
    """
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
                if holder is not None:
                    version = identity["os_version"]
                    if platform == "exos":
                        version = firmware_warnings.exos_version(status.replace("\r", "")) or version
                    holder["device_identity"] = core_platforms.device_identity(platform, version, identity.get("model"))
                if platform in {"cisco_nxos", "cisco_ios", "cisco_xe"} and holder is not None:
                    holder["product_identity"] = identity
                if platform == "exos" and holder is not None and holder.get("exos_log_history"):
                    holder["exos_log_identity"] = (identity, status)
                    holder["exos_log_firmware"] = health_rules.exos_firmware(
                        identity, status, plugin_host.xt_layer("read.query_catalog.extreme").LOG_HISTORY,
                        health_rules.EXOS_LOG_TESTED)
                if platform == "exos" and holder is not None and holder.get("exos_model"):
                    _exos_warning_model(auth, read)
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


def _session_scope(auth: TargetAuth, status: str, identity: bool) -> dict | None:
    return _ft_call("scope.session_scope", auth, "fortinet", holder=_READ_SCOPE.get(),
                    inventory=auth.read_inventory, status=status, identity=identity)


def _context_read(auth: TargetAuth, platform: str, found: dict, commands: tuple[str, ...],
                  sequence: bool = False) -> tuple[int | None, str]:
    return _ft_call("scope.context_read", auth, platform, holder=_READ_SCOPE.get(),
                    vdom_read=partial(_vdom_context_read, auth, platform), found=found, commands=commands,
                    sequence=sequence)


def _exos_log_evidence(auth: TargetAuth, command: str, parse):
    # Isolate optional reads from the primary capture's stderr and keep only parsed timestamps.
    with _scope_capture() as holder:
        try:
            rc, output = read_from_device(auth, "exos", command)
        except Exception:
            return None
        state = normalization.output_status(output, rc=rc, profile="exos", command=command,
                                            truncated=len(output.encode("utf-8")) > _SSH_CAPTURE_MAX_BYTES)
        if rc != 0 or state != "ok" or holder.get("unexpected_stderr"):
            return None
    return parse(output)


def _verified_read(auth: TargetAuth, platform: str, command: str, prompt: bool = False) -> tuple[int | None, str]:
    if platform in normalization.IDENTITY_PROFILES:
        identity_command, rc, status = _check_identity(auth, platform, read_from_device)
        holder = _READ_SCOPE.get()
        if holder is not None and (source := holder.get("junos_non_els_source")):
            from .junos_non_els import matches_identity
            if not matches_identity(source, normalization.parse_identity(platform, status)):
                raise _ProductIdentityError(platform, rc, "junos_non_els_identity_unqualified")
        if holder is not None and holder.get("junos_firmware"):
            holder["junos_identity"] = normalization.parse_identity(platform, status)
            if command == LOG_HISTORY_COMMAND:
                holder["junos_log_clock"] = _triage_read(auth, platform, "uptime")
        if holder is not None and holder.get("junos_redundancy"):
            holder["junos_simulated"] = junos_redundancy.is_simulated(status)
        if holder is not None and holder.get("xe_log_history"):
            holder["xe_log_clock"] = _triage_read(auth, platform, "clock")
        if holder is not None and (source := holder.get("exos_log_history")):
            holder["exos_log_clock"] = _exos_log_evidence(
                auth, READ_QUERIES["exos"]["switch"].command, plugin_host.xt_layer("read.log_exos").exos_log_clock)
            # show version names no model; the System Type of this show switch completes the firmware support
            # (the Switch Engine builds of universal hardware are tested per model).
            log_identity, version_text = holder.pop("exos_log_identity", (None, None))
            if log_identity is not None and log_identity.get("model") is None and (
                    model := firmware_warnings.observed_model(auth.alias)) is not None:
                holder["exos_log_firmware"] = health_rules.exos_firmware(
                    {**log_identity, "model": model}, version_text,
                    plugin_host.xt_layer("read.query_catalog.extreme").LOG_HISTORY, health_rules.EXOS_LOG_TESTED)
            rc, output = read_from_device(auth, platform, command)
            if rc == 0 and not _cli_refused(platform, output, command=command):
                # Read retention after the selected window, so an older row still retained is evidence
                # for the earlier capture. The validated source selects one of two fixed reads.
                retained_command = {
                    "memory-buffer": READ_QUERIES["exos"]["log_messages"].command,
                    "nvram": "show log messages nvram",
                }[source]
                holder["exos_log_oldest"] = _exos_log_evidence(auth, retained_command, plugin_host.xt_layer("read.log_exos").exos_log_oldest)
            return rc, output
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


# The catalogue commands a per-VDOM administrator is refused: their data
# is not limited to its VDOM. Decided by the command, because the context read runs catalogue commands.
@cache
def _vdom_admin_refused_commands():
    catalogue = READ_QUERIES["fortinet"]
    queries = plugin_host.capability("fortios_vdom.VDOM_ADMIN_REFUSED_QUERIES", "fortinet", services=())
    return frozenset(catalogue[query].command for query in queries if query in catalogue)


@cache
def _vdom_unverified_operational_commands():
    queries = plugin_host.capability("fortios_vdom.OWNER_UNVERIFIED_READS", "fortinet", services=())
    return frozenset(READ_QUERIES["fortinet"][query].command for query in queries)


def _mark_read_attempt():
    attempt = _TRIAGE_READ_ATTEMPT.get()
    if attempt is not None:
        attempt[0] = True


@contextmanager
def _context_shell(auth, platform):
    with _fortinet_operation(auth) as reader:
        yield _FortiosDiagnosticShell(reader.session(platform), platform, answer_refusal_raises=False)


def _vdom_context_read(auth: TargetAuth, platform: str, vdom: str, commands: tuple[str, ...], *,
                       sequence: bool = False, extra: tuple[str, ...] = ()) -> tuple[int | None, str, int | None, tuple[str, ...]]:
    from .read_policy import require_fortinet_sequence

    return _ft_call(
        "scope.vdom_context_read", auth, "fortinet", platform=platform, vdom=vdom, commands=commands,
        shell_session=partial(_context_shell, auth, platform), refused=partial(_cli_refused, "fortinet"),
        standard_verified=auth.fortios_output_standard_verified, require_sequence=require_fortinet_sequence,
        mark_attempt=_mark_read_attempt, admin_refused=_vdom_admin_refused_commands(), sequence=sequence, extra=extra)


def _global_context_read(auth: TargetAuth, platform: str, command: str,
                         vdom: str | None = None) -> tuple[int | None, str]:
    return _ft_call(
        "scope.global_context_read", auth, "fortinet", platform=platform, command=command, vdom=vdom,
        shell_session=partial(_context_shell, auth, platform), refused=partial(_cli_refused, "fortinet"),
        standard_verified=auth.fortios_output_standard_verified, mark_attempt=_mark_read_attempt)


def _sequence_read(auth: TargetAuth, platform: str, commands: tuple[str, ...]) -> tuple[int | None, str]:
    from .read_policy import require_fortinet_sequence

    return _ft_call("scope.sequence_read", auth, "fortinet", platform=platform, commands=commands,
                    shell_session=partial(_context_shell, auth, platform), require_sequence=require_fortinet_sequence)


def _verified_sequence(auth: TargetAuth, platform: str, commands: tuple[str, ...]) -> tuple[int | None, str]:
    return _ft_call(
        "scope.verified_sequence", auth, platform if platform in _IDENTITY_PLATFORMS else "fortinet",
        platform=platform, commands=commands, operation=partial(_fortinet_operation, auth),
        check_identity=partial(_check_identity, auth, platform, read_from_device), scope_of=partial(_session_scope, auth),
        vdom_read=partial(_context_read, auth, platform, sequence=True), plain_read=partial(_sequence_read, auth, platform))


def _verified_fortiadc_interface_summary(auth: TargetAuth, commands: tuple[str, str]):
    return _ft_call(
        "scope.verified_fortiadc_interface_summary", auth, "fortiadc", commands=commands,
        operation=partial(_fortinet_operation, auth), check_identity=partial(_check_identity, auth, "fortiadc", read_from_device),
        read=partial(read_from_device, auth, "fortiadc"),
        refused=lambda output, command: _cli_refused("fortiadc", output, command=command),
        capture_max_bytes=_SSH_CAPTURE_MAX_BYTES)


_WTP_SEEN: dict[tuple[Any, ...], dict[str, float]] = {}
_WTP_SEEN_LOCK = threading.Lock()
_RUCKUS_WLAN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")


def _observed_wtp_ids(auth: TargetAuth, category: str = "wtp_ids") -> frozenset[str]:
    observations = plugin_host.capability("scope.observations", "fortinet")
    key = observations.key(auth.alias, auth.host, auth.port, auth.login, category)
    now = time.monotonic()
    with _WTP_SEEN_LOCK:
        return observations.ids(_WTP_SEEN, key, now)


def _remember_wtp_ids(auth: TargetAuth, serials: list[str], category: str = "wtp_ids") -> None:
    """Remember only identifiers the target itself listed."""
    observations = plugin_host.capability("scope.observations", "fortinet")
    pattern = {"wtp_ids": observations.pattern, "wlan_names": _RUCKUS_WLAN_NAME}[category]
    clean = frozenset(item for item in serials if isinstance(item, str) and pattern.fullmatch(item)
                      and not (category == "wlan_names" and item.casefold() == "all"))
    if clean:
        key = observations.key(auth.alias, auth.host, auth.port, auth.login, category)
        with _WTP_SEEN_LOCK:
            observations.remember(_WTP_SEEN, key, clean, time.monotonic())


def _read_inventory(auth: TargetAuth) -> dict[str, tuple[str, ...]]:
    """Enrolled inventory plus the access point ids (and Ruckus WLAN names) this target listed earlier."""
    inventory = dict(auth.read_inventory)
    categories = {"fortinet": ("wtp_ids",), "ruckus_unleashed": ("wtp_ids", "wlan_names")}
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


def _probe_recorded(ssh_platform, recipe):
    """The plugin decides which destinations of a FortiOS probe the audit records; no other family loads it."""
    if ssh_platform != "fortinet":
        return False
    from . import plugin_host
    return plugin_host.capability("proxy.family", "fortinet").slots.probe_recorded(ssh_platform, recipe)


@cache
def _fortios_probe_target():
    """The FortiOS probe parser of the plugin, resolved only when `_probe_recorded` admits a Fortinet probe."""
    return plugin_host.capability("proxy.family", "fortios").diagnostics(plugin_host.host()).probe_target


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
        operation=lambda auth: _fortinet_operation(auth),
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
        return (*key, RUCKUS_REDACTION_VERSION)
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
    from .read_policy import is_read_sequence, render_read_query, render_read_sequence

    normalized = auth.require_ssh_query(platform, query)
    _check_planned_source(normalized, query, parameters)
    inventory = _read_inventory(auth) if inventory is None else inventory
    if normalized == "fabric_engine":
        catalog = plugin_host.xt_layer("read.query_catalog.catalog_fabric_engine")
        if query in catalog.SNAPSHOT_QUERIES and (auth.account_role != "admin-bounded"
                                                   or "read" not in auth.read_inventory.get("config_access", ())):
            raise PolicyScopeError("Fabric Engine snapshots require admin-bounded config_access read")
    if normalized in JUNOS_PROFILES and query in JUNOS_CONFIG_READS:
        if "read" not in auth.read_inventory.get("config_access", ()):
            raise PolicyScopeError("Junos configuration reads require config_access read")
    if normalized in JUNOS_PROFILES and query == LOG_HISTORY_QUERY:
        auth.require_ssh_query(normalized, "uptime")
    if normalized in {"cisco_ios", "cisco_xe"} and query == XE_LOG_HISTORY:
        auth.require_ssh_query(normalized, "clock")
    if is_read_sequence(normalized, query):
        normalized, commands, _ = render_read_sequence(normalized, query, parameters, inventory)
        return normalized, "\n".join(commands), _ssh_cache_key(auth, normalized, query, parameters)
    normalized, command = render_read_query(normalized, query, parameters, inventory)
    return normalized, command, _ssh_cache_key(auth, normalized, query, parameters)


def _wifi_payload(auth: TargetAuth, query: str, text: str, mac_filter: dict[str, Any] | None,
                  mac_literal: str | None) -> dict[str, Any]:
    parsed = wifi_parse.summarize(query, text)
    if query == "wifi_ap_status":
        _remember_wtp_ids(auth, [item["serial"] for item in parsed["records"]])
    if mac_literal:
        parsed["mac_filter"] = mac_filter or {"mac_literal": mac_literal, "scanned_lines": None, "matched": None,
                                              "note": "continuation page of an already filtered snapshot"}
    return {"wifi": parsed}


def _ruckus_wifi_payload(auth: TargetAuth, query: str, text: str) -> dict[str, Any]:
    """Normalised records of a Ruckus Unleashed read; AP device names and WLAN names it lists become selectable.

    The parser always reads the whole captured snapshot (every page carries the same `wifi`), so `complete` says
    whether that snapshot was read completely: no counters missing (`incomplete`) and no unparsed line. It never
    depends on the text page and is never true together with `incomplete`.
    """
    parsed = wifi_parse.summarize_ruckus(query, text)
    parsed["complete"] = not parsed.get("incomplete", False) and parsed["unparsed_count"] == 0
    if query == "access_points":
        _remember_wtp_ids(auth, [item["name"] for item in parsed["records"] if item["name"]])
    elif query == "wlans":
        _remember_wtp_ids(auth, [item["name"] for item in parsed["records"] if item["name"]], "wlan_names")
    return {"wifi": parsed}


_NXOS_PROBES = frozenset({"ping", "ping_source", "ping6", "ping6_source",
                          "traceroute", "traceroute_source", "traceroute6", "traceroute6_source"})


def _nxos_probe_complete(query, text, parameters):
    """Recognize completion, not connectivity success; a lost ping is still a measurement."""
    if query.startswith("ping"):
        counts = re.search(r"(?m)^5 packets transmitted, ([0-5]) packets received, [0-9.]+% packet loss\s*$", text)
        return counts is not None
    # NX-OS SSH exec omits the traceroute banner. A hop ends with all three
    # probe answers. Earlier hops alone must never look like a completed trace.
    for line in text.splitlines():
        hop = re.match(r"^\s*(\d+)\s+(.+)$", line)
        if not hop:
            continue
        answers = re.findall(r"\b[0-9.]+ ms\b|\*", hop[2])
        reached = re.search(r"(?<![0-9A-Fa-f:.])" + re.escape(parameters["address"]) + r"(?![0-9A-Fa-f:.])", hop[2])
        if len(answers) >= 3 and (reached or int(hop[1]) == 30 or re.search(r"![A-Z]", hop[2])):
            return True
    return False


_JUNOS_TRACEROUTE_HOP = re.compile(r"(?m)^[ \t]*(\d{1,2})[ \t]+([^\r\n]+)")
_JUNOS_TRACE_ADDRESS = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
_JUNOS_TRACE_RTT = r"[0-9]+(?:\.[0-9]+)?[ \t]+ms"
_JUNOS_TRACEROUTE_PROBE = re.compile(
    rf"\b(?P<address>{_JUNOS_TRACE_ADDRESS})\b|\b{_JUNOS_TRACE_RTT}\b(?P<marker>[ \t]*!\S*)?"
)
_JUNOS_TRACEROUTE_BANNER = re.compile(
    rf"traceroute to {_JUNOS_TRACE_ADDRESS} \({_JUNOS_TRACE_ADDRESS}\), [0-9]+ hops max, [0-9]+ byte packets"
)
_JUNOS_TRACEROUTE_FULL_HOP = re.compile(
    rf"([0-9]{{1,2}})(?:[ \t]+(?:\*|(?:{_JUNOS_TRACE_ADDRESS}[ \t]+)?"
    rf"{_JUNOS_TRACE_RTT}(?:[ \t]*!(?:[A-Z]|[0-9]+)?)?)){{3}}"
)


def _junos_traceroute_summary(command: str, output: str) -> dict[str, Any] | None:
    hops = _JUNOS_TRACEROUTE_HOP.findall(output)
    if not hops:
        return None
    last_hop, probes = hops[-1]
    target = command.split()[1]
    responder = None
    reached = False
    for probe in _JUNOS_TRACEROUTE_PROBE.finditer(probes):
        if probe["address"] is not None:
            responder = probe["address"]
        elif responder == target and (probe["marker"] or "").strip() in {"", "!"}:
            # A standalone ! is a low reply TTL. !H, !N, etc. are ICMP failure codes.
            reached = True
    return {
        "destination_reached": reached,
        "hop_limit_reached": not reached and int(last_hop) == TRACEROUTE_MAX_HOPS,
        "last_hop": int(last_hop),
        "max_hops": TRACEROUTE_MAX_HOPS,
    }


def _junos_traceroute_rows_complete(output: str) -> bool:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if lines and _JUNOS_TRACEROUTE_BANNER.fullmatch(lines[0]):
        lines = lines[1:]
    return output.endswith("\n") and bool(lines) and all(
        (hop := _JUNOS_TRACEROUTE_FULL_HOP.fullmatch(line)) is not None and int(hop[1]) == index
        for index, line in enumerate(lines, 1)
    )


def _fortigate_interface_samples(auth):
    def closed():
        reader = _FORTINET_READER.get()
        return reader is not None and getattr(reader.cli, "_closed", False)

    return _ft_call("ssh_result.fortigate_interface_samples", auth, "fortinet",
                    read=partial(_verified_read, auth, "fortinet"), clock=time.monotonic,
                    transport_cause=_transport_cause, closed=closed, output_status=normalization.output_status)


def _junos_count_matches(auth, profile, query, expected, *, pattern="[[:graph:]]"):
    command = READ_QUERIES[profile][query].command.removesuffix(" | no-more")
    try:
        rc, count = read_from_device(auth, profile, command + f' | match "{pattern}" | count | no-more')
    except Exception:
        return False
    return rc == 0 and count.strip() == f"Count: {expected} lines"


def _junos_counter_count_matches(auth, profile, query, output):
    # Ignore blank lines so CLI formatting and transport whitespace agree.
    return _junos_count_matches(auth, profile, query, sum(bool(line.strip()) for line in output.splitlines()))


def _junos_platform_output(auth, profile, query, output, rc, parameters, clock_read):
    """Return safe query text and snapshot labels, or a fixed error classification."""
    from . import junos_management
    from .switch_dhcp import junos_dhcp_status

    if len(output.encode("utf-8")) > _SSH_CAPTURE_MAX_BYTES:
        return "", {}, "truncated"
    if query == LOG_HISTORY_QUERY:
        output = _JUNOS_LAST_PAGER_MARK.sub("", output)
    state = normalization.output_status(output, rc=rc, profile=profile)
    if normalization.permission_refused(profile, output):
        return "", {}, "permission_denied"
    if _cli_refused(profile, output):
        return "", {}, junos_dhcp_status(query, output) or (state if state == "unsupported" else "device_cli_error")
    if state not in {"ok", "empty"}:
        return "", {}, "device_cli_error" if state == "transport_error" else state
    if state == "empty" and query != LOG_HISTORY_QUERY and not query.endswith("_statistics"):
        return output, {}, None
    if query in JUNOS_CONFIG_COMMANDS:
        try:
            projected = junos_management.json_lines(junos_management.config_projection(query, output))
        except ValueError:
            return "", {}, "unparsed"
        return _redact_output(projected, auth), {}, None
    if query == LOG_HISTORY_QUERY:
        try:
            if not clock_read or not clock_read.get("ok"):
                raise ValueError("missing Junos clock")
            clock, zone = junos_management.device_clock(clock_read["text"])
        except ValueError:
            # Keep the fixed error and withhold the unfiltered log.
            return "", {}, "unparsed"
        date_reference = clock
        clock_verified = True
        if clock.hour == 23 and clock.minute >= 58:
            # A capture near midnight may contain classic log entries from the next day or year.
            # Keep the earlier clock for completeness: the later sample is only for dating entries.
            after = _triage_read(auth, profile, "uptime")
            try:
                later, later_zone = junos_management.device_clock(after["text"] if after.get("ok") else "")
                clock_verified = later_zone == zone and timedelta(0) <= later - clock <= timedelta(minutes=5)
                if clock_verified:
                    date_reference = later
            except ValueError:
                clock_verified = False
        projected, coverage = junos_management.log_history(
            output, parameters, clock, zone, truncated=False,
            date_reference=date_reference, clock_verified=clock_verified)
        projected = redact_device_log(projected, _redaction_secret_forms(auth), platform=profile)
        return login_pseudonyms.pseudonymize(projected, auth, profile), {"log_history": coverage}, None
    if query == "snmp_statistics":
        try:
            counters, extended = junos_management.snmp_counters(output)
        except ValueError:
            return "", {}, "unparsed"
        if not extended and not _junos_counter_count_matches(auth, profile, query, output):
            return "", {}, "unparsed"
        return _redact_output(junos_management.json_lines(counters), auth), {}, None
    if query == "system_users":
        try:
            sessions = junos_management.session_projection(output)
        except ValueError:
            return "", {}, "unparsed"
        return _redact_output(junos_management.json_lines(sessions), auth), {"session_count": len(sessions)}, None
    if query == "dns_lookup":
        if output.strip() == ";; connection timed out; no servers could be reached":
            return "", {}, "dns_timeout"
        if not junos_management.dns_output_complete(output):
            return "", {}, "unparsed"
    state = junos_dhcp_status(query, output)
    if state == "needs_count":
        state = None if _junos_counter_count_matches(auth, profile, query, output) else "unparsed"
    return _redact_output(output, auth), {}, state


def _ssh_read(
    auth: TargetAuth,
    platform: str,
    query: str,
    parameters: dict[str, str] | None,
    offset: int,
    max_bytes: int,
    content_sha256: str | None = None,
) -> dict[str, Any]:
    result = _ssh_read_page(auth, platform, query, parameters, offset, max_bytes, content_sha256)
    if derived_visibility.active() and isinstance(result, dict):
        derived_visibility.record(normalize_platform(platform), query, result.get("untrusted_device_output"),
                                  parameters=parameters)
    return result


@cache
def _ft_page_parsers():
    return {
        DHCP_BINDINGS_QUERY: dhcp_bindings_summarize,
        FORTIOS_LEASES_QUERY: fortios_leases_summarize,
        SENSORS_QUERY: hardware_sensors_summarize,
        health_rules.CRASH_LOG_QUERY: crash_log_summarize,
        **dict.fromkeys(ROUTE_DATABASE_QUERIES, route_database_summarize),
        **dict.fromkeys(BGP_NEIGHBOR_QUERIES, bgp_neighbors_summarize),
    }


def _ssh_read_page(
    auth: TargetAuth,
    platform: str,
    query: str,
    parameters: dict[str, str] | None,
    offset: int,
    max_bytes: int,
    content_sha256: str | None = None,
) -> dict[str, Any]:
    from .read_policy import is_read_sequence, render_read_sequence

    if not isinstance(platform, str) or not isinstance(query, str):
        raise ValueError("platform and query must be strings")
    offset, max_bytes = _validate_pagination(offset, max_bytes)
    normalized, command, cache_key = _ssh_read_state(auth, platform, query, parameters)
    entry = READ_QUERIES[normalized].get(query)
    device_log = is_log_query(normalized, query)
    ruckus_settings = _label_preserving_ssh_read(normalized, query)
    fortinet = normalized in _IDENTITY_PLATFORMS
    if fortinet:
        queries = plugin_host.capability("ssh_page.queries", normalized)
    extender = normalized == "fortinet" and query in queries.extenders
    fortios_monitor = normalized == "fortinet" and query in queries.monitor
    empty_allowed = fortios_monitor or entry is not None and entry.empty_allowed
    nxos_overlay = normalized == "cisco_nxos" and query in NXOS_OVERLAY_QUERIES
    nxos_management = normalized == "cisco_nxos" and query in NXOS_MANAGEMENT_QUERIES
    nxos_log = normalized == "cisco_nxos" and query in {NXOS_LOG_HISTORY, "log_messages"}
    nxos_gateway = normalized == "cisco_nxos" and query in health_rules.NXOS_GATEWAY_QUERIES
    nxos_operational = nxos_log or normalized == "cisco_nxos" and query in NXOS_OPERATIONAL_QUERIES
    sequence = is_read_sequence(normalized, query)
    ios_security = query in _IOS_SECURITY_QUERIES.get(normalized, {})
    adc_interface_read = normalized == "fortiadc" and query in queries.interfaces
    adc_summary = normalized == "fortiadc" and query == "interface_summary"
    prompt = entry is not None and entry.pty
    transport = _TRANSPORT_PTY if prompt or (sequence and not adc_summary) else _SSH_TRANSPORTS[normalized]
    output_filter: dict[str, str] = {}
    if sequence:
        _, commands, output_filter = render_read_sequence(normalized, query, parameters, _read_inventory(auth))
    c9800_read = normalized == "cisco_xe" and query.startswith("c9800_")
    pagination_source = "fresh"
    identity_response = None
    junos_security = normalized in JUNOS_PROFILES and query in JUNOS_SECURITY_QUERIES
    junos_platform = normalized in JUNOS_PROFILES and query in JUNOS_PLATFORM_QUERIES
    junos_els_redundancy = normalized == "juniper_junos_els" and query in junos_redundancy.SIMULATION_REFUSALS
    ios_qos_nat_vpn = normalized in {"cisco_ios", "cisco_xe"} and query in IOS_QOS_NAT_VPN_QUERIES
    qfp_read = normalized == "cisco_xe" and query in {"qfp_drops", "qfp_utilization"}
    # The QFP parser classifies a blank capture as incomplete.
    empty_allowed = empty_allowed or qfp_read
    xe_probe = normalized == "cisco_xe" and query in IOS_XE_PROBE_QUERIES
    xe_log = normalized in {"cisco_ios", "cisco_xe"} and query == XE_LOG_HISTORY
    ios_warnings = normalized in {"cisco_ios", "cisco_xe"} and query == "log_warnings"
    exos_log = normalized == "exos" and query == plugin_host.xt_layer("read.query_catalog.extreme").LOG_HISTORY
    exos_buffer_log = normalized == "exos" and query in _EXOS_LOG_QUERIES
    xe_detail = normalized in {"cisco_ios", "cisco_xe"} and query in health_rules.XE_DETAIL_KEYS
    xe_logs_or_details = xe_log or xe_detail
    ios_management = normalized in {"cisco_ios", "cisco_xe"} and query in IOS_MANAGEMENT_QUERIES
    exos_management = normalized == "exos" and query in {"management", "snmp_targets"}
    management_complete = False
    ios_management_refusal = None
    xe_source_privileged = False
    labels: dict[str, Any] = {}
    junos_labels: dict[str, Any] = {}
    eos_log_metadata = None
    stderr_failure = None
    ruckus_config_refused = False
    ruckus_wifi = None
    exos_log_refused = False
    verified_device = None
    if offset:
        if not _named_snapshot(content_sha256):
            raise _pagination_refused(_SSH_SNAPSHOT_UNNAMED)
        cached = _load_continuation((*cache_key, content_sha256), auth, device_log=device_log,
                                    known_secrets_only=ruckus_settings)
        if cached is None:
            raise _pagination_refused(_SSH_SNAPSHOT_EXPIRED)
        rc, cleaned = cached
        with _SSH_CACHE_LOCK:
            capture = _SSH_PAGE_CACHE.get((*cache_key, content_sha256))
            if capture is not None:
                identity_response, cached_labels, eos_log_metadata = capture[4:]
                labels = dict(cached_labels or {})
                management_complete = labels.pop("_management_complete", False)
                ruckus_wifi = labels.pop("_ruckus_wifi", None)
                if junos_platform:
                    junos_labels, labels = labels, {}
        pagination_source = "cached"
    else:
        try:
            membership = _membership_commands(auth, normalized, query, None) if query == "lldp_details" else ()
            with _scope_capture(membership) as holder:
                if normalized == "cisco_ios" and empty_allowed:
                    holder["ios_empty_allowed"] = True
                if junos_security or junos_platform:
                    holder["junos_firmware"] = True
                if junos_els_redundancy:
                    holder["junos_redundancy"] = True
                if ios_qos_nat_vpn:
                    holder["ios_qos_nat_vpn"] = True
                if ios_management:
                    holder["ios_management"] = True
                if xe_log:
                    holder["xe_log_history"] = True
                if exos_log:
                    holder["exos_log_history"] = parameters["source"]
                elif normalized == "exos" and query != "switch":
                    holder["exos_model"] = True
                if xe_detail:
                    holder["xe_detail"] = True
                if normalized == "fortinet":
                    holder.update(_ft_call("ssh_page.capture_flags", auth, normalized, query=query))
                if ios_security:
                    holder["ios_security_read"] = True
                try:
                    if adc_summary:
                        rc, output, failed_command = _verified_fortiadc_interface_summary(auth, commands)
                        if failed_command is not None:
                            command = failed_command
                    else:
                        rc, output = (_verified_sequence(auth, normalized, commands) if sequence
                                      else _verified_read(auth, normalized, command, prompt))
                    if normalized == 'fortinet' and query == queries.interface_list and output.strip() and (
                            normalization.output_status(output, rc=rc, profile=normalized, command=command) == 'ok'):
                        with _scope_capture():
                            output += _fortigate_interface_samples(auth)
                finally:
                    if fortinet:
                        labels = _ft_call("ssh_page.labels", auth, normalized, query=query,
                                          identity=holder.get("device_identity"), scope=holder.get("scope"),
                                          index=holder.get("index"))
                    if normalized == "cisco_nxos":
                        labels.update(_nxos_firmware(holder, query))
                    elif ios_security:
                        labels.update(_ios_security_firmware(holder, normalized, query))
                    elif normalized == "cisco_xe":
                        labels.update(_ios_xe_port_firmware(holder, query))
                    if c9800_read and (identity := holder.get("product_identity")) is not None:
                        from netops_core import c9800, tested

                        labels.update(_firmware_fields(tested.support(
                            "IOS XE", identity["os_version"], c9800.DOCUMENTED_RELEASES,
                            model=identity["model"], function=query,
                        )))
                    if qfp_read and (identity := holder.get("product_identity")) is not None:
                        from netops_core import tested

                        # Cisco's QFP examples identify the platform family but omit its running release.
                        labels.update(_firmware_fields({
                            "status": tested.UNTESTED, "platform": "IOS XE", "device_version": identity["os_version"],
                            "model": identity["model"], "tested_versions": [],
                            "message": "Cisco's published hardware QFP samples do not identify a tested IOS XE release.",
                        }))
                    if (xe_probe or ios_management) and (identity := holder.get("product_identity")) is not None:
                        from netops_core import tested
                        os_name, versions = (
                            ("IOS", ("15.9(3)M12", "15.2(20200924:215240)")) if normalized == "cisco_ios"
                            else ("IOS XE", ("17.18.2",))
                        )
                        labels.update(_firmware_fields(tested.support(
                            os_name, identity["os_version"], versions, model=identity["model"], function=query,
                        )))
                    if xe_probe:
                        xe_source_privileged = holder.get("xe_source_privileged", False)
                    if ios_qos_nat_vpn and (identity := holder.get("product_identity")) is not None:
                        from netops_core import tested

                        os_name, versions = (("IOS", ("15.9(3)M12",)) if normalized == "cisco_ios"
                                        else ("IOS XE", ("17.18.2",)))
                        if query == "qos_queues":
                            # Vendor captures supply the populated hardware queue results.
                            versions = ((("Catalyst 2960-X", "15.2(6)E"),) if normalized == "cisco_ios"
                                        else (("Catalyst 9300", "16.12.3"),))
                        labels.update(_firmware_fields(tested.support(
                            os_name, identity["os_version"], versions, model=identity["model"], function=query,
                        )))
                    if xe_logs_or_details and (identity := holder.get("product_identity")) is not None:
                        from netops_core import tested
                        labels.update(_firmware_fields(tested.support(
                            "IOS" if normalized == "cisco_ios" else "IOS XE", identity["os_version"],
                            health_rules.IOS_HEALTH_TESTED if normalized == "cisco_ios" else health_rules.XE_HEALTH_TESTED,
                            model=identity["model"], function=query,
                        )))
                    if exos_log:
                        labels.update(holder.get("exos_log_firmware", {}))
                    verified_device = holder.get("device_identity")
                    read_scope = {"scope": holder.get("scope")}
                    if junos_security or junos_platform:
                        identity_response = holder.get("junos_identity")
                    elif normalized == "cisco_ios" and query == "etherchannel_load_balance":
                        identity_response = holder.get("product_identity")
        except plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()) as exc:
            return {
                "ok": False, "target": auth.alias, "platform": normalized,
                "query": query, "transport": transport,
                "error_code": exc.code, "error": str(exc), **labels,
                **({"status": "incomplete", "complete": False} if exc.code == "vdom_operational_scope_unverified" else {}),
            }
        except _ProductIdentityError as exc:
            return {
                "ok": False, "target": auth.alias, "platform": normalized,
                "query": query, "transport": transport, "rc": exc.rc,
                "error_code": "product_identity", "error": str(exc),
                **({"complete": False} if adc_interface_read or xe_probe or xe_logs_or_details or nxos_operational or exos_log else {}),
                **({"reason": exc.reason} if normalized in normalization.IDENTITY_PROFILES
                   or exc.reason == "identity_refused" else {}),
            }
        except _NxosTraceTimeout as exc:
            hops = "".join(line for line in exc.output.decode("utf-8", "replace").splitlines(keepends=True)
                           if line.endswith("\n") and re.match(r"[ \t]*(?:[1-9]|[12][0-9]|30)[ \t]+", line))
            cleaned = _redact_output(hops, auth)
            return {
                "ok": False, "target": auth.alias, "platform": normalized, "query": query,
                "transport": transport, "status": "timeout", "complete": False, **labels,
                **_transport_failure("timeout", auth),
                "untrusted_device_output": _page_text(cleaned, 0, max_bytes)["untrusted_device_output"],
            }
        except Exception as exc:
            status = _transport_status(exc) if normalized in normalization.IDENTITY_PROFILES else None
            if exos_log and status == "truncated":
                status = "incomplete"
            failure = _read_failure(exc, auth)
            if (normalized == "exos" and query in _EXOS_TRACEROUTE_QUERIES
                    and failure["error_code"] == "timeout"):
                failure["error"] = _EXOS_TRACEROUTE_TIMEOUT
            return {
                "ok": False, "target": auth.alias, "platform": normalized,
                "query": query, "transport": transport, **failure,
                **({"complete": False} if adc_interface_read or xe_probe or xe_logs_or_details or nxos_operational or exos_log else {}),
                **(labels if xe_probe or xe_logs_or_details else {}),
                **({"status": status} if status else {}),
                **({"status": "incomplete", "complete": False} if extender else {}),
            }
        if fortinet:
            # FEX is structured only. Never let a raw capture reach the parser or page cache.
            def redact_log(text):
                return redact_log_secrets(text, _redaction_secret_forms(auth))

            if extender:
                output = redact_log(strip_terminal_controls(output))
            output, fields = _ft_call(
                "ssh_page.page", auth, normalized, platform=normalized, query=query, text=output,
                identity=holder.get("fortios_form_identity"), scope=holder.get("scope"), index=holder.get("index"),
                extras=holder.get("extras", ()), unexpected_stderr=holder.get("unexpected_stderr", False),
                command=command, rc=rc, parameters=parameters,
                requires_device_permission=entry.requires_device_permission if entry else None,
                strip_controls=strip_terminal_controls, cli_refused=_cli_refused, output_status=normalization.output_status,
                redact=partial(_redact_output, auth=auth), redact_log=redact_log)
            if "ok" in fields:
                return {"target": auth.alias, "platform": normalized, "query": query, "transport": transport,
                        "rc": rc, **labels, **(_page_text("", 0, max_bytes) if extender else {}), **fields}
            labels.update(fields)
        if empty_allowed and holder.get("unexpected_stderr") and (not xe_log or not output.strip()):
            stderr_failure = {
                "ok": False, "target": auth.alias, "platform": normalized,
                "query": query, "transport": transport, "rc": rc, "status": "unparsed",
                "error_code": "device_cli_error", "error": _EMPTY_READ_STDERR_ERROR,
                **(labels if ios_qos_nat_vpn else {}),
                **({"complete": False} if xe_logs_or_details or nxos_operational or exos_log else {}),
            }
        if (holder.get("junos_simulated") and not holder.get("unexpected_stderr")
                and junos_redundancy.simulation_refused(query, rc, output)):
            labels["status"] = "not_applicable"
        if normalized == "exos" and query in {"radius", "tacacs", "accounts", "netlogin", "netlogin_port", "management", "snmp_targets"}:
            from .sanitize import _mask_log_values
            output, management_complete = plugin_host.xt_layer("read.read_exos_services").service_output(
                output, mask_log_values=_mask_log_values)
        if normalized == "ruckus_unleashed" and not device_log:
            from .sanitize import redact_ruckus_secrets, ruckus_config_allowlist
            secrets = _redaction_secret_forms(auth)
            if ruckus_settings:
                ruckus_config_refused = _cli_refused(normalized, output, command=command)
                output = "" if ruckus_config_refused else ruckus_config_allowlist(output, secrets)
            else:
                output = redact_ruckus_secrets(output, secrets)
        if normalized == "arista_eos":
            projected = eos_management_status(query, output)
            if output.strip() and not projected.strip():
                return {
                    "ok": False, "target": auth.alias, "platform": normalized, "query": query,
                    "transport": transport, "rc": rc, "status": "unparsed",
                    "error_code": "incomplete_output",
                    "error": "The device response did not contain recognized operational fields",
                }
            output = projected
        if ios_qos_nat_vpn and query in {"ikev1_sa", "ikev2_sa", "ipsec_sa"}:
            output = redact_cisco_sa_keys(output)
        if normalized == "cisco_ios" and query == "qos_policy":
            output = re.sub(r"[ \t]+(--More--)[ \t\r\n]*\Z", r"\n\1\n", output, flags=re.I)
        if normalized == "juniper_junos" and query in {"ike_security_associations", "ipsec_security_associations"}:
            from .sanitize import redact_junos_sa_keys
            output = redact_junos_sa_keys(output)
        if normalized == "cisco_xe" and query == "authentication_sessions_interface":
            # Cisco redirect URLs can include per-session tokens of any length.
            output = redact_access_session_redirect(output)
        if ios_management:
            state = normalization.output_status(strip_terminal_controls(output), rc=rc, profile=normalized, command=command)
            if state in {"permission_denied", "unsupported"}:
                ios_management_refusal = state
            output, management_complete = redact_ios_management(query, output, classic_ios=normalized == "cisco_ios")
        if normalized == "cisco_xe" and query == "c9800_client_deletes":
            output = wifi_parse.c9800_preserve_numeric_counters(output)
        if normalized == "linux":
            # A RADIUS clients record is Linux file syntax; network devices print facts in its shape (`show ip cef`).
            from .sanitize import redact_linux_radius_clients
            output = redact_linux_radius_clients(output)
        community_secrets: set[str] = set()
        if nxos_management:
            if query == "snmp_statistics":
                _, labels["_snmp_table_masked"] = redact_nxos_snmp_communities(
                    output, community_secrets=community_secrets)
            state = normalization.output_status(output, rc=rc, profile=normalized, command=command)
            output, recognized = nxos_management_output(query, output)
            if query == "radius_statistics" and output.strip() == "RADIUS server not found":
                state = "not_applicable"
            elif state == "ok" and not recognized:
                state = "unparsed"
            labels["_nxos_management_state"] = state
        if exos_log or exos_buffer_log:
            exos_log_refused = _cli_refused(normalized, output, command=command)
            exos_state = normalization.output_status(output, rc=rc, profile=normalized, command=command)
            if exos_buffer_log and exos_state == "truncated":
                labels["status"] = "incomplete"
        if (xe_detail or nxos_gateway) and query in {"hsrp_detail", "vrrp_detail", "vrrpv3_detail"}:
            ios_paged = normalized == "cisco_ios" and normalization.output_status(
                strip_terminal_controls(output), rc=rc, profile=normalized, command=command,
            ) == "truncated"
            output = health_rules.xe_redact_fhrp(output)
            if ios_paged and not output.rstrip().endswith("--More--"):
                output = output.rstrip() + "\n--More--\n"
        if junos_platform:
            cleaned, junos_labels, state = _junos_platform_output(
                auth, normalized, query, output, rc, parameters or {}, holder.get("junos_log_clock"))
            if state == "not_applicable":
                junos_labels["status"] = state
            elif state:
                known_status = ("timeout" if state == "dns_timeout" else
                                state if state in normalization.RESULT_STATES else "unparsed")
                return {
                    "ok": False, "target": auth.alias, "platform": normalized, "query": query,
                    "transport": transport, "rc": rc, "status": known_status, "complete": False,
                    "error_code": ("incomplete_output" if state in {"unparsed", "truncated"} else state),
                    "error": ("The device's DNS lookup timed out without reaching a resolver"
                              if state == "dns_timeout" else
                              "The device did not provide a complete, recognized output"
                              if state in {"unparsed", "truncated"} else
                              "The device command failed or was refused; check command support and account permissions"),
                    **({"archive_correlation": "external_archive_unavailable"}
                       if query == LOG_HISTORY_QUERY and state == "permission_denied" else {}),
                }
        elif device_log:
            cleaned = redact_device_log(output, _redaction_secret_forms(auth), platform=normalized)
            cleaned = login_pseudonyms.pseudonymize(cleaned, auth, normalized)
            if ios_warnings and not _cli_refused(normalized, cleaned, command=command):
                if normalization.output_status(cleaned, rc=rc, profile=normalized, command=command) == "truncated":
                    labels["status"] = "truncated"
                cleaned = health_rules.ios_log_warnings(cleaned)
        else:
            if normalized in {"cisco_ios", "cisco_xe", "cisco_nxos"} and query in {"boot_variables", "boot_switch"}:
                from .cisco_system_state import redact_boot_urls
                output = redact_boot_urls(output)
            if ruckus_settings:
                # The listing was classified by `ruckus_config_allowlist` (as in `config_read`); recheck the
                # session values with the rule that keeps labels, section headings and blank values.
                cleaned = redact_log_secrets(output, _redaction_secret_forms(auth))
            else:
                cleaned = _redact_output(output, auth, extra_secrets=community_secrets)
        if query == FILTER_BINDING_QUERY:
            from .tables import junos_firewall_bindings
            if not (re.fullmatch(r"\s*error: (?:permission denied(?:: [\w-]+)?|unknown command)[^\S\n]*\s*", cleaned)
                    or junos_firewall_bindings(cleaned)["complete"]):
                return {
                    "ok": False, "target": auth.alias, "platform": normalized, "query": query,
                    "transport": transport, "rc": rc, "status": "unparsed",
                    "error_code": "incomplete_output", "error": "Unrecognized IPv4 firewall filter binding output",
                }
        if len(cleaned.encode("utf-8")) > _SSH_CAPTURE_MAX_BYTES:
            return {
                "ok": False, "target": auth.alias, "platform": normalized,
                "query": query, "transport": transport, "rc": rc,
                "error": "SSH output exceeds the 2000000-byte safety cap",
                **({"complete": False} if adc_interface_read or xe_logs_or_details or nxos_operational or exos_log else {}),
                **({"status": "incomplete"} if exos_log else {}),
            }
        if ruckus_settings and not ruckus_config_refused:
            ruckus_wifi = _ruckus_wifi_payload(auth, query, cleaned)
        try:
            cleaned = _fortiswitch_configuration_output(normalized, query, parameters, cleaned, read_scope)
        except plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()) as exc:
            return {
                "ok": False, "target": auth.alias, "platform": normalized,
                "query": query, "transport": transport, "rc": rc,
                "error_code": exc.code, "error": str(exc), **labels,
            }
        if "other_vdom_records" in read_scope:
            # Multi-VDOM VLAN projection: only the VLAN interfaces whose own `set vdom` names this VDOM.
            labels.update(data_scope="vdom", other_vdom_records=read_scope["other_vdom_records"])
        # A failed installer precheck exits non-zero after printing only its start line (measured 9.3(12)).
        nxos_impact = normalized == "cisco_nxos" and query == "upgrade_impact"
        if (nxos_operational or nxos_impact) and (rc not in (0, None) or _cli_refused(normalized, cleaned, command=command)):
            state = normalization.output_status(cleaned, rc=rc, profile=normalized, command=command)
            return {
                "ok": False, "target": auth.alias, "platform": normalized, "query": query,
                "transport": transport, "rc": rc, "complete": False,
                "status": state if state in {"permission_denied", "unsupported"} else "unparsed",
                "error_code": "device_cli_error", "error": "The device command failed or was refused", **labels,
            }
        if xe_logs_or_details and rc not in (0, None):
            return {
                "ok": False, "target": auth.alias, "platform": normalized, "query": query,
                "transport": transport, "rc": rc, "status": "unparsed", "complete": False,
                "error_code": "device_cli_error", "error": "The device command exited unsuccessfully", **labels,
            }
        if xe_log and not _cli_refused(normalized, cleaned, command=command):
            state = normalization.output_status(cleaned, rc=rc, profile=normalized, command=command)
            cleaned, coverage = health_rules.xe_log_history(
                cleaned, parameters or {}, holder.get("xe_log_clock", {}), state, profile=normalized)
            labels["log_history"] = coverage
        if nxos_log and not _cli_refused(normalized, cleaned, command=command):
            if stderr_failure is not None and not cleaned.strip():
                return stderr_failure
            state = normalization.output_status(cleaned, rc=rc, profile=normalized, command=command)
            cleaned, labels["log_history"] = health_rules.nxos_log_history(
                cleaned, parameters if query == NXOS_LOG_HISTORY else {"count": "200"}, state,
                latest=query == "log_messages")
        if exos_log:
            if rc not in (0, None) or exos_log_refused:
                denied = exos_state == "permission_denied"
                return {
                    "ok": False, "target": auth.alias, "platform": normalized, "query": query,
                    "transport": transport, "rc": rc, "complete": False,
                    "status": "permission_denied" if denied else "incomplete",
                    "error_code": "permission_denied" if denied else "device_cli_error",
                    "error": "The Switch Engine log read was refused or failed",
                }
            cleaned, coverage = plugin_host.xt_layer("read.log_exos").exos_log_history(
                cleaned, parameters, exos_state,
                clock=holder.get("exos_log_clock"), oldest=holder.get("exos_log_oldest"))
            labels.update(log_history=coverage, status=coverage["status"])
        if normalized == "arista_eos" and query in EOS_LOG_WINDOW_QUERIES:
            state = normalization.output_status(cleaned, rc=rc, profile=normalized, command=command)
            unreadable = 0
            interface = (parameters or {}).get("interface")
            if interface and rc in (None, 0) and state in {"ok", "empty", "truncated"} and not _cli_refused(
                    normalized, cleaned, command=command):
                from .triage_health import eos_filter_log_interface
                cleaned, unreadable = eos_filter_log_interface(cleaned, interface)
            eos_log_metadata = (state, unreadable)
        if normalized in JUNOS_PROFILES and query in {"log_messages", "log_interactive_commands"}:
            cleaned = _JUNOS_LAST_PAGER_MARK.sub("", cleaned)
    management_state = labels.pop("_nxos_management_state", None)
    snmp_table_masked = labels.pop("_snmp_table_masked", False)
    empty_output = not cleaned.strip()
    empty_allowed = (empty_allowed or junos_labels.get("status") == "not_applicable"
                     or junos_labels.get("session_count") == 0)
    mac_filter = None
    refused = (ruckus_config_refused or ios_management_refusal is not None or exos_log_refused
               or _cli_refused(normalized, cleaned, command=None if sequence else command))
    traceroute = _is_junos_traceroute(normalized, command)
    trace_summary = _junos_traceroute_summary(command, cleaned) if traceroute else None
    traceroute_failed = traceroute and not empty_output and trace_summary is None
    if output_filter.get("mac_literal") and not offset and not empty_output and not refused:
        cleaned, mac_filter = wifi_parse.filter_events_by_mac(cleaned, output_filter["mac_literal"])
    cache_key = (*cache_key, hashlib.sha256(cleaned.encode("utf-8")).hexdigest())
    if fortinet:
        failure = _ft_call(
            "ssh_page.refusal", auth, normalized, platform=normalized, query=query, text=cleaned,
            command=command, rc=rc, refused=refused, sequence=sequence, vdom_mode=labels.get("vdom_mode"),
            requires_device_permission=entry.requires_device_permission if entry else None, account_role=auth.account_role)
        if failure is not None:
            with _SSH_CACHE_LOCK:
                _SSH_PAGE_CACHE.pop(cache_key, None)
            return {"target": auth.alias, "platform": normalized, "query": query, "transport": transport,
                    "rc": rc, **failure, **labels,
                    "untrusted_device_output": _page_text(cleaned, 0, max_bytes)["untrusted_device_output"]}
    junos_unavailable = junos_els_redundancy and labels.get("status") == "not_applicable"
    # These EXOS protocol reads return exactly one newline with status 250 when there is no state.
    exos_empty_250 = (
        normalized == "exos" and rc == 250 and cleaned == "\n"
        and query in _EXOS_BLANK_STATUS_250_QUERIES and empty_allowed
    )
    exos_success_250 = exos_empty_250 or normalization.exos_exit_250(normalized, rc, cleaned, command=command)
    exos_250_error = normalized == "exos" and rc == 250 and not empty_output and not exos_success_250
    forwarding_failed = (normalized == "cisco_nxos" and query == "forwarding_ipv4_route"
                         and (rc not in (0, None) or re.search(r"(?m)^\s*Cmd exec error\.[ \t]*$", cleaned)))
    partial_forwarding = forwarding_failed and not refused and re.search(r"(?m)^IPv4 routes for table ", cleaned)
    xe_missing_vrf = (xe_probe and (parameters or {}).get("vrf") and re.search(
        r"(?m)^vrf " + re.escape(parameters["vrf"]) + r" does not exist(?:[ \t]+\^)?[ \t]*$", cleaned,
    ))
    xe_invalid_source = xe_source_privileged and not xe_missing_vrf
    management_failed = (
        nxos_management and (rc not in (0, None) or management_state in {"permission_denied", "unsupported"})
    ) or (ios_management and not empty_output and rc not in (0, None))
    if (management_failed or forwarding_failed or exos_250_error or traceroute_failed
            or (refused and not fortinet and not junos_unavailable)):
        with _SSH_CACHE_LOCK:
            _SSH_PAGE_CACHE.pop(cache_key, None)
        return {
            "ok": False, "target": auth.alias, "platform": normalized,
            "query": query, "transport": transport, "rc": rc,
            "error_code": "invalid_argument" if xe_invalid_source else "device_cli_error",
            "error": ("The enrolled VRF does not exist on the device" if xe_missing_vrf else
                      "The device rejected a probe parameter; check that the source interface exists and can be used"
                      if xe_invalid_source else
                      "Traceroute returned a diagnostic without any hop results" if traceroute_failed and not refused else
                      "The device returned a partial forwarding table before the command failed" if partial_forwarding else
                      "The requested RADIUS server is not configured on the device"
                      if nxos_management and query == "radius_statistics" and management_state == "not_applicable" else
                      "The device has no access point, WLAN or client with that MAC address or name"
                      if normalized == "ruckus_unleashed" and wifi_parse.RUCKUS_NOT_FOUND.search(cleaned) else
                      "The device command exited unsuccessfully" if management_failed and not refused else
                      "The device CLI refused the command; check its supported features and account permissions"),
            **({"status": management_state, "complete": False} if nxos_management else {}),
            **({"complete": False} if forwarding_failed else {}),
            **({"status": ios_management_refusal} if ios_management_refusal else {}),
            **({"status": "not_applicable"} if xe_missing_vrf else {}),
            **({"status": "unparsed"} if xe_invalid_source else {}),
            **({"status": normalization.output_status(cleaned, rc=rc, profile=normalized, command=command),
                "complete": False} if normalized == "arista_eos" and refused else {}),
            **({"complete": False} if xe_probe or ios_qos_nat_vpn or xe_logs_or_details or nxos_overlay or ios_management or nxos_operational else {}),
            **labels,
            "untrusted_device_output": _page_text(cleaned, 0, max_bytes)["untrusted_device_output"],
        }
    if normalized == "cisco_nxos" and query in _NXOS_PROBES and not empty_output:
        failed = rc not in (0, None, 1) or re.search(r"(?mi)^traceroute:|^ping6?:.*(?:invalid|not local|cannot|error)", cleaned)
        if failed or not _nxos_probe_complete(query, cleaned, parameters or {}):
            return {
                "ok": False, "target": auth.alias, "platform": normalized,
                "query": query, "transport": transport, "rc": rc,
                "error_code": "device_cli_error" if failed else "incomplete_output",
                "error": "The device probe failed" if failed else "The bounded probe returned no complete statistics or final hop",
                "untrusted_device_output": _page_text(cleaned, 0, max_bytes)["untrusted_device_output"],
            }
    if empty_output and stderr_failure is not None:
        return stderr_failure
    if empty_output and rc not in (0, None) and not exos_empty_250 and junos_labels.get("status") != "not_applicable":
        # empty_allowed means an empty successful read; a failed command without output is not an empty log.
        with _SSH_CACHE_LOCK:
            _SSH_PAGE_CACHE.pop(cache_key, None)
        return {
            "ok": False, "target": auth.alias, "platform": normalized,
            "query": query, "transport": transport, "rc": rc,
            "error_code": "device_cli_error",
            "error": "The device command failed without output; no result was read", **labels,
            **({"complete": False} if nxos_overlay else {}),
        }
    fortinet_refused = normalized in _IDENTITY_PLATFORMS and rc == 1
    # Let the overlay adapter report incomplete coverage for blank captures.
    if empty_output and not empty_allowed and not fortinet_refused and not (nxos_overlay or c9800_read):
        with _SSH_CACHE_LOCK:
            _SSH_PAGE_CACHE.pop(cache_key, None)
        return {
            "ok": False, "target": auth.alias, "platform": normalized,
            "query": query, "transport": transport, "rc": rc,
            "error_code": "empty",
            "error": "The device returned no output for this query; no result was read", **labels,
            **({"complete": False} if adc_interface_read or xe_probe or xe_logs_or_details or nxos_overlay or nxos_operational else {}),
        }
    if normalized == "ruckus_unleashed" and not offset:
        model, version = (wifi_parse.ruckus_identity(cleaned) if query == "system_info"
                          else _read_ruckus_identity(auth))
        labels.update(_ruckus_firmware_fields(auth, model, version))
    if not offset and normalized in normalization.IDENTITY_PROFILES and query == "version":
        identity_response = _normalized_identity(auth, normalized, rc, cleaned)
    page = _page_text(cleaned, offset, max_bytes, whole_lines=True, record_lines=bool(fortios_monitor))
    if junos_platform:
        coverage = junos_labels.get("log_history")
        if coverage is not None and not coverage["complete"]:
            page["complete"] = False
            junos_labels["status"] = "unparsed"
        junos_labels.setdefault("status", "empty" if empty_output else "ok")
    capture_state = (normalization.output_status(cleaned, rc=0 if exos_empty_250 else rc,
                                                 profile=normalized, command=command)
                     if normalized in normalization.IDENTITY_PROFILES else None)
    if junos_unavailable:
        capture_state = "not_applicable"
    if trace_summary is not None:
        if (capture_state == "ok" and (trace_summary["destination_reached"] or trace_summary["hop_limit_reached"])
                and _junos_traceroute_rows_complete(cleaned)):
            labels["status"] = "ok"
        else:
            page["complete"] = False
    if eos_log_metadata and eos_log_metadata[0] not in {"ok", "empty"}:
        capture_state = eos_log_metadata[0]
    if nxos_management:
        capture_state = management_state
        if capture_state != "ok":
            page["complete"] = False
    if (ios_management or exos_management) and capture_state == "ok" and not management_complete:
        capture_state = "unparsed"
    if ios_warnings and labels.get("status") == "truncated":
        capture_state = "truncated"
    if capture_state == "truncated" or ((ios_management or exos_management) and capture_state == "unparsed"):
        page["complete"] = False
    if nxos_overlay and offset:
        # A continuation page cannot supply a complete set of normalized records.
        page["complete"] = False
    if xe_log and "log_history" in labels:
        capture_state = labels["log_history"]["status"]
        if not labels["log_history"]["complete"]:
            page["complete"] = False
        labels["status"] = capture_state
    if nxos_log and (coverage := labels.get("log_history")) is not None:
        labels["status"] = coverage["status"]
        capture_state = coverage["status"] if coverage["complete"] else "unparsed"
        if not coverage["complete"]:
            page["complete"] = False
    nxos_health_details = {}
    if normalized == "cisco_nxos" and (nxos_gateway or query == "logging_info"):
        if nxos_gateway:
            summary = health_rules.nxos_gateway_detail(query, cleaned, capture_state)
            nxos_health_details["gateway"] = summary
        else:
            summary = health_rules.nxos_logging_info(cleaned, capture_state)
            nxos_health_details["logging"] = summary
        nxos_health_details["status"] = summary["status"]
        if not summary["complete"]:
            page["complete"] = False
    if exos_log and not labels["log_history"]["complete"]:
        page["complete"] = False
    if exos_buffer_log and labels.get("status") == "incomplete":
        page["complete"] = False
        capture_state = "incomplete"
    xe_summary = (health_rules.xe_detail(query, cleaned, capture_state)
                  if xe_detail and not offset and page["next_offset"] is None else {})
    if normalized == "cisco_ios" and xe_detail and not xe_summary:
        page["complete"] = False
    diagnostics = {}
    firmware = {}
    if (junos_security or junos_platform) and identity_response is not None:
        from netops_core import tested
        firmware = _firmware_fields(tested.support(
            "Junos", identity_response["os_version"], TESTED_JUNOS_PLATFORM,
            model=identity_response["model"], function="Junos platform diagnostics" if junos_platform else "Junos security diagnostics",
        ))
    if junos_security and not offset and page["next_offset"] is None:
        from .tables import junos_firewall_diagnostics
        count_verified = True
        if query == "security_policies" and capture_state == "ok":
            headers = len(re.findall(r"(?m)^[ \t]*Policy:", cleaned))
            count_verified = _junos_count_matches(auth, normalized, query, headers, pattern="^[[:space:]]*Policy:")
        diagnostics = junos_firewall_diagnostics(
            normalized, query, cleaned, capture_state, parameters, count_verified=count_verified)
    nxos_diagnostics = {}
    if normalized == "cisco_nxos" and not offset and page["next_offset"] is None:
        from . import tables
        from .tables import parse_nxos_forwarding
        from .tables import parse_nxos_qos_hardware

        if nxos_overlay:
            normalized_table = tables.nxos_overlay_diagnostics(query, cleaned, capture_state)
        elif query in tables.NXOS_SCOPED_TABLES:
            table = ("neighbor_l3" if query in tables.NXOS_LOOKUPS else
                     "dhcp_binding" if query == "dhcp_snooping_binding" else "mac_entry")
            normalized_table = tables.parse(normalized, table, query, cleaned, rc=rc, status=capture_state,
                                            command=command, identity=verified_device)
        elif query in NXOS_FORWARDING_QUERIES or query == "access_lists":
            normalized_table = parse_nxos_forwarding(query, cleaned, parameters or {}, capture_state)
        elif query in NXOS_QOS_HARDWARE_QUERIES:
            normalized_table = parse_nxos_qos_hardware(query, cleaned, parameters or {}, capture_state, rc)
        else:
            normalized_table = None
        if normalized_table is not None:
            nxos_diagnostics = {"normalized": normalized_table}
            if not normalized_table["coverage"]["complete"]:
                nxos_diagnostics["complete"] = False
    ios_diagnostics = {}
    if ios_security and not offset and page["next_offset"] is None:
        from . import tables
        table = tables.IOS_FORWARDING_TABLES.get(query)
        if table:
            ios_diagnostics["normalized"] = tables.parse(normalized, table, query, cleaned, rc=rc,
                                                       status=capture_state, command=command, identity=verified_device)
        else:
            diagnostic = tables.ios_security_diagnostic(normalized, query, cleaned, capture_state, parameters or {})
            if diagnostic is not None:
                ios_diagnostics["normalized"] = diagnostic
        if ios_diagnostics and not ios_diagnostics["normalized"]["coverage"]["complete"]:
            ios_diagnostics["complete"] = False
    if ios_qos_nat_vpn:
        from .tables import ios_qos_nat_vpn_diagnostics

        if not offset and page["next_offset"] is None:
            summary = ios_qos_nat_vpn_diagnostics(normalized, query, cleaned, parameters or {}, capture_state)
            ios_diagnostics["normalized"] = summary
            page["complete"] = summary["coverage"]["complete"]
        else:
            page["complete"] = False
    c9800_payload = {}
    if c9800_read:
        parsed = wifi_parse.summarize_c9800(query, cleaned, status=capture_state)
        if query == "c9800_client_detail":
            from .normalization import normalize_mac
            expected_mac = normalize_mac((parameters or {})["mac"])
            if not parsed["records"] or parsed["records"][0]["mac"] != expected_mac:
                parsed.update(records=[], complete=False, status="incomplete")
        if query == "c9800_ap_tag_detail":
            if not parsed["records"] or parsed["records"][0]["name"] != (parameters or {})["ap_name"]:
                parsed.update(records=[], complete=False, status="incomplete")
        if offset or page["next_offset"] is not None:
            parsed.update(records=[], complete=False, status="incomplete")
        c9800_payload = {"wifi": parsed, "status": parsed["status"],
                         "complete": page["complete"] and parsed["complete"]}
    qfp_payload = {}
    if qfp_read:
        from .tables import ios_xe_qfp_diagnostic

        diagnostic = ios_xe_qfp_diagnostic(query, cleaned, capture_state,
                                          full_page=not offset and page["next_offset"] is None)
        qfp_payload = {"normalized": diagnostic, "complete": diagnostic["coverage"]["complete"]}
    from . import eos_chassis, tables
    exos_stack = plugin_host.xt_layer("read.exos_stack")
    # The stack parsers of the read layer scan with the Helper's line scanner and MAC normalization.
    exos_parsers = {
        name: partial(parser, scan=tables.scan,
                      **({"normalize_mac": normalization.normalize_mac} if parser is not exos_stack.slots else {}))
        for name, parser in exos_stack.PARSERS.items()}
    chassis_parsers = {
        "arista_eos": eos_chassis.PARSERS, "exos": exos_parsers,
        "juniper_junos": junos_redundancy.PARSERS, "juniper_junos_els": junos_redundancy.PARSERS,
    }
    chassis_payload = {}
    if chassis_parser := chassis_parsers.get(normalized, {}).get(query):
        chassis_payload = _chassis_page(chassis_parser, cleaned, capture_state, page)
    ft_payload = {}
    if fortinet:
        wifi = (_wifi_payload(auth, query, cleaned, mac_filter, output_filter.get("mac_literal"))
                if normalized == "fortinet" and query in wifi_parse.PARSERS else None)
        ft_payload = _ft_call(
            "ssh_page.payload", auth, normalized, platform=normalized, query=query, text=cleaned,
            window=page, labels=labels, parameters=parameters, rc=rc,
            capture_state=normalization.output_status(cleaned, rc=rc, profile=normalized, command=command),
            table_parser=_ft_page_parsers().get(query), wifi_payload=wifi)
        if "ok" in ft_payload:
            return {"target": auth.alias, "platform": normalized, "query": query, "transport": transport,
                    "rc": rc, **ft_payload}
    overlay_failed = nxos_overlay and rc not in (0, None)
    result = {
        "ok": not overlay_failed, "target": auth.alias, "platform": normalized, "query": query,
        "transport": transport, "rc": rc, **labels, **junos_labels,
        "pagination_source": pagination_source, **page, **ft_payload, **c9800_payload,
        **({"redaction_version": RUCKUS_REDACTION_VERSION} if ruckus_settings else {}),
        **qfp_payload, **chassis_payload,
        **({"status": capture_state} if ios_management else {}),
        **({"error_code": "device_cli_error", "error": "The device command exited unsuccessfully",
            "complete": False} if overlay_failed else {}),
        **({"normalized": identity_response}
           if identity_response is not None and query == "version" and not (junos_security or junos_platform) else {}),
        **({"_warnings": (["exit_status_250"] if exos_success_250 else [])
                          + (["snmp_community_table_unrecognized"] if snmp_table_masked else [])}
           if exos_success_250 or snmp_table_masked else {}),
        **({"status": management_state} if nxos_management else {}),
        **({"_capture_state": capture_state} if normalized in normalization.IDENTITY_PROFILES else {}),
        **({"vpc": vpc_summarize(cleaned, capture_state)} if normalized == "cisco_nxos" and query == "vpc_status" else {}),
        **({"traceroute": trace_summary} if trace_summary is not None else {}),
        **mlag_eos_payload(normalized, query, cleaned, capture_state),
        **(_eos_management_payload(query, cleaned, parameters) if normalized == "arista_eos" else {}),
        **(_eos_health_routing_payload(query, cleaned, parameters, capture_state, page,
                                       eos_log_metadata[1] if eos_log_metadata else 0)
           if normalized == "arista_eos" else {}),
        **plugin_host.xt_layer("read.switch_mlag_exos").payload(normalized, query, cleaned, capture_state),
        **(_ruckus_wifi_payload(auth, query, cleaned)
           if ruckus_wifi is None and normalized == "ruckus_unleashed" and query in wifi_parse.RUCKUS_PARSERS else {}),
        **_nxos_ports_read(normalized, query, cleaned, parameters, capture_state, rc, verified_device),
        **_optics_payload(normalized, query, cleaned, parameters, capture_state),
        **junos_poe.payload(normalized, query, cleaned, capture_state),
        **(_ios_routing_read(query, cleaned, parameters, capture_state, normalized)
           if normalized in {"cisco_ios", "cisco_xe"} and not xe_probe else {}),
        **(_ios_xe_probe_result(query, cleaned, parameters, capture_state) if xe_probe else {}),
        **(_ios_ports_read(normalized, query, cleaned, parameters, capture_state, (identity_response or {}).get("os_version"))
           if normalized in ("cisco_ios", "cisco_xe") else {}),
        **diagnostics,
        **nxos_diagnostics,
        **nxos_health_details,
        **ios_diagnostics,
        **xe_summary,
        **firmware,
    }
    if ruckus_wifi is not None:
        from .proxy_sanitize import sanitize_object

        # The structured settings come from the scoped listing. Recheck known session values on every page.
        result.update(sanitize_object(ruckus_wifi, _redaction_secret_forms(auth)))
    if (stderr_failure is not None
            and result.get("normalized", {}).get("status", chassis_payload.get("status", capture_state)) == "empty"):
        return stderr_failure
    if page["next_offset"] is not None:
        if offset == 0:
            cache_labels = {**labels, **junos_labels}
            if nxos_management:
                cache_labels.update(_nxos_management_state=management_state, _snmp_table_masked=snmp_table_masked)
            if ios_management or exos_management:
                cache_labels["_management_complete"] = management_complete
            if ruckus_wifi is not None:
                cache_labels["_ruckus_wifi"] = ruckus_wifi
            _store_cached_ssh_output(cache_key, rc, cleaned, auth.redaction_secrets, normalized=identity_response,
                                     labels=cache_labels, eos_log_metadata=eos_log_metadata)
    else:
        with _SSH_CACHE_LOCK:
            _SSH_PAGE_CACHE.pop(cache_key, None)
    return result


def _eos_health_routing_payload(query, output, parameters, capture_state, page, unreadable_logs):
    """eos health: EOS log window, health and routing summaries."""
    from .triage_health import eos_health_payload
    from .triage_routing import eos_routing_payload
    return (eos_health_payload(query, output, capture_state, page["offset"], page["offset"] + page["returned_bytes"],
                               parameters, unreadable_logs)
            or eos_routing_payload(query, output, parameters, capture_state))


def _eos_management_payload(query, output, parameters):
    if query == "dhcp_relay_counters":
        return {"dhcp_relay_counters": eos_relay_counters(output)}
    if query != "dns_lookup":
        return {}
    name = parameters["name"]
    if output.strip() in {f"{program}: {name}: {error}" for program in ("ping", "ping6")
                          for error in ("Name or service not known", "Temporary failure in name resolution")}:
        return {"dns_lookup": {"name": name, "resolved": False, "address": None}}
    match = re.search(r"(?m)^PING [^\s(]+[ \t]*\(([0-9a-fA-F:.]+)\)", output)
    try:
        address = str(ipaddress.ip_address(match[1])) if match else None
    except ValueError:
        address = None
    return {"dns_lookup": {"name": name, "resolved": True if address else None, "address": address}}


_NXOS_LINK_READS = frozenset({
    "interface_details", "interface_transceiver", "stp_detail", "stp_interface_detail", "stp_mst",
    "port_channel_database", "lacp_interface", "port_channel_load_balance", "vpc_status",
    "vpc_member_consistency", "vpc_interface_consistency", "lldp_neighbor_interface", "cdp_neighbor_interface",
})


def _nxos_firmware(holder, query):
    identity = holder.get("device_identity")
    if not identity or query not in (_NXOS_LINK_READS | NXOS_FORWARDING_QUERIES.keys() | NXOS_QOS_HARDWARE_QUERIES.keys()
                                     | NXOS_OPERATIONAL_QUERIES.keys() | NXOS_MANAGEMENT_QUERIES | NXOS_OVERLAY_QUERIES.keys()
                                     | {"access_lists", "dhcp_snooping_binding"}):
        return {}
    from netops_core import tested

    # DOM uses manufacturer's output. The GNS3 image does not measure a physical module.
    versions = ("10.6(x)",) if query == "interface_transceiver" else ("9.3(12)",)
    return _firmware_fields(tested.support("NX-OS", identity.version, versions,
                                           model=identity.model, function=query))


_IOS_SECURITY_QUERIES = {"cisco_ios": IOS_SECURITY_QUERIES, "cisco_xe": XE_SECURITY_QUERIES}


def _ios_security_firmware(holder, profile, query):
    identity = holder.get("device_identity")
    if not identity:
        return {}
    from netops_core import tested

    family, versions = (("IOS XE", ("17.18.2",)) if profile == "cisco_xe"
                        else ("IOS", ("15.2(20200924:215240)", "15.9(3)M12")))
    return _firmware_fields(tested.support(family, identity.version, versions,
                                          model=identity.model, function=query))


def _ios_xe_port_firmware(holder, query):
    identity = holder.get("device_identity")
    if not identity or query not in IOS_XE_PORT_QUERIES.keys() | {"interface_transceiver", "interface_details", "interface_errors"}:
        return {}
    from netops_core import tested

    versions = {"power_inline_detail": ("17.14.x",), "interface_transceiver": ("17.13.x",)}.get(query, ("17.18.2",))
    return _firmware_fields(tested.support(
        "IOS XE", identity.version, versions, model=identity.model, function=query,
    ))


def _nxos_ports_read(platform, query, text, parameters, state, rc, identity=None):
    if platform != 'cisco_nxos':
        return {}
    from . import switch_vpc, tables
    if query in ('vpc_interface_consistency', 'vpc_member_consistency'):
        return {'vpc_consistency': switch_vpc.consistency(text, state)}
    table = {
        'stp_interface_detail': 'stp_port_counters',
        'lacp_interface': 'lag_member', 'lldp_neighbor_interface': 'lldp_neighbor',
        'cdp_neighbor_interface': 'cdp_neighbor',
    }.get(query)
    if table is None:
        return {}
    interface = (parameters or {}).get('interface')
    field = 'local_port' if table.endswith('_neighbor') else 'port'
    filters = {field: tables.port(interface)} if interface else None
    return {'normalized': tables.parse(platform, table, query, text, rc=rc, status=state, filters=filters, identity=identity)}


def _ios_ports_read(platform, query, text, parameters, state, version):
    """Cisco port, STP, LACP, PoE and neighbor summaries over the redacted capture."""
    from . import ios_ports
    return ios_ports.read(query, text, parameters, state, version=version, profile=platform)


_IOS_PROBES = frozenset({
    "ping", "ping_source", "ping_vrf", "ping_vrf_source", "ping_ipv6", "ping_ipv6_source",
    "traceroute", "traceroute_source", "traceroute_vrf", "traceroute_vrf_source",
})
_IOS_XE_TRACE_HOP = re.compile(
    r"([1-5])[ \t]+(\*|([0-9a-fA-F:.]+)(?: \[AS \d+\])?"
    r"(?: \[MPLS: Labels? ([0-9]+(?:/[0-9]+)*) Exp [0-9]+\])?"
    r"(?: \([^()]+\))?[ \t]+\d+ msec)"
)
_IOS_XE_PING_SENT = re.compile(r"Sending (\d+), \d+-byte ICMP Echos to (\S+), timeout is (\d+) seconds:")
_IOS_XE_PING_TOTAL = re.compile(
    r"Success rate is (\d+) percent \((\d+)/(\d+)\)(?:, round-trip min/avg/max = \d+/\d+/\d+ ms)?"
)


def _ios_probe_result(query, text, parameters, state):
    """Expose measured loss/hops; a missing ping footer is never a completed probe."""
    status = state or "unparsed"
    summary = {"destination": parameters["address"],
               "source_interface": parameters.get("source"), "vrf": parameters.get("vrf")}
    if re.search(r"(?mi)^% (?:Unrecognized host or address, or protocol not running|VRF .*does not exist)", text):
        status = "not_configured"
    if status == "ok":
        if query.startswith("ping"):
            found = re.search(r"Success rate is (\d+) percent \((\d+)/(\d+)\)", text)
            sent = re.search(r"Sending (\d+),", text)
            if not found or not sent or int(found[3]) != 5 or int(sent[1]) != 5 or not 0 <= int(found[2]) <= 5 or int(found[1]) != int(found[2]) * 20:
                status = "unparsed"
            else:
                summary.update(sent=5, received=int(found[2]), loss_percent=100-int(found[1]),
                               reachable=int(found[2]) > 0, timeout_seconds=1)
        else:
            hops = re.findall(r"(?m)^ *([1-5]) +([^\n]+)$", text)
            if "Tracing the route to " not in text or not hops:
                status = "unparsed"
            else:
                summary.update(max_hops=5, probes_per_hop=1, timeout_seconds=1,
                               hops=[{"hop": int(number), "result": body.strip()} for number, body in hops])
                summary["reached_destination"] = any(
                    parameters["address"] in row["result"].split() for row in summary["hops"])
    envelope = normalization.response_envelope(
        "cisco_ios", status, [normalization.source_record(query, text, status)], identity_coverage=False)
    envelope["coverage"]["complete"] = status == "ok"
    return {"probe": summary, "normalized": envelope}


def _ios_xe_ping(lines, destination, source_interface, vrf):
    if len(lines) < 3:
        return None
    sent = _IOS_XE_PING_SENT.fullmatch(lines[0])
    total = _IOS_XE_PING_TOTAL.fullmatch(lines[-1])
    if not sent or not total or sent[1] != "5" or sent[3] != "1" or ipaddress.ip_address(sent[2]) != destination:
        return None
    replies = lines[1:-1]
    source = None
    prefix = "Packet sent with a source address of "
    if replies[0].startswith(prefix):
        address, _, zone = replies[0].removeprefix(prefix).partition("%")
        source = ipaddress.ip_address(address)
        if source.version != destination.version or (zone and zone != vrf):
            return None
        replies = replies[1:]
    if source_interface and source is None:
        return None
    progress = "".join(replies)
    received = progress.count("!")
    if (not re.fullmatch(r"[!.UQM?&]{5}", progress)
            or (int(total[1]), int(total[2]), int(total[3])) != (received * 20, received, 5)):
        return None
    return {"sent": 5, "received": received, "loss_percent": 100 - received * 20,
            "reachable": received > 0, "timeout_seconds": 1,
            **({"source_address": str(source)} if source is not None else {})}


def _ios_xe_trace(lines, destination):
    header = "Tracing the route to "
    if not lines or not lines[0].startswith(header) or ipaddress.ip_address(lines[0][len(header):]) != destination:
        return None
    rows = lines[1:]
    if rows and rows[0] == "VRF info: (vrf in name/id, vrf out name/id)":
        rows = rows[1:]
    exhausted = bool(rows and rows[-1] == "Destination not found inside max hopcount diameter.")
    if exhausted:
        rows = rows[:-1]
    hops = []
    destination_replied = False
    for number, row in enumerate(rows, 1):
        hop = _IOS_XE_TRACE_HOP.fullmatch(row)
        if not hop or int(hop[1]) != number or destination_replied:
            return None
        if hop[3]:
            address = ipaddress.ip_address(hop[3])
            if address.version != destination.version:
                return None
            destination_replied = address == destination
        measured = {"hop": number, "result": hop[2]}
        if hop[4]:
            measured["mpls_labels"] = [int(label) for label in hop[4].split("/")]
        hops.append(measured)
    if not hops or (exhausted and (destination_replied or len(hops) != 5)):
        return None
    # The verified EXEC prompt also ends traces to a target that replies from another address.
    ended_early = len(hops) < 5 and hops[-1]["result"] != "*"
    if len(hops) < 5 and not ended_early:
        return None
    return {"max_hops": 5, "probes_per_hop": 1, "timeout_seconds": 1,
            "hops": hops, "reached_destination": destination_replied or ended_early,
            "destination_replied": destination_replied}


def _ios_xe_probe_result(query, text, parameters, state):
    destination = ipaddress.ip_address(parameters["address"])
    source = parameters.get("source")
    vrf = parameters.get("vrf")
    measurement = None
    if state == "ok":
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if lines and lines[0] == "Type escape sequence to abort.":
            lines.pop(0)
            try:
                measurement = (_ios_xe_ping(lines, destination, source, vrf) if query.startswith("ping")
                               else _ios_xe_trace(lines, destination))
            except ValueError:  # The device printed a malformed address.
                pass
        if measurement is None:
            state = "unparsed"
    envelope = normalization.response_envelope(
        "cisco_xe", state, [normalization.source_record(query, text, state)], identity_coverage=False,
    )
    envelope["coverage"]["complete"] = measurement is not None
    if measurement is None:
        return {"ok": False, "complete": False, "normalized": envelope, "error_code": "incomplete_output",
                "error": "The device did not return a complete, recognized probe result"}
    return {"probe": {"destination": str(destination), "source_interface": source, "vrf": vrf, **measurement},
            "normalized": envelope}


def _ios_routing_read(query, text, parameters, state, platform="cisco_ios"):
    if platform == "cisco_ios" and query in _IOS_PROBES:
        return _ios_probe_result(query, text, parameters, state)
    from .triage_routing import ios_read
    return ios_read(query, text, parameters, state, platform)


def _optics_payload(platform, query, text, parameters, capture_state):
    from . import optics
    return optics_payload(optics.payload(platform, query, text, parameters), capture_state)


def _normalized_identity(auth, profile, rc, output):
    command = READ_QUERIES[profile]["version"].command
    warnings = ["exit_status_250"] if normalization.exos_exit_250(profile, rc, output, command=command) else []
    sources = [normalization.source_record("version", output, normalization.output_status(output, rc=rc, profile=profile, command=command))]
    try:
        record = normalization.parse_identity(profile, output, warnings)
    except normalization.IdentityError as exc:
        return normalization.response_envelope(profile, "unparsed", sources, warnings=[exc.reason])
    for query in normalization.identity_supplements(profile):
        if query not in auth.enabled_queries:
            # Only queries the operator enabled for this target are ever run.
            warnings.append("identity_source_" + query + "_not_enabled")
            continue
        try:
            code, raw = read_from_device(auth, profile, READ_QUERIES[profile][query].command)
            clean = _redact_output(raw, auth)
            source_state = normalization.output_status(clean, rc=code, truncated=len(clean.encode("utf-8")) > _SSH_CAPTURE_MAX_BYTES, profile=profile, command=READ_QUERIES[profile][query].command)
            sources.append(normalization.source_record(query, clean, source_state))
            if source_state == "ok":
                normalization.supplement_identity(record, query, clean)
            else:
                warnings.append("identity_source_" + query + "_" + source_state)
        except normalization.IdentityError:
            warnings.append("identity_source_" + query + "_ambiguous")
        except Exception as exc:
            source_state = _transport_status(exc)
            sources.append(normalization.source_record(query, "", source_state))
            warnings.append("identity_source_" + query + "_" + source_state)
    missing = [field for field in normalization.IDENTITY_FIELDS if record[field] is None]
    warnings.extend("identity_missing_" + field for field in missing)
    # A failed supplement is reported in sources[].status and warnings; it never
    # overwrites the state of the successful version read.
    return normalization.response_envelope(profile, "unparsed" if missing else "ok", sources, identity=record, warnings=warnings)


# ExtremeXOS / Switch Engine traceroute has no hop limit or probe wait (33.7.1 command reference: vr, ttl, from,
# port, icmp; measured on 33.7.1.6-patch1-32: `ttl N` sets the first hop and the trace still runs to hop 30). A
# destination or path that does not answer prints 30 lines of `*` in about 100 seconds, beyond the read deadline.
_EXOS_TRACEROUTE_QUERIES = frozenset({"traceroute", "traceroute_source"})
_EXOS_TRACEROUTE_TIMEOUT = (
    "The traceroute did not finish before the Helper read deadline (60 seconds): Switch Engine traces up to 30 hops "
    "with three probes per hop and has no option to limit the hops or the wait, so a destination or path that does "
    "not answer traceroute takes about 100 seconds. When other queries of this target answer, SSH and reachability "
    "are not the cause; check the path with ping or trace an address that answers")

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


def _adc_certificate_inventory(auth, platform, query, parameters, offset, max_bytes, content_sha256):
    from netops_core import api
    from . import plugin_host
    from .proxy_sanitize import sanitize_object

    def verified_read(target, family, command):
        try:
            return _verified_read(target, family, command)
        except _ProductIdentityError as refused:
            raise api.Unparsed(str(refused)) from None

    services = plugin_host.capability("fortiadc_catalogue.CertificateServices", "fortiadc")(
        validate_pagination=_validate_pagination, ssh_read_state=_ssh_read_state,
        operation=lambda: _fortinet_operation(auth), read_failure=_read_failure, verified_read=verified_read,
        cli_refused=_cli_refused, login=lambda client: client.login(auth.login, auth.secret),
        observe=firmware_warnings.observe, now=lambda: datetime.now(timezone.utc),
        sanitize_entries=lambda entries, session: sanitize_object(
            entries, (*auth.secrets, session.token, *session.cookies.values())),
        config_firmware_fields=_config_firmware_fields)
    return plugin_host.plugin_call("fortiadc_catalogue.certificate_inventory", "fortiadc", dict(
        auth=auth, platform=platform, query=query, parameters=parameters, offset=offset, max_bytes=max_bytes,
        content_sha256=content_sha256), services=services)


def _fabric_engine_capture(auth, query, command, parameters):
    """Use one pinned ACLI session with device identity and same-account capability evidence."""
    fabric_engine = plugin_host.xt_layer("identity.fabric_engine")
    fabric_engine_ssh = plugin_host.xt_layer("identity.fabric_engine_ssh")
    fabric_engine_reads = plugin_host.xt_layer("read.fabric_engine_reads")
    catalog = plugin_host.xt_layer("read.query_catalog.catalog_fabric_engine")

    profile = fabric_engine.PLATFORM
    envelope = normalization.response_envelope(profile, "incomplete", [], identity_coverage=False)
    identity = None
    text, rows, unknown = "", [], []
    rc = None
    failure = {}
    attempted = query
    software_read = False

    def send(shell, name, acl, *, redact=True, parameters=None):
        nonlocal attempted, software_read
        attempted = name
        _read_timeout(_SSH_READ_TIMEOUT_SECONDS)
        _charge_command()
        answer = shell.run(acl)
        if acl == fabric_engine.SOFTWARE:
            software_read = True
        output = answer.stdout.decode("utf-8", errors="replace").replace("\x07", "")
        state = fabric_engine_reads.read_state(answer, name, output, parameters or {})
        if redact:
            safe, projection = fabric_engine_reads.project(name, output, state)
            evidence_state = "incomplete" if state == "ok" and projection.get("details_withheld") else state
            evidence(name, acl, answer, _redact_output(safe, auth), evidence_state)
        return answer, output, state

    def evidence(name, acl, answer, safe, state):
        source = normalization.source_record(name, safe, state)
        source.update(command=_redact_output(acl, auth), transport="pty", pager_pages=answer.pages,
                      started_at=answer.started_at, finished_at=answer.finished_at)
        envelope["sources"].append(source)

    try:
        address = _resolve_target_ipv4(auth)[0]
        device = SimpleNamespace(platform=profile, host_key_fingerprint=auth.host_key_fingerprint,
                                 host_key=auth.host_key, legacy_ssh=auth.legacy_ssh)
        with ExitStack() as stack:
            stack.enter_context(_paced_connection(address, auth.port, profile))
            timeout = _read_timeout(_SSH_READ_TIMEOUT_SECONDS)
            shell = stack.enter_context(fabric_engine_ssh.open_session(
                device, DeviceCredential(auth), address=address, port=auth.port, login=auth.login,
                connect_timeout_seconds=min(timeout, 20.0), timeout_seconds=timeout,
                idle_timeout_seconds=min(timeout, 10.0), capture_max_bytes=_SSH_CAPTURE_MAX_BYTES,
            ))
            if (budget := _active_read_budget()) is not None:
                budget.sessions += 1
            version, description, version_status = send(shell, "version", fabric_engine.SYS_INFO)
            identity = fabric_engine.identity(description) if version_status == "ok" else None
            if identity is None:
                envelope.update(status="unparsed" if version_status == "ok" else version_status)
                envelope["warnings"].append("identity_unverified")
            elif query == "version":
                safe, projection = fabric_engine_reads.project("version", description, version_status)
                text, rc = _redact_output(safe, auth), version.rc
                _, _, coverage, state = fabric_engine_reads.analyze(query, text, version_status, {}, projection,
                                                                   normalize_mac=normalization.normalize_mac)
                envelope.update(status=state, coverage=coverage)
            else:
                attempted = "enable"
                _charge_command()
                if shell.enable().mode != "privileged_exec":
                    raise core_session.SessionError("Fabric Engine did not enter privileged EXEC", code="enable_refused")
                _, flags, flags_state = send(shell, "boot_flags", fabric_engine.BOOT_FLAGS)
                try:
                    account_command = fabric_engine.account_query(auth.login)
                except ValueError:
                    accounts, accounts_state = "", "unsupported"
                else:
                    _, accounts, accounts_state = send(shell, "account", account_command)
                capabilities = fabric_engine.capabilities(None, flags if flags_state == "ok" else None,
                                                          login=auth.login,
                                                          accounts=accounts if accounts_state == "ok" else None)
                envelope["capabilities"] = {"role": capabilities.role, "security_mode": capabilities.security_mode}
                if capabilities.security_mode not in {"classic", "unknown"} or capabilities.role in {
                    "admin", "priv", "operator", "security", "auditor"
                }:
                    envelope.update(status="unsupported")
                    envelope["warnings"].append("enhanced_security_mode_unsupported")
                elif auth.account_role == "read-only" and capabilities.role not in {"ro", None}:
                    envelope.update(status="permission_denied")
                    envelope["warnings"].append("enrolled_read_only_role_mismatch")
                elif query in catalog.SNAPSHOT_QUERIES and (capabilities.security_mode != "classic"
                                                    or capabilities.role not in {"rw", "rwa"}):
                    envelope["warnings"].append("snapshot_role_or_mode_unverified")
                elif capabilities.role is None:
                    envelope["warnings"].append("account_role_unverified")
                else:
                    answer, output, state = send(shell, query, command, redact=False, parameters=parameters)
                    rc = answer.rc
                    safe, projection = fabric_engine_reads.project(query, output, state)
                    text = (redact_device_log(safe, _redaction_secret_forms(auth), platform=profile)
                            if is_log_query(profile, query) else _redact_output(safe, auth))
                    if len(text.encode("utf-8")) > _SSH_CAPTURE_MAX_BYTES:
                        text, state = "", "truncated"
                    rows, unknown, coverage, state = fabric_engine_reads.analyze(
                        query, text, state, parameters, projection, normalize_mac=normalization.normalize_mac)
                    envelope.update(status=state, coverage=coverage)
                    evidence(query, command, answer, text, state)
                    if capabilities.security_mode == "unknown":
                        envelope["warnings"].append("security_mode_unverified")
                        envelope["coverage"]["authorization_verified"] = False
                    else:
                        envelope["coverage"]["authorization_verified"] = True
                    if query == "software" and state == "ok":
                        identity = fabric_engine.identity(description, output)
            if identity is not None and query != "software":
                _, software, software_status = send(shell, "software", fabric_engine.SOFTWARE)
                if software_status == "ok":
                    identity = fabric_engine.identity(description, software)
                else:
                    envelope["warnings"].append("software_source_" + software_status)
            attempted = "logout"
    except (*_TRANSPORT_EXCEPTIONS, TimeoutError) as exc:
        code = getattr(exc, "code", None)
        mapped = _transport_error_code(exc)
        state = ("incomplete" if code == "incomplete_output" else
                 "permission_denied" if code in {"enable_auth_required", "enable_refused"} else _transport_status(exc))
        envelope["sources"].append(normalization.source_record(attempted, "", state))
        if attempted in {"software", "logout"} and (text or envelope["status"] in {"empty", "not_applicable"}):
            envelope["warnings"].append(attempted + "_source_" + state)
        else:
            envelope["status"] = state
            failure = {"error_code": code} if state in {"incomplete", "permission_denied"} else _transport_failure(mapped, auth)
    if software_read:
        firmware_warnings.observe_fabric_engine(auth.alias, identity)
    if identity is not None:
        envelope["identity"] = {
            "hostname": None, "model": _redact_output(identity.model, auth), "serial_number": None,
            "os_version": identity.version, "uptime": None,
            "build": _redact_output(identity.build, auth) if identity.build else None,
        }
        envelope["firmware_support"] = identity.firmware_support()
        if query == "version":
            if identity.build is None and envelope["status"] == "ok":
                envelope["status"] = "incomplete"
            envelope["coverage"].update(
                complete=envelope["status"] == "ok",
                parsed_fields=["model", "os_version"] + (["build"] if identity.build else []),
                missing_fields=[] if identity.build else ["build"],
            )
    return text, rc, rows, unknown, envelope, failure


def _fabric_engine_ssh_read(auth, query, parameters, offset, max_bytes, content_sha256):
    profile, command, key = _ssh_read_state(auth, "fabric_engine", query, parameters)
    offset, max_bytes = _validate_pagination(offset, max_bytes)
    if offset:
        if not _named_snapshot(content_sha256):
            raise _pagination_refused(_SSH_SNAPSHOT_UNNAMED)
        key = (*key, content_sha256)
        with _SSH_CACHE_LOCK:
            capture = _SSH_PAGE_CACHE.get(key)
        cached = _load_continuation(key, auth, device_log=is_log_query(profile, query))
        if cached is None or capture is None:
            raise _pagination_refused(_SSH_SNAPSHOT_EXPIRED)
        rc, text = cached
        envelope, failure = capture[4], capture[5] or {}
    else:
        text, rc, _, _, envelope, failure = _fabric_engine_capture(auth, query, command, parameters or {})
    page = _page_text(text, offset, max_bytes, whole_lines=True)
    if page["next_offset"] is not None and not offset:
        _store_cached_ssh_output((*key, page["content_sha256"]), rc, text, auth.redaction_secrets,
                                 normalized=envelope, labels=failure)
    state = envelope["status"]
    page["complete"] = page["complete"] and envelope["coverage"]["complete"]
    return {"ok": state in {"ok", "empty", "not_applicable"}, "target": auth.alias, "platform": profile,
            "query": query, "transport": "pty", "device_output_trust": "untrusted", "status": state,
            "rc": rc, "normalized": envelope, "pagination_source": "cached" if offset else "fresh",
            **page, **failure}


def _fabric_engine_table(auth, table, query, command, parameters):
    if query is None:
        envelope = normalization.response_envelope("fabric_engine", "unsupported", [], identity_coverage=False)
        return {"ok": False, "table": table, "records": [], "unparsed": [], **envelope}
    _, _, rows, unknown, envelope, failure = _fabric_engine_capture(auth, query, command, parameters)
    return {"ok": envelope["status"] in {"ok", "empty", "not_applicable"}, "table": table,
            "records": rows, "unparsed": unknown, **envelope, **failure}


def _zoneflex_capture(auth, query, command):
    from netops_core import ruckus_zoneflex, ruckus_zoneflex_ssh, tested
    from . import zoneflex_reads
    from .query_catalog import ruckus_zoneflex as queries
    from .sanitize_ruckus import redact_zoneflex_security, ruckus_config_allowlist

    profile = ruckus_zoneflex.PLATFORM
    sources, issues, chunks = [], [], []
    firmware, identity = None, None
    rows, attempted, capture_bytes = [], "login", 0
    stopped = False

    def evidence(cli, output, state, *, answer=None, snmp_projection=False):
        nonlocal capture_bytes, stopped
        security_read = queries.SECURITY_READ.fullmatch(cli) is not None
        if security_read:
            safe = redact_zoneflex_security(output, _redaction_secret_forms(auth))
        elif snmp_projection:
            safe = ruckus_config_allowlist(output, _redaction_secret_forms(auth))
        else:
            safe = _redact_output(output, auth)
        body = safe if security_read else safe.rstrip()
        chunk = f"{cli}\n{body}" + ("" if body.endswith("\n") else "\n")
        capture_bytes += len(chunk.encode("utf-8"))
        if capture_bytes > _SSH_CAPTURE_MAX_BYTES:
            stopped = True
            safe, state = "", "truncated"
        else:
            chunks.append(chunk)
        source = normalization.source_record(query, safe, state)
        source.update(command=cli, transport="pty")
        if answer is not None:
            source.update(started_at=answer.started_at, finished_at=answer.finished_at)
        sources.append(source)
        return safe

    def read(cli):
        nonlocal attempted, stopped
        if stopped:
            return None
        attempted = cli
        try:
            timeout = _read_timeout(_SSH_READ_TIMEOUT_SECONDS)
            _charge_command()
            answer = shell.run(cli, additional_read=queries.SECURITY_READ.fullmatch, timeout_seconds=timeout)
        except _TRANSPORT_EXCEPTIONS as exc:
            state = _transport_status(exc)
            evidence(cli, "", state)
            sources[-1].update(_transport_failure(_transport_error_code(exc), auth))
            stopped = True
            return None

        output = answer.stdout.decode("utf-8", "replace")
        if answer.refusal == "not_applicable":
            evidence(cli, output, "not_applicable", answer=answer)
            return None
        if answer.refusal:
            state = normalization.output_status(output, rc=answer.rc)
            evidence(cli, "", "permission_denied" if state == "permission_denied" else "unsupported", answer=answer)
            return None
        if not answer.complete or answer.rc or normalization.output_status(output) == "truncated":
            evidence(cli, "", "truncated", answer=answer)
            stopped = True
            return None
        if cli == queries.SNMP:
            fields, unknown = zoneflex_reads.project_snmp(output)
            evidence(cli, "".join(f"{key}: {value}\n" for key, value in fields.items()),
                     "unparsed" if unknown else "ok", answer=answer, snmp_projection=True)
            return fields if not stopped else None
        if not output.strip():
            state = "empty" if cli.startswith("get station ") else "unparsed"
        else:
            state = "ok"
        safe = evidence(cli, output, state, answer=answer)
        return safe if not stopped else None

    try:
        address = _resolve_target_ipv4(auth)[0]
        device = SimpleNamespace(platform=profile, host_key_fingerprint=auth.host_key_fingerprint,
                                 host_key=auth.host_key)
        with _paced_connection(address, auth.port, profile):
            timeout = _read_timeout(_SSH_READ_TIMEOUT_SECONDS)
            with ruckus_zoneflex_ssh.open_session(
                device, DeviceCredential(auth), address=address, port=auth.port, login=auth.login,
                connect_timeout_seconds=min(timeout, 20.0), timeout_seconds=timeout,
                idle_timeout_seconds=min(timeout, 15.0), capture_max_bytes=_SSH_CAPTURE_MAX_BYTES,
            ) as shell:
                attempted = queries.VERSION
                _charge_command()
                found = shell.inspect_identity()
                if found is None:
                    firmware_warnings.observe(auth.alias, profile)
                    evidence(queries.VERSION, "", "unparsed")
                    issues.append("identity_unverified")
                else:
                    firmware_warnings.observe(auth.alias, profile, found.version, found.model)
                    evidence(queries.VERSION, f"Ruckus {found.model}\nVersion: {found.version}\n", "ok")
                    firmware = tested.support(profile, found.version, tested.RUCKUS_ZONEFLEX_CORE_BUILDS, model=found.model)
                    if query == "system_info":
                        identity = zoneflex_reads.system_info(found, read, issues)
                        if identity["serial_number"] is not None:
                            identity["serial_number"] = _redact_output(identity["serial_number"], auth)
                if found is not None and query != "system_info":
                    rows = zoneflex_reads.PARSERS[query](command, read, issues)
                attempted = "logout"
    except _TRANSPORT_EXCEPTIONS as exc:
        evidence(attempted, "", _transport_status(exc))
        sources[-1].update(_transport_failure(_transport_error_code(exc), auth))

    # A parser may have usable rows even when one supporting source failed.
    for source in sources:
        if source["command"] in issues and source["status"] == "ok":
            source["status"] = "unparsed"
    failure = next((source for source in sources if source["status"] not in {"ok", "empty", "not_applicable"}), None)
    if failure is not None:
        status = "incomplete" if rows or identity else failure["status"]
    elif issues or (identity is not None and identity["serial_number"] is None):
        status = "incomplete"
    else:
        status = "empty" if query == "clients" and not rows else "ok"
    envelope = normalization.response_envelope(
        profile, status, sources, identity=identity, identity_coverage=query == "system_info",
        warnings=list(dict.fromkeys(issues)),
    )
    if query != "system_info":
        envelope.update(table=zoneflex_reads.TABLES[query], records=rows)
        envelope["coverage"]["complete"] = status in {"ok", "empty"}
    if firmware is not None:
        envelope["firmware_support"] = firmware
    errors = {key: failure[key] for key in ("error_code", "error") if failure is not None and key in failure}
    return "".join(chunks), envelope, errors


def _zoneflex_ssh_read(auth, query, parameters, offset, max_bytes, content_sha256):
    profile, command, key = _ssh_read_state(auth, "ruckus_zoneflex", query, parameters)
    scoped_redaction = _label_preserving_ssh_read(profile, query)
    offset, max_bytes = _validate_pagination(offset, max_bytes)
    if offset:
        if not _named_snapshot(content_sha256):
            raise _pagination_refused(_SSH_SNAPSHOT_UNNAMED)
        key = (*key, content_sha256)
        cached = _load_continuation(key, auth, known_secrets_only=scoped_redaction)
        with _SSH_CACHE_LOCK:
            capture = _SSH_PAGE_CACHE.get(key)
        if cached is None or capture is None:
            raise _pagination_refused(_SSH_SNAPSHOT_EXPIRED)
        _, text = cached
        envelope, errors = capture[4], capture[5] or {}
    else:
        text, envelope, errors = _zoneflex_capture(auth, query, command)

    page = _page_text(text, offset, max_bytes, whole_lines=True)
    status = envelope["status"]
    ok = status in {"ok", "empty", "not_applicable"}
    rc = 0 if ok else 1
    if ok and page["next_offset"] is not None and not offset:
        _store_cached_ssh_output((*key, page["content_sha256"]), rc, text, auth.redaction_secrets,
                                 normalized=envelope, labels=errors)
    page["complete"] = page["complete"] and envelope["coverage"]["complete"]
    return {"ok": ok, "target": auth.alias, "platform": profile, "query": query, "rc": rc,
            "transport": "pty", "device_output_trust": "untrusted", "status": status, "normalized": envelope,
            **({"redaction_version": RUCKUS_REDACTION_VERSION} if scoped_redaction else {}),
            "pagination_source": "cached" if offset else "fresh", **page, **errors}


@_audit_device_call
def ssh_read(
    auth: TargetAuth, platform: str, query: str, parameters: dict[str, str] | None,
    offset: int, max_bytes: int, content_sha256: str | None = None,
) -> dict[str, Any]:
    from .read_policy import is_private_table_query
    profile = normalize_platform(platform)
    if profile in {"fabric_engine", "ruckus_zoneflex"}:
        token = _SSH_READ_DEADLINE.set(time.monotonic() + _SSH_READ_CALL_SECONDS)
        try:
            if profile == "ruckus_zoneflex":
                return _zoneflex_ssh_read(auth, query, parameters, offset, max_bytes, content_sha256)
            return _fabric_engine_ssh_read(auth, query, parameters, offset, max_bytes, content_sha256)
        finally:
            _SSH_READ_DEADLINE.reset(token)
    if is_private_table_query(normalize_platform(platform), query):
        raise PolicyScopeError("the query is reserved for its qualified normalized table")
    if platform == "fortiadc" and query == "certificate_inventory":
        return _adc_certificate_inventory(auth, platform, query, parameters, offset, max_bytes, content_sha256)
    token = _SSH_READ_DEADLINE.set(time.monotonic() + _SSH_READ_CALL_SECONDS)
    try:
        result = _ssh_read(auth, platform, query, parameters, offset, max_bytes, content_sha256)
    finally:
        _SSH_READ_DEADLINE.reset(token)
    if platform == "fortiadc" and query in ("slb_vs_overview", "slb_rs_stat"):
        from . import plugin_host
        result = plugin_host.plugin_call("fortiadc_catalogue.ssh_statistics", "fortiadc", dict(
            platform=platform, query=query, parameters=parameters, offset=offset, result=result))
    capture_state = result.pop("_capture_state", None)
    exit_warnings = result.pop("_warnings", [])
    if result["platform"] not in normalization.IDENTITY_PROFILES:
        return result
    if "normalized" not in result:
        body = result.get("untrusted_device_output", "")
        if result.get("status") in normalization.RESULT_STATES:
            state = result["status"]
        elif result.get("reason", "").startswith("identity_"):
            reason = result["reason"].removeprefix("identity_")
            state = reason if reason in normalization.RESULT_STATES else "unparsed"
        elif "error_code" not in result and not result["ok"]:
            state = "timeout" if "timed out" in result.get("error", "").lower() or "timeout" in result.get("error", "").lower() else "truncated" if "safety cap" in result.get("error", "") else "transport_error"
        else:
            # The state describes the whole capture, not the returned page.
            state = capture_state or normalization.output_status(body, rc=result.get("rc"), profile=result["platform"],
                                                                  command=READ_QUERIES[result["platform"]][query].command.format_map(parameters or {}))
            if result.get("error_code") == "empty":
                state = "empty"
            elif (state == "transport_error" and result["platform"] == "exos" and not result["ok"]
                  and result.get("error_code") == "device_cli_error" and body.strip()):
                # EXOS answered and refused the command (rc 250, `Error: ...`); the transport worked.
                # Same status as the other CLI refusals that are no permission or unsupported command.
                state = "unparsed"
            elif not result["ok"] and state == "ok":
                state = "unparsed"
            elif result["ok"] and state == "ok":
                state = "unparsed"  # Raw catalogue output has no structured adapter yet.
        result["normalized"] = normalization.response_envelope(
            result["platform"], state,
            [normalization.source_record(query, body, state)] if body else [],
            warnings=([result["reason"]] if result.get("reason") else []) + exit_warnings,
            identity_coverage=query == "version",
        )
        if result["ok"] and state == "empty" and result["platform"] in {"cisco_ios", "cisco_xe", "exos"}:
            result["normalized"]["records"] = []
    elif exit_warnings:
        result["normalized"]["warnings"].extend(exit_warnings)
    if result.get("content_sha256") and result["normalized"]["identity"] is None and result["normalized"]["sources"]:
        result["normalized"]["sources"][0]["content_sha256"] = result["content_sha256"]
    result["status"] = result["normalized"]["status"]
    if result["platform"] == "cisco_nxos" and query in NXOS_MANAGEMENT_QUERIES:
        result["normalized"]["coverage"]["complete"] = result.get("complete", False)
    if result["platform"] in {"cisco_ios", "cisco_xe"} and query in IOS_MANAGEMENT_QUERIES:
        result["complete"] = result["ok"] and result.get("complete", False) and result["status"] in {
            "ok", "empty", "not_applicable",
        }
        result["normalized"]["coverage"]["complete"] = result["complete"] and not offset
    if result["platform"] == "cisco_nxos":

        if query in NXOS_QOS_HARDWARE_QUERIES:
            result["complete"] = result["normalized"]["coverage"]["complete"]
            if result["status"] in {"unsupported", "permission_denied", "transport_error"}:
                result["ok"] = False
    return result


def ssh_read_capture(
    auth: TargetAuth, platform: str, query: str, parameters: dict[str, str] | None, content_sha256: str,
) -> str | None:
    """The whole stored text of a paged ssh_read result, rechecked as for a continuation page; None when expired."""
    if not _named_snapshot(content_sha256):
        return None
    key = (*_ssh_read_state(auth, platform, query, parameters)[2], content_sha256)
    cached = _load_continuation(key, auth, device_log=is_log_query(normalize_platform(platform), query),
                                known_secrets_only=_label_preserving_ssh_read(platform, query))
    return None if cached is None else cached[1]


def _shell_services():
    """The per-call bindings of the plugin's CLI shell: this role's read timeout, command cost and refusal rules."""
    from . import plugin_host
    return plugin_host.capability("diagnostic_reads.ShellServices", "fortinet")(
        _overview_read_timeout, _charge_command, PlannedCostExceeded, _pty_body, _cli_refused)


def _FortiosDiagnosticShell(session, platform="fortinet", answer_refusal_raises=True):
    """The plugin's Fortinet CLI shell over `session`, bound to this role's services."""
    from . import plugin_host
    shell = plugin_host.capability("diagnostic_reads.shell", "fortinet")
    return shell(session, platform, answer_refusal_raises, services=_shell_services())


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


# wireless network services: the Unleashed identity the reads were checked on (R610, wireless inventory-wireless network services live runs).
TESTED_RUCKUS = (("r610", "%s build %s" % (wifi_parse.RUCKUS_R610_RELEASE, wifi_parse.RUCKUS_R610_BUILD)),)


def _read_ruckus_identity(auth, *, read=None):
    try:
        platform = auth.require_ssh_query("ruckus_unleashed", "system_info")
    except PolicyScopeError:
        return None, None
    command = READ_QUERIES[platform]["system_info"].command
    try:
        rc, output = (read or _verified_read)(auth, platform, command)
        if rc in (0, None) and not _cli_refused(platform, output, command=command):
            return wifi_parse.ruckus_identity(output if read is not None else _redact_output(output, auth))
    except Exception:
        if read is not None:
            raise
        # The optional identification read must not discard the main query response.
        pass
    return None, None


def _ruckus_firmware_fields(auth, model, version):
    from netops_core import tested
    support = tested.support("Ruckus Unleashed", version, TESTED_RUCKUS, model=model,
                             function="Ruckus Unleashed reads")
    if support["status"] == tested.UNKNOWN and "system_info" not in auth.enabled_queries:
        support["message"] = "Ruckus Unleashed identity was skipped because system_info is not enabled for this target."
    return _firmware_fields(support)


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


@_audit_device_call
def triage_health_read(auth: TargetAuth, platform: str, query: str,
                       parameters: dict[str, str] | None = None) -> dict[str, Any]:
    return _triage_read(auth, platform, query, parameters)


@_audit_device_call
def triage_flow_read(auth: TargetAuth, platform: str, query: str,
                     parameters: dict[str, str] | None = None) -> dict[str, Any]:
    # triage_flow checks its own flow values; the slot kinds are still validated by render_read_query, and the
    # values are added to the inventory for this one read only
    inventory = {name: tuple(values) for name, values in auth.read_inventory.items()}
    for name, slot in READ_QUERIES[platform][query].slots.items():
        inventory[slot.inventory] = (*inventory.get(slot.inventory, ()), (parameters or {}).get(name, ""))
    return _triage_read(auth, platform, query, parameters, inventory)


@_audit_device_call
def triage_vpn_read(auth: TargetAuth, platform: str, query: str,
                    parameters: dict[str, str] | None = None) -> dict[str, Any]:
    return _triage_read(auth, platform, query, parameters)


def _c9800_triage_read(auth, query, parameters=None):
    try:
        return triage_wifi_read(auth, "cisco_xe", query, parameters)
    except PolicyScopeError:
        return {"ok": False, "reason": "permission_denied"}


@_audit_device_call
def triage_wifi_read(auth: TargetAuth, platform: str, query: str,
                     parameters: dict[str, str] | None = None) -> dict[str, Any]:
    return _triage_read(auth, platform, query, parameters)


# The VDOM scope a FortiOS triage verified from its own system_status read (a holder per triage run).
_TRIAGE_SCOPE = ContextVar("helper_triage_scope", default=None)


def _triage_plan(name, **request):
    return plugin_host.plugin_call("triage_plan." + name, "fortinet", request)


def _bind_read_context(variable, value):
    token = variable.set(value)
    return lambda: variable.reset(token)


def _triage_read(auth: TargetAuth, platform: str, query: str,
                 parameters: dict[str, str] | None = None, inventory: Any = None) -> dict[str, Any]:
    from .read_policy import is_read_sequence, render_read_sequence

    normalized, command, _ = _ssh_read_state(auth, platform, query, parameters, inventory)
    holder = _TRIAGE_SCOPE.get()
    fortios = normalized == "fortinet"
    found = _triage_plan("scope_found", holder=holder, normalized=normalized, query=query) if fortios else None
    sequence = is_read_sequence(normalized, query)
    global_read = fortios and _triage_plan("global_context_read", found=found, query=query, sequence=sequence)
    membership = _membership_commands(auth, normalized, query, None) if fortios and not sequence else ()
    if fortios and _triage_plan("admin_refused", holder=holder, found=found, query=query, membership=membership,
                                refused_commands=_vdom_admin_refused_commands()):
        advice = plugin_host.capability("fortios_vdom.ADVICE", "fortinet", services=())
        code = plugin_host.capability("fortios_vdom.VDOM_ADMIN_GLOBAL", "fortinet", services=())
        return _triage_plan("vdom_admin_refusal", normalized=normalized, query=query, found=found,
                            global_read=global_read, error=advice[code])

    def commands():
        return render_read_sequence(normalized, query, parameters, _read_inventory(auth))[1]

    index, extras, context_read = None, (), False
    try:
        scoped = None
        if fortios:
            scoped = _triage_plan(
                "context_read", holder=holder, found=found, global_read=global_read, command=command,
                commands=commands, sequence=sequence, membership=membership,
                global_reader=lambda vdom: _global_context_read(auth, normalized, command, vdom),
                vdom_reader=lambda vdom, parts, extra: _vdom_context_read(
                    auth, normalized, vdom, parts, sequence=sequence, extra=extra))
        if scoped is not None:
            rc, output, index, extras, context_read = scoped
        elif sequence:
            rc, output = _sequence_read(auth, normalized, commands())
        else:
            rc, output = read_from_device(auth, normalized, command)
    except (plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()) if fortios else ()) as refused:
        return _triage_plan("refused_result", refused=refused, holder=holder, found=found,
                            normalized=normalized, query=query, global_read=global_read)
    except Exception as exc:
        code = _transport_cause(exc)
        if code is None:
            return {"ok": False, "platform": normalized, "query": query, "reason": "device_cli_error",
                    "error_code": "ssh_unavailable"}
        return {"ok": False, "platform": normalized, "query": query,
                "reason": "timeout" if code == "timeout" else "transport_error", **_transport_failure(code, auth)}
    if normalized == "ruckus_unleashed":
        from .sanitize import redact_ruckus_secrets
        output = redact_ruckus_secrets(output, _redaction_secret_forms(auth))
    if fortios:
        output = _triage_plan("redact_ipsec", normalized=normalized, query=query, output=output)
    cleaned = _redact_output(output, auth)
    if len(cleaned.encode("utf-8")) > _SSH_CAPTURE_MAX_BYTES:
        return {"ok": False, "platform": normalized, "query": query, "rc": rc, "reason": "truncated"}
    # The overview adapter may recognize an exact, measured device answer (feature absent or not
    # configured) in a refused capture; other triage results keep reporting only the reason.
    answer_text = {"text": cleaned} if _OVERVIEW_BUDGET.get() is not None else {}
    if normalized in JUNOS_PROFILES or normalized in {"cisco_ios", "cisco_xe", "cisco_nxos", "exos"}:
        state = normalization.output_status(cleaned, rc=rc, profile=normalized, command=command)
        if state in {"permission_denied", "truncated", "unsupported"}:
            return {"ok": False, "platform": normalized, "query": query, "rc": rc, "reason": state,
                    "error_code": state, **(answer_text if state == "unsupported" else {})}
    if normalized == "ruckus_unleashed" and rc in (0, None) and wifi_parse.RUCKUS_NOT_FOUND.search(cleaned):
        # wireless path: an object read of an absent client/AP/station is an answer for wifi_triage, not a failed read.
        return {"ok": True, "absent": True, "platform": normalized, "query": query, "rc": rc,
                "content_sha256": digest_text(cleaned), "total_bytes": len(cleaned.encode("utf-8")), "text": cleaned}
    if (rc not in (0, None) and not normalization.exos_exit_250(normalized, rc, cleaned, command)) or (
            _cli_refused(normalized, cleaned) if is_read_sequence(normalized, query)
            else _cli_refused(normalized, cleaned, command=command)):
        if normalized == "fortiadc" and _fortiadc_diagnose_refused(command, cleaned):
            return {"ok": False, "platform": normalized, "query": query, "rc": rc, "reason": "permission_denied",
                    "error_code": "permission_denied", "detail": "diagnose_not_permitted"}
        if normalized == "fortiadc" and auth.account_role == "read-only":
            with plugin_host.converting():
                exec_refused = plugin_host.read_catalogue().adc_interface_exec_refusal(command, cleaned) is not None
        else:
            exec_refused = False
        if exec_refused:
            return {"ok": False, "platform": normalized, "query": query, "rc": rc,
                    "reason": "permission_denied", "error_code": "permission_denied"}
        if fortios:
            refusal = _triage_plan("diagnose_refusal", normalized=normalized, query=query, rc=rc, command=command,
                                   cleaned=cleaned, found=found, index=index, global_read=global_read,
                                   in_context=context_read)
            if refusal is not None:
                return refusal
        return {"ok": False, "platform": normalized, "query": query, "rc": rc, "reason": "device_cli_error",
                **answer_text}
    if normalized == "fortinet" and query in wifi_parse.PARSERS:
        sequence_filter = render_read_sequence(normalized, query, parameters, _read_inventory(auth))[2] \
            if is_read_sequence(normalized, query) else {}
        if sequence_filter.get("mac_literal") and cleaned.strip():
            cleaned = wifi_parse.filter_events_by_mac(cleaned, sequence_filter["mac_literal"])[0]
        if query == "wifi_ap_status" and _OVERVIEW_BUDGET.get() is None:
            _remember_wtp_ids(auth, [item["serial"] for item in wifi_parse.summarize(query, cleaned)["records"]])
    derived_visibility.record(normalized, query, cleaned, parameters=parameters)
    fields = {}
    if fortios:
        owners = _triage_plan("vdom_owners", extras=extras, redact=lambda text: _redact_output(text, auth),
                              refused_text=lambda text: _cli_refused(normalized, text))
        fields = _triage_plan("vdom_result_fields", found=found, query=query, index=index,
                              global_read=global_read, in_context=context_read, owners=owners)
    return {"ok": True, "platform": normalized, "query": query, "rc": rc, **fields,
            "content_sha256": digest_text(cleaned), "total_bytes": len(cleaned.encode("utf-8")), "text": cleaned}


def _scoped_triage(auth: TargetAuth, tool: str, read, execute) -> dict[str, Any]:
    return _triage_plan("scoped_triage", alias=auth.alias, inventory=auth.read_inventory, tool=tool,
                        read=read, execute=execute, bind=lambda holder: _bind_read_context(_TRIAGE_SCOPE, holder),
                        vantage=lambda name: _triage_vantage(auth, name))


def _triage_services(auth):
    return dict(alias=auth.alias, scope_error=PolicyScopeError, steps=progress.Steps,
                scoped=lambda tool, read, execute: _scoped_triage(auth, tool, read, execute),
                run_triage=lambda run, read, tool: _run_triage(auth, run, read, tool),
                clock=lambda: datetime.now(timezone.utc))


# Where a triage observes from: the CLI of the target itself. It sends no probe packet, so its facts are what
# the device reports; a client-side test (traffic through a virtual server, a tunnel or a route) is separate.
_TRIAGE_VANTAGE = {
    "triage_health": ("device_cli_read", "the status, resources, sessions, HA and routing summaries the FortiGate reports",
                      "traffic of a client and the path beyond the firewall"),
    "triage_health_ios": ("device_cli_read", "IOS uptime, CPU, memory, environment and NTP",
                          "client traffic and the path beyond the device"),
    "triage_health_xe": ("device_cli_read", "IOS XE uptime, CPU, memory, platform resources, environment and NTP",
                         "client traffic and the path beyond the device"),
    "triage_health_nxos": ("device_cli_read", "NX-OS uptime, CPU, memory, module, environment and NTP state",
                           "client traffic and the path beyond the device"),
    "triage_health_exos": ("device_cli_read", "Switch Engine switch state, CPU, memory, hardware, stacking, MLAG and NTP",
                           "client traffic and the path beyond the switch"),
    "triage_health_ruckus": ("device_cli_read", "Unleashed controller memory, AP roles, radios, wired links and mesh topology",
                             "traffic from clients and the path beyond the AP"),
    "triage_routing": ("device_cli_read", "the route lookup, routing table and neighbour state of the FortiGate",
                       "packets on the path; ping and traceroute are separate fortios_diagnostics calls"),
    "triage_vpn": ("device_cli_read", "the IPsec tunnel state, its routes and IKE error counters of the FortiGate",
                   "data flow through the tunnel; an established SA is not proof of traffic"),
    "triage_flow": ("device_cli_lookup", "the routes, the policy lookup and the sessions of the FortiGate",
                    "the packet itself; the lookup sends none"),
    "wifi_triage": ("device_cli_read", "wireless events, access point and radio state reported by the FortiGate",
                    "the switch port behind the access point"),
    "wifi_triage_ruckus": ("device_cli_read", "client, access point, WLAN and performance data reported by Ruckus Unleashed",
                           "the switch port behind the access point"),
    "triage_slb": ("device_cli_read", "the configuration and runtime state the FortiADC reports for the virtual server, "
                   "its pool, members, health checks and profiles",
                   "whether new client connections pass through the virtual server; test that from a client"),
}


def _triage_vantage(auth: TargetAuth, tool: str) -> dict[str, Any]:
    if tool in {"wifi_triage", "triage_health"} and auth.ssh_platform == "ruckus_unleashed":
        tool += "_ruckus"
    if tool == "triage_health" and auth.ssh_platform in {"cisco_ios", "cisco_xe", "cisco_nxos"}:
        tool += "_" + auth.ssh_platform.removeprefix("cisco_")
    if tool == "triage_health" and auth.ssh_platform == "exos":
        tool += "_exos"
    kind, sees, does_not_see = _TRIAGE_VANTAGE[tool]
    if auth.ssh_platform in JUNOS_PROFILES:
        if tool == "triage_health":
            sees = "Junos routing-engine resources, environment, active alarms and NTP state"
            does_not_see = "client traffic and the path beyond the device"
        elif tool == "triage_routing":
            sees = "Junos active routes for the selected address and reported OSPF and BGP neighbor state"
            does_not_see = "packets on the path"
    return {"kind": kind, "device": auth.alias, "packets_sent": False, "sees": sees, "does_not_see": does_not_see}


def _run_triage(auth, run, read, tool, *, identity_query="system_status"):
    """Keep transport failures distinct from an unreadable identity or scope, without losing partial facts."""
    from .triage_health import UnsupportedPlatform
    failures = []

    def checked(query, *args):
        answer = read(query, *args)
        transport = answer.get("error_code") in _TRANSPORT_ERROR_CODES
        if not answer.get("ok") and (query == identity_query or transport or answer.get("error_code") == "ssh_unavailable"):
            failures.append({"step": query, "reason": answer.get("reason", "device_cli_error"),
                             "error_code": answer.get("error_code", answer.get("reason", "device_cli_error")),
                             **({"error": answer["error"]} if transport else {})})
        return answer

    try:
        result = run(checked)
    except (UnsupportedPlatform, api.UnsupportedPlatform) as refused:
        if not failures:
            # A model or build outside the tested ones is not refused (firmware_support); what remains
            # is an unreadable identity, another product or a scope limit, named by the triage itself.
            reason = str(refused).split(": ", 1)[-1]
            return {"ok": False, "target": auth.alias, "error_code": "config_platform_not_supported",
                    "failed_step": identity_query,
                    "error": "The triage was not run: " + reason + "; nothing past the identity read was read",
                    "missing": [{"step": identity_query, "reason": "unsupported"}], "verdict": "incomplete",
                    "vantage": _triage_vantage(auth, tool)}
        result = {"missing": failures, "verdict": "incomplete"}
    if failures:
        result.update(error_code=failures[0]["error_code"], failed_step=failures[0]["step"])
        if failures[0]["step"] == identity_query:
            result.update(ok=False, error=failures[0].get(
                "error", "Triage read failed; inspect missing steps and check SSH access, account permissions and target scope"))
    result.setdefault("vantage", _triage_vantage(auth, tool))
    return {"target": auth.alias, **result}


@_audit_device_call
def triage_health(auth: TargetAuth) -> dict[str, Any]:
    from datetime import datetime, timezone
    from . import triage_health as triage
    if auth.ssh_platform in JUNOS_PROFILES:
        return _junos_triage(auth, "triage_health", lambda read: triage.run_junos(
            auth.ssh_platform, read, lambda: datetime.now(timezone.utc)), total=6)
    if auth.ssh_platform == "ruckus_unleashed":
        steps = progress.Steps("triage_health", total=5)

        def read_ruckus(query: str) -> dict[str, Any]:
            try:
                return triage_health_read(auth, "ruckus_unleashed", query)
            finally:
                steps.read(query)

        result = triage.run_ruckus(read_ruckus, lambda: datetime.now(timezone.utc), auth.enabled_queries)
        return {"target": auth.alias, "vantage": _triage_vantage(auth, "triage_health"), **result}
    if auth.ssh_platform in {"cisco_ios", "cisco_xe", "cisco_nxos", "exos"}:
        profile = auth.ssh_platform
        queries = {
            "cisco_ios": triage.IOS_HEALTH_QUERIES,
            "cisco_xe": triage.XE_HEALTH_QUERIES,
            "cisco_nxos": triage.NXOS_HEALTH_QUERIES,
            "exos": triage.EXOS_HEALTH_QUERIES,
        }[profile]
        check_ha = profile == "cisco_xe" and any(query in auth.enabled_queries for query in triage.C9800_HA_QUERIES)
        steps = progress.Steps("triage_health", total=len(queries) + (len(triage.C9800_HA_QUERIES) if check_ha else 0))

        def read_profile(query):
            try:
                return triage_health_read(auth, profile, query)
            except PolicyScopeError:
                return {"ok": False, "reason": "permission_denied"}
            finally:
                steps.read(query)

        clock = lambda: datetime.now(timezone.utc)
        if profile == "cisco_nxos":
            run = lambda read: triage.run_nxos(read, clock)
        elif profile == "exos":
            run = lambda read: triage.run_exos(read, clock)
        else:
            run = lambda read: triage.run_ios_health(profile, read, clock, check_c9800_ha=check_ha)
        return _run_triage(auth, run, read_profile, "triage_health", identity_query="version")
    if auth.ssh_platform != "fortinet":
        raise ValueError("unsupported_platform: triage_health supports FortiOS, IOS, IOS XE, NX-OS, Extreme Switch Engine (EXOS), Junos and Ruckus Unleashed targets")

    return _triage_plan("triage_health", **_triage_services(auth), run=triage.run,
                        device_read=lambda q: triage_health_read(auth, "fortinet", q))


@_audit_device_call
def triage_routing(auth: TargetAuth, address: str, vrf: str | None = None,
                   sla_id: int | None = None) -> dict[str, Any]:
    import ipaddress
    from datetime import datetime, timezone
    from . import triage_routing as triage
    if auth.ssh_platform in triage.CISCO_RUNBOOK_TESTED:
        if sla_id is not None and (type(sla_id) is not int or not 1 <= sla_id <= 2147483647):
            raise ValueError("sla_id must be a positive operation identifier")
        return _cisco_runbook(auth, "triage_routing", address=address, vrf=vrf, sla_id=sla_id)
    if vrf is not None or sla_id is not None:
        raise ValueError("vrf and sla_id apply to Cisco triage_routing")
    if auth.ssh_platform not in JUNOS_PROFILES | {"fortinet"}:
        raise ValueError("unsupported_platform: triage_routing supports FortiOS, IOS/IOS XE and Junos targets")
    try:
        enrolled = (isinstance(address, str) and str(ipaddress.IPv4Address(address)) == address
                    and address in auth.read_inventory.get("addresses", ()))
    except ValueError:
        enrolled = False
    if not enrolled:
        raise ValueError("address must be one enrolled IPv4 address")
    if auth.ssh_platform in JUNOS_PROFILES:
        auth.require_ssh_query(auth.ssh_platform, "route_lookup")
        return _junos_triage(auth, "triage_routing", lambda read: triage.run_junos(
            auth.ssh_platform, read, lambda: datetime.now(timezone.utc), address), total=4)

    return _triage_plan("triage_routing", **_triage_services(auth), address=address, run=triage.run,
                        device_read=lambda q, p: triage_health_read(auth, "fortinet", q, p))


def _junos_triage(auth, tool, run, *, total):
    profile = auth.ssh_platform
    auth.require_ssh_query(profile, "version")
    steps = progress.Steps(tool, total=total)

    def read(query, parameters):
        try:
            return triage_health_read(auth, profile, query, parameters)
        except PolicyScopeError:
            return {"ok": False, "reason": "permission_denied"}
        finally:
            steps.read(query)

    return _run_triage(auth, run, read, tool, identity_query="version")


def _flow_session_text(auth: TargetAuth, flow: dict[str, Any], interface: str) -> dict[str, Any]:
    """Read the sessions of one flow through the measured `sessions` recipe machinery of the plugin."""
    from netops_core.target_lock import target_lock
    from . import plugin_host
    from .tool_visibility import recipe_visibility
    family = plugin_host.capability("proxy.family", "fortinet")
    return plugin_host.plugin_call("triage_plan.flow_session_text", "fortinet", dict(
        flow=flow, interface=interface, auth=auth, diagnostics=family.diagnostics(plugin_host.host()),
        scope_error=PolicyScopeError, lock=target_lock, operation=lambda: _fortinet_operation(auth),
        shell=_FortiosDiagnosticShell, transport_cause=_transport_cause,
        transport_failure=lambda code: _transport_failure(code, auth),
        redact_output=lambda text: _redact_output(text, auth), capture_max=_SSH_CAPTURE_MAX_BYTES, digest=digest_text,
        record_visibility=lambda text: derived_visibility.record(
            "fortinet", None, text, kind=recipe_visibility("fortinet", "sessions"))))


def _cisco_runbook(auth, tool, **args):
    from netops_core import tested
    from . import triage_flow as flow, triage_routing as routing
    from .read_policy import _validate_slot

    platform = auth.ssh_platform
    plan = routing.cisco_runbook_plan(tool, args)
    auth.require_ssh_query(platform, "version")
    auth.require_tcp_port(auth.port)
    for field, category, kind in (
        ("address", "addresses", "ipv4_address"), ("src", "addresses", "ipv4_address"),
        ("dst", "addresses", "ipv4_address"), ("vrf", "vrfs", "vrf"),
        ("interface", "interfaces", "interface" if tool == "triage_flow" else platform + "_interface"),
    ):
        if (value := args.get(field)) is not None:
            _validate_slot(value, kind)
            if value not in auth.read_inventory.get(category, ()):
                raise PolicyScopeError(f"{field} is outside target policy")
    for query, parameters in plan:
        if query in auth.enabled_queries:
            _ssh_read_state(auth, platform, query, parameters)

    def read(query, parameters):
        if query not in auth.enabled_queries:
            return {"ok": False, "reason": "query_not_enabled"}
        # Flow learns the VRF from the device after proxy admission. It must
        # still pass the same enrollment and typed catalogue checks.
        if query in {"vrf_route_lookup", "vrf_cef_lookup"} and parameters["vrf"] not in auth.read_inventory.get("vrfs", ()):
            return {"ok": False, "reason": "scope_refused"}
        return _ssh_read(auth, platform, query, parameters, 0, 48_000)

    runbook = routing.CiscoRunbook(read, plan, platform)
    identity = None
    text = runbook.capture("version")
    if text:
        try:
            identity = normalization.parse_identity(platform, text, [])
        except normalization.IdentityError:
            pass
    if identity is None:
        runbook.unknown("identity", "version")
        checks = {
            "interface_details": "link", "stp_tree": "spanning_tree", "route_lookup": "route",
            "vrf_route_lookup": "route", "vrf_arp_table": "vrf_neighbor", "ip_sla_statistics": "ip_sla",
            "cef_lookup": "cef", "ip_interface_details": "ingress_acl", "ip_policy": "ip_policy",
        }
        for query, _ in plan:
            if query in checks:
                check = checks[query]
                table = {"table": None if tool == "triage_flow" else args["vrf"] or "global"} if check in {"route", "cef"} else {}
                runbook.found(check, "unknown", query=query, reason="identity_unavailable", **table)
    elif tool == "triage_port":
        routing.run_cisco_port(runbook, args["interface"])
    elif tool == "triage_routing":
        routing.run_cisco_routing(runbook, args["address"], args["vrf"], args["sla_id"])
    else:
        flow.run_cisco_flow(runbook, args["interface"], args["dst"])
    os_name, versions = routing.CISCO_RUNBOOK_TESTED[platform]
    identity_fields = identity or {}
    return {"target": auth.alias, "platform": platform, "identity": identity, **args, **runbook.result(),
            **({"packet_disposition": "unknown"} if tool == "triage_flow" else {}),
            **_firmware_fields(tested.support(os_name, identity_fields.get("os_version"), versions,
                                              model=identity_fields.get("model"), function=tool))}


@_audit_device_call
def triage_nxos_path(auth: TargetAuth, interface: str, address: str) -> dict[str, Any]:
    """Correlate existing authorized NX-OS reads for one port and destination."""
    from netops_core import tested
    from . import triage_flow as triage

    platform = "cisco_nxos"
    plan = triage.nxos_path_plan(interface, address)
    for query, parameters in plan:
        if query in triage.NXOS_PATH_REQUIRED or query in auth.enabled_queries:
            _ssh_read_state(auth, platform, query, parameters)

    def read(query, parameters):
        if query not in auth.enabled_queries:
            return {"ok": False, "reason": "query_not_enabled"}
        return _ssh_read(auth, platform, query, parameters, 0, 48_000)

    result = triage.nxos_path_run(read, interface, address)
    identity = result["identity"] or {}
    return {"target": auth.alias, **result, **_firmware_fields(tested.support(
        "NX-OS", identity.get("os_version"), ("9.3(12)",),
        model=identity.get("model"), function="triage_nxos_path",
    ))}


@_audit_device_call
def triage_flow(auth: TargetAuth, src: str, dst: str, port: int, proto: str,
                source_port: int | None = None, *, interface: str | None = None) -> dict[str, Any]:
    from datetime import datetime, timezone
    from . import triage_flow as triage
    from .triage_routing import CISCO_RUNBOOK_TESTED
    if auth.ssh_platform not in CISCO_RUNBOOK_TESTED.keys() | {"fortinet"}:
        raise ValueError("unsupported_platform: triage_flow supports FortiOS and IOS/IOS XE targets")
    flow = triage.validate(src, dst, port, proto, source_port)
    if "unsupported" in flow:
        return {"ok": False, "target": auth.alias, "verdict": "unsupported", "reason": flow["unsupported"],
                "detail": "triage_flow reads IPv4 flows only; no device was contacted"}
    if auth.ssh_platform in CISCO_RUNBOOK_TESTED:
        if interface is None:
            raise ValueError("interface is required for Cisco triage_flow")
        return _cisco_runbook(auth, "triage_flow", interface=interface, **flow)
    return _triage_plan(
        "triage_flow", alias=auth.alias, interface=interface, enabled_queries=auth.enabled_queries,
        device_read=lambda q, p: triage_flow_read(auth, "fortinet", q, p), scope_error=PolicyScopeError,
        run_triage=lambda run, read, tool: _run_triage(auth, run, read, tool), run=triage.run,
        clock=lambda: datetime.now(timezone.utc), flow=flow,
        read_sessions=lambda port: _flow_session_text(auth, flow, port))


@_audit_device_call
def triage_vpn(auth: TargetAuth, tunnel: str) -> dict[str, Any]:
    return _triage_plan("triage_vpn_plan", **_triage_services(auth), platform=auth.ssh_platform,
                        tunnel=tunnel, enabled_queries=auth.enabled_queries, inventory=auth.read_inventory,
                        device_read=lambda q, p: triage_vpn_read(auth, "fortinet", q, p))


def _check_planned_source(profile, query, parameters, transport="ssh"):
    active = _PLANNED_SOURCES.get()
    if active is None:
        return
    from .sources import session_scope, source
    allowed, used = active
    item = session_scope(source(profile, query, parameters, transport=transport))
    if item not in allowed:
        raise PolicyScopeError("read is outside its authorized plan")
    if not any(session_scope(previous) == item for previous in used):
        used.append(item)


def _record_planned_scope(profile, query, parameters, result, *, transport="ssh"):
    active = _PLANNED_SOURCES.get()
    if active is not None and profile == "fortinet":
        _triage_plan("record_planned_scope", active=active, profile=profile, query=query,
                     parameters=parameters, result=result, transport=transport)


def _active_read_budget():
    return _OVERVIEW_BUDGET.get()


def _overview_read_timeout(seconds):
    budget = _OVERVIEW_BUDGET.get()
    return min(seconds, budget.remaining()) if budget is not None else seconds


def _overview_redact(value, auth=None, *, secrets=()):
    from netops.redaction import redact
    from .proxy_sanitize import sanitize_object

    if auth is not None:
        secrets = auth.redaction_secrets
    # The proxy's pattern rules handle labelled secrets. The product redactor
    # covers enrolled values under three bytes before an adapter sees them.
    return redact(sanitize_object(value, secrets), secrets)[0]


def _overview_rest_document(auth, monitor, budget):
    from . import inventory, wifi_common
    from .proxy_sanitize import sanitize_object

    services = plugin_host.capability("triage_plan.RestServices", "fortinet")(
        auth=auth, checked_rest_port=inventory.checked_rest_port, checked_tls_ca=inventory._checked_tls_ca,
        unique_object=unique_object, sanitize_object=sanitize_object,
        observe_fortios_api=firmware_warnings.observe_fortios_api, phy_band=wifi_common.phy_band,
        policy_hits=_wifi_services(auth).policy_hits, event_record=wifi_parse.event_record,
        undated_event=wifi_parse.UndatedEvent)
    return plugin_host.plugin_call("triage_plan.overview_rest_document", "fortinet",
                                   dict(monitor=monitor, budget=budget,
                                        redact=lambda value: _overview_redact(value, auth)),
                                   services=services, target=auth.alias)


def _overview_identity(auth, read):
    platform = auth.ssh_platform
    if platform == "ruckus_unleashed":
        model, version = _read_ruckus_identity(auth, read=read)
        if not (model and version):
            raise _ProductIdentityError(platform, None)
    else:
        with _scope_capture() as holder:
            _check_identity(auth, platform, read)
        return holder.get("device_identity")


def _overview_transport(auth, budget):
    return transport_read.overview_transport(
        operation=lambda: _fortinet_operation(auth), budget=budget,
        bind_budget=lambda value: _bind_read_context(_OVERVIEW_BUDGET, value),
        bind_endpoint=lambda value: _bind_read_context(_OVERVIEW_ENDPOINT, value))


def _overview_ssh(auth, spec, scope):
    from .read_policy import is_read_sequence, render_read_sequence

    host = SimpleNamespace(
        ssh_read_state=_ssh_read_state, read_queries=READ_QUERIES, is_read_sequence=is_read_sequence,
        render_read_sequence=render_read_sequence, read_from_device=read_from_device,
        output_status=normalization.output_status, capture_max=_SSH_CAPTURE_MAX_BYTES, cli_refused=_cli_refused,
        diagnose_refused=_fortiadc_diagnose_refused, redact_output=_redact_output, triage_read=_triage_read,
        bind_scope=lambda value: _bind_read_context(_TRIAGE_SCOPE, value))
    if auth.ssh_platform not in ("fortinet", "fortios", "fortiadc"):
        return transport_read.overview_ssh(auth, spec, scope, host=host)
    return _triage_plan("overview_ssh", auth=auth, spec=spec, scope=scope, host=host)


def _overview_audit_skipped(target, reason):
    # Even an alias without usable auth has one operation in the audit ledger.
    operation_id = f"op_{secrets.token_hex(16)}"
    record("network_overview", operation_id=operation_id, device=target, status="started")
    record("network_overview", operation_id=operation_id, device=target, status="failed", detail=reason)


@_audit_device_call
def network_overview(auth: TargetAuth, execute) -> dict[str, Any]:
    result = execute()
    return {**result, "ok": result["status"] == "complete"}


def _wifi_services(auth):
    """The services of the plugin's REST transport for one target; the plugin parses, the role supplies its own limits."""
    from netops_core.firmware_warnings import observe_fortios_api
    from . import inventory, plugin_host, proxy_sanitize, wifi_common

    rest_error = plugin_host.capability("wifi_rest.RestError", "fortinet")
    policy_hits = plugin_host.capability("table.gate.policy_hits", "fortinet")

    def hits(rows):
        # The plugin's refusal carries the code that `wifi_reads.rest_result` reports, so it is the plugin's class.
        with plugin_host.converting():
            return policy_hits(rows, RestError=rest_error)

    return plugin_host.capability("wifi_rest.Services", "fortinet")(
        auth=auth, checked_rest_port=inventory.checked_rest_port, checked_tls_ca=inventory._checked_tls_ca,
        unique_object=inventory.unique_object, sanitize_object=proxy_sanitize.sanitize_object,
        observe_fortios_api=observe_fortios_api, phy_band=wifi_common.phy_band, policy_hits=hits,
        event_record=wifi_parse.event_record, undated_event=wifi_parse.UndatedEvent)


@_audit_device_call
def fortios_wifi_get(auth: TargetAuth, endpoint: str, budget_seconds: float | None = None) -> dict[str, Any]:
    from . import plugin_host
    planned = _PLANNED_SOURCES.get() is not None
    budget = _active_read_budget() if planned else None
    return plugin_host.plugin_call("wifi_reads.wifi_get", "fortinet", dict(
        endpoint=endpoint, budget_seconds=budget_seconds, planned=planned,
        cancelled=None if budget is None else budget.cancelled, digest_text=digest_text),
        services=_wifi_services(auth))


def _wifi_rest_result(auth, reads, before_read=None):
    """`before_read(auth, endpoint)` (optional) charges each GET actually sent to a caller's
    shared budget and returns the seconds left of its deadline; it may raise to stop."""
    from . import plugin_host
    from .proxy_sanitize import sanitize_object
    return plugin_host.plugin_call("wifi_reads.rest_result", "fortinet", dict(
        auth=auth, reads=reads, before_read=before_read,
        read=lambda endpoint, **options: fortios_wifi_get(auth, endpoint, **options),
        now=lambda: _triage_now(), sanitize_object=sanitize_object, egress_denied=EgressScopeError))


def _wifi_clients_result(auth, ssid=None, ap=None, mac=None, ip=None, name=None, before_read=None):
    from . import plugin_host
    from .proxy_sanitize import sanitize_object
    return plugin_host.plugin_call("wifi_reads.clients_result", "fortinet", dict(
        auth=auth, ssid=ssid, ap=ap, mac=mac, ip=ip, name=name, before_read=before_read,
        rest_result=lambda checked, reads, before=None: _wifi_rest_result(checked, reads, before),
        sanitize_object=sanitize_object))


def _wifi_station_sample(auth):
    """Additional triage snapshots use only the station endpoint."""
    rules = plugin_host.read_catalogue()
    result = _wifi_rest_result(auth, (("records", rules.monitor + "client"),))
    for row in result.get("records", []):
        row["captured_at"] = row["fetched_at"] = result["sources"][0]["fetched_at"]
    return result


@_audit_device_call
def wifi_clients(auth: TargetAuth, ssid: str | None = None, ap: str | None = None,
                 mac: str | None = None, limit: int = 100, offset: int = 0,
                 max_bytes: int = 16_000, name: str | None = None) -> dict[str, Any]:
    from . import switch_pages
    switch_pages.validate(limit, offset, max_bytes)
    result = _wifi_clients_result(auth, ssid, ap, mac, name=name)
    for row in result.get("records", []):
        row.pop("ap_detail", None)
        row.pop("ap_name", None)
        serial = row.get("ap_serial")
        if serial is not None:
            row.pop("ap_id", None)
        if serial == row.get("ap") or serial is None:
            row.pop("ap_serial", None)
        if row.get("ap_id") == row.get("ap"):
            row.pop("ap_id", None)
    return switch_pages.page(result, limit=limit, offset=offset, max_bytes=max_bytes)


@_audit_device_call
def wifi_aps_live(auth: TargetAuth, summary: bool = False, limit: int = 100,
                  offset: int = 0, max_bytes: int = 16_000) -> dict[str, Any]:
    rules = plugin_host.read_catalogue()
    from . import switch_pages
    switch_pages.validate(limit, offset, max_bytes)
    result = _wifi_rest_result(auth, (("records", rules.monitor + "managed_ap"), ("summary", rules.monitor + "ap_status")))
    if result.get("ok"):
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        for access in result["records"]:
            access["radio"] = [r for r in access.get("radio", []) if rules.real_radio(r)]
            for radio in access["radio"]:
                stamp = radio.get("channel_utilization_timestamp")
                radio["measurement_age_seconds"] = None
                radio["channel_utilization_age_seconds"] = max(0, int((now - datetime.fromisoformat(stamp)).total_seconds())) if stamp else None
    if summary is True and result.get("ok"):
        result["records"] = [rules.ap_overview(row) for row in result["records"]]
        result["view"] = "summary"
    return switch_pages.page(result, limit=limit, offset=offset, max_bytes=max_bytes)


@_audit_device_call
def firewall_policy_hits(auth: TargetAuth, unused_only: bool = False, limit: int = 100,
                         offset: int = 0, max_bytes: int = 16_000) -> dict[str, Any]:
    """RO policy counters in root VDOM; zero hits are candidates within the counter lifetime only."""
    from . import plugin_host, switch_pages
    return plugin_host.plugin_call("wifi_reads.firewall_policy_hits", "fortinet", dict(
        auth=auth, unused_only=unused_only, limit=limit, offset=offset, max_bytes=max_bytes,
        rest_result=lambda checked, reads: _wifi_rest_result(checked, reads), pages=switch_pages))


@_audit_device_call
def fortiswitch_overview(auth: TargetAuth) -> dict[str, Any]:
    """Every FortiLink-managed switch of the root VDOM from two RO REST reads; no serial is needed."""
    from . import plugin_host
    return plugin_host.plugin_call("wifi_reads.fortiswitch_overview", "fortinet", dict(
        auth=auth, rest_result=lambda checked, reads: _wifi_rest_result(checked, reads)))


@_audit_device_call
def wifi_rogue(auth: TargetAuth, limit: int = 100, min_signal: int | None = None,
               offset: int = 0, max_bytes: int = 16_000, mac: str | None = None, ap: str | None = None, full: bool = False) -> dict[str, Any]:
    from . import plugin_host, switch_pages, wifi_relevance
    return plugin_host.plugin_call("wifi_reads.wifi_rogue", "fortinet", dict(
        auth=auth, limit=limit, min_signal=min_signal, offset=offset, max_bytes=max_bytes, mac=mac, ap=ap, full=full,
        rest_result=lambda checked, reads: _wifi_rest_result(checked, reads), pages=switch_pages,
        relevance=wifi_relevance))


@_audit_device_call
def triage_wifi(auth: TargetAuth, mac: str | None = None, ip: str | None = None, summary: bool = False, name: str | None = None,
                history_limit: int = 100, history_offset: int = 0) -> dict[str, Any]:
    from . import triage_wifi as triage
    if auth.ssh_platform == "cisco_xe":
        triage.validate_history(history_limit, history_offset)
        if not triage.valid_mac(mac) or ip is not None or name is not None:
            raise ValueError("invalid_argument: Catalyst 9800 wifi_triage requires one client MAC")
        return triage.run_c9800(lambda query, parameters: _c9800_triage_read(auth, query, parameters),
                               mac, auth.alias, summary=summary)
    if auth.ssh_platform == "ruckus_unleashed":
        return _triage_wifi_ruckus(auth, mac, ip, summary, name, history_limit, history_offset)
    if auth.ssh_platform != "fortinet":
        raise ValueError("unsupported_platform: wifi_triage supports FortiOS, Ruckus Unleashed and Catalyst 9800 targets")
    from . import plugin_host
    return plugin_host.plugin_call("wifi_reads.triage_wifi_fortios", "fortinet", dict(
        auth=auth, mac=mac, ip=ip, summary=summary, name=name, history_limit=history_limit,
        history_offset=history_offset, triage=triage,
        read_query=lambda query, parameters: triage_wifi_read(auth, "fortinet", query, parameters),
        policy_scope_error=PolicyScopeError, run_triage=_run_triage,
        rest_result=lambda checked, reads: _wifi_rest_result(checked, reads),
        clients_result=lambda checked, **filters: _wifi_clients_result(checked, **filters),
        station_sample=lambda checked: _wifi_station_sample(checked)))


def _triage_wifi_ruckus(auth: TargetAuth, mac: str | None, ip: str | None, summary: bool, name: str | None,
                        history_limit: int, history_offset: int) -> dict[str, Any]:
    """wireless path: Ruckus Unleashed client triage over catalogue reads of this target (inside the audited call)."""
    from datetime import datetime, timezone
    from . import triage_wifi as triage
    triage.validate_history(history_limit, history_offset)
    if name is not None:
        raise ValueError("invalid_argument: a Ruckus Unleashed target selects the client by mac or ip, not by name")

    def read(query: str, parameters: dict[str, str] | None) -> dict[str, Any]:
        try:
            return triage_wifi_read(auth, "ruckus_unleashed", query, parameters)
        except PolicyScopeError:
            return {"ok": False, "reason": "permission_denied"}

    result = _run_triage(auth, lambda checked: triage.run_ruckus(checked, lambda: datetime.now(timezone.utc), mac, ip,
                                                                  auth.alias, enabled_queries=auth.enabled_queries),
                         read, "wifi_triage", identity_query="system_info")
    if not result.get("ok"):
        return {"ok": False, **result}
    return triage.ruckus_overview(result) if summary is True else triage.full_page(result, history_limit, history_offset)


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


@_audit_device_call
def dns_probe(auth: TargetAuth) -> dict[str, Any]:
    auth.require_dns()
    started = time.monotonic()
    try:
        addresses = _resolve_target_ipv4(auth)
    except OSError as exc:
        return {"vantage": "helper_host", "ok": False, "target": auth.alias, "error": _safe_error(exc, auth)}
    return {
        "vantage": "helper_host",
        "ok": True,
        "target": auth.alias,
        "answers": len(addresses),
        "families": {"IPv4": len(addresses)},
        "untrusted_device_addresses": list(addresses),
        "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
    }


@_audit_device_call
def tcp_probe(auth: TargetAuth, port: int, timeout: float) -> dict[str, Any]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    auth.require_tcp_port(port)
    timeout = _bounded_timeout(timeout, "timeout", 0.2, 15.0)
    started = time.monotonic()
    try:
        address = _resolve_target_ipv4(auth)[0]
        with socket.create_connection((address, port), timeout=timeout):
            pass
    except OSError as exc:
        return {
            "vantage": "helper_host",
            "ok": False, "target": auth.alias, "port": port,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            "error": _safe_error(exc, auth),
        }
    return {
        "vantage": "helper_host",
        "ok": True, "target": auth.alias, "port": port,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
    }


@_audit_device_call
def icmp_probe(auth: TargetAuth, count: int) -> dict[str, Any]:
    count = _bounded_int(count, "count", 1, 8)
    auth.require_icmp()
    try:
        address = _resolve_target_ipv4(auth)[0]
        result = ping(address, count=count, interval=0.2, timeout=2, privileged=False)
    except Exception as exc:
        return {"vantage": "helper_host", "ok": False, "target": auth.alias, "error": _safe_error(exc, auth)}
    return {
        "vantage": "helper_host",
        "ok": bool(result.is_alive),
        "target": auth.alias,
        "packets_sent": result.packets_sent,
        "packets_received": result.packets_received,
        "packet_loss_percent": result.packet_loss * 100,
        "min_rtt_ms": result.min_rtt,
        "avg_rtt_ms": result.avg_rtt,
        "max_rtt_ms": result.max_rtt,
        "jitter_ms": result.jitter,
    }


def _pin_match(auth, fingerprint, port, server_name):
    return transport_probe._pin_match(
        fingerprint, port, server_name, digest=auth.fortios_rest_certificate_sha256,
        rest_port=auth.fortios_rest_port, host=auth.host)


def _certificate_details(der, auth, port, server_name):
    from cryptography import x509
    return transport_probe._certificate_details(
        der, x509=x509, redact=lambda text: redact(text, auth.secrets),
        pin_match=lambda fingerprint: _pin_match(auth, fingerprint, port, server_name))


@_audit_device_call
def tls_probe(auth: TargetAuth, port: int, server_name: str | None) -> dict[str, Any]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if server_name is not None and (
        not isinstance(server_name, str) or not server_name
    ):
        raise ValueError("server_name must be a non-empty string or null")
    auth.require_tcp_port(port)
    selected_server_name = auth.require_tls_server_name(server_name)
    if auth.tls_ca_certificate is None:
        trust = "system"
        context = ssl.create_default_context()
    else:
        trust = "inventory_ca"
        authority = Path(auth.tls_ca_certificate).resolve()
        if TLS_CERT_DIR.resolve() not in authority.parents or not authority.is_file():
            raise ValueError("tls_ca_certificate is outside the helper trust directory")
        context = ssl.create_default_context(cafile=str(authority))
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = max(context.minimum_version, ssl.TLSVersion.TLSv1_2)
    started = time.monotonic()
    try:
        address = _resolve_target_ipv4(auth)[0]
        with socket.create_connection((address, port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=selected_server_name) as wrapped:
                cert = wrapped.getpeercert()
                der = wrapped.getpeercert(binary_form=True)
                cipher = wrapped.cipher()
                version = wrapped.version()
    except Exception as exc:
        result = {"vantage": "helper_host", "ok": False, "target": auth.alias,
                  "port": port, "trust": trust, "certificate_verified": False,
                  "error": _safe_error(exc, auth)}
        if isinstance(exc, ssl.SSLCertVerificationError):
            # A separate bounded handshake retrieves diagnostic data only; no HTTP or credentials.
            unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            unverified.check_hostname = False
            unverified.verify_mode = ssl.CERT_NONE
            unverified.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                with socket.create_connection((address, port), timeout=10) as raw:
                    with unverified.wrap_socket(raw, server_hostname=selected_server_name) as wrapped:
                        result["unverified_certificate"] = {
                            "source": "unverified diagnostic handshake",
                            **_certificate_details(wrapped.getpeercert(binary_form=True), auth, port, selected_server_name)}
            except Exception:
                result["certificate_details_error"] = "unverified_certificate_unavailable"
        return result
    not_after = cert.get("notAfter")
    days_remaining = None
    if isinstance(not_after, str):
        days_remaining = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
    return {
        "vantage": "helper_host",
        "ok": True,
        "target": auth.alias,
        "port": port,
        "tls_version": version,
        "cipher": cipher[0] if cipher else None,
        "subject": redact(_name_tuple(cert.get("subject", ())), auth.secrets),
        "issuer": redact(_name_tuple(cert.get("issuer", ())), auth.secrets),
        "days_remaining": days_remaining,
        "certificate_sha256": hashlib.sha256(der).hexdigest(),
        "trust": trust,
        "verified_by_system_trust": trust == "system",
        "certificate_verified": True,
        "pin_match": _pin_match(auth, hashlib.sha256(der).hexdigest(), port, selected_server_name),
        "san": [redact(value, auth.secrets) for _, value in cert.get("subjectAltName", ())],
        "not_before": datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc).isoformat()
                      if cert.get("notBefore") else None,
        "not_after": datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc).isoformat()
                     if not_after else None,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
    }


@_audit_device_call
async def snmp_walk(auth: TargetAuth, subtree: str, port: int, max_rows: int) -> dict[str, Any]:
    from . import snmp_table

    return await snmp_table.walk(auth, subtree, port, max_rows, _resolve_target_ipv4)


@_audit_device_call
async def snmp_get(auth: TargetAuth, oids: list[str], port: int) -> dict[str, Any]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if (
        not isinstance(oids, list) or not 1 <= len(oids) <= 20
        or any(not isinstance(oid, str) or not oid or len(oid) > 200 for oid in oids)
    ):
        raise ValueError("provide between 1 and 20 bounded string OIDs")
    usm = auth.require_snmp_usm()
    auth.require_udp_port(port)
    try:
        address = _resolve_target_ipv4(auth)[0]
    except OSError as exc:
        return {"vantage": "helper_host", "ok": False, "target": auth.alias, "error": _safe_error(exc, auth)}

    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UsmUserData,
        USM_AUTH_HMAC192_SHA256, USM_PRIV_CFB128_AES,
        UdpTransportTarget, get_cmd,
    )

    engine = SnmpEngine()
    try:
        transport = await UdpTransportTarget.create((address, port), timeout=2, retries=1)
        error_indication, error_status, error_index, var_binds = await get_cmd(
            engine,
            UsmUserData(
                usm["user"], authKey=usm["auth_key"], privKey=usm["priv_key"],
                authProtocol=USM_AUTH_HMAC192_SHA256, privProtocol=USM_PRIV_CFB128_AES,
            ),
            transport,
            ContextData(),
            *(ObjectType(ObjectIdentity(oid)) for oid in oids),
        )
    except Exception as exc:
        return {"vantage": "helper_host", "ok": False, "target": auth.alias, "error": _safe_error(exc, auth)}
    finally:
        engine.close_dispatcher()
    if error_indication or error_status:
        failure = error_indication or error_status.prettyPrint()
        return {"vantage": "helper_host", "ok": False, "target": auth.alias, "error": redact(failure, auth.secrets)}
    return {
        "vantage": "helper_host",
        "ok": True,
        "target": auth.alias,
        "values": [
            {"oid": name.get_oid().prettyPrint(), "value": redact(value.prettyPrint(), auth.secrets)}
            for name, value in var_binds
        ],
    }


def _sftp_entry(auth: TargetAuth, path: str) -> core_sftp.Entry:
    address = _resolve_target_ipv4(auth)[0]
    platform = auth.ssh_platform
    known_hosts_line = host_key_line(auth, address, platform)
    try:
        with _paced_connection(address, auth.port, platform):
            return transport_probe._sftp_entry(
                address=address, port=auth.port, login=auth.login, credential=DeviceCredential(auth),
                known_hosts_line=known_hosts_line, path=path, legacy_ssh=auth.legacy_ssh,
                timeout_seconds=_SSH_READ_TIMEOUT_SECONDS, roots=auth.sftp_roots)
    except core_ssh.SshError as exc:
        if platform not in _IDENTITY_PLATFORMS and platform != "fortios":
            _forget_host_key_line(address, auth.port)
        raise _exec_failure(auth, exc) from exc


@_audit_device_call
async def sftp_stat(auth: TargetAuth, remote_path: str) -> dict[str, Any]:
    path = _safe_remote_path(auth, remote_path)
    try:
        entry = await asyncio.to_thread(_sftp_entry, auth, path)
    except Exception as exc:
        return {"ok": False, "target": auth.alias, "error": _safe_error(exc, auth)}
    answer: dict[str, Any] = {
        "ok": True, "target": auth.alias, "path_sha256": digest_text(path),
        "kind": entry.kind,
    }
    if entry.kind == core_sftp.KIND_DIRECTORY:
        answer["entry_count"] = entry.entry_count
        return answer
    answer["size"] = entry.size
    answer["mode"] = None if entry.mode is None else oct(entry.mode & 0o7777)
    answer["modified_ls"] = (
        None if entry.modified_ls is None else redact(entry.modified_ls, auth.secrets)
    )
    return answer


def _safe_remote_path(auth: TargetAuth, remote_path: str) -> str:
    return transport_probe._safe_remote_path(auth.sftp_roots, remote_path)


TLS_PINS_PATH = Path("/etc/netops-helper/tls-pins.json")
TLS_CERT_DIR = Path("/etc/netops-helper/certs")


def _ftps_context(alias: str) -> tuple[ssl.SSLContext, str | None]:
    return transport_probe._ftps_context(
        alias, unique_object=unique_object, pins_path=TLS_PINS_PATH, cert_dir=TLS_CERT_DIR)


def _install_ftp_passive_guard(client: ftplib.FTP, auth: TargetAuth, control_address: str) -> None:
    transport_probe._install_ftp_passive_guard(
        client, control_address, host=auth.host, require_passive_tcp_port=auth.require_passive_tcp_port,
        allows_address=auth.egress.allows_address)


@_audit_device_call
def ftp_list(
    auth: TargetAuth,
    remote_path: str,
    use_tls: bool,
    port: int,
    acknowledge_unencrypted: bool = False,
) -> dict[str, Any]:
    if not isinstance(use_tls, bool) or not isinstance(acknowledge_unencrypted, bool):
        raise ValueError("FTP transport flags must be boolean")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    remote_path = _safe_remote_path(auth, remote_path)
    if not use_tls and not acknowledge_unencrypted:
        raise ValueError(
            PLAIN_FTP_WARNING
            + " Set acknowledge_unencrypted=true only after explicit user approval."
        )
    auth.require_tcp_port(port)
    auth.require_passive_tcp_range()
    try:
        control_address = _resolve_target_ipv4(auth)[0]
    except OSError as exc:
        return {
            "ok": False,
            "target": auth.alias,
            "tls": use_tls,
            "transport_encrypted": use_tls,
            "plaintext_acknowledged": not use_tls and acknowledge_unencrypted,
            "security_warning": None if use_tls else PLAIN_FTP_WARNING,
            "certificate_pinned": False,
            "failure_stage": "resolve",
            "error_type": type(exc).__name__,
            "error": _safe_error(exc, auth),
        }
    pin_digest: str | None = None
    security_warning: str | None = None
    if use_tls:
        context, pin_digest = _ftps_context(auth.alias)
        client: ftplib.FTP = ftplib.FTP_TLS(timeout=30, context=context)
        if pin_digest is not None:
            _install_ftps_data_pin(client, pin_digest)
    else:
        security_warning = PLAIN_FTP_WARNING
        client = ftplib.FTP(timeout=30)
    _install_ftp_passive_guard(client, auth, control_address)
    _install_ftp_control_budget(client)
    budget = _FTPBudget(client)
    stage = "connect"
    try:
        budget.call(client.connect, control_address, port)
        if isinstance(client, ftplib.FTP_TLS):
            client.host = auth.host
            stage = "tls_handshake"
            budget.call(client.auth)
            if pin_digest is not None:
                stage = "certificate_pin"
                _require_pinned_peer(client.sock, pin_digest, "")
            stage = "login_over_tls"
            budget.call(client.login, auth.login, auth.secret)
            stage = "protect_data_channel"
            budget.call(client.prot_p)
        else:
            stage = "plain_login"
            budget.call(client.login, auth.login, auth.secret)
        stage = "directory_list"
        names, truncated = _bounded_ftp_names(client, remote_path, budget)
        stage = "quit"
        if truncated:
            client.close()
        else:
            budget.call(client.quit)
    except (api.PolicyScopeError, EgressScopeError) as exc:
        try:
            client.close()
        except Exception:
            pass
        if isinstance(exc, api.PolicyScopeError):
            raise EgressScopeError(str(exc)) from exc
        raise
    except Exception as exc:
        try:
            client.close()
        except Exception:
            pass
        return {
            "ok": False,
            "target": auth.alias,
            "tls": use_tls,
            "transport_encrypted": use_tls,
            "plaintext_acknowledged": not use_tls and acknowledge_unencrypted,
            "security_warning": security_warning,
            "certificate_pinned": pin_digest is not None,
            "failure_stage": stage,
            "error_type": type(exc).__name__,
            "error": _safe_error(exc, auth),
        }
    finally:
        budget.close()
    return {
        "ok": True, "target": auth.alias, "tls": use_tls,
        "transport_encrypted": use_tls,
        "plaintext_acknowledged": not use_tls and acknowledge_unencrypted,
        "security_warning": security_warning,
        "certificate_pinned": pin_digest is not None,
        "entries": [redact(PurePosixPath(name).name, auth.secrets) for name in names],
        "truncated": truncated,
    }


@_audit_device_call
def config_read(auth: TargetAuth, platform: str, section: str, include_all: bool = False,
                snapshot_id: str = '', offset: int = 0, limit: int = 48000,
                redaction: str = 'full', include_defaults: bool = False, *,
                contains: str | None = None, context: int = 0,
                content_sha256: str | None = None, filter_sha256: str | None = None,
                approve_baseline: bool = False, strict_view=None) -> dict[str, Any]:
    from . import configuration

    try:
        return read_configuration(_config_read, configuration, auth, platform, section, include_all, snapshot_id,
                                  offset, limit, redaction, include_defaults, contains=contains, context=context,
                                  content_sha256=content_sha256, filter_sha256=filter_sha256,
                                  approve_baseline=approve_baseline, strict_view=strict_view)
    except RedactionChanged:
        raise _pagination_refused(_CONFIG_REDACTION_CHANGED) from None


def _config_read(auth, platform, section, include_all=False, snapshot_id='', offset=0, limit=48000,
                 redaction='full', include_defaults=False, *, contains=None, context=0,
                 content_sha256=None, filter_sha256=None, approve_baseline=False, persist=False, strict_view=None):
    from . import configuration
    configuration.require(auth, platform, 'read')
    if type(approve_baseline) is not bool:
        raise ValueError('invalid baseline approval')
    if approve_baseline:
        if platform == 'ruckus_unleashed':
            raise ValueError('Unleashed snapshots support in-memory comparison')
        configuration.require(auth, platform, 'compare')
        if (not snapshot_id or content_sha256 is None or offset != 0 or contains is not None or
                filter_sha256 is not None or context != 0):
            raise ValueError('baseline approval requires an existing unfiltered snapshot and content_sha256')
        source_sha256 = strict_view.source_sha256 if strict_view is not None else content_sha256
        response = config_read(auth, platform, section, include_all, snapshot_id, offset, limit,
                               redaction, include_defaults, content_sha256=source_sha256)
        if response.get('ok'):
            stored = platform if platform in _OTHER_DIFF_PLATFORMS else _fortinet_configuration(
                'baseline_platform', platform=platform)
            with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, stored)):
                try:
                    response.update(configuration.approve_baseline(auth, snapshot_id, section, content_sha256,
                                                                   platform=stored, strict_view=strict_view))
                except configuration.ConfigurationBaselineError as exc:
                    raise ConfigurationRefusal('config_baseline_unavailable', str(exc)) from None
        return response
    if platform in ('fortios', 'fortinet', 'fortiadc'):
        _fortinet_configuration('check_profile', platform=platform, redaction=redaction)
    if redaction not in ('minimal', 'full') or type(include_defaults) is not bool:
        raise ValueError('invalid configuration capture options')
    configuration.filter_arguments(contains, context, content_sha256, filter_sha256)
    if offset and (contains is not None or filter_sha256 is not None) and (
            content_sha256 is None or filter_sha256 is None):
        raise ValueError('configuration filter continuation requires both fingerprints')
    if not snapshot_id and (content_sha256 is not None or filter_sha256 is not None):
        raise ValueError('configuration fingerprints require an existing snapshot')
    view = (contains, context, content_sha256, filter_sha256)
    if platform == 'ruckus_unleashed':
        if section != 'all' or include_all is not True or redaction != 'full' or include_defaults:
            raise ValueError('Unleashed requires section all, include_all true, redaction full and include_defaults false')
        return _ruckus_config_read(auth, snapshot_id, offset, limit, view, persist=persist)
    if platform == 'exos':
        return _exos_config_read(auth, section, include_all, snapshot_id, offset, limit, redaction,
                                 include_defaults, view, persist=persist)
    if platform in ('cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos', 'juniper_junos', 'juniper_junos_els'):
        return _ios_config_read(auth, section, include_all, snapshot_id, offset, limit, redaction,
                                include_defaults, view, platform, persist=persist)
    from . import plugin_host
    return plugin_host.plugin_call("config_read", "fortiadc" if platform == "fortiadc" else "fortinet", dict(
        auth=auth, platform=platform, section=section, include_all=include_all, snapshot_id=snapshot_id,
        offset=offset, limit=limit, redaction=redaction, include_defaults=include_defaults, view=view,
        persist=persist), services=SimpleNamespace(host=SimpleNamespace(configuration=_ConfigurationBindings())))


class _ConfigurationBindings:
    """H/configuration with the transport members of this engine, looked up at each use: the plugin's configuration
    read always meets the engine's current `read_from_device`, `_cli_refused`, `_transport_cause` and `_transport_failure`."""

    def __getattr__(self, name):
        if name == "read_from_device":
            return read_from_device
        if name == "cli_refused":
            return _cli_refused
        if name == "transport_cause":
            return _transport_cause
        if name == "transport_failure":
            return _transport_failure
        from . import configuration
        return getattr(configuration, name)


def _fortinet_configuration(name, **request):
    """A rule of the plugin's configuration read (`P/read/config_read`), called with its keyword arguments."""
    from . import plugin_host
    return plugin_host.plugin_call("config_read." + name, "fortinet", request)


def _raise_transport(exc: BaseException) -> None:
    raise_transport(exc, _transport_cause)


def _filtered_view(configuration, identity, view, offset, limit, lookup, secrets=(), *, current=False, profile=None):
    try:
        return read_filtered_view(configuration, identity, view, offset, limit, lookup, secrets, current=current,
                                  profile=profile)
    except RedactionChanged:
        raise _pagination_refused(_CONFIG_REDACTION_CHANGED) from None


def _ruckus_config_read(auth, snapshot_id, offset, limit, view, *, persist=False):
    from . import configuration
    from .config_buffers import ContentBuilder, ContentLimitError
    from .sanitize import ruckus_config_allowlist

    platform, section = 'ruckus_unleashed', 'all'
    profile = configuration.RUCKUS_PROFILE
    command = READ_QUERIES[platform]["config_settings"].command
    configuration.page_arguments(offset, limit)
    if offset and not snapshot_id:
        raise ValueError('configuration continuation requires snapshot_id')
    response = {'target': auth.alias, 'platform': platform, 'section': section, 'command': command}
    limits = auth.configuration_limits
    forbidden = _redaction_secret_forms(auth)
    with configuration.capture(limits, target=configuration.scope(auth, platform)):
        fresh = not snapshot_id
        if snapshot_id:
            snapshot = configuration.get_full_snapshot(auth, snapshot_id, section, platform=platform,
                                                       include_defaults=False)
            if not configuration.snapshot_redaction_current(snapshot, forbidden):
                raise _pagination_refused(_CONFIG_REDACTION_CHANGED)
            model, version = snapshot.firmware
            text = snapshot.text
        else:
            try:
                rc, output = _verified_read(auth, platform, command)
            except Exception as exc:
                return {**response, 'ok': False, 'complete': False, **_read_failure(exc, auth)}
            if rc not in (0, None) or _cli_refused(platform, output, command=command):
                return {**response, 'ok': False, 'complete': False, 'error_code': 'device_cli_error',
                        'error': 'The device CLI refused the configuration read'}
            byte_limit = min(_SSH_CAPTURE_MAX_BYTES, limits.all_bytes)
            if len(output.encode('utf-8')) > byte_limit:
                return {**response, 'ok': False, 'complete': False, 'error_code': 'incomplete_output',
                        'error': 'The configuration output exceeds its capture limit'}
            cleaned = ruckus_config_allowlist(output, forbidden)
            parsed = wifi_parse.parse_ruckus_config(cleaned)
            model, version = _read_ruckus_identity(auth)
            if parsed["incomplete"] or parsed["unparsed_count"]:
                return {**response, 'ok': False, 'complete': False, 'error_code': 'incomplete_output',
                        'error': 'The device did not return all recognized configuration sections',
                        'missing_sections': parsed["missing_sections"], 'unparsed_count': parsed["unparsed_count"],
                        **_ruckus_firmware_fields(auth, model, version)}
            if persist and (not model or not version):
                return {**response, 'ok': False, 'error_code': 'configuration_identity_unverifiable'}
            builder = ContentBuilder(byte_limit, forbidden, serialized_markers=False)
            try:
                builder.add(cleaned.encode('ascii', 'backslashreplace'))
                text = builder.finish()
            except ContentLimitError:
                return {**response, 'ok': False, 'complete': False, 'error_code': 'incomplete_output',
                        'error': 'The redacted configuration exceeds its capture limit'}
            finally:
                builder.close()
            metadata = {'config_scope': 'device-account-visible', 'configuration_complete': False,
                        'visibility_limitations': ['account-rights-not-verified']}
            snapshot_id = configuration.store(
                auth, text, configuration.HiddenRecords(), 0, section, (model, version),
                platform=platform, profile=profile, metadata=metadata, response_secrets=forbidden)
            snapshot = configuration.get_snapshot(auth, snapshot_id, section, platform=platform, profile=profile)
        try:
            if persist:
                return configuration.retain_backup(auth, snapshot_id, section, platform=platform)
            page = _filtered_view(configuration, snapshot_id, view, offset, limit, lambda: snapshot, forbidden,
                                  current=not fresh, profile=snapshot.profile)
            return {**response, 'ok': True, 'complete': True, 'capture_complete': True, 'view': 'running',
                    'snapshot_id': snapshot_id, 'snapshot_sha256': configuration.content_digest(text),
                    'redaction': 'full', 'redaction_profile': snapshot.profile,
                    'redaction_version': snapshot.redaction_version,
                    'include_defaults': False,
                    **configuration.snapshot_metadata(snapshot), **_ruckus_firmware_fields(auth, model, version), **page}
        except BaseException:
            if fresh:
                configuration.discard_snapshot(snapshot_id)
            raise


def _exos_config_read(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                      *, persist=False):
    """ExtremeXOS configuration read with the adapter's fixed read command, through the accepted config_exos consumer (one admitted option set)."""
    adapter = plugin_host.xt_layer("disclosure.config_exos_adapter")
    try:
        return _exos_capture(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                             persist=persist)
    except ConfigurationTransportFailed as failure:
        return {'ok': False, 'target': auth.alias, 'platform': adapter.PLATFORM,
                'section': section, **_transport_failure(failure.code, auth)}




def _config_firmware_fields(adapter, firmware, *, backup=False):
    """Return firmware fields based on the identity and the adapter's tested builds.

    A tested identity adds nothing, so its reply stays as before.  Another model, version or build is no
    refusal: the reply carries ``firmware_support`` (netops_core.tested, machine-readable) and no warning. Pages of a stored config_backup use the tested identities for config_backup. The
    EXOS adapter excludes read-only Switch Engine evidence from that list.

    Only the EXOS adapter (config_exos_adapter.firmware_support) accepts the keyword ``backup``; the other
    adapters take the firmware alone, so ``backup=True`` is passed only with the EXOS adapter (_exos_capture).
    The config_backup reply itself carries no firmware fields: _exos_capture returns retain_backup before this
    function and backup.capture publishes only the archive fields, so the firmware identity and firmware_support
    of a backup appear when it is read (config_read with its snapshot_id).
    """
    from netops_core import tested
    support = adapter.firmware_support(firmware, backup=True) if backup else adapter.firmware_support(firmware)
    if tested.is_tested(support):
        return {}
    return {'firmware_support': support}


def _identity_refused():
    """A device refusal of an EXOS/IOS family identity read: the same device-refused class as a refused capture.

    The text stays 'during identity read'; the chained fixed capture refusal lets the worker answer with the
    device-refused category (-32602 and guidance), as for a refused capture, instead of an internal error.
    """
    from . import configuration
    raise ValueError('configuration device-refused during identity read; output withheld') from (
        configuration.ConfigurationRefusedError())


def _exos_identity(auth, *, include_switch=False):
    """Exactly two protected exec identity reads; anything inconclusive withholds before the capture."""
    adapter = plugin_host.xt_layer("disclosure.config_exos_adapter")
    outputs = []
    for command in adapter.IDENTITY_COMMANDS:
        try:
            rc, status = read_from_device(auth, adapter.PLATFORM, command)
        except Exception as exc:
            _raise_transport(exc)
            raise ValueError('configuration transport-failed during identity read; output withheld') from None
        if rc != 0 or type(status) is not str or _cli_refused(adapter.PLATFORM, status):
            _identity_refused()
        try:
            if command == 'show version':
                adapter.version_identity(status)
        except ValueError:
            raise ConfigurationRefusal(CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE) from None
        outputs.append(status)
    try:
        identity = adapter.verify_identity(*outputs)
        return (*identity, outputs[1]) if include_switch else identity
    except ValueError:
        raise ConfigurationRefusal(CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE) from None


def _exos_dirty(auth, hostname):
    platform = 'exos'
    address = _resolve_target_ipv4(auth)[0]
    known_hosts_line = host_key_line(auth, address, platform)
    anchor = (hostname + '.').encode('ascii')
    with _paced_connection(address, auth.port, platform):
        with core_session.Session(address, auth.port, auth.login, DeviceCredential(auth),
                                  known_hosts_line, legacy_ssh=auth.legacy_ssh,
                                  timeout_seconds=_SSH_LOGIN_TIMEOUT_SECONDS) as session:
            kind, _ = session.expect([b'\n' + anchor, b'\n* ' + anchor, b'\nSlot-', b'\n* Slot-'],
                                     _SSH_LOGIN_TIMEOUT_SECONDS)
            if kind >= 2:
                _, slot = session.expect(anchor, _SSH_LOGIN_TIMEOUT_SECONDS)
                if re.fullmatch(rb'[0-9]+ ' + re.escape(anchor), slot) is None:
                    raise ValueError('unverified Switch Engine stack prompt')
            _, tail = session.expect([b'# ', b'> '], _SSH_LOGIN_TIMEOUT_SECONDS)
    if re.fullmatch(rb'[0-9]+ [#>] ', tail) is None:
        raise ValueError('unverified Switch Engine prompt')
    return kind in (1, 3)


def _exos_live_diff(auth, base, offset, secret_offset):
    adapter = plugin_host.xt_layer("disclosure.config_exos_adapter")

    exos_config = plugin_host.xt_layer("identity.exos_config")

    if offset or secret_offset:
        raise ValueError('a live configuration comparison does not have continuation pages')
    try:
        firmware, _, switch = _exos_identity(auth, include_switch=True)
    except ConfigurationTransportFailed as failure:
        return {'ok': False, 'target': auth.alias, 'platform': adapter.PLATFORM,
                **_transport_failure(failure.code, auth)}
    try:
        hostname, selected, booted, saved = adapter.comparison_source(switch, base)
    except ValueError:
        return {'ok': False, 'target': auth.alias, 'platform': adapter.PLATFORM,
                'comparison_complete': False, 'reason': 'saved_configuration_unverified'}
    # the counted form (identity.exos_config.counted_body): the one-shot answer without | count is empty above about
    # 8 KB although the files differ (X440-G2), so only an answer with its matching Total lines counts, and any other
    # answer is difference_unverified, never no difference
    command = exos_config.counted_comparison_command(saved)
    response = {'ok': True, 'target': auth.alias, 'platform': adapter.PLATFORM, 'view': 'running',
                'origin': 'device', 'saved_configuration': saved, 'selected_configuration': selected,
                'booted_configuration': booted, 'firmware': dict(zip(('model', 'version', 'build'), firmware)),
                **_config_firmware_fields(adapter, firmware)}

    missing = []
    try:
        if saved not in (selected, booted):
            rc, files = read_from_device(auth, adapter.PLATFORM, 'ls')
            if rc or saved not in files.split():
                raise ValueError('saved configuration file was not found')
        rc, output = read_from_device(auth, adapter.PLATFORM, command)
        if rc != 0 or _cli_refused(adapter.PLATFORM, output):
            missing.append('difference_refused')
        else:
            removed, added = adapter.diff_counts(exos_config.counted_body(output), saved)
            response.update(content_changed=bool(removed or added), added_lines=added, removed_lines=removed,
                            hidden_changed_lines=removed + added)
    except core_ssh.OutputLimitError:
        missing.append('difference_unverified')
    except (core_ssh.SshError, ConfigurationTransportFailed):
        missing.append('difference_transport_failed')
    except ValueError:
        missing.append('difference_unverified')
    try:
        response['dirty'] = _exos_dirty(auth, hostname)
    except (ValueError, OSError, core_ssh.SshError, core_session.SessionError):
        response['dirty'] = None
        missing.append('prompt_unverified')
    return {**response, 'comparison_complete': not missing, 'missing': missing}


_JUNOS_LOGIN_PROMPT = re.compile(rb'(?:\A|\n)([A-Za-z0-9_.-]{1,128}@[A-Za-z0-9_.-]{1,64})> [ \t]*\Z')
_JUNOS_EDIT_FOOTER = re.compile(r'(?:\A|\n)(?:# commit confirmed will be rolled back in [0-9]+ minutes?\n)?\[edit\]\Z')


def _junos_candidate_compare(auth, platform):
    """Read the shared candidate in a separate session without editing or discarding configuration."""
    from .config_junos_adapter import CANDIDATE_COMPARE

    address = _resolve_target_ipv4(auth)[0]
    known = host_key_line(auth, address, platform)
    with _paced_connection(address, auth.port, platform):
        with core_session.Session(address, auth.port, auth.login, DeviceCredential(auth), known,
                                  legacy_ssh=auth.legacy_ssh, timeout_seconds=_SSH_LOGIN_TIMEOUT_SECONDS) as session:
            _, login = session.expect([_JUNOS_LOGIN_PROMPT], _SSH_LOGIN_TIMEOUT_SECONDS)
            identity = _JUNOS_LOGIN_PROMPT.search(login).group(1)
            prompts = [re.compile(rb'(?:\A|\n)' + re.escape(identity + mode) + rb' [ \t]*\Z')
                       for mode in (b'>', b'#')]
            session.send('configure')
            mode, entered = session.expect(prompts, _SSH_READ_TIMEOUT_SECONDS)
            if mode != 1 or b'Entering configuration mode' not in entered:
                return 1, ''
            session.send(CANDIDATE_COMPARE)
            mode, answer = session.expect(prompts, _SSH_READ_TIMEOUT_SECONDS)
            if mode != 1:
                return 1, ''
            # A read-only shared editor can exit while another editor's changes are still pending.
            # Never answer a discard prompt: closing this otherwise untouched session is sufficient.
            session.send('exit configuration-mode')
            session.expect(prompts[:1], _SSH_READ_TIMEOUT_SECONDS)
    output = _pty_body(answer, CANDIDATE_COMPARE, identity + b'# ')
    footer = _JUNOS_EDIT_FOOTER.search(output)
    if footer is None:
        raise ValueError('Junos comparison has no configuration prompt context')
    return 0, output[:footer.start()]


def _junos_live_diff(auth, platform, base, other, offset, limit, secret_offset):
    """Compare a rollback or the shared candidate with running and redact the hierarchical output."""
    from . import config_junos_adapter as adapter

    if offset or secret_offset:
        raise ValueError('a live configuration comparison does not have continuation pages')
    try:
        firmware, _ = _ios_identity(auth, platform)
    except ConfigurationTransportFailed as failure:
        return {'ok': False, 'target': auth.alias, 'platform': platform, **_transport_failure(failure.code, auth)}
    candidate = 'candidate' in (base, other)
    command = adapter.comparison_command('candidate' if candidate else base)
    response = {'ok': True, 'target': auth.alias, 'platform': platform, 'view': 'running', 'origin': 'device',
                'base_snapshot': base, 'other_snapshot': other, 'command': command,
                'redaction_profile': adapter.PROFILE, 'hidden_lines_compared': False,
                'firmware': dict(zip(('model', 'version', 'build'), firmware)),
                **_config_firmware_fields(adapter, firmware)}
    missing = []
    try:
        rc, probe = read_from_device(auth, platform, adapter.VISIBILITY_COMMAND)
        if rc != 0 or type(probe) is not str or _cli_refused(platform, probe) or not adapter.visible(probe):
            missing.append('configuration_not_visible')
        else:
            rc, output = (_junos_candidate_compare(auth, platform) if candidate
                          else read_from_device(auth, platform, command))
            if rc != 0 or type(output) is not str or _cli_refused(platform, output):
                missing.append('difference_refused')
            else:
                # Junos show | compare treats the candidate as the destination.
                lines, counts = adapter.compare_lines(output, auth.redaction_secrets, reverse=base == 'candidate')
                text = ''.join(line + '\n' for line in lines)
                if len(text.encode('utf-8')) > min(limit, adapter.DIFF_MAX_BYTES):
                    missing.append('difference_too_large')
                else:
                    if counts['unparsed_lines']:
                        missing.append('difference_unparsed')
                    changed = bool(counts['added_lines'] or counts['removed_lines'])
                    response.update(identical=not changed and not counts['unparsed_lines'],
                                    content_changed=changed or bool(counts['unparsed_lines']), **counts,
                                    untrusted_device_output=text)
    except core_ssh.OutputLimitError:
        missing.append('difference_too_large')
    except (core_ssh.SshError, core_session.SessionError, ConfigurationTransportFailed):
        missing.append('difference_transport_failed')
    except ValueError as exc:
        from .configuration import ConfigurationRefusedError
        missing.append('difference_refused' if isinstance(exc, ConfigurationRefusedError) else 'difference_unverified')
    if missing:
        for key in ('identical', 'content_changed', 'untrusted_device_output'):
            response.pop(key, None)
    return {**response, 'comparison_complete': not missing, 'missing': missing}


def _exos_capture(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                  *, persist=False):
    from . import configuration
    config_exos = plugin_host.xt_layer("disclosure.config_exos")
    adapter = plugin_host.xt_layer("disclosure.config_exos_adapter")
    platform = adapter.PLATFORM
    command = adapter.read_command(section, include_all, include_defaults, redaction)
    configuration.page_arguments(offset, limit)
    # The credentials plus the private session handoff: what the proxy and worker redact from the reply.
    # Only redaction input; the snapshot scope stays the target/credential HMAC.
    forbidden = auth.redaction_secrets
    with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, platform)):
        if snapshot_id:
            cached = configuration.get_full_snapshot(auth, snapshot_id, section, platform=platform,
                                                       include_defaults=include_defaults)
            if cached.profile != adapter.PROFILE or not adapter.firmware_record(cached.firmware):
                raise ValueError('configuration snapshot policy mismatch')
            if configuration.response_content(cached.text, forbidden) is not cached.text:
                # The session gained a secret after this capture: refuse, a fresh capture redacts it.
                raise _pagination_refused(_CONFIG_REDACTION_CHANGED)
            text, count, firmware, identity = cached.text, cached.redacted_count, cached.firmware, snapshot_id
            metadata = configuration.snapshot_metadata(cached)
            stored_backup = cached.origin == 'backup'
        else:
            if snapshot_id != '' or offset != 0:
                raise ValueError('a nonzero page offset requires an existing snapshot')
            stored_backup = False
            firmware, metadata = _exos_identity(auth)
            capture = config_exos.StreamRedactor(forbidden, section, limits=auth.configuration_limits,
                                                 budget=configuration._budget)
            try:
                try:
                    rc, raw = read_from_device(auth, platform, command,
                                               stdout_consumer=configuration.bounded_consumer(capture.feed))
                except core_ssh.OutputLimitError:
                    raise ValueError('configuration capture-limit-exceeded; output withheld') from None
                except core_ssh.OutputConsumerError as exc:
                    failure = exc.__context__
                    if isinstance(failure, configuration.ConfigurationBudgetError):
                        raise configuration.ConfigurationBudgetError(
                            'configuration memory budget exhausted for target; output withheld') from None
                    if isinstance(failure, configuration.ConfigurationRefusedError):
                        raise configuration.ConfigurationRefusedError() from None
                    if isinstance(failure, configuration.ConfigurationRedactionError):
                        raise configuration.ConfigurationRedactionError(failure.reason, line=failure.line) from None
                    raise configuration.ConfigurationRedactionError('redaction-unverifiable') from None
                except (configuration.ConfigurationRedactionError, configuration.ConfigurationBudgetError,
                        configuration.ConfigurationRefusedError):
                    raise
                except ValueError as exc:
                    _raise_transport(exc)
                    raise ValueError('configuration transport-contract-failed; output withheld') from None
                except Exception as exc:
                    _raise_transport(exc)
                    raise ValueError('configuration transport-failed during capture; output withheld') from None
                if rc != 0:
                    raise ValueError('configuration device-refused during capture; output withheld')
                if raw:
                    raise ValueError('configuration transport-contract-failed; output withheld')
                text, hidden, count = capture.finish()
                metadata = adapter.assess(metadata, capture.summary())
                # The stored, hashed and paged text is what the client receives after proxy and worker.
                text = configuration.response_content(text, forbidden)
                identity = configuration.store(auth, text, hidden, count, section, firmware,
                                               platform=platform, profile=adapter.PROFILE,
                                               include_defaults=include_defaults, metadata=metadata)
            except configuration.ConfigurationRedactionError as exc:
                raise ValueError('configuration ' + exc.reason + exc.location + '; output withheld') from None
            except configuration.ConfigurationRefusedError:
                raise ValueError('configuration device-refused during capture; output withheld') from None
            except ValueError:
                raise
            except Exception:
                raise ValueError('configuration capture-failed; output withheld') from None
            finally:
                capture.close()
        capture = hidden = cached = None
        try:
            if persist:
                return configuration.retain_backup(auth, identity, section, platform=platform)
            view_fields = _filtered_view(
                configuration, identity, view, offset, limit,
                lambda: configuration.get_full_snapshot(auth, identity, section, platform=platform,
                                                        include_defaults=include_defaults), forbidden,
                current=bool(snapshot_id))
            response = {'ok': True, 'target': auth.alias, 'platform': platform, 'view': 'running',
                        'snapshot_id': identity, 'snapshot_sha256': configuration.content_digest(text),
                        'redaction_profile': adapter.PROFILE,
                        'redaction_version': configuration.profile_redaction_version(platform, adapter.PROFILE),
                        'redacted_count': count,
                        'redaction': 'full', 'include_defaults': include_defaults, 'capture_complete': True,
                        'section': section, 'command': command, **metadata,
                        'firmware': dict(zip(('model', 'version', 'build'), firmware)),
                        **_config_firmware_fields(adapter, firmware, backup=stored_backup), **view_fields}
            text = None
            return response
        except BaseException:
            if not snapshot_id:
                configuration.discard_snapshot(identity)
            raise


def _ios_config_read(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                     platform='cisco_ios', *, persist=False):
    """Cisco IOS, IOS XE, NX-OS or Arista EOS configuration read with the adapter's fixed read command, through the adapter's stream consumer (one admitted option set)."""
    adapter = _ios_family_adapter(platform)
    try:
        return _ios_capture(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                            platform, persist=persist)
    except ConfigurationTransportFailed as failure:
        return {'ok': False, 'target': auth.alias, 'platform': _adapter_platform(adapter, platform),
                'section': section, **_transport_failure(failure.code, auth)}


def _ios_identity(auth, platform='cisco_ios'):
    """One protected exec ``show version`` read, bounded by the adapter; anything else withholds before the capture."""
    adapter = _ios_family_adapter(platform)
    platform = _adapter_platform(adapter, platform)
    (command,) = adapter.IDENTITY_COMMANDS
    try:
        rc, status = read_from_device(auth, platform, command)
    except Exception as exc:
        _raise_transport(exc)
        raise ValueError('configuration transport-failed during identity read; output withheld') from None
    if rc != 0 or type(status) is not str or _cli_refused(platform, status):
        _identity_refused()
    try:
        return adapter.verify_identity(status)
    except ValueError:
        raise ConfigurationRefusal(CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE) from None


def _ios_capture(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                 platform='cisco_ios', *, comparison_view=None, persist=False):
    from . import config_cisco_projection, configuration
    adapter = _ios_family_adapter(platform)
    platform = _adapter_platform(adapter, platform)
    redactor = _ios_family_redactor(platform)
    command = adapter.read_command(section, include_all, include_defaults, redaction)
    projecting = platform in config_cisco_projection.PLATFORMS and section != 'all'
    if projecting and comparison_view is not None:
        raise ValueError(configuration.INCOMPARABLE)
    if comparison_view == 'startup':
        command = adapter.STARTUP_COMMAND
    configuration.page_arguments(offset, limit)
    # Credentials plus the private session handoff, as for EXOS: redaction input only; the snapshot
    # scope stays the target/credential HMAC.
    forbidden = auth.redaction_secrets
    whole = None
    with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, platform)):
        if snapshot_id:
            cached = configuration.get_full_snapshot(auth, snapshot_id, section, platform=platform,
                                                       include_defaults=include_defaults)
            if cached.profile != adapter.PROFILE or not adapter.firmware_record(cached.firmware):
                raise ValueError('configuration snapshot policy mismatch')
            if configuration.response_content(cached.text, forbidden) is not cached.text:
                # The session gained a secret after this capture: refuse, a fresh capture redacts it.
                raise _pagination_refused(_CONFIG_REDACTION_CHANGED)
            text, count, firmware, identity = cached.text, cached.redacted_count, cached.firmware, snapshot_id
            metadata = configuration.snapshot_metadata(cached)
            if metadata.get('comparison_view') == 'startup':
                command = adapter.STARTUP_COMMAND
        else:
            if snapshot_id != '' or offset != 0:
                raise ValueError('a nonzero page offset requires an existing snapshot')
            firmware, metadata = _ios_identity(auth, platform)
            if comparison_view is not None and platform == 'cisco_nxos':
                try:
                    rc, output = read_from_device(auth, platform, command + ' | count')
                except (*_TRANSPORT_EXCEPTIONS, ValueError) as exc:
                    _raise_transport(exc)
                    raise ValueError('configuration stream-incomplete; output withheld') from None
                if rc != 0:
                    raise ValueError('configuration device-refused during count; output withheld')
                expected_lines = adapter.line_count(output)
                if expected_lines is None:
                    raise ValueError('configuration stream-incomplete; output withheld')
                capture = adapter.ComparisonRedactor(forbidden, section, limits=auth.configuration_limits,
                                                     command=command, expected_lines=expected_lines)
            elif projecting and include_defaults:
                capture = adapter.InterfaceDefaultsRedactor(forbidden, limits=auth.configuration_limits,
                                                            command=command)
            elif projecting:
                capture = redactor(forbidden, 'all', limits=auth.configuration_limits, projection=True)
            elif comparison_view is not None and platform == 'cisco_ios':
                capture = redactor(forbidden, section, limits=auth.configuration_limits, comparison=True)
            elif comparison_view is not None and platform == 'arista_eos':
                from .config_indented import EosComparisonRedactor
                capture = EosComparisonRedactor(forbidden, section, limits=auth.configuration_limits, command=command)
            elif platform == 'cisco_xe':
                capture = redactor(forbidden, section, limits=auth.configuration_limits,
                                   comparison_view=comparison_view)
            else:
                capture = redactor(forbidden, section, limits=auth.configuration_limits)
            if comparison_view is not None:
                metadata['comparison_view'] = comparison_view
            try:
                try:
                    rc, raw = read_from_device(auth, platform, command,
                                               stdout_consumer=configuration.bounded_consumer(capture.feed))
                except core_ssh.OutputLimitError:
                    raise ValueError('configuration capture-limit-exceeded; output withheld') from None
                except core_ssh.OutputConsumerError as exc:
                    failure = exc.__context__
                    if isinstance(failure, configuration.ConfigurationBudgetError):
                        raise configuration.ConfigurationBudgetError(
                            'configuration memory budget exhausted for target; output withheld') from None
                    if isinstance(failure, configuration.ConfigurationRefusedError):
                        raise configuration.ConfigurationRefusedError() from None
                    if isinstance(failure, configuration.ConfigurationRedactionError):
                        raise configuration.ConfigurationRedactionError(failure.reason, line=failure.line) from None
                    raise configuration.ConfigurationRedactionError('redaction-unverifiable') from None
                except (configuration.ConfigurationRedactionError, configuration.ConfigurationBudgetError,
                        configuration.ConfigurationRefusedError):
                    raise
                except ValueError as exc:
                    _raise_transport(exc)
                    raise ValueError('configuration transport-contract-failed; output withheld') from None
                except Exception as exc:
                    _raise_transport(exc)
                    raise ValueError('configuration transport-failed during capture; output withheld') from None
                if rc != 0:
                    raise ValueError('configuration device-refused during capture; output withheld')
                if raw:
                    raise ValueError('configuration transport-contract-failed; output withheld')
                text, hidden, count = capture.finish()
                if count != len(hidden):
                    raise ValueError('configuration capture-failed; output withheld')
                # The IOS/NX-OS/EOS consumers' generic hidden records (ordinal + label digest) only back its
                # count; like EXOS, a full-profile snapshot keeps none (config_diff compares only the visible text).
                hidden = configuration.HiddenRecords()
                metadata = adapter.assess(metadata, capture.summary())
                if projecting:
                    whole = text
                    text, metadata['section_matches'] = config_cisco_projection.select(text, platform, section, forbidden)
                    metadata['configuration_complete'] = False
                    metadata['visibility_limitations'].append('requested-section-only')
                # The stored, hashed and paged text is what the client receives after proxy and worker.
                text = configuration.response_content(text, forbidden)
                identity = configuration.store(auth, text, hidden, count, section, firmware,
                                               platform=platform, profile=adapter.PROFILE,
                                               include_defaults=include_defaults, metadata=metadata)
            except configuration.ConfigurationRedactionError as exc:
                location = '' if projecting else exc.location
                raise ValueError('configuration ' + exc.reason + location + '; output withheld') from None
            except configuration.ConfigurationRefusedError:
                raise ValueError('configuration device-refused during capture; output withheld') from None
            except ValueError:
                raise
            except Exception:
                raise ValueError('configuration capture-failed; output withheld') from None
            finally:
                capture.close()
        capture = hidden = cached = None
        try:
            if whole is not None:
                # The strict view of a section is selected from the strict view of the whole capture.
                from . import config_visibility
                config_visibility.capture_section(auth, identity, platform, section, whole, text, firmware)
                whole = None
            if persist:
                return configuration.retain_backup(auth, identity, section, platform=platform)
            view_fields = _filtered_view(
                configuration, identity, view, offset, limit,
                lambda: configuration.get_full_snapshot(auth, identity, section, platform=platform,
                                                        include_defaults=include_defaults), forbidden,
                current=bool(snapshot_id))
            response = {'ok': True, 'target': auth.alias, 'platform': platform,
                        'view': metadata.get('comparison_view', 'running'),
                        'snapshot_id': identity, 'snapshot_sha256': configuration.content_digest(text),
                        'redaction_profile': adapter.PROFILE,
                        'redaction_version': configuration.profile_redaction_version(platform, adapter.PROFILE),
                        'redacted_count': count,
                        'redaction': 'full', 'include_defaults': include_defaults,
                        'capture_complete': not projecting or platform != 'cisco_nxos',
                        'section': section, 'command': command, **metadata,
                        'firmware': dict(zip(('model', 'version', 'build'), firmware)),
                        **_config_firmware_fields(adapter, firmware), **view_fields}
            text = None
            return response
        except BaseException:
            if not snapshot_id:
                configuration.discard_snapshot(identity)
            raise


# config_diff platforms: the requested name -> the snapshot platform. The Fortinet names are the plugin's single table
# (`P/read/config_read.DIFF_PLATFORMS`); EXOS and the IOS family compare only snapshots of their exact config_read profile.
_OTHER_DIFF_PLATFORMS = ('exos', 'cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos', 'ruckus_unleashed',
                         'juniper_junos', 'juniper_junos_els')


@cache
def _diff_platforms():
    from . import plugin_host
    platforms = {name: name for name in _OTHER_DIFF_PLATFORMS}
    if "fortios" in plugin_host.registry().systems:
        platforms.update(plugin_host.capability("config_read.DIFF_PLATFORMS", "fortinet"))
    return platforms


def _diff_platform(platform):
    return platform if platform in _OTHER_DIFF_PLATFORMS else _diff_platforms()[platform]


def __getattr__(name):
    if name == "_DIFF_PLATFORMS":
        return _diff_platforms()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_MARKER_DIFF_PLATFORMS = frozenset(('exos', 'cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos', 'ruckus_unleashed',
                                     'juniper_junos', 'juniper_junos_els'))


def _startup_live_diff(auth, adapter):
    from . import configuration
    captures = []
    try:
        for source in adapter.LIVE_DIFF:
            captured = _ios_capture(auth, 'all', True, '', 0, 1, 'full', False,
                                    (None, 0, None, None), adapter.PLATFORM, comparison_view=source)
            captures.append(captured['snapshot_id'])
    except BaseException:
        for identity in captures:
            configuration.discard_snapshot(identity)
        raise
    status = None
    try:
        rc, output = read_from_device(auth, adapter.PLATFORM, adapter.DIFF_COMMAND)
        if rc == 0 and not _cli_refused(adapter.PLATFORM, output):
            status = adapter.native_diff_status(output)
    except (*_TRANSPORT_EXCEPTIONS, ValueError):
        # The two redacted captures are still usable when the auxiliary native check fails.
        pass
    firmware_fields = {key: captured[key] for key in ('firmware_support', 'warnings') if key in captured}
    return captures[0], captures[1], status, firmware_fields


@_audit_device_call
def config_diff(auth: TargetAuth, platform: str, base_snapshot: str,
                other_snapshot: str, offset: int = 0, limit: int = 48000, secret_offset: int = 0) -> dict[str, Any]:
    from . import configuration
    configuration.require(auth, platform, 'compare')
    configuration.page_arguments(offset, limit)
    if type(secret_offset) is not int or not 0 <= secret_offset <= 1073741824:
        raise ValueError('invalid secret change page')
    live = (platform in ('arista_eos', 'cisco_nxos', 'cisco_ios', 'cisco_xe')
            and (base_snapshot, other_snapshot) == ('startup', 'running'))
    if live:
        adapter = _ios_family_adapter(platform)
        if offset or secret_offset:
            raise ValueError('active startup comparison starts at offset zero; use its snapshot IDs for later pages')
        try:
            base_snapshot, other_snapshot, native_status, firmware_fields = _startup_live_diff(auth, adapter)
        except ConfigurationTransportFailed as failure:
            return {'ok': False, 'target': auth.alias, 'platform': platform, **_transport_failure(failure.code, auth)}
        except ValueError as failure:
            match = re.match(r'configuration (device-refused|stream-incomplete|capture-limit-exceeded|'
                             r'redaction-unverifiable)\b', str(failure))
            return {'ok': False, 'target': auth.alias, 'platform': platform,
                    'error_code': match[1] if match else 'configuration-capture-failed',
                    'error': {'arista_eos': 'EOS', 'cisco_nxos': 'NX-OS',
                              'cisco_ios': 'IOS', 'cisco_xe': 'IOS XE'}[platform] +
                             ' running/startup comparison could not capture both configurations'}
    stored = _diff_platform(platform)
    if stored == 'ruckus_unleashed' and base_snapshot == 'baseline':
        raise ValueError('Unleashed does not support approved baselines. '
                         'Supply two compatible snapshot IDs, including IDs of retained backups.')
    if stored == 'exos':
        adapter = plugin_host.xt_layer("disclosure.config_exos_adapter")
        if adapter.live_comparison(base_snapshot, other_snapshot):
            return _exos_live_diff(auth, base_snapshot, offset, secret_offset)
    if stored in ('juniper_junos', 'juniper_junos_els'):
        from . import config_junos_adapter as adapter
        if adapter.live_comparison(base_snapshot, other_snapshot):
            return _junos_live_diff(auth, stored, base_snapshot, other_snapshot, offset, limit, secret_offset)
    marked = stored in _MARKER_DIFF_PLATFORMS
    guarded = marked or stored in ('fortios', 'fortiadc')
    admit = None
    if guarded:
        forbidden = auth.redaction_secrets

        def admit(snapshot):
            # The same guard as a config_read page from a snapshot: a session secret added after the
            # capture would change the stored text, so neither snapshot is compared; a fresh pair redacts it.
            admit_snapshot(configuration, snapshot, forbidden)
    with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, stored)):
        try:
            text, changed, identical, metadata = configuration.compare(
                auth, base_snapshot, other_snapshot, platform=stored, with_metadata=True, admit=admit)
        except PaginationRefused:
            raise
        except (RedactionChanged, configuration.HistoryRedactionChanged):
            raise _pagination_refused(_CONFIG_REDACTION_CHANGED) from None
        except RedactionVersionChanged as exc:
            # docs/security/redaction-versions.md, rule 1: records of different redaction versions are never compared.
            raise SnapshotIncomparable('redaction_version_changed', str(exc)) from None
        except configuration.ConfigurationBaselineError as exc:
            raise ConfigurationRefusal('config_baseline_unavailable', str(exc)) from None
        except configuration.DiffLimitExceeded as exc:
            # The line diff of the EXOS/IOS family exceeds its fixed bound (verification) or the memory budget
            # (verification): a fixed code and one of two fixed texts.
            message = str(exc)
            if message not in (configuration.DIFF_LIMIT_EXCEEDED, configuration.DIFF_BUDGET_EXCEEDED):
                message = configuration.DIFF_LIMIT_EXCEEDED
            raise ConfigurationRefusal('config_diff_limit_exceeded', message) from None
        except ValueError as exc:
            if ((marked and str(exc) in (configuration.INCOMPARABLE, _CONFIG_SCOPE_MISMATCH)) or
                    (stored == 'fortios' and str(exc) == configuration.INCOMPARABLE) or
                    (not marked and stored in ('fortios', 'fortiadc') and
                     _fortinet_configuration('visibility_mismatch', stored=stored, error=exc))):
                raise SnapshotIncomparable('config_snapshot_incomparable', str(exc)) from None
            raise
        if guarded:
            # The paged diff text is redacted with the same session secrets as the final reply.
            try:
                profile = diff_profile(metadata)
                text = configuration.response_content(text, forbidden, profile=profile)
            except configuration.ConfigurationBudgetError:
                raise ConfigurationRefusal('config_diff_limit_exceeded',
                                           configuration.DIFF_BUDGET_EXCEEDED) from None
        changes, next_secret = changed.page(secret_offset)
        response = {'ok': True, 'target': auth.alias, 'platform': stored,
                'base_snapshot': base_snapshot, 'other_snapshot': other_snapshot,
                'identical': identical, 'secrets_changed': changes,
                'secret_offset': secret_offset, 'next_secret_offset': next_secret,
                'secrets_changed_count': len(changed), **metadata, **configuration.payload(text, offset, limit)}
        if stored == 'ruckus_unleashed':
            identity = metadata['base_capture']['firmware']
            response.update(_ruckus_firmware_fields(auth, identity['model'], identity['version']))
        if marked:
            # Hidden (MARKER) lines are constants in both snapshots: identical means only that the visible
            # redacted text is equal; a change confined to hidden lines is not visible (no hidden-line hashes).
            response['hidden_lines_compared'] = False
        if live:
            response.update(firmware_fields)
        elif stored == 'cisco_nxos':
            adapter = _ios_family_adapter(stored)
            firmware = metadata['other_capture']['firmware']
            record = tuple(firmware[key] for key in ('model', 'version', 'build') if key in firmware)
            response.update(_config_firmware_fields(adapter, record))
        if live:
            if native_status is False and not identical:
                native_status = None
            response['unsaved_changes'] = native_status
            response['comparison_status'] = 'incomplete' if native_status is None else 'verified'
            if native_status is None:
                response['comparison_reason'] = 'native-diff-unavailable-or-inconsistent'
        text = changed = None
        return response


def _triage_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _triage_failure(error: object) -> str:
    text = str(error).casefold()
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "refused" in text or "device_cli_error" in text:
        return "device_cli_error"
    if "not enabled" in text or "outside target policy" in text or "not_supported" in text:
        return "unsupported"
    return "device_cli_error"


def _adc_step_permitted(auth: TargetAuth, arguments: dict[str, Any]) -> bool:
    from . import plugin_host
    return plugin_host.plugin_call("triage_slb.adc_step_permitted", "fortiadc", dict(
        inventory=auth.read_inventory, allow_icmp=auth.egress.allow_icmp, arguments=arguments))


@_audit_device_call
def triage_slb(auth: TargetAuth, virtual_server: str, vdom: str = "root") -> dict[str, Any]:
    from . import configuration
    if auth.ssh_platform != "fortiadc":
        raise ValueError("unsupported_platform: triage_slb requires a FortiADC target")
    inventory = auth.read_inventory
    if (not isinstance(virtual_server, str) or virtual_server not in inventory.get("adc_virtual_servers", ())
            or not isinstance(vdom, str) or vdom not in inventory.get("adc_vdoms", ())):
        raise ValueError("virtual server or vdom is outside target inventory")
    configuration.require(auth, "fortiadc", "read")
    started = _triage_now()
    steps = progress.Steps("triage_slb")

    def identity_failure(code: str, reason: str, error: str) -> dict[str, Any]:
        # Like the FortiOS triages: a structured result names the code and the failed step; nothing else was read.
        return {"ok": False, "target": auth.alias, "platform": "fortiadc", "vantage": _triage_vantage(auth, "triage_slb"),
                "started_at": started, "finished_at": _triage_now(), "virtual_server": virtual_server, "vdom": vdom,
                "error_code": code, "failed_step": "system_status", "error": error,
                "missing": [{"step": "system_status", "reason": reason, "error_code": code,
                             **({"error": error} if code in _TRANSPORT_ERROR_CODES else {})}],
                "checked": [], "findings": [], "verdict": "incomplete"}

    try:
        try:
            rc, status = read_from_device(auth, "fortiadc", _IDENTITY_COMMAND)
        except Exception as exc:
            code = _transport_cause(exc)
            if code is None:
                return identity_failure("ssh_unavailable", "ssh_unavailable",
                                        "Triage read failed; check SSH access to the target and its host key")
            return identity_failure(code, "timeout" if code == "timeout" else "transport_error",
                                    _TRANSPORT_ADVICE[code])
        if rc not in (0, None) or _cli_refused("fortiadc", status):
            return identity_failure("device_cli_error", "device_cli_error",
                                    "The identity read was refused; check the account permissions")
        derived_visibility.record("fortiadc", "system_status", status)
        try:
            found, identity = plugin_host.plugin_call("config.verify_identity", "fortiadc", dict(status=status))
            # Another model or build is triaged with firmware_support "untested" and a warning.
            with plugin_host.converting():
                support = plugin_host.read_catalogue().adc_firmware_support(found, "triage_slb")
        except configuration.UnsupportedConfigurationFirmware:
            # Only another product kind is refused here, never a model or build.
            return identity_failure("config_platform_not_supported", "unsupported",
                                    "triage_slb requires a FortiADC target; the device reports another product")
        except Exception:
            return identity_failure("product_identity", "unparsed",
                                    "The identity of the target could not be verified; nothing else was read")
    finally:
        steps.read("system_status")
    status = None
    missing: list[dict[str, Any]] = []
    sources: dict[str, dict[str, Any]] = {}
    executed: set[str] = set()

    def miss(step: str, reason: str, detail: str | None = None) -> None:
        missing.append({"step": step, "reason": reason, **({"detail": detail} if detail else {})})

    def transport_miss(step: str, result: dict[str, Any]) -> bool:
        code = result.get("error_code")
        if code not in _TRANSPORT_ERROR_CODES:
            return False
        missing.append({"step": step, "reason": "timeout" if code == "timeout" else "transport_error",
                        **_transport_failure(code, auth)})
        return True

    def config_step(step: str, section: str, parser, defaults: bool = True):
        attempt = [False]
        token = _TRIAGE_READ_ATTEMPT.set(attempt)
        try:
            result = config_read(auth, "fortiadc", section, redaction="full", include_defaults=defaults)
            attempt[0] = True
        except Exception as exc:
            miss(step, _triage_failure(exc) if attempt[0] else "local_refusal", str(exc).split(";")[0][:120])
            return None
        finally:
            _TRIAGE_READ_ATTEMPT.reset(token)
            if attempt[0]:
                steps.read(step)
        if result.get("ok") is False:
            if not transport_miss(step, result):
                miss(step, "device_cli_error")
            return None
        derived_visibility.record("fortiadc", None, result.get("untrusted_device_output"), kind=derived_visibility.CONFIG)
        sources[step] = {"call": "config_read", "section": section,
                         "content_sha256": result["content_sha256"], "captured_at": _triage_now()}
        if result.get("next_offset") is not None:
            miss(step, "truncated")
            return None
        try:
            value = parser(result["untrusted_device_output"])
        except plugin_host.capability("triage_slb.TriageParseError", "fortiadc"):
            miss(step, "unparsed")
            return None
        executed.add(step)
        return value

    def query_step(step: str, query: str, parameters: dict[str, str] | None, parser):
        attempt = [False]
        token = _TRIAGE_READ_ATTEMPT.set(attempt)
        try:
            result = ssh_read(auth, "fortiadc", query, parameters, 0, 48_000)
            attempt[0] = True
        except Exception as exc:
            miss(step, _triage_failure(exc) if attempt[0] else "local_refusal")
            return None
        finally:
            _TRIAGE_READ_ATTEMPT.reset(token)
            if attempt[0]:
                steps.read(step)
        if result.get("ok") is not True:
            if transport_miss(step, result):
                return None
            code = result.get("error_code")
            reasons = plugin_host.capability("triage_slb.MISSING_REASONS", "fortiadc")
            miss(step, code if code in reasons else _triage_failure(result.get("error", "")),
                 code if isinstance(code, str) else None)
            return None
        sources[step] = {"call": "ssh_read", "query": query, "content_sha256": result["content_sha256"],
                         "captured_at": _triage_now()}
        if result.get("next_offset") is not None:
            miss(step, "truncated")
            return None
        if not result["untrusted_device_output"].strip():
            miss(step, "empty")
            return None
        try:
            value = parser(result["untrusted_device_output"])
        except plugin_host.capability("triage_slb.TriageParseError", "fortiadc"):
            miss(step, "unparsed")
            return None
        executed.add(step)
        return value

    chain, required = plugin_host.plugin_call("triage_slb.read_chain", "fortiadc", dict(
        virtual_server=virtual_server, vdom=vdom, inventory=inventory, config_step=config_step,
        query_step=query_step, miss=miss, sources=sources))
    findings, hypotheses, next_steps = plugin_host.plugin_call(
        "triage_slb", "fortiadc", dict(chain=chain, sources=sources, target=auth.alias))
    next_steps = [step for step in next_steps if _adc_step_permitted(auth, step["arguments"])]
    checked = sorted(executed)
    return {
        "ok": True, "target": auth.alias, "platform": "fortiadc", "identity": identity,
        "vantage": _triage_vantage(auth, "triage_slb"), "started_at": started, "finished_at": _triage_now(),
        "virtual_server": virtual_server, "vdom": vdom, "chain": chain,
        "findings": findings, "hypotheses": hypotheses, "next_steps": next_steps,
        "missing": missing, "checked": checked,
        "verdict": plugin_host.capability("triage_slb.verdict", "fortiadc")(findings, missing, executed, required),
        **_firmware_fields(support),
    }


def _vdom_tables(name, **request):
    """A function of the plugin's VDOM table rules; the role supplies its classification, redaction and parsers."""
    from . import plugin_host
    return plugin_host.plugin_call("vdom_tables." + name, "fortinet", request)


def _fortiswitch_configuration_output(profile, query, parameters, text, scoped=None, *, table=None):
    return _vdom_tables("fortiswitch_configuration_output", profile=profile, query=query, parameters=parameters,
                        text=text, scoped=scoped, table=table, cli_refused=_cli_refused,
                        output_status=normalization.output_status)


def _membership_commands(auth: TargetAuth, profile: str, query: str, table: str | None) -> tuple[str, ...]:
    return _vdom_tables("membership_commands", profile=profile, query=query, table=table,
                        enabled_queries=auth.enabled_queries)


def _vdom_refused_table(profile: str, table: str, query: str, refused: Any) -> dict[str, Any]:
    from . import tables
    return _vdom_tables("vdom_refused_table", profile=profile, table=table, query=query, refused=refused,
                        parse=tables.parse)


def _vdom_scoped_table(auth: TargetAuth, result: dict[str, Any], holder: dict[str, Any], profile: str, table: str,
                       query: str, command: str, cleaned: str) -> dict[str, Any]:
    from . import tables
    return _vdom_tables(
        "vdom_scoped_table", enabled_queries=auth.enabled_queries, result=result, holder=holder, profile=profile,
        table=table, query=query, command=command, cleaned=cleaned, parse=tables.parse, cli_refused=_cli_refused,
        redact=lambda text: _redact_output(text, auth), check_planned_source=_check_planned_source,
        record_planned_scope=_record_planned_scope, source_record=normalization.source_record)


def _planned_ft(name, **request):
    return plugin_host.plugin_call("planned." + name, "fortinet", request)


@_audit_device_call
def normalized_query(auth: TargetAuth, platform: str, query: str, table: str, parameters=None) -> dict[str, Any]:
    """One authorized, identity-checked catalogue read, redacted before parsing."""
    from . import tables
    from .read_policy import is_private_table_query
    profile, command, _ = _ssh_read_state(auth, platform, query, parameters)
    if profile == "fabric_engine":
        return _fabric_engine_table(auth, table, query, command, parameters or {})
    entry = READ_QUERIES[profile].get(query)
    private_junos = profile == 'juniper_junos' and is_private_table_query(profile, query)
    if private_junos and query not in tables.PRIVATE_BINDINGS.get((profile, table), ()):
        raise PolicyScopeError('the query is reserved for its qualified normalized table')
    try:
        with _scope_capture(_membership_commands(auth, profile, query, table)) as holder:
            if private_junos:
                holder['junos_non_els_source'] = query
            if profile == 'cisco_ios' and entry is not None and entry.empty_allowed:
                holder['ios_empty_allowed'] = True
            ios_security = query in _IOS_SECURITY_QUERIES.get(profile, {})
            if ios_security:
                holder['ios_security_read'] = True
            try:
                rc, output = _verified_read(auth, profile, command)
            except plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()) as exc:
                return _vdom_refused_table(profile, table, query, exc)
        if profile in {'cisco_ios', 'cisco_xe', 'cisco_nxos'} and query in {'boot_variables', 'boot_switch'}:
            from .cisco_system_state import redact_boot_urls
            output = redact_boot_urls(output)
        cleaned = _redact_output(output, auth)
        if len(cleaned.encode('utf-8')) > _SSH_CAPTURE_MAX_BYTES:
            return tables.parse(profile, table, query, '', status='truncated')
        try:
            cleaned = _fortiswitch_configuration_output(profile, query, parameters, cleaned, holder, table=table)
        except plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()) as exc:
            return _vdom_refused_table(profile, table, query, exc)
        if profile == 'fortiadc' and _fortiadc_diagnose_refused(command, cleaned):
            result = tables.parse(profile, table, query, '', status='permission_denied')
            return dict(result, error_code='permission_denied', reason='diagnose_not_permitted',
                        error=_fortiadc_diagnose_advice())
        state = normalization.output_status(cleaned, rc=rc, profile=profile, command=command)
        if state in ('ok', 'empty') and _PLANNED_SOURCES.get() is not None and profile == 'fortinet':
            verdict = _planned_ft("managed_identity", table=table, query=query,
                                  serial=(parameters or {}).get('managed_switch'),
                                  found=holder.get('scope'), cleaned=cleaned)
            if verdict == 'identity_unverified':
                result = tables.parse(profile, table, query, '', status='unparsed')
                result['warnings'].append(verdict)
                return dict(result, error_code=verdict)
            if verdict == 'vdom_membership_unverified':
                refused = plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())
                return _vdom_refused_table(profile, table, query, refused(verdict, holder.get('scope') or {}))
        if profile == 'exos' and query in tables.EXOS_ROUTING_QUERIES.values():
            if holder.get('unexpected_stderr'):
                state = 'unparsed'
            elif query == 'ospf_neighbors' and rc == 250 and cleaned == '\n':
                state = 'empty'
        if profile == 'exos' and query == 'lag_summary' and state == 'empty':
            # A valid empty EXOS sharing table has a zero-group footer.
            state = 'unparsed'
        refused = _cli_refused(profile, cleaned)
        if profile == 'fortinet':
            state = _planned_ft("local_stp_state", query=query, state=state, rc=rc)
        if refused and state == 'ok':
            state = 'permission_denied'
        if profile == 'fortinet' and query == 'local_switch_vlans' and state == 'ok':
            companion = plugin_host.read_catalogue().family.LOCAL_SWITCH_INTERFACE_COMMAND
            with _scope_capture():
                interface_rc, interface_output = _verified_read(auth, profile, companion)
            interface_output = _redact_output(interface_output, auth)
            cleaned = _planned_ft(
                "local_switch_text", cleaned=cleaned, interface_output=interface_output,
                interface_ok=lambda: normalization.output_status(
                    interface_output, rc=interface_rc, profile=profile, command=companion) == 'ok',
                max_bytes=_SSH_CAPTURE_MAX_BYTES)
            if cleaned is None:
                return tables.parse(profile, table, query, '', status='truncated')
        filters = None
        if (parameters and 'interface' in parameters and (
                profile == 'cisco_nxos' and query in _NXOS_LINK_READS or
                profile == 'cisco_xe' and query in IOS_XE_PORT_QUERIES.keys() | {'interface_transceiver'})):
            field = 'local_port' if table.endswith('_neighbor') else 'port'
            filters = {field: tables.port(parameters['interface'])}
        result = tables.parse(profile, table, query, cleaned, rc=rc, status=state, command=command,
                              refused=refused, filters=filters, identity=holder.get("device_identity"))
        if private_junos and (state in ('unsupported', 'empty') or result['status'] == 'unparsed'):
            result.update(status='incomplete', ok=False, error_code='source_limit')
            result['coverage']['complete'] = False
            return result
        unexpected_stderr = holder.get('unexpected_stderr') and entry is not None and entry.empty_allowed
        if unexpected_stderr and (not cleaned.strip() or result['status'] == 'empty'):
            result = tables.parse(profile, table, query, cleaned, rc=rc, status='unparsed', command=command)
            return dict(result, error_code='device_cli_error', error=_EMPTY_READ_STDERR_ERROR)
        if unexpected_stderr and refused and not result['ok']:
            result['error_code'] = 'device_cli_error'
        firmware = {}
        if ios_security:
            firmware = _ios_security_firmware(holder, profile, query)
        elif profile == 'cisco_nxos':
            firmware = _nxos_firmware(holder, query)
        elif profile == 'cisco_xe':
            firmware = _ios_xe_port_firmware(holder, query)
        if firmware:
            result['warnings'].extend(firmware.pop('warnings', []))
            result.update(firmware)
        if state == 'transport_error':
            result.update(_transport_failure('exit_status', auth))
        if normalization.exos_exit_250(profile, rc, cleaned, command=command):
            result['warnings'].append('exit_status_250')
        return _vdom_scoped_table(auth, result, holder, profile, table, query, command, cleaned)
    except _ProductIdentityError as exc:
        if private_junos and exc.reason == 'junos_non_els_identity_unqualified':
            result = tables.parse(profile, table, query, '', status='incomplete')
            return dict(result, error_code='source_limit', warnings=[exc.reason])
        result = tables.parse(profile, table, query, '', status='unparsed')
        result['warnings'].append(exc.reason)
        return result
    except Exception as exc:
        return _transport_result(profile, table, query, exc, auth)


@contextmanager
def planned_reads(auth: TargetAuth, cancelled, deadline):
    """Share a target's pinned Fortinet session and deadline across its audited plan steps."""
    from .overview.runner import Budget
    budget = Budget(deadline, cancelled)
    budget.cancel_io = True
    budget.remaining()
    with _overview_transport(auth, budget):
        yield budget


def _read_planned_ssh(auth, arguments):
    from .overview.model import ReadSpec
    from .sources import identity_query

    profile, query = arguments["platform"], arguments["query"]
    if profile == "fabric_engine":
        parameters = arguments.get("parameters") or {}
        _, command, _ = _ssh_read_state(auth, profile, query, parameters)
        text, rc, _, _, details, failure = _fabric_engine_capture(auth, query, command, parameters)
        result = {"ok": details["status"] in {"ok", "empty", "not_applicable"},
                  "status": details["status"], "text": text, "rc": rc, "normalized": details, **failure}
        _record_planned_scope(profile, query, parameters, result)
        return result
    spec = ReadSpec(query, query, (), parameters=arguments.get("parameters") or {})
    scope = {}
    identity = identity_query(profile)
    if identity and identity != query:
        if profile == "ruckus_unleashed":
            _check_planned_source(profile, identity, {})
            _overview_identity(auth, read_from_device)
        else:
            _, _, status = _check_identity(auth, profile, read_from_device)
            if profile == "fortinet":
                found, refusal = _planned_ft("planned_scope", status=status, inventory=auth.read_inventory, query=query)
                if refusal is not None:
                    return refusal
                scope["scope"] = found
    result = _overview_ssh(auth, spec, scope)
    if profile == "fortinet":
        result = _planned_ft("disabled_vdom_result", result=result, found=scope.get("scope"))
    _record_planned_scope(profile, query, arguments.get("parameters"), result)
    if profile == "fortinet" and (membership := _planned_ft("membership_record", result=result)) is not None:
        membership_query = plugin_host.capability("fortios_vdom.MEMBERSHIP_QUERY", "fortinet", services=())
        _check_planned_source(profile, membership_query, {})
        _record_planned_scope(profile, membership_query, {}, membership)
    return result


@_audit_device_call
def _execute_planned_read(auth, spec, budget):
    from . import sources

    @contextmanager
    def bind(allowed, used, counter):
        token = _PLANNED_SOURCES.set((allowed, used))
        counting = _PLANNED_COMMANDS.set(counter)
        try:
            yield
        finally:
            _PLANNED_COMMANDS.reset(counting)
            _PLANNED_SOURCES.reset(token)

    def add_session():
        budget.sessions += 1

    def dispatch(tool, arguments, step_id):
        if tool == "switch_read":
            return _switch_table_data(auth, **arguments)
        if tool == "ssh_read":
            result = _read_planned_ssh(auth, arguments)
            if step_id in ("user_devices", "wifi_clients"):
                from .clients.capture import cli_rows
                return cli_rows(step_id, result)
            return result
        if tool == sources.REST_CLIENTS:
            result = _planned_ft(
                "rest_clients", auth=auth, rest_queries=sources.REST_QUERIES, clients_result=_wifi_clients_result,
                remaining=budget.remaining, charge_command=_charge_command, add_session=add_session,
                check_source=_check_planned_source, record_scope=_record_planned_scope)
            if step_id == "wifi_clients":
                from .clients.capture import rest_rows
                return rest_rows(result)
            return result
        raise PolicyScopeError("unsupported planned tool")

    # Only the SSH and REST projections need a step ID. Direct switch plans can omit it.
    if "id" not in spec and spec.get("tool") not in ("ssh_read", sources.REST_CLIENTS):
        spec = dict(spec, id=None)
    try:
        return core_sources.run_planned(spec, budget, new_counter=transport_read.PlannedCommands, bind=bind,
                                        dispatch=dispatch, exceeded=PlannedCostExceeded)
    except api.PolicyScopeError as exc:
        error = PolicyScopeError(str(exc))
        if hasattr(exc, "planned_commands"):
            error.planned_commands = exc.planned_commands
        raise error from None


def read_planned_step(auth: TargetAuth, spec, cancelled, deadline):
    """Run an authorized plan step through the audited, cancellable read path."""
    with ExitStack() as stack:
        budget = _OVERVIEW_BUDGET.get()
        if budget is None:
            budget = stack.enter_context(planned_reads(auth, cancelled, deadline))
        if auth.ssh_platform == "exos":
            token = _PLANNED_EXOS_EXEC.set({"stack": stack, "credential": DeviceCredential(auth)})
            stack.callback(_PLANNED_EXOS_EXEC.reset, token)
        return _execute_planned_read(auth, spec, budget)


@_audit_device_call
def config_backup(auth, arguments, operation, cancelled, deadline):
    """Bind a configuration capture callback to the mandatory audit and transport budget."""
    from . import configuration
    platform = arguments["platform"]
    for right in ("read", "compare"):
        configuration.require(auth, platform, right)
    with planned_reads(auth, cancelled, deadline) as budget:
        result = operation(auth, arguments)
        budget.remaining()
        return result


@_audit_device_call
def switch_read(auth: TargetAuth, table: str, vlan_id: str | None = None,
                mac: str | None = None, ip: str | None = None, limit: int = 100,
                offset: int = 0, max_bytes: int = 16_000, interface: str | None = None,
                managed_switch: str | None = None, baseline: str | None = None,
                summary: str | None = None, vr: str | None = None, vrf: str | None = None,
                address_family: str | None = None) -> dict[str, Any]:
    from . import switch_pages
    switch_pages.validate(limit, offset, max_bytes)
    return switch_pages.page(_switch_table_data(auth, table, vlan_id, mac, ip, interface, managed_switch, baseline, summary,
                                           vr, vrf, address_family),
                             ('records', 'unparsed'), limit=limit, offset=offset, max_bytes=max_bytes)


@_audit_device_call
def _switch_table(auth: TargetAuth, table: str, vlan_id: str | None = None, mac: str | None = None,
                  ip: str | None = None, interface: str | None = None, managed_switch: str | None = None,
                  baseline: str | None = None, summary: str | None = None, vr: str | None = None,
                  vrf: str | None = None, address_family: str | None = None) -> dict[str, Any]:
    """The complete normalized result with the mandatory device audit."""
    return _switch_table_data(auth, table, vlan_id, mac, ip, interface, managed_switch, baseline, summary,
                              vr, vrf, address_family)


def _switch_table_data(auth: TargetAuth, table: str, vlan_id: str | None = None, mac: str | None = None,
                  ip: str | None = None, interface: str | None = None, managed_switch: str | None = None,
                  baseline: str | None = None, summary: str | None = None, vr: str | None = None,
                  vrf: str | None = None, address_family: str | None = None) -> dict[str, Any]:
    """The complete normalized result of one switch_read table before paging.

    It follows every special branch of switch_read (route_all, neighbor_l3_v6, dhcp_binding, FortiGate read_mac,
    FortiLink port_vlan, joins, VDOM scope), so a caller that stores or compares whole tables (history, topology)
    reads exactly what switch_read pages. The caller authorizes the read like switch_read.
    """
    from . import ip_interfaces, tables, port_vlan
    profile = auth.ssh_platform
    if profile == "fabric_engine":
        if baseline is not None or summary is not None:
            raise ValueError("Fabric Engine reads return current counters without a baseline or summary")
        query, parameters, filters = tables.request(profile, table, vlan_id, mac, ip, auth.device_types,
                                                    interface, managed_switch, vr, vrf, address_family,
                                                    enabled_queries=auth.enabled_queries)
        if query is None:
            return {"target": auth.alias, **_fabric_engine_table(auth, table, None, None, {})}
        result = normalized_query(auth, profile, query, table, parameters)
        prefix_lookup = filters.pop("prefix_lookup", None)
        result["records"] = [row for row in result["records"] if all(row.get(k) == v for k, v in filters.items())]
        if prefix_lookup is not None:
            result["records"] = tables.longest_prefix(result["records"], prefix_lookup)
        if filters or prefix_lookup is not None:
            result["coverage"]["parsed_records"] = len(result["records"])
        if result["status"] == "ok" and not result["records"]:
            result["status"] = "empty"
        return {"target": auth.alias, **result}
    from . import port_errors
    from .clients.capture import read_leases

    services = SimpleNamespace(
        families=(plugin_host.capability("planned.tables", "fortinet"), _ROLE_TABLE_FAMILY),
        tables=tables, port_vlan=port_vlan, ip_interfaces=ip_interfaces, normalized_query=normalized_query,
        port_errors=SimpleNamespace(SUMMARY_MODES=port_errors.SUMMARY_MODES, key=port_errors._key,
                                    decode_baseline=port_errors.decode_baseline, shape=port_errors.shape,
                                    read=port_errors.read),
        read_queries=READ_QUERIES, read_leases=read_leases,
        read_mac=lambda auth, read: plugin_host.plugin_call("table.gate.read_mac", "fortinet", dict(auth=auth, read=read)),
        read_vlan=lambda auth, parameters, read: plugin_host.plugin_call(
            "fortiswitch_ports.read_vlan", "fortinet", dict(auth=auth, parameters=parameters, read=read)),
        supported_tables=lambda: plugin_host.plugin_call("table.supported", "fortinet", {}))
    try:
        return core_sources.switch_table_data(auth, table, vlan_id, mac, ip, interface, managed_switch,
                                              baseline, summary, vr, vrf, address_family, s=services)
    except api.PolicyScopeError as exc:
        error = PolicyScopeError(str(exc))
        if hasattr(exc, "planned_commands"):
            error.planned_commands = exc.planned_commands
        raise error from None


def _table_preflight(s, ask):
    if ask.profile == 'arista_eos' and ask.table == 'mac_entry' and ask.query not in ask.auth.enabled_queries:
        from .eos_ports import mac_queries
        raise PolicyScopeError('SSH query is not enabled for this target; the MAC read needs one of: '
                               + ', '.join(mac_queries(ask.vlan_id, ask.mac, ask.interface)))


def _table_claim(s, ask, read):
    if ask.profile == 'exos' and ask.table == 'dhcp_binding':
        return s.read_leases(ask.auth, ask.interface, lambda slots: read(ask.query, ask.table, slots))


def _table_join_early(s, ask, result, read):
    if (ask.profile == 'cisco_nxos' and ask.table == 'redundancy_status' and result['coverage']['complete']
            and result['records'] and 'reset_reason' in ask.auth.enabled_queries):
        from .cisco_system_state import add_reset_history
        return add_reset_history(result, read('reset_reason', 'supervisor_reset_history'))
    if ask.table == 'interface' and ask.profile == 'exos':
        return s.port_vlan.join_interfaces(ask.auth, result, read)


def _table_join_late(s, ask, result, read):
    auth, profile, table = ask.auth, ask.profile, ask.table
    if (profile in ('cisco_ios', 'cisco_xe') and table == 'route' and ask.query == 'route_lookup'
            and result['status'] == 'empty'):
        from . import route_fallback

        def read_route_table():
            if 'route_table' not in auth.enabled_queries:
                return s.tables.parse(profile, table, 'route_table', '', status='permission_denied')
            return read('route_table', table)

        return route_fallback.lookup(result, s.tables.literal(ask.ip)[1], read_route_table)
    if table == 'ip_interface' and profile == 'cisco_nxos' and ask.vrf is not None:
        # A management/customer interface must never borrow a mask from the default VRF.
        enabled = ('route_table',) if 'route_table_vrf' in auth.enabled_queries else ()
        return s.ip_interfaces.join(profile, result, enabled,
                                    lambda name, other: read(name + '_vrf', other, {'vrf': ask.vrf}))
    if profile == 'juniper_junos_els' and table == 'mac_entry' and result['records']:
        if 'vlans' in auth.enabled_queries:
            vlans = read('vlans', 'vlan')
            result['sources'].extend(vlans['sources'])
            for row in result['records']:
                ids = {v['vlan_id'] for v in vlans['records'] if v['name'] == row.get('vlan_name')}
                if len(ids) == 1:
                    row['vlan_id'] = ids.pop()
            if vlans['status'] not in ('ok', 'empty'):
                result['status'] = vlans['status']
                # The failed join read names its cause, as a direct read would.
                result.update({key: vlans[key] for key in ('error_code', 'error') if key in vlans})
            result['unparsed'].extend({**line, 'query': 'vlans'} for line in vlans['unparsed'])
            result['coverage']['unparsed_lines'] = len(result['unparsed'])
            result['warnings'] = list(dict.fromkeys(result['warnings'] + vlans['warnings']))
            coverage_warnings = list(dict.fromkeys(result['coverage'].get('warnings', []) + vlans['coverage'].get('warnings', [])))
            if coverage_warnings:
                result['coverage']['warnings'] = coverage_warnings
            result['coverage']['missing_fields'] = sorted({k for row in result['records'] for k, v in row.items() if v is None})
            if not result['coverage']['missing_fields']:
                result['warnings'] = [warning for warning in result['warnings'] if warning != 'fields_absent_in_catalogue_output']
            result['coverage']['complete'] = vlans['coverage']['complete'] and result['status'] in ('ok', 'empty') and not result['coverage']['missing_fields'] and not result['unparsed'] and not result['coverage'].get('warnings')
        else:
            result['warnings'].append('vlan_tag_join_not_enabled')
        return result


def _table_narrow(s, ask, result):
    if ask.profile == 'cisco_nxos' and ask.table == 'ip_interface_v6' and 'vlan_id' in ask.filters:
        selected_vlan = ask.filters.pop('vlan_id')
        result['records'] = [row for row in result['records'] if s.tables.vlan(row['interface']) == selected_vlan]
        return result


_ROLE_TABLE_FAMILY = SimpleNamespace(
    table_claim=_table_claim, preflight=_table_preflight, join_early=_table_join_early,
    join_late=_table_join_late, narrow=_table_narrow)


def check_intent(plan_name, plans, read_switch):
    """Compare declared checks against normalized switch_read results for one invocation."""
    from . import port_vlan, switch_pages, tables

    return _planned_ft("check_intent", plan_name=plan_name, plans=plans, read_switch=read_switch,
                       steps=lambda total: progress.Steps("check_intent", total=total),
                       normalize_port=normalization.normalize_port, membership=port_vlan.membership,
                       lag_flags=tables.LAG_FLAGS, max_bytes=switch_pages.MAX_BYTES, max_limit=switch_pages.MAX_LIMIT)


# The identity supplement that prints the host name where `show version` does not (EXOS sysName).
_HOSTNAME_SUPPLEMENTS = {"exos": "switch", "arista_eos": "hostname"}


def _locate_firmware(profile, status):
    from netops_core import tested

    if profile == 'fortinet':
        return _planned_ft("locate_firmware", status=status)
    if profile == 'exos':
        try:
            version = normalization.parse_identity(profile, status)['os_version']
        except normalization.IdentityError:
            version = None
        return tested.support(core_platforms.display_name(profile), version, ('33.6.1.14', '33.7.1.6'),
                              function='endpoint location')
    return None


def _locate_endpoint_run(auths, endpoint, progress=lambda result: None, *, deadline=None):
    with ExitStack() as connections:
        return _locate_endpoint_correlate(auths, endpoint, progress, deadline, connections)


def _locate_endpoint_correlate(auths, endpoint, progress, deadline, connections):
    from . import locate, tables, port_vlan
    budget = locate.Budget()
    if deadline is not None:
        budget.deadline = min(budget.deadline, deadline)
    verified = {}
    identified, firmware = {}, {}
    target_reads = dict.fromkeys((a.alias for a in auths), 0)
    import threading
    endpoints = [(a.host, a.port) for a in auths]
    lanes = {address: threading.RLock() for address in endpoints}
    # Distinct aliases of the same socket must not reserve its connection lane concurrently.
    readers = {a.alias: plugin_host.capability("exec.FortinetReader", "fortinet")(
                   a, connections, **_reader_services(a)) for a in auths
               if a.ssh_platform == 'fortinet' and endpoints.count((a.host, a.port)) == 1}

    def serialized(function):
        @wraps(function)
        def wrapped(auth, *args, **kwargs):
            with lanes[(auth.host, auth.port)]:
                token = _LOCATE_BUDGET.set(budget)
                connection = _FORTINET_READER.set(readers.get(auth.alias))
                try:
                    budget.remaining()
                    return function(auth, *args, **kwargs)
                finally:
                    _FORTINET_READER.reset(connection)
                    _LOCATE_BUDGET.reset(token)
        return wrapped

    def charge_read(auth):
        with budget.lock:
            try:
                core_sources.charge_target_read(target_reads, auth.alias, auth.locate_read_limit, budget.take)
            except core_sources.ReadLimit as exc:
                raise locate.LimitReached(str(exc)) from None

    def device(auth, profile, command, holder=None):
        with budget.lanes:
            charge_read(auth)
            if holder is not None and plugin_host.capability("fortios_vdom.contextual", "fortinet", services=())(holder.get('scope')):
                # Multi-VDOM FortiOS: one counted read inside the verified context of the session VDOM.
                rc, output, index, extras = _vdom_context_read(auth, profile, holder['scope']['vdom'], (command,),
                                                               extra=holder.get('extra', ()))
                holder.update(index=index, extras=extras)
                return rc, output
            return read_from_device(auth, profile, command)

    def read(auth, table, query, parameters, ip):
        profile = auth.ssh_platform
        if table == 'port_vlan' and profile == 'fortinet':
            return plugin_host.plugin_call("fortiswitch_ports.read_vlan", "fortinet", dict(
                auth=auth, parameters=parameters, read=lambda q, t, p: locate_endpoint_read(auth, profile, q, t, p)))
        if table == 'port_vlan':
            return port_vlan.read(auth, lambda q, t: locate_endpoint_read(auth, profile, q, t, None))
        if query is None:
            query, parameters, _ = tables.request(profile, table, ip=ip, device_types=auth.device_types)
        if query is None:
            return tables.parse(profile, table, None, '', status='unsupported')
        return locate_endpoint_read(auth, profile, query, table, parameters)

    @serialized
    @_audit_device_call
    def locate_endpoint_read(auth, platform, query, table, parameters):
        profile = platform
        # Both target policy and fixed catalogue rendering apply to every read,
        # including managed-switch serials. Learned data is never a command slot.
        try:
            profile, command, _ = _ssh_read_state(auth, profile, query, parameters)
        except PolicyScopeError:
            return tables.parse(profile, table, query, '', status='permission_denied')
        try:
            if auth.alias not in verified:
                verified[auth.alias] = (profile, _check_identity(auth, profile, device)[2])
                firmware[auth.alias] = _locate_firmware(*verified[auth.alias])
            holder = {'scope': None, 'extra': _membership_commands(auth, profile, query, table)}
            if profile == 'fortinet':
                holder['scope'] = _planned_ft("locate_scope", table=table, status=verified[auth.alias][1],
                                              inventory=auth.read_inventory)
            rc, output = device(auth, profile, command, holder)
            if profile == 'fortinet':
                output = _planned_ft("strip_redrawn_echo", output=output, command=command)
            cleaned = _redact_output(output, auth)
            if len(cleaned.encode()) > _SSH_CAPTURE_MAX_BYTES:
                return tables.parse(profile, table, query, '', status='truncated')
            cleaned = _fortiswitch_configuration_output(profile, query, parameters, cleaned, holder, table=table)
            state = normalization.output_status(cleaned, rc=rc, profile=profile, command=command)
            if table == 'identity':
                # An identity supplement: its text only yields the host name an LLDP neighbour is compared with.
                return {'status': 'ok' if state == 'ok' and not _cli_refused(profile, cleaned) else state, 'text': cleaned}
            refused = _cli_refused(profile, cleaned)
            if refused and state == 'ok':
                state = 'permission_denied'
            if table in locate.NAME_TABLES:
                result = locate.parse_name_read(profile, table, query, cleaned, state, parameters)
            else:
                result = tables.parse(profile, table, query, cleaned, rc=rc, status=state, command=command, refused=refused)
            if state == 'transport_error':
                result.update(_transport_failure('exit_status', auth))
            if normalization.exos_exit_250(profile, rc, cleaned, command=command):
                result['warnings'].append('exit_status_250')
            support = firmware[auth.alias]
            if support:
                result['firmware_support'] = support
            return _vdom_scoped_table(auth, result, holder, profile, table, query, command, cleaned)
        except plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()) as exc:
            return _vdom_refused_table(profile, table, query, exc)
        except locate.LimitReached:
            raise
        except _ProductIdentityError as exc:
            result = tables.parse(profile, table, query, '', status='unparsed')
            result['warnings'].append(exc.reason)
            return result
        except Exception as exc:
            return _transport_result(profile, table, query, exc, auth)

    @serialized
    def identify(auth):
        """Host names of a target this run has already verified: from its identity output, else from the
        catalogue supplement that prints it, when enabled (one more counted, audited read)."""
        if auth.alias not in verified:
            return ()
        if auth.alias in identified:
            return identified[auth.alias]
        profile, status = verified[auth.alias]
        query = _HOSTNAME_SUPPLEMENTS.get(profile)
        try:
            hostname = normalization.parse_identity(profile, status)["hostname"] if profile in normalization.IDENTITY_PROFILES else None
            if hostname is None and query in auth.enabled_queries:
                found = locate_endpoint_read(auth, profile, query, 'identity', None)
                record = dict.fromkeys(normalization.IDENTITY_FIELDS)
                if found['status'] == 'ok':
                    normalization.supplement_identity(record, query, found['text'])
                hostname = record['hostname']
        except normalization.IdentityError:
            # An identity that names no single host identifies no LLDP neighbour.
            hostname = None
        identified[auth.alias] = (hostname,) if hostname else ()
        return identified[auth.alias]

    def rest_read(auth, rest_endpoint):
        # Every REST GET actually sent is charged like an SSH read: per-target limit,
        # shared cap and deadline; its own timeout is capped by what remains.
        charge_read(auth)
        return budget.remaining()

    @serialized
    def stations(auth, mac, ip):
        return _wifi_clients_result(auth, mac=mac, ip=ip, before_read=rest_read)

    def wired(target_endpoint, report, **options):
        return locate.run(auths, target_endpoint, read, budget, report, identify, **options)

    @serialized
    @_audit_device_call
    def ruckus_read(auth, platform, query, table, parameters):
        """wireless path: one counted, audited Ruckus Unleashed catalogue read, redacted and parsed like ssh_read."""
        from datetime import datetime, timezone
        from .sanitize import redact_ruckus_secrets
        profile, command, _ = _ssh_read_state(auth, platform, query, parameters)
        captured = datetime.now(timezone.utc).isoformat(timespec='milliseconds')
        try:
            rc, output = device(auth, profile, command)
        except locate.LimitReached:
            raise
        except Exception as exc:
            return {'ok': False, 'error_code': _transport_cause(exc) or 'ssh_unavailable', 'failed_step': query}
        cleaned = _redact_output(redact_ruckus_secrets(output, _redaction_secret_forms(auth)), auth)
        source = {'query': query, 'command': command, 'content_sha256': digest_text(cleaned), 'captured_at': captured}
        if rc not in (0, None) or _cli_refused(profile, cleaned, command=command):
            return {'ok': False, 'error_code': 'device_cli_error', 'failed_step': query, 'sources': [source]}
        parsed = wifi_parse.summarize_ruckus(query, cleaned)
        if parsed['unparsed_count']:
            return {'ok': False, 'error_code': 'unparsed', 'failed_step': query, 'sources': [source]}
        if parsed.get('incomplete'):
            return {'ok': False, 'error_code': 'incomplete', 'failed_step': query, 'sources': [source]}
        return {'ok': True, 'records': parsed['records'], 'sources': [source]}

    def ruckus(auth, mac, ip):
        """Active clients of one Unleashed controller joined to the AP each is associated to (`show ap all`)."""
        clients = ruckus_read(auth, 'ruckus_unleashed', 'clients', 'wifi_client', None)
        if not clients['ok']:
            return clients
        rows = [row for row in clients['records'] if (mac is not None and row['mac'] == mac) or (ip is not None and row['ip'] == ip)]
        if not rows:
            return {**clients, 'records': []}
        aps = ruckus_read(auth, 'ruckus_unleashed', 'access_points', 'wifi_ap', None)
        if not aps['ok']:
            return {**aps, 'sources': clients['sources'] + aps.get('sources', [])}
        records = []
        for row in rows:
            ap = next((item for item in aps['records'] if item['mac'] and item['mac'] == row['ap_mac']), None)
            records.append({**{key: row[key] for key in ('mac', 'ip', 'wlan', 'vlan_id', 'channel', 'radio')},
                            'ap': None if ap is None else {
                                'mac': ap['mac'], 'name': ap['name'], 'ip': ap['ip'], 'role': ap['role'],
                                'uplink_ports': [port['interface'] for port in ap['lan_ports']
                                                 if (port['logical_link'] or '').lower() == 'up']}})
        return {'ok': True, 'records': records, 'sources': clients['sources'] + aps['sources']}

    @serialized
    @_audit_device_call
    def c9800_client(auth, mac, ip):
        from .triage_wifi import c9800_read
        from netops_core import c9800 as controller

        profile = "cisco_xe"
        if ip is not None:
            return {"ok": False, "error_code": "client_mac_required"}
        try:
            if auth.alias not in verified:
                verified[auth.alias] = (profile, _check_identity(auth, profile, device)[2])
            if not controller.CONTROLLER_IMAGE.search(verified[auth.alias][1]):
                return {"ok": False, "error_code": "unsupported_platform"}
        except _ProductIdentityError as exc:
            return {"ok": False, "error_code": exc.reason}
        except locate.LimitReached:
            raise
        except Exception as exc:
            return {"ok": False, "error_code": _transport_cause(exc) or "ssh_unavailable"}

        def read(query, parameters):
            try:
                _, command, _ = _ssh_read_state(auth, profile, query, parameters)
            except PolicyScopeError:
                return {"ok": False, "reason": "permission_denied"}
            try:
                rc, text = device(auth, profile, command)
            except locate.LimitReached:
                raise
            except Exception as exc:
                return {"ok": False, "reason": _transport_cause(exc) or "ssh_unavailable"}
            text = _redact_output(text, auth)
            state = normalization.output_status(text, rc=rc, profile=profile, command=command)
            if state != "ok" or _cli_refused(profile, text, command=command):
                return {"ok": False, "reason": state if state != "ok" else "device_cli_error"}
            if len(text.encode()) > _SSH_CAPTURE_MAX_BYTES:
                return {"ok": False, "reason": "truncated"}
            return {"ok": True, "text": text, "content_sha256": digest_text(text)}

        clients = c9800_read(read, "c9800_clients")
        sources = [clients["source"]] if "source" in clients else []
        if not clients["complete"]:
            return {"ok": False, "failed_step": "c9800_clients", "sources": sources,
                    "error_code": clients.get("reason", "incomplete")}
        station = next((row for row in clients["records"] if row["mac"] == mac), None)
        if station is None:
            return {"ok": True, "records": [], "sources": sources}
        detail = c9800_read(read, "c9800_client_detail", {"mac": mac})
        aps = c9800_read(read, "c9800_aps")
        sources.extend(item["source"] for item in (detail, aps) if "source" in item)
        client = next((row for row in detail["records"] if row["mac"] == mac), {})
        missing = [{"step": query, "reason": item.get("reason", "incomplete")}
                   for query, item in (("c9800_client_detail", detail), ("c9800_aps", aps)) if not item["complete"]]
        same_ap = client.get("ap_name", station["ap_name"]) == station["ap_name"]
        if not same_ap:
            missing.append({"step": "c9800_client_detail", "reason": "association_changed"})
        ap = wifi_parse.c9800_ap({**station, **client}, aps["records"]) if same_ap and aps["complete"] else None
        vlan = client.get("vlan", "")
        return {"ok": True, "sources": sources, "missing": missing,
                "records": [{"mac": mac, "ip": client.get("ip"), "wlan": client.get("wlan"),
                             "vlan_id": int(vlan) if vlan.isdecimal() else None,
                             "channel": client.get("channel"), "radio": client.get("slot"),
                             "locally_switched": client.get("data_switching") == "Local",
                             "ap": {"mac": ap["ethernet_mac"], "name": ap["name"], "ip": ap.get("ip"),
                                    "role": ap["state"]} if ap else None}]}

    def c9800_port(edge):
        from . import port_errors

        alias, port = edge["vantage"], edge["port"]
        target = next((auth for auth in auths if auth.alias == alias), None)
        if target is None or target.ssh_platform not in {"cisco_ios", "cisco_xe"}:
            return {"ap_port_diagnostics": {"status": "unsupported", "complete": False}}
        profile = target.ssh_platform
        diagnostics = {}
        for table in ("cdp_neighbor", "poe_port", "interface_errors"):
            try:
                if table == "interface_errors":
                    bounded = port_errors.bounded_queries(profile, port, target.enabled_queries, target.read_inventory)
                    if not bounded:
                        raise PolicyScopeError("no enabled per-port counter read")
                    observed = port_errors.read(target, port, locate_endpoint_read)
                    selected = observed["records"]
                else:
                    query, params, _ = tables.request(profile, table, interface=port, device_types=target.device_types)
                    if query is None:
                        diagnostics[table] = {"status": "unsupported", "complete": False}
                        continue
                    observed = locate_endpoint_read(target, profile, query, table, params)
                    field = "local_port" if table == "cdp_neighbor" else "port"
                    selected = [row for row in observed["records"] if row.get(field) == tables.port(port)]
                complete = observed["coverage"]["complete"] and len(selected) == len(observed["records"])
                if table != "cdp_neighbor":
                    complete = complete and bool(selected)
                status = observed["status"]
                diagnostics[table] = {"status": "incomplete" if not complete and status == "ok" else status,
                                      "complete": complete, "records": selected, "sources": observed["sources"]}
            except (PolicyScopeError, ValueError):
                diagnostics[table] = {"status": "permission_denied", "complete": False}
            except locate.LimitReached as exc:
                diagnostics[table] = {"status": str(exc), "complete": False}
        return diagnostics

    from . import locate_wifi
    kind, value = locate.selector(endpoint)
    if kind != 'hostname':
        return locate_wifi.run(auths, endpoint, budget, wired, stations, progress, ruckus=ruckus,
                               c9800=c9800_client, c9800_port=c9800_port)

    resolved = locate.resolve_name(auths, value, budget, read, progress)
    identity = resolved['resolution']
    if resolved['missing']:
        return resolved

    def with_resolution(result):
        return core_sources.with_resolution(result, resolved, identity)

    return with_resolution(locate_wifi.run(auths, identity['mac'], budget, wired, stations,
                                          lambda result: progress(with_resolution(result)),
                                          ruckus=ruckus, c9800=c9800_client, c9800_port=c9800_port,
                                          expected_ip=identity['ip']))


def vpc_compare(auths: list[TargetAuth], vpc_id: str) -> dict[str, Any]:
    """Compare exactly two enrolled NX-OS targets using only their enabled reads."""
    from . import switch_vpc
    from .read_policy import _validate_slot

    number = int(_validate_slot(vpc_id, 'vpc_id'))
    profile = 'cisco_nxos'
    if (len(auths) != 2 or len({auth.alias for auth in auths}) != 2
            or len({(auth.host, auth.port) for auth in auths}) != 2
            or any(auth.ssh_platform != profile for auth in auths)):
        raise ValueError('vpc_compare requires two distinct enrolled NX-OS targets')
    queries = (('vpc_status', None), ('vpc_member_consistency', {'vpc_id': vpc_id}))
    for auth in auths:
        for query, parameters in queries:
            _ssh_read_state(auth, profile, query, parameters)

    observations = []
    for auth in auths:
        brief, parameters = (ssh_read(auth, profile, query, values, 0, 16000) for query, values in queries)
        source_states = []
        for (query, _), result, key in zip(queries, (brief, parameters), ('vpc', 'vpc_consistency')):
            state = result.get(key, {}).get('state') or result.get('status') or result.get('error_code')
            source_states.append({'query': query, 'status': state, 'content_sha256': result.get('content_sha256'),
                                  **{name: result[name] for name in ('firmware_support', 'warnings') if name in result}})
        observations.append({'target': auth.alias, 'sources': source_states,
                             'vpc': brief.get('vpc', {}), 'consistency': parameters.get('vpc_consistency', {})})
    result = switch_vpc.compare(observations, number)
    return {'ok': result['state'] != 'incomplete', **result}


def locate_endpoint(targets: list[str], endpoint: str, auth_context: str) -> dict[str, Any]:
    """Credentials travel over a private pipe to a separately bounded worker."""
    from . import endpoint_worker, locate
    locate.selector(endpoint)
    # Decode before spawning: an invalid or incomplete injected scope cannot
    # trigger a worker, and the worker repeats this check before device access.
    endpoint_worker.decode(targets, auth_context)
    return endpoint_worker.call(targets, endpoint, auth_context)


@_audit_device_call
def triage_port(auth: TargetAuth, interface: str, domain: str = 's0') -> dict[str, Any]:
    """Correlate authorized EXOS or EOS port reads; the EXOS domain is enrolled in services."""
    from . import triage_port as triage
    from .triage_routing import CISCO_RUNBOOK_TESTED
    if auth.ssh_platform in CISCO_RUNBOOK_TESTED:
        if domain != 's0':
            raise ValueError('domain applies only to Switch Engine triage_port')
        return _cisco_runbook(auth, "triage_port", interface=interface)
    if auth.ssh_platform == 'arista_eos':
        return _triage_port_eos(auth, interface, domain)
    if auth.ssh_platform == 'juniper_junos_els':
        platform = auth.ssh_platform
        if domain != 's0':
            raise ValueError('domain applies only to Switch Engine triage_port')
        from .read_policy import _validate_slot
        _validate_slot(interface, 'junos_physical_interface')
        _ssh_read_state(auth, platform, 'interface_details', {'interface': interface})

        def read_raw(query, parameters):
            if query not in auth.enabled_queries:
                return {'ok': False, 'status': 'permission_denied', 'query': query}
            max_bytes = 48000 if query == 'interface_details' else 16000
            return ssh_read(auth, platform, query, parameters, 0, max_bytes)

        return {'target': auth.alias, 'platform': platform, **triage.run_junos(interface, read_raw)}

    if auth.ssh_platform != 'exos':
        raise ValueError('unsupported_platform: triage_port supports Extreme Switch Engine (EXOS), EOS, Junos ELS and IOS/IOS XE')
    # Validate both selectors and inventory before the first transport call.
    _ssh_read_state(auth, auth.ssh_platform, 'stp_port_detail', {'interface': interface, 'domain': domain})
    from . import tables

    def read_table(table):
        query = 'lldp_interface_details' if table == 'lldp_neighbor' else tables.BINDINGS[auth.ssh_platform].get(table)
        if query not in auth.enabled_queries:
            return tables.parse(auth.ssh_platform, table, query, '', status='permission_denied')
        if table == 'lldp_neighbor':
            return derived_visibility.record_table(auth.ssh_platform, normalized_query(
                auth, auth.ssh_platform, query, table, {'interface': interface}), query)
        return derived_visibility.record_table(
            auth.ssh_platform, switch_read(auth, table, interface=interface, limit=500, max_bytes=48000))

    def read_raw(query, params):
        if query not in auth.enabled_queries:
            return {'ok': False, 'status': 'permission_denied', 'query': query}
        return ssh_read(auth, auth.ssh_platform, query, params, 0, 16000)

    result = triage.run(interface, domain, read_table, read_raw)
    return {'target': auth.alias, 'platform': auth.ssh_platform, **result}


def _triage_port_eos(auth: TargetAuth, interface: str, domain: str) -> dict[str, Any]:
    from . import tables, triage_port as triage
    if domain != 's0':
        raise ValueError('domain applies only to Switch Engine triage_port')
    # Validate the selector and inventory before the first transport call.
    _ssh_read_state(auth, auth.ssh_platform, 'stp_interface_detail', {'interface': interface})

    def read_table(table):
        query = tables.request(auth.ssh_platform, table, interface=interface)[0]
        if query not in auth.enabled_queries:
            return tables.parse(auth.ssh_platform, table, query, '', status='permission_denied')
        return derived_visibility.record_table(
            auth.ssh_platform, switch_read(auth, table, interface=interface, limit=500, max_bytes=48000))

    def read_raw(query, params):
        if query not in auth.enabled_queries:
            return {'ok': False, 'status': 'permission_denied', 'query': query}
        return ssh_read(auth, auth.ssh_platform, query, params, 0, 16000)

    return {'target': auth.alias, 'platform': auth.ssh_platform, **triage.run_eos(interface, read_table, read_raw)}
