from __future__ import annotations

import hashlib
import http.client
import io
import json
import re
import ssl
import time
import types
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import partial

from netops_core import exos_config, fabric_engine, firmware_warnings, hostkey, prompt, ssh
from netops_core import legacy_ssh as legacy
from netops_core.ruckus_zoneflex import PLATFORM as ZONEFLEX_PLATFORM
from netops_core.port_protection import EXOS_PORT
from netops_core.secret_classes import classify, mask_url_userinfo
from netops_core.session import FORTINET_LOGIN_SECONDS, SessionError, fortinet_session
from netops_core.validation import unprintable_character

from . import exos_readback, l1_cli, l1_exos, l1_fabric_engine, l1_fortios, l1_junos, l1_linux, l1_ruckus, platforms
from .platforms import (
    HIDDEN, INCOMPLETE, NOT_SUPPORTED, UNPROVEN, VISIBLE,
    SectionVisibility, SnapshotMetadata, SSHStep,
)
from .inputs import InputError, read_regular

MOMENT_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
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
COMPLETENESS_SECTION = "snapshot"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
REST_SCHEME = "https://"
REST_METHOD = "POST"
REST_TARGET = "/api/v2/monitor/system/config/backup?scope=global"
REST_PORT = 443
REST_TIMEOUT_SECONDS = 30.0
REST_ACCEPT = "text/plain"
READ_CHUNK_BYTES = 65536
REST_MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
REST_ERROR_HEAD_BYTES = 4096
REST_TIMEOUT_REASON = "the device did not finish the answer within the timeout"
TLS_FINGERPRINT_LENGTH = 64
TLS_FINGERPRINT_CHARS = frozenset("0123456789abcdef")
SSH_PORT = 22
SSH_TIMEOUT_SECONDS = 120.0
# SSH collection limits, set from a measured FortiOS configuration dump rather than copied from the
# REST body cap (docs/channels.md, "Limits of an SSH collection"). The byte budget is shared by all
# commands of one collection; the idle limit ends a command after that long without output.
SSH_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
SSH_IDLE_TIMEOUT_SECONDS = 15.0


class CollectError(Exception):
    def __init__(self, message: str, event=None, events=None):
        super().__init__(message)
        self.event = event
        if events is None:
            events = () if event is None else (event,)
        self.events = tuple(events)


class ResponseTooLarge(Exception):
    pass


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


@dataclass(frozen=True)
class ChannelEvent:
    device: str
    channel: str
    request: str
    response_sha256: str = field(repr=False)
    response_bytes: int
    started_at: str
    finished_at: str
    outcome: str


def _checked_text(name: str, value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CollectError("%s must be a non-empty string, got %r" % (name, value))
    return value


def _clock(now):
    if now is None:
        return lambda: datetime.now(timezone.utc)
    if callable(now):
        return now
    raise CollectError("now must be a callable returning an aware datetime, got %r" % (now,))


def _moment(clock) -> str:
    value = clock()
    if not isinstance(value, datetime):
        raise CollectError("clock must return a datetime, got %r" % (value,))
    if value.tzinfo is None or value.utcoffset() is None:
        raise CollectError("clock must return a timezone aware datetime, got %r" % (value,))
    return value.astimezone(timezone.utc).strftime(MOMENT_FORMAT)


def _finished(
    device: str,
    request: str,
    started_at: str,
    clock,
    digest: str,
    size: int,
    outcome: str,
    channel: str = CHANNEL_FILE,
) -> ChannelEvent:
    finished_at = _moment(clock)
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


def collect_file(device, platform, source, profile, now=None) -> tuple:
    _checked_text("device", device)
    _checked_text("platform", platform)
    _checked_text("source", source)
    _checked_text("profile", profile)
    clock = _clock(now)
    started_at = _moment(clock)
    try:
        data = read_regular(source, MAX_SNAPSHOT_BYTES)
    except OSError as error:
        raise CollectError(
            "cannot read snapshot: %s" % error,
            _finished(device, source, started_at, clock, EMPTY_SHA256, 0, OUTCOME_FAILED),
        )
    except InputError as error:
        raise CollectError(
            "cannot read snapshot %s: %s" % (source, error),
            _finished(device, source, started_at, clock, EMPTY_SHA256, 0, OUTCOME_FAILED),
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CollectError(
            "snapshot is not valid UTF-8 (%s): %s" % (source, error.reason),
            _finished(device, source, started_at, clock,
                      EMPTY_SHA256 if platform == PLATFORM_RUCKUS else hashlib.sha256(data).hexdigest(),
                      0 if platform == PLATFORM_RUCKUS else len(data), OUTCOME_FAILED),
        )
    if platform == PLATFORM_RUCKUS:
        try:
            text = l1_ruckus.parse(text).text()
        except l1_ruckus.ParseError as error:
            raise CollectError(str(error), _finished(device, source, started_at, clock,
                                                     EMPTY_SHA256, 0, OUTCOME_FAILED)) from None
        data = text.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    event = _finished(device, source, started_at, clock, digest, len(data), OUTCOME_OK)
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


def _checked_timeout(value) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CollectError("timeout must be a positive number of seconds, got %r" % (value,))
    seconds = float(value)
    if not 0 < seconds < float("inf"):
        raise CollectError("timeout must be a positive number of seconds, got %r" % (value,))
    return seconds


def _checked_budget(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise CollectError(
            "max_response_bytes must be a positive whole number of bytes, got %r" % (value,)
        )
    return value


def _checked_credential(value):
    if isinstance(value, (str, bytes, bytearray)) or not callable(getattr(value, "use", None)):
        raise CollectError(
            "credential must be a credential store handle with use(), got %s"
            % type(value).__name__
        )
    return value


def _checked_tls_fingerprint(value):
    if value is None:
        return None
    if (
        isinstance(value, str)
        and len(value) == TLS_FINGERPRINT_LENGTH
        and set(value.lower()) <= TLS_FINGERPRINT_CHARS
    ):
        return value.lower()
    raise CollectError(
        "tls_fingerprint must be the sha256 certificate fingerprint of the device,"
        " %d hexadecimal characters, or None, got %r" % (TLS_FINGERPRINT_LENGTH, value)
    )


def _rest_target(host) -> tuple:
    if not isinstance(host, str) or not host:
        raise CollectError("host must be a non-empty string")
    problem = unprintable_character(host)
    if problem is not None:
        raise CollectError("host must not contain %s" % problem)
    text = host.strip()
    if not text:
        raise CollectError("host must be a non-empty string")
    if "@" in text:
        raise CollectError("host must not carry credentials, name a credential store record")
    if text.lower().startswith(REST_SCHEME):
        text = text[len(REST_SCHEME):]
    elif "://" in text:
        raise CollectError("host must be reached over https")
    text = text.rstrip("/")
    if not text or any(mark in text for mark in ("/", "?", "#", " ")):
        raise CollectError("host must be a bare host or host:port")
    name, port = text, REST_PORT
    if ":" in text:
        name, _, digits = text.partition(":")
        try:
            port = int(digits) if digits.isascii() and digits.isdigit() else 0
        except ValueError:
            port = 0
        if not 1 <= port <= 65535:
            raise CollectError("host port must be a number between 1 and 65535")
    if not name:
        raise CollectError("host must be a bare host or host:port")
    return name, port, "%s%s" % (REST_SCHEME, text)


class _BoundedReceive(io.RawIOBase):
    def __init__(self, peer, deadline):
        self._peer = peer
        self._deadline = deadline
        self._reader = peer.makefile("rb", buffering=0)

    def close(self) -> None:
        try:
            self._reader.close()
        finally:
            super().close()

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError(REST_TIMEOUT_REASON)
        self._peer.settimeout(left)
        try:
            return self._reader.readinto(buffer)
        except TimeoutError:
            raise TimeoutError(REST_TIMEOUT_REASON) from None


class _BoundedSocket:
    def __init__(self, peer, deadline):
        self._peer = peer
        self._deadline = deadline

    def __getattr__(self, name):
        return getattr(self._peer, name)

    def makefile(self, mode="rb", buffering=None, **named):
        if "b" not in mode or "w" in mode or "+" in mode:
            return self._peer.makefile(mode, buffering, **named)
        size = buffering if isinstance(buffering, int) and buffering > 0 else io.DEFAULT_BUFFER_SIZE
        return io.BufferedReader(_BoundedReceive(self._peer, self._deadline), size)


class _RestConnection:
    def __init__(self, connection, timeout):
        self._connection = connection
        self._timeout = timeout

    def fingerprint(self):
        peer = getattr(self._connection, "sock", None)
        certificate = peer.getpeercert(True) if peer is not None else None
        if not certificate:
            return None
        return hashlib.sha256(certificate).hexdigest()

    def request(self, method, target, headers, max_bytes=REST_MAX_BODY_BYTES):
        deadline = time.monotonic() + self._timeout
        self._bounded(deadline, self._connection.request, method, target, headers=headers)
        self._bound_receive(deadline)
        response = self._bounded(deadline, self._connection.getresponse)
        try:
            if isinstance(response, http.client.HTTPResponse) and response.chunked:
                response._read_next_chunk_size = types.MethodType(_read_chunk_size, response)
            if response.status != 200:
                self._bounded(deadline, response.read, REST_ERROR_HEAD_BYTES)
                return response.status, b""
            _checked_framing(response)
            chunks, size = [], 0
            while True:
                chunk = self._bounded(deadline, response.read, READ_CHUNK_BYTES)
                if not chunk:
                    remaining = getattr(response, "length", None)
                    if remaining:
                        raise http.client.IncompleteRead(b"", remaining)
                    break
                if size + len(chunk) > max_bytes:
                    raise ResponseTooLarge(max_bytes)
                chunks.append(chunk)
                size += len(chunk)
            return response.status, b"".join(chunks)
        finally:
            _closed(response)

    def _bound_receive(self, deadline) -> None:
        peer = getattr(self._connection, "sock", None)
        if peer is None or isinstance(peer, _BoundedSocket):
            return
        self._connection.sock = _BoundedSocket(peer, deadline)

    def _bounded(self, deadline, call, *arguments, **named):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError(REST_TIMEOUT_REASON)
        peer = getattr(self._connection, "sock", None)
        if peer is not None:
            peer.settimeout(left)
        try:
            answer = call(*arguments, **named)
        except TimeoutError:
            raise TimeoutError(REST_TIMEOUT_REASON) from None
        self._within(deadline)
        return answer

    @staticmethod
    def _within(deadline) -> None:
        if time.monotonic() > deadline:
            raise TimeoutError(REST_TIMEOUT_REASON)

    def close(self):
        self._connection.close()


def _open(host, port, timeout, pinned):
    context = ssl.create_default_context()
    if pinned:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    connection.connect()
    return _RestConnection(connection, timeout)


def _read_chunk_size(response):
    line = response.fp.readline(http.client._MAXLINE + 1)
    if len(line) > http.client._MAXLINE:
        raise http.client.LineTooLong("chunk size")
    size = line.removesuffix(b"\r\n").split(b";", 1)[0]
    if not line.endswith(b"\r\n") or not re.fullmatch(b"[0-9A-Fa-f]+", size):
        response._close_conn()
        raise ValueError("invalid chunk size")
    return int(size, 16)


def _checked_framing(response) -> None:
    lengths = response.msg.get_all("Content-Length") or []
    if lengths and response.msg.get_all("Transfer-Encoding"):
        raise http.client.HTTPException("Content-Length together with Transfer-Encoding")
    values = set()
    for line in lengths:
        for value in line.split(","):
            value = value.strip()
            if not (value.isascii() and value.isdigit()):
                raise http.client.HTTPException("Content-Length is not a whole number")
            values.add(int(value))
    if len(values) > 1:
        raise http.client.HTTPException("conflicting Content-Length values")
    if values:
        # http.client leaves the length unset for merged values such as "34, 34" and would
        # then wait for the peer to close; read exactly the verified length instead.
        response.length = values.pop()


def _closed(connection) -> None:
    close = getattr(connection, "close", None)
    if not callable(close):
        return
    try:
        close()
    except Exception:
        pass


def _verified(connection, pin, source, failed) -> None:
    if pin is None:
        return
    seen = connection.fingerprint()
    if not isinstance(seen, str) or seen.lower() != pin:
        raise CollectError(
            "certificate of %s does not match the pinned fingerprint (expected %s, got %s)"
            % (source, pin, seen),
            failed(),
        )


def _call(connection, credential, max_bytes):
    return connection.request(
        REST_METHOD,
        REST_TARGET,
        {"Authorization": "Bearer %s" % credential.use(), "Accept": REST_ACCEPT},
        max_bytes,
    )


def collect_fortios_rest(
    device,
    host,
    credential,
    profile,
    tls_fingerprint=None,
    timeout=REST_TIMEOUT_SECONDS,
    max_response_bytes=REST_MAX_BODY_BYTES,
    opener=None,
    now=None,
) -> tuple:
    _checked_text("device", device)
    _checked_text("profile", profile)
    name, port, source = _rest_target(host)
    pin = _checked_tls_fingerprint(tls_fingerprint)
    seconds = _checked_timeout(timeout)
    budget = _checked_budget(max_response_bytes)
    _checked_credential(credential)
    connect = _open if opener is None else opener
    request = "%s %s%s" % (REST_METHOD, source, REST_TARGET)
    clock = _clock(now)
    started_at = _moment(clock)

    def failed(digest=EMPTY_SHA256, size=0):
        return _finished(
            device, request, started_at, clock, digest, size, OUTCOME_FAILED, CHANNEL_REST
        )

    try:
        connection = connect(name, port, seconds, pin is not None)
    except Exception as error:
        raise CollectError("cannot open %s: %s" % (source, error), failed()) from None
    try:
        _verified(connection, pin, source, failed)
    except CollectError:
        _closed(connection)
        raise
    except Exception as error:
        _closed(connection)
        raise CollectError(
            "cannot read the certificate of %s (%s)" % (source, type(error).__name__), failed()
        ) from None
    try:
        answer = _call(connection, credential, budget)
    except ResponseTooLarge:
        raise CollectError(
            "%s %s answered with more than %d bytes, the collector read no further"
            % (REST_METHOD, source, budget),
            failed(),
        ) from None
    except Exception as error:
        raise CollectError(
            "%s %s failed (%s)" % (REST_METHOD, source, type(error).__name__), failed()
        ) from None
    finally:
        _closed(connection)
    try:
        status, body = answer
    except (TypeError, ValueError):
        raise CollectError(
            "the rest channel must answer with status and body, got %s" % type(answer).__name__,
            failed(),
        ) from None
    if not isinstance(body, (bytes, bytearray)):
        raise CollectError(
            "the rest channel must answer with bytes, got %s" % type(body).__name__, failed()
        )
    data = bytes(body)
    digest = hashlib.sha256(data).hexdigest()
    if len(data) > budget:
        raise CollectError(
            "%s %s answered with more than %d bytes, the collector read no further"
            % (REST_METHOD, source, budget),
            failed(digest, len(data)),
        )
    if status != 200:
        raise CollectError(
            "%s %s returned http status %s" % (REST_METHOD, source, status),
            failed(digest, len(data)),
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CollectError(
            "snapshot is not valid UTF-8 (%s): %s" % (source, error.reason),
            failed(digest, len(data)),
        )
    firmware_warnings.observe_fortios_config(device, text)
    event = _finished(
        device, request, started_at, clock, digest, len(data), OUTCOME_OK, CHANNEL_REST
    )
    snapshot = Snapshot(
        device=device,
        platform=PLATFORM_FORTIOS,
        channel=CHANNEL_REST,
        source=source,
        sha256=digest,
        size_bytes=len(data),
        collected_at=event.finished_at,
        profile=profile,
        text=text,
    )
    implementation = platforms.optional_collector(PLATFORM_FORTIOS)
    if implementation is not None:
        snapshot = replace(snapshot, metadata=implementation.snapshot_metadata(snapshot, {}, {}))
    return snapshot, event


RUNNING = "show running-config"
SNMP_USERS = SSHStep("show snmp user", section="snmp users")
JUNOS_CONFIG = "show configuration | display set | no-more"
JUNOS_INHERITANCE = "show configuration | display inheritance | display set | no-more"

SSH_STEPS = {
    PLATFORM_FORTIOS: (
        SSHStep(
            command="get system console",
            field="output",
            expect="standard",
            known=("more",),
            remedy="set console output to standard first",
            prompt=True,
        ),
        SSHStep(command="show", snapshot=True, prompt=True),
    ),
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


def _checked_command(value) -> str:
    command = _checked_text("command", value)
    if any(mark in command for mark in ("\n", "\r", "\x00")):
        raise CollectError("command must be a single line, got %r" % (value,))
    return command


def _checked_platform(value) -> tuple:
    steps = SSH_STEPS.get(value) if isinstance(value, str) else None
    if steps is None:
        raise CollectError(
            "platform must be one of %s, got %r" % (", ".join(SSH_PLATFORMS), value)
        )
    return steps


_DIAGNOSTIC_SECRET = re.compile(
    r"(?i)((?<![\w-])ENC[ \t]+|(?<![\w-])(?:password|passwd|passphrase|psk(?:secret)?|secret|"
    r"(?:access[_-])?token|api[_-]?key)[ \t]*[=:][ \t]*)"
    r"""("(?:[^"\\]|\\.)*"|'[^']*'|[^\s&#,;)\]}]+)"""
)


_DESCRIBED_CHARACTERS = 120


def _described(value, field) -> str:
    # A device field is a general value, not an APT proxy line: its URL authority ends at the first "/", "?" or "#"
    # (RFC 3986), so "@" in a query keeps the host. A raw "?" or "#" in a password still masks through the last "@"
    # when the text before it holds ":" and a value that cannot be a port. The rule is shared with Helper and Admin.
    masked = mask_url_userinfo(value, lambda: l1_linux.REDACTED)
    cleaned = _DIAGNOSTIC_SECRET.sub(lambda match: match[1] + l1_linux.REDACTED, masked)
    if cleaned == value and classify(field + ": ", value).verdict == "secret":
        return repr(l1_linux.REDACTED)
    # The value stays visible (§83), but bounded: secrets are masked in the whole value first, then a long value
    # is cut, so an oversized answer cannot flood the error and the cut never uncovers a masked secret.
    if len(cleaned) > _DESCRIBED_CHARACTERS:
        return "%r \u2026 (%d bytes)" % (cleaned[:_DESCRIBED_CHARACTERS], len(value.encode("utf-8", "replace")))
    return repr(cleaned)


def _field(text, name):
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if separator and key.strip() == name:
            return value.strip()
    return None


def _ssh_source(login, address, port) -> str:
    if port == SSH_PORT:
        return "%s@%s" % (login, address)
    return "%s@%s:%s" % (login, address, port)


def _ssh_step(device, request, command, clock, required, execute, *, fortios_snapshot=False,
              exos_read_only=False) -> tuple:
    started_at = _moment(clock)

    def failed(digest=EMPTY_SHA256, size=0):
        return _finished(
            device, request, started_at, clock, digest, size, OUTCOME_FAILED, CHANNEL_SSH
        )

    try:
        result = execute(command)
    except (ssh.SshError, SessionError) as error:
        reason = _ssh_failure(error)
        if fortios_snapshot and reason in ("output-limit", "timeout", "pager"):
            return b"", failed(), reason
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
    return data, _finished(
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
    elif (platform not in (PLATFORM_FORTIOS, PLATFORM_FABRIC_ENGINE, PLATFORM_LINUX) or section.channel != CHANNEL_SSH
          or not record.host_key or record.legacy_ssh or credential is None):
        raise CollectError("Delegation requires SSH on FortiOS, Fabric Engine, Linux, Ruckus Unleashed or "
                           "Ruckus ZoneFlex with a pinned public host key and an enrolled credential")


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
    _checked_text("device", device)
    steps = _checked_platform(platform)
    if platform == PLATFORM_FORTIADC:
        return _collect_fortiadc(device, address, port, credential, host_key_fingerprint, host_key, legacy_ssh,
                                 timeout, session, max_response_bytes, now, fortiadc_tls_fingerprint)
    if platform == PLATFORM_FORTISWITCH:
        from .fortiswitch_collect import collect_fortiswitch
        if fortilink is None:
            raise CollectError("platform fortiswitch is read through its FortiLink controller; name its serial")
        _checked_credential(credential)
        try:
            profile = legacy.checked(legacy_ssh)
        except legacy.LegacySshError as error:
            raise CollectError(str(error)) from None
        target = types.SimpleNamespace(platform=PLATFORM_FORTIOS, address=address, port=port, legacy_ssh=profile,
                                       host_key_fingerprint=host_key_fingerprint, host_key=host_key)
        return collect_fortiswitch(device, target, credential, fortilink.serial,
                                   known_switches=fortilink.known_switches, timeout=_checked_timeout(timeout),
                                   budget=_checked_budget(max_response_bytes), clock=_clock(now),
                                   before_open=before_open, session=session,
                                   inventory_platform=inventory_platform or PLATFORM_FORTISWITCH,
                                   controller=fortilink.controller)
    if platform == PLATFORM_FORTIOS:
        implementation = platforms.optional_collector(platform)
        if implementation is not None:
            steps = implementation.SSH_STEPS
    if platform == PLATFORM_RUCKUS:
        from .ruckus_collect import collect_unleashed
        from .ruckus_zoneflex_collect import collect_zoneflex
        _checked_credential(credential)
        inventory_platform = inventory_platform or "ruckus_unleashed"
        target = types.SimpleNamespace(platform=inventory_platform, address=address, port=port, legacy_ssh=legacy_ssh,
                                       host_key_fingerprint=host_key_fingerprint, host_key=host_key)
        adapter = collect_zoneflex if inventory_platform == ZONEFLEX_PLATFORM else collect_unleashed
        return adapter(device, target, credential, _checked_timeout(timeout),
                       _checked_budget(max_response_bytes), _clock(now), before_open, inventory_platform)
    if platform == PLATFORM_FABRIC_ENGINE:
        from .fabric_engine_collect import collect_fabric_engine
        _checked_credential(credential)
        target = types.SimpleNamespace(
            platform=fabric_engine.PLATFORM, address=address, port=port, legacy_ssh=legacy_ssh,
            host_key_fingerprint=host_key_fingerprint, host_key=host_key,
        )
        return collect_fabric_engine(device, target, credential, _checked_timeout(timeout),
                                     _checked_budget(max_response_bytes), _clock(now), before_open, delegated,
                                     inventory_platform or fabric_engine.PLATFORM)
    modern = platform in EXEC_PLATFORMS or platform == PLATFORM_LINUX
    remaining = _checked_budget(max_response_bytes)
    seconds = _checked_timeout(timeout)
    _checked_credential(credential)
    try:
        profile = legacy.checked(legacy_ssh)
    except legacy.LegacySshError as error:
        raise CollectError(str(error)) from None
    login = getattr(credential, "login", None)
    source = _ssh_source(login, address, port)
    clock = _clock(now)
    started_at = _moment(clock)

    def failed():
        return _finished(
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
            if platform == PLATFORM_FORTIOS:
                if session is None:
                    target = types.SimpleNamespace(
                        platform=platform, address=address, port=port, legacy_ssh=profile,
                        host_key_fingerprint=host_key_fingerprint, host_key=host_key,
                    )
                    if before_open is not None:
                        before_open()
                    session = stack.enter_context(fortinet_session(
                        target, credential, connect_timeout_seconds=min(seconds, FORTINET_LOGIN_SECONDS),
                        timeout_seconds=seconds, idle_timeout_seconds=min(seconds, SSH_IDLE_TIMEOUT_SECONDS),
                        capture_max_bytes=remaining,
                    ))
            elif platform in (PLATFORM_LINUX, PLATFORM_EXOS) and host_key is not None:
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
        except SessionError as error:
            raise CollectError("%s %s: %s" % (source, steps[0].command, error), failed()) from None

        def execute(command, *, readback=False):
            nonlocal remaining, readback_session
            if remaining <= 0:
                raise ssh.OutputLimitError()
            available = deadline - time.monotonic()
            if available <= 0:
                raise ssh.SshError("SSH collection timeout")
            idle = min(available, SSH_IDLE_TIMEOUT_SECONDS)
            try:
                if platform == PLATFORM_FORTIOS:
                    result = session.run(command, timeout_seconds=available, idle_timeout_seconds=idle,
                                         capture_max_bytes=remaining, respect_session_limits=True)
                else:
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

        if platform == PLATFORM_LINUX:
            return _collect_linux(device, inventory_platform or platform, steps, source, login, clock, execute)
        if modern:
            return _collect_exec(device, platform, inventory_platform or platform, steps,
                                 source, login, clock, execute)
        builder = implementation.snapshot_metadata if platform == PLATFORM_FORTIOS and implementation else None
        return _collect_ssh_steps(device, platform, steps, source, login, clock, failed, execute, builder,
                                  exos_intent or {}, partial(execute, readback=True))


def _collect_linux(device, inventory_platform, steps, source, login, clock, execute) -> tuple:
    """Run the fixed Linux reads and build a redacted snapshot (l1_linux).

    A non-zero exit status is part of the answer: the snapshot keeps it with the class of the
    standard error, never its text. A refused required read creates no audit; a timeout or the
    byte budget leaves an incomplete snapshot.
    """
    events, blocks = [], []
    for step in steps:
        started = _moment(clock)
        request = "%s %s" % (source, step.command)
        try:
            result = execute(step.command)
        except (ssh.SshError, SessionError) as error:
            reason = _ssh_failure(error)
            event = _finished(device, request, started, clock, EMPTY_SHA256, 0, OUTCOME_FAILED, CHANNEL_SSH)
            events.append(event)
            if reason in ("output-limit", "timeout"):
                return _incomplete_ssh(device, PLATFORM_LINUX, inventory_platform, source, login, reason,
                                       event), tuple(events)
            raise CollectError("%s: %s" % (request, reason), event, events) from None
        try:
            text = result.stdout.decode("utf-8").replace("\r\n", "\n")
        except UnicodeDecodeError:
            event = _finished(device, request, started, clock, EMPTY_SHA256, 0, OUTCOME_FAILED, CHANNEL_SSH)
            events.append(event)
            return _incomplete_ssh(device, PLATFORM_LINUX, inventory_platform, source, login, "invalid-utf8",
                                   event), tuple(events)
        accepted = result.rc in l1_linux.SOURCES[step.section][1]
        stderr = l1_linux.classify_stderr(result.rc, getattr(result, "stderr", b""))
        block = l1_linux.block(step.section, result.rc, stderr, text)
        body = block.partition("\n")[2].encode("utf-8")
        event = _finished(device, request, started, clock, hashlib.sha256(body).hexdigest(), len(body),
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
    metadata = SnapshotMetadata(inventory_platform, {}, auxiliary, complete=True, tree=tree)
    body = text.encode("utf-8")
    return Snapshot(device, PLATFORM_LINUX, CHANNEL_SSH, source, hashlib.sha256(body).hexdigest(), len(body),
                    events[-1].finished_at, login, text, metadata), tuple(events)


def _collect_ssh_steps(device, platform, steps, source, login, clock, failed, execute, builder, exos_intent,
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
        request = "%s %s" % (source, _checked_command(step.command))
        if step.section and not step.snapshot:
            started = _moment(clock)
            data, answer, reason = _read_exec(execute, step.command)
            events.append(_finished(device, request, started, clock, hashlib.sha256(data).hexdigest(), len(data),
                                    OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH))
            if not reason:
                answers[step.section] = answer
            visibility[step.section] = _auxiliary_visibility(reason)
            continue
        exos_read_only = step.snapshot and exos_operational_readbacks
        try:
            data, event, reason = _ssh_step(device, request, step.command, clock, step.snapshot, execute,
                                            fortios_snapshot=platform == PLATFORM_FORTIOS and step.snapshot,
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
    if platform == PLATFORM_FORTIOS:
        firmware_warnings.observe_fortios_config(device, text)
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
    if builder is not None:
        snapshot = replace(snapshot, metadata=builder(snapshot, answers, visibility))
    elif platform == PLATFORM_EXOS:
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
        started = _moment(clock)
        data, answer, reason = _read_exec(execute, command, clean_stderr=True)
        value = None
        if not reason:
            value = decode(answer)
            if value is None:
                reason = "truncated"
        events.append(_finished(device, f"{source} {command}", started, clock, hashlib.sha256(data).hexdigest(),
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


# FortiADC failure classes (docs/channels.md, "FortiADC"): the message is the fixed text of the class,
# never the text of the underlying error, which may quote device or client output.
FORTIADC_CLASSES = {
    "host-key-pin": "the inventory pin is missing or does not match the enrolled host key; nothing was sent",
    "host-key-mismatch": "the device presented a host key other than the pinned one; no password or command was sent",
    "authentication-failed": "the device refused the credential",
    "transport-error": "the connection closed before a prompt - check the network, the source address"
                       " and the account's trusted hosts",
    "timeout": "the device did not finish within the collection time budget",
    "pager": "the answer exceeded the pager continuation limit",
    "output-limit": "the collection exceeded its byte budget",
    "command-refused": "the device refused the command",
}
_FORTIADC_LOGIN = {"host_key": "host-key-mismatch", "auth": "authentication-failed", "output_limit": "output-limit"}
_FORTIADC_COMMAND = {"command_timeout": "timeout", "timeout": "timeout", "idle_timeout": "timeout",
                     "page_limit": "pager", "output_limit": "output-limit"}


def fortiadc_failure(error, login):
    """The class of a FortiADC collection failure in the login or the command phase."""
    if isinstance(error, hostkey.HostKeyError):
        return "host-key-pin"
    code = getattr(error, "code", None)
    table = _FORTIADC_LOGIN if login else _FORTIADC_COMMAND
    return table.get(code, "transport-error")


def _fortiadc_error(source, command, failure, event, events):
    text = FORTIADC_CLASSES[failure]
    if failure == "transport-error" and command != "login":
        text = "the transport failed during the command"
    return CollectError("%s %s: %s: %s" % (source, command, failure, text), event, events)


FORTIADC_MODULE_REQUIRED = "platform fortiadc needs its audit module, which is not installed"


def _collect_fortiadc(device, address, port, credential, host_key_fingerprint, host_key, legacy_ssh,
                      timeout, session, max_response_bytes, now, tls_fingerprint):
    """Identity, then the export, in one held session within one time and byte budget."""
    implementation = platforms.optional_collector(PLATFORM_FORTIADC)
    if implementation is None:
        raise CollectError(FORTIADC_MODULE_REQUIRED)
    identity_step, export_step = implementation.SSH_STEPS
    identity_command, export_command = identity_step.command, export_step.command
    budget_bytes = _checked_budget(max_response_bytes)
    seconds = min(_checked_timeout(timeout), implementation.TOTAL_SECONDS)
    _checked_credential(credential)
    try:
        profile = legacy.checked(legacy_ssh)
    except legacy.LegacySshError as error:
        raise CollectError(str(error)) from None
    login = getattr(credential, "login", None)
    source = _ssh_source(login, address, port)
    clock = _clock(now)
    budget = implementation.Budget(seconds, budget_bytes)
    events = []

    def event(command, started, data, outcome):
        return _finished(device, "%s %s" % (source, command), started, clock, hashlib.sha256(data).hexdigest(),
                         len(data), outcome, CHANNEL_SSH)

    with ExitStack() as stack:
        started = _moment(clock)
        try:
            if session is None:
                target = types.SimpleNamespace(
                    platform=PLATFORM_FORTIADC, address=address, port=port, legacy_ssh=profile,
                    host_key_fingerprint=host_key_fingerprint, host_key=host_key,
                )
                seconds_left = budget.seconds()
                session = stack.enter_context(fortinet_session(
                    target, credential, connect_timeout_seconds=budget.login_seconds(),
                    timeout_seconds=seconds_left, idle_timeout_seconds=min(implementation.IDLE_SECONDS, seconds_left),
                    capture_max_bytes=budget_bytes, max_pages=implementation.MAX_PAGES,
                ))
            else:
                budget.base = session.seen_bytes
        except (hostkey.HostKeyError, SessionError, ssh.SshError, OSError) as error:
            failed = event(identity_command, started, b"", OUTCOME_FAILED)
            raise _fortiadc_error(source, "login", fortiadc_failure(error, True), failed, (failed,)) from None

        def run(command):
            began = _moment(clock)
            try:
                result = implementation.run_step(session, budget, command)
            except implementation.BudgetSpent as error:
                failure = _FORTIADC_COMMAND[error.code]
            except (SessionError, ssh.SshError, OSError) as error:
                failure = fortiadc_failure(error, False)
            else:
                data = bytes(result.stdout)
                failure = ""
                if result.rc == 1:
                    failure = "command-refused"
                elif result.rc != 0 or result.continuation:
                    failure = "transport-error"
                elif budget.remaining_bytes(session) < 0:
                    failure = "output-limit"
                if not failure:
                    firmware_warnings.observe_cli(device, PLATFORM_FORTIADC, command, result.rc, data)
                    events.append(event(command, began, data, OUTCOME_OK))
                    if command == identity_command and budget.remaining_bytes(session) <= 0:
                        # Nothing is left for the export: stop before sending it.
                        failed = event(export_command, _moment(clock), b"", OUTCOME_FAILED)
                        events.append(failed)
                        raise _fortiadc_error(source, export_command, "output-limit", failed, tuple(events))
                    return data
                failed = event(command, began, data, OUTCOME_FAILED)
                events.append(failed)
                raise _fortiadc_error(source, command, failure, failed, tuple(events))
            failed = event(command, began, b"", OUTCOME_FAILED)
            events.append(failed)
            raise _fortiadc_error(source, command, failure, failed, tuple(events))

        try:
            audited = implementation.read(run, login)
        except implementation.IdentityError as error:
            refused = replace(events[-1], outcome=OUTCOME_FAILED)
            events[-1] = refused
            raise CollectError("%s %s: device identity not verified (%s)" % (source, identity_command, error.code),
                               refused, tuple(events)) from None
    if audited.integrity_reason:
        events[-1] = replace(events[-1], outcome=OUTCOME_FAILED)
    snapshot = Snapshot(device, PLATFORM_FORTIADC, CHANNEL_SSH, source, audited.sha256, audited.size_bytes,
                        events[-1].finished_at, login, audited.text)
    metadata = implementation.snapshot_metadata(snapshot, {}, {}, audited=audited)
    if tls_fingerprint is not None and audited.context is not None:
        from . import checks_fortiadc, fortiadc_certificates

        areas = frozenset(("system", "load-balance"))
        rows = None
        if not checks_fortiadc._blocked(audited.context, areas):
            rows = fortiadc_certificates.read(address, tls_fingerprint, credential, audited.identity)
        observation = None if rows is None else (clock(), rows)
        metadata = replace(metadata, auxiliary={checks_fortiadc.CERTIFICATE_AUXILIARY: observation})
    return replace(snapshot, metadata=metadata), tuple(events)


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
    models = {model.upper() for model in EXOS_MODEL.findall(version)}
    if not models:
        models = {model.upper() for model in EXOS_MODEL.findall(answers.get("model", ""))}
    if len(models) != 1:
        return unknown_end
    last_module = _EXOS_TERMINAL_MODULES.get(models.pop())
    if last_module is None:
        return unknown_end
    if tree.last_module != last_module:
        return incomplete
    finished = (module for module in tree.modules if module != last_module)
    sections = dict.fromkeys(finished, SectionVisibility(VISIBLE, "verified-profile"))
    return SnapshotMetadata(PLATFORM_EXOS, sections, complete=True, tree=tree)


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
                and data.rstrip().endswith("\nend") and _has(tree, "version") and _has(tree, "hostname"))
    if platform == "cisco-nxos":
        return (bool(data) and data.splitlines()[0].rstrip() == "!Command: show running-config"
                and all(_has(tree, word) for word in ("version", "hostname", "interface")))
    data = data.removeprefix("> show running-config\n")
    return bool(data and EOS_HEADER.fullmatch(data.splitlines()[0].rstrip()) and data.rstrip().endswith("\nend"))


def _has(tree, *words):
    return any(item.mode == "set" for item in tree.matching(*words))


def _run_auxiliary(step, platform, tree, answers):
    if step.section in ("privilege", "session role"):
        return True
    if step.section == "ip ssh":
        return not tree.matching("ip", "ssh", "version")
    if step.section == "cli view":
        return "privilege" in answers
    if step.section == "nxapi listener":
        return _has(tree, "feature", "nxapi") and not any(
            item.tokens[1:3] == ("http", "port") or item.tokens == ("nxapi", "http") and item.mode == "no"
            for item in tree.matching("nxapi")
        )
    if platform == "arista-eos":
        return any(item.mode == "set" and item.tokens[1:2] in (("user",), ("group",))
                   for item in tree.matching("snmp-server"))
    if step.section == "inheritance":
        return bool(tree.inheritance)
    return True


def _ssh_failure(error):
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
        return b"", "", _ssh_failure(error)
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


def _auxiliary_visibility(reason):
    if not reason:
        return SectionVisibility(VISIBLE, "auxiliary-output")
    state = {"permission-denied": HIDDEN, "command-unavailable": NOT_SUPPORTED}.get(reason, INCOMPLETE)
    return SectionVisibility(state, reason)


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


def _collect_exec(device, platform, inventory_platform, steps, source, login, clock, execute):
    parser = platforms.PLATFORMS[platform].parser
    events, auxiliary, answers = [], {}, {}
    tree = None
    for step in steps:
        if not step.snapshot and not _run_auxiliary(step, platform, tree, answers):
            continue
        started = _moment(clock)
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
        event = _finished(device, "%s %s" % (source, step.command), started, clock,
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
    metadata = SnapshotMetadata(inventory_platform, sections, answers, complete=True, tree=tree)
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
    PLATFORM_FORTIOS: ("config ", ""),
    PLATFORM_EXOS: ("# Module ", " configuration."),
    PLATFORM_FORTIADC: ("config ", ""),
}
SECTION_PLATFORMS = (*SECTION_PARSERS, *SECTION_HEADERS)


def _normalized(value: str) -> str:
    return " ".join(value.split())


def _checked_header(value) -> tuple:
    header = SECTION_HEADERS.get(value) if isinstance(value, str) else None
    if header is None:
        raise CollectError(
            "the completeness check knows a section header for %s, got platform %r"
            % (", ".join(SECTION_PLATFORMS), value)
        )
    return header


def _section_name(line, prefix, suffix) -> str:
    if not line.startswith(prefix):
        return ""
    name = line[len(prefix):]
    if suffix and name.endswith(suffix):
        name = name[: -len(suffix)]
    return name.strip()


def _fortios_statements(text) -> list:
    statements = []
    try:
        for _start, statement in l1_fortios.logical_lines(text):
            statements.append(statement)
    except l1_fortios.TruncatedError:
        pass
    return statements


def _statements(text, platform) -> list:
    if platform in (PLATFORM_FORTIOS, PLATFORM_FORTIADC):
        return _fortios_statements(text)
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
    if platform not in (PLATFORM_FORTIOS, PLATFORM_FORTIADC):
        return None
    try:
        l1_fortios.parse(text)
    except l1_fortios.TruncatedError as error:
        return error.line
    except l1_fortios.ParseError:
        head, newline, _ = text.rpartition("\n")
        if not newline or text.endswith("\n"):
            return None
        return unterminated_line(head + newline, platform)
    return None


def missing_sections(text, required_sections, platform) -> tuple:
    if not isinstance(text, str):
        raise CollectError("text must be a string, got %r" % (text,))
    parser = SECTION_PARSERS.get(platform) if isinstance(platform, str) else None
    if parser is not None:
        sections = parser(text).sections
        return tuple(dict.fromkeys(name for name in required_sections if name not in sections))
    prefix, suffix = _checked_header(platform)
    present = set()
    for line in _statements(text, platform):
        normalized = _normalized(line)
        if not normalized.endswith(suffix):
            continue
        name = _section_name(normalized, prefix, suffix)
        if name:
            present.add(name)
    missing, seen = [], set()
    for section in required_sections:
        key = _normalized(_checked_text("required section", section))
        written = _section_name(key, prefix, suffix)
        if written:
            raise CollectError(
                "required section %r is written the way platform %s opens a section in the dump"
                " (%s<section>%s); the check needs the section alone, so write %r instead"
                % (section, platform, prefix, suffix, written)
            )
        if key in seen or key in present:
            continue
        seen.add(key)
        missing.append(section)
    return tuple(missing)


def completeness_finding(device, missing, unterminated=None):
    _checked_text("device", device)
    names = tuple(missing)
    if not names and unterminated is None:
        return None
    evidence = {"missing_count": len(names), "missing_sections": ", ".join(names)}
    if unterminated is not None:
        evidence["unterminated_line"] = unterminated
    return {
        "object_key": "%s/%s" % (COMPLETENESS_SECTION, device),
        "section": COMPLETENESS_SECTION,
        "line": 0,
        "evidence": evidence,
    }
