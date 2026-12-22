"""Bounded HTTPS read channel: argument checks, target parsing, certificate pin and bounded receive.

Pure functions and classes without state of their own. The caller (a plugin or a role) owns the
locks, the credential store, the clock source and the channel events. Every refusal is an
:class:`netops_core.api.CollectError`, with the text the Auditor collector used in 1.0.23; the
role translates it into its own error and keeps the events it carries.

The endpoint, the method and the answer of a particular device family are not here: the caller
passes them to :meth:`RestConnection.request`.
"""
from __future__ import annotations

import hashlib
import http.client
import io
import re
import ssl
import time
import types

from .api import CollectError
from .config import REST_SCHEME, TLS_FINGERPRINT_CHARS, TLS_FINGERPRINT_LENGTH
from . import ssh
from .validation import unprintable_character

REST_PORT = 443
REST_TIMEOUT_SECONDS = 30.0
READ_CHUNK_BYTES = 65536
REST_MAX_BODY_BYTES = 8 * 1024 * 1024
REST_ERROR_HEAD_BYTES = 4096
REST_TIMEOUT_REASON = "the device did not finish the answer within the timeout"


class ResponseTooLarge(Exception):
    pass


# The validation itself lives in ssh.py; these adapters only name the exception type.
def checked_text(name: str, value) -> str:
    return ssh._checked_text(name, value, CollectError)


def clock(now):
    return ssh._clock(now, CollectError)


def moment(source) -> str:
    return ssh._moment(source, CollectError)


def checked_timeout(value) -> float:
    return ssh._checked_timeout(value, CollectError)


def checked_budget(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise CollectError(
            "max_response_bytes must be a positive whole number of bytes, got %s" % type(value).__name__
        )
    return value


def checked_credential(value):
    if isinstance(value, (str, bytes, bytearray)) or not callable(getattr(value, "use", None)):
        raise CollectError(
            "credential must be a credential store handle with use(), got %s"
            % type(value).__name__
        )
    return value


def checked_tls_fingerprint(value):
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
        " %d hexadecimal characters, or None, got %s" % (TLS_FINGERPRINT_LENGTH, type(value).__name__)
    )


def rest_target(host) -> tuple:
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


class BoundedReceive(io.RawIOBase):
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


class BoundedSocket:
    def __init__(self, peer, deadline):
        self._peer = peer
        self._deadline = deadline

    def __getattr__(self, name):
        return getattr(self._peer, name)

    def makefile(self, mode="rb", buffering=None, **named):
        if "b" not in mode or "w" in mode or "+" in mode:
            return self._peer.makefile(mode, buffering, **named)
        size = buffering if isinstance(buffering, int) and buffering > 0 else io.DEFAULT_BUFFER_SIZE
        return io.BufferedReader(BoundedReceive(self._peer, self._deadline), size)


def read_chunk_size(response):
    line = response.fp.readline(http.client._MAXLINE + 1)
    if len(line) > http.client._MAXLINE:
        raise http.client.LineTooLong("chunk size")
    size = line.removesuffix(b"\r\n").split(b";", 1)[0]
    if not line.endswith(b"\r\n") or not re.fullmatch(b"[0-9A-Fa-f]+", size):
        response._close_conn()
        raise ValueError("invalid chunk size")
    return int(size, 16)


def checked_framing(response) -> None:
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


def closed(connection) -> None:
    close = getattr(connection, "close", None)
    if not callable(close):
        return
    try:
        close()
    except Exception:
        pass


class RestConnection:
    """One collector request per verified TLS connection."""

    def __init__(self, connection, timeout):
        self._connection = connection
        self._timeout = timeout
        self._used = False

    def fingerprint(self):
        peer = getattr(self._connection, "sock", None)
        certificate = peer.getpeercert(True) if peer is not None else None
        if not certificate:
            return None
        return hashlib.sha256(certificate).hexdigest()

    def request(self, method, target, headers, max_bytes=REST_MAX_BODY_BYTES):
        # http.client can silently reconnect after close, bypassing the caller's pin check.
        if self._used:
            raise http.client.CannotSendRequest("REST connection already used or closed")
        self._used = True
        deadline = time.monotonic() + self._timeout
        self._bounded(deadline, self._connection.request, method, target, headers=headers)
        self._bound_receive(deadline)
        response = self._bounded(deadline, self._connection.getresponse)
        try:
            checked_framing(response)
            if isinstance(response, http.client.HTTPResponse) and response.chunked:
                response._read_next_chunk_size = types.MethodType(read_chunk_size, response)
            if response.status != 200:
                self._bounded(deadline, response.read, REST_ERROR_HEAD_BYTES)
                return response.status, b""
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
            closed(response)
            closed(self._connection)

    def _bound_receive(self, deadline) -> None:
        peer = getattr(self._connection, "sock", None)
        if peer is None or isinstance(peer, BoundedSocket):
            return
        self._connection.sock = BoundedSocket(peer, deadline)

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
        self._used = True
        self._connection.close()


def open_connection(host, port, timeout, pinned):
    context = ssl.create_default_context()
    if pinned:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    connection.connect()
    return RestConnection(connection, timeout)


def verified(connection, pin, source, failed) -> None:
    if pin is None:
        return
    seen = connection.fingerprint()
    if not isinstance(seen, str) or seen.lower() != pin:
        raise CollectError(
            "certificate of %s does not match the pinned fingerprint (expected %s, got %s)"
            % (source, pin, seen),
            failed(),
        )
