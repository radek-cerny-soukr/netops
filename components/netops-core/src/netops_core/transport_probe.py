"""Transport checks and per-transfer limits for read-only probes."""

from __future__ import annotations

import ftplib
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path, PurePosixPath
import socket
import ssl
import threading
import time
from typing import Any

from . import transport_sftp
from .api import PolicyScopeError
from .inputs import InputError, read_regular


def _pin_match(fingerprint, port, server_name, *, digest, rest_port, host):
    """The REST pin belongs to the enrolled REST port and target name."""
    if not digest or port != rest_port or server_name != host:
        return None
    return hmac.compare_digest(fingerprint, digest)


def _sftp_entry(address, port, login, credential, known_hosts_line, path, *,
                legacy_ssh, timeout_seconds, roots) -> transport_sftp.Entry:
    """The caller resolves the peer, verifies its key and owns the connection lane."""
    return transport_sftp.stat(
        address, port, login, credential, known_hosts_line, path,
        legacy_ssh=legacy_ssh, timeout_seconds=timeout_seconds, roots=roots,
    )


_CONFIG_SCOPE_MISMATCH = 'configuration snapshot scope mismatch'


def continuation_handlers(ssh_read_state, ssh_expired, ssh_unnamed,
                          schema_key, schema_expired, schema_unnamed):
    """Bind the continuation table to the caller's snapshot handlers."""
    return {
        "ssh_read": (
            lambda auth, arguments: ssh_read_state(
                auth, arguments["platform"], arguments["query"], arguments["parameters"],
            )[2],
            ssh_expired,
            ssh_unnamed,
        ),
        "schema_read": (schema_key, schema_expired, schema_unnamed),
    }


def _name_tuple(entries: tuple[tuple[tuple[str, str], ...], ...]) -> list[dict[str, str]]:
    return [{key: value for key, value in group} for group in entries]


def _certificate_details(der, *, x509, redact, pin_match):
    certificate = x509.load_der_x509_certificate(der)
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(item.value) for item in san]
    except x509.ExtensionNotFound:
        names = []
    fingerprint = hashlib.sha256(der).hexdigest()
    return {"certificate_sha256": fingerprint,
            "subject": redact(certificate.subject.rfc4514_string()),
            "issuer": redact(certificate.issuer.rfc4514_string()),
            "san": [redact(name) for name in names],
            "not_before": certificate.not_valid_before_utc.isoformat(),
            "not_after": certificate.not_valid_after_utc.isoformat(),
            "pin_match": pin_match(fingerprint)}


def _safe_remote_path(roots, remote_path: str) -> str:
    if not isinstance(remote_path, str):
        raise ValueError("remote path must be a string")
    requested = PurePosixPath(remote_path)
    if (
        not requested.is_absolute() or str(requested) != remote_path
        or remote_path.startswith("//") or len(remote_path) > 2_000
        or ".." in requested.parts
        or any(ord(char) < 32 or ord(char) == 127 for char in remote_path)
    ):
        raise ValueError("remote path must be an absolute POSIX path")
    path = str(requested)
    if not any(
        path == root or path.startswith(root.rstrip("/") + "/")
        for root in roots
    ):
        raise ValueError("remote path is outside the target SFTP allowlist")
    return path


TLS_PINS_MAX_BYTES = 1024 * 1024
PLAIN_FTP_WARNING = (
    "WARNING: Plain FTP is unencrypted. Credentials and directory listing data "
    "are transmitted in plaintext."
)


class FtpsPinError(RuntimeError):
    pass


def _ftps_context(alias: str, *, unique_object, pins_path: Path, cert_dir: Path) -> tuple[ssl.SSLContext, str | None]:
    try:
        configured = json.loads(read_regular(pins_path, TLS_PINS_MAX_BYTES).decode("utf-8"),
                                object_pairs_hook=unique_object)
    except FileNotFoundError:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context, None
    except (OSError, InputError, ValueError, RecursionError) as exc:
        raise FtpsPinError("FTPS pin configuration is invalid") from exc
    if not isinstance(configured, dict):
        raise FtpsPinError("FTPS pin configuration is invalid")
    entry = configured.get(alias)
    if entry is None:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context, None
    if not isinstance(entry, dict):
        raise FtpsPinError("FTPS pin entry is invalid")
    digest = str(entry.get("sha256", "")).lower()
    if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        raise FtpsPinError("FTPS pin digest is invalid")
    try:
        certificate = Path(str(entry.get("certificate", ""))).resolve()
        certificate_root = cert_dir.resolve()
        usable = certificate_root in certificate.parents and certificate.is_file()
    except (OSError, ValueError, RuntimeError):
        usable = False
    if not usable:
        raise FtpsPinError("FTPS pin certificate is unavailable")
    try:
        context = ssl.create_default_context(cafile=str(certificate))
    except (OSError, ValueError) as exc:
        raise FtpsPinError("FTPS pin certificate is unreadable") from exc
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context, digest


def _install_ftp_passive_guard(
    client: ftplib.FTP,
    control_address: str,
    *, host: str, require_passive_tcp_port, allows_address,
) -> None:
    """Pin passive data connections to the control peer and enrolled TCP ranges."""
    original_makepasv = client.makepasv

    def guarded_makepasv() -> tuple[str, int]:
        passive_host, passive_port = original_makepasv()
        require_passive_tcp_port(passive_port)
        try:
            candidate = str(ipaddress.ip_address(passive_host))
        except ValueError:
            if passive_host.rstrip(".").lower() != host.rstrip(".").lower():
                raise PolicyScopeError(
                    "FTP passive host differs from the enrolled control target"
                )
            candidate = control_address
        if candidate != control_address or not allows_address(candidate):
            raise PolicyScopeError(
                "FTP passive host differs from the enrolled control target"
            )
        return control_address, passive_port

    client.makepasv = guarded_makepasv  # type: ignore[method-assign]


_FTP_LIST_MAX_BYTES = 2_000_000
_FTP_LIST_MAX_NAMES = 500
_FTP_TOTAL_TIMEOUT_SECONDS = 30.0
_FTP_CONTROL_MAX_BYTES = 262_144


def _install_ftp_control_budget(client: ftplib.FTP) -> None:
    original_getline = client.getline
    received = 0

    def bounded_getline() -> str:
        nonlocal received
        line = original_getline()
        received += len(line.encode(client.encoding, errors="replace")) + 2
        if received > _FTP_CONTROL_MAX_BYTES:
            raise ValueError("FTP control replies exceed the receive byte budget")
        return line

    client.getline = bounded_getline  # type: ignore[method-assign]


def _require_pinned_peer(peer: ssl.SSLSocket, pin_digest: str, channel: str) -> None:
    certificate = peer.getpeercert(binary_form=True)
    actual = hashlib.sha256(certificate or b"").hexdigest()
    if not certificate or not hmac.compare_digest(actual, pin_digest):
        raise ssl.SSLCertVerificationError(f"pinned FTPS certificate mismatch{channel}")


def _install_ftps_data_pin(client: ftplib.FTP_TLS, pin_digest: str) -> None:
    original_ntransfercmd = client.ntransfercmd

    def pinned_ntransfercmd(command: str, rest: Any = None) -> tuple[Any, int | None]:
        connection, size = original_ntransfercmd(command, rest)
        try:
            if not isinstance(connection, ssl.SSLSocket):
                raise ssl.SSLCertVerificationError(
                    "pinned FTPS certificate mismatch on the data connection"
                )
            _require_pinned_peer(connection, pin_digest, " on the data connection")
        except BaseException:
            connection.close()
            raise
        return connection, size

    client.ntransfercmd = pinned_ntransfercmd  # type: ignore[method-assign]


class _FTPBudget:
    def __init__(self, client):
        self.client = client
        self.data = None
        self.deadline = time.monotonic() + _FTP_TOTAL_TIMEOUT_SECONDS
        self.expired = False
        self.timer = threading.Timer(_FTP_TOTAL_TIMEOUT_SECONDS, self._expire)
        self.timer.daemon = True
        self.timer.start()

    def _expire(self):
        self.expired = True
        for peer in (getattr(self.client, "sock", None), self.data):
            if peer is not None:
                try:
                    peer.shutdown(socket.SHUT_RDWR)
                except (OSError, AttributeError):
                    pass

    def remaining(self):
        left = self.deadline - time.monotonic()
        if self.expired or left <= 0:
            raise TimeoutError("FTP operation exceeded its total time budget")
        self.client.timeout = left
        for peer in (getattr(self.client, "sock", None), self.data):
            if peer is not None:
                peer.settimeout(left)
        return left

    def call(self, function, *args):
        self.remaining()
        answer = function(*args)
        self.remaining()
        return answer

    def close(self):
        self.timer.cancel()
        self.timer.join()


def _bounded_ftp_names(client, remote_path, budget):
    budget.call(client.voidcmd, "TYPE A")
    budget.remaining()
    peer = client.transfercmd("NLST " + remote_path)
    budget.data = peer
    names, pending, received = [], bytearray(), 0
    try:
        while True:
            budget.remaining()
            chunk = peer.recv(min(65536, _FTP_LIST_MAX_BYTES - received + 1))
            budget.remaining()
            if not chunk:
                if pending:
                    if len(names) == _FTP_LIST_MAX_NAMES:
                        return names, True
                    names.append(bytes(pending).removesuffix(b"\r").decode(client.encoding))
                break
            received += len(chunk)
            if received > _FTP_LIST_MAX_BYTES:
                raise ValueError("FTP listing exceeds the receive byte budget")
            pending.extend(chunk)
            while b"\n" in pending:
                line, _, rest = pending.partition(b"\n")
                pending = bytearray(rest)
                if len(names) == _FTP_LIST_MAX_NAMES:
                    return names, True
                names.append(bytes(line).removesuffix(b"\r").decode(client.encoding))
        if isinstance(peer, ssl.SSLSocket):
            budget.remaining()
            plain_peer = peer.unwrap()
            try:
                budget.remaining()
            finally:
                plain_peer.close()
    finally:
        peer.close()
        budget.data = None
    budget.call(client.voidresp)
    return names, False
