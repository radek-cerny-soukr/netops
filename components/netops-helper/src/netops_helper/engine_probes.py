"""The DNS, TCP, ICMP, TLS, SNMP, SFTP and FTP probes of the Helper engine.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

import asyncio
from datetime import timezone
import ftplib
import hashlib
from pathlib import Path, PurePosixPath
import socket
import ssl
from typing import Any

from netops_core import api
from netops_core.pages import bounded_int as _bounded_int, bounded_timeout as _bounded_timeout
from netops_core import transport_sftp as core_sftp
from netops_core import ssh as core_ssh
from netops_core import transport_probe
from netops_core.transport_probe import (
    PLAIN_FTP_WARNING, _FTPBudget, _bounded_ftp_names, _install_ftp_control_budget, _install_ftps_data_pin, _name_tuple,
    _require_pinned_peer,
)

from . import engine as _engine
from .auth import EgressScopeError, TargetAuth
from .inventory import unique_object
from .sanitize import redact

_audit_device_call = _engine._audit_device_call


@_audit_device_call
def dns_probe(auth: TargetAuth) -> dict[str, Any]:
    auth.require_dns()
    started = _engine.time.monotonic()
    try:
        addresses = _engine._resolve_target_ipv4(auth)
    except OSError as exc:
        return {"vantage": "helper_host", "ok": False, "target": auth.alias, "error": _engine._safe_error(exc, auth)}
    return {
        "vantage": "helper_host",
        "ok": True,
        "target": auth.alias,
        "answers": len(addresses),
        "families": {"IPv4": len(addresses)},
        "untrusted_device_addresses": list(addresses),
        "elapsed_ms": round((_engine.time.monotonic() - started) * 1000, 1),
    }


@_audit_device_call
def tcp_probe(auth: TargetAuth, port: int, timeout: float) -> dict[str, Any]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    auth.require_tcp_port(port)
    timeout = _bounded_timeout(timeout, "timeout", 0.2, 15.0)
    started = _engine.time.monotonic()
    try:
        address = _engine._resolve_target_ipv4(auth)[0]
        with socket.create_connection((address, port), timeout=timeout):
            pass
    except OSError as exc:
        return {
            "vantage": "helper_host",
            "ok": False, "target": auth.alias, "port": port,
            "elapsed_ms": round((_engine.time.monotonic() - started) * 1000, 1),
            "error": _engine._safe_error(exc, auth),
        }
    return {
        "vantage": "helper_host",
        "ok": True, "target": auth.alias, "port": port,
        "elapsed_ms": round((_engine.time.monotonic() - started) * 1000, 1),
    }


@_audit_device_call
def icmp_probe(auth: TargetAuth, count: int) -> dict[str, Any]:
    count = _bounded_int(count, "count", 1, 8)
    auth.require_icmp()
    try:
        address = _engine._resolve_target_ipv4(auth)[0]
        result = _engine.ping(address, count=count, interval=0.2, timeout=2, privileged=False)
    except Exception as exc:
        return {"vantage": "helper_host", "ok": False, "target": auth.alias, "error": _engine._safe_error(exc, auth)}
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
        if _engine.TLS_CERT_DIR.resolve() not in authority.parents or not authority.is_file():
            raise ValueError("tls_ca_certificate is outside the helper trust directory")
        context = ssl.create_default_context(cafile=str(authority))
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = max(context.minimum_version, ssl.TLSVersion.TLSv1_2)
    started = _engine.time.monotonic()
    try:
        address = _engine._resolve_target_ipv4(auth)[0]
        with socket.create_connection((address, port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=selected_server_name) as wrapped:
                cert = wrapped.getpeercert()
                der = wrapped.getpeercert(binary_form=True)
                cipher = wrapped.cipher()
                version = wrapped.version()
    except Exception as exc:
        result = {"vantage": "helper_host", "ok": False, "target": auth.alias,
                  "port": port, "trust": trust, "certificate_verified": False,
                  "error": _engine._safe_error(exc, auth)}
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
                            **_engine._certificate_details(wrapped.getpeercert(binary_form=True), auth, port, selected_server_name)}
            except Exception:
                result["certificate_details_error"] = "unverified_certificate_unavailable"
        return result
    not_after = cert.get("notAfter")
    days_remaining = None
    if isinstance(not_after, str):
        days_remaining = int((ssl.cert_time_to_seconds(not_after) - _engine.time.time()) // 86400)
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
        "not_before": _engine.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc).isoformat()
                      if cert.get("notBefore") else None,
        "not_after": _engine.datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc).isoformat()
                     if not_after else None,
        "elapsed_ms": round((_engine.time.monotonic() - started) * 1000, 1),
    }


@_audit_device_call
async def snmp_walk(auth: TargetAuth, subtree: str, port: int, max_rows: int) -> dict[str, Any]:
    from . import snmp_table

    return await snmp_table.walk(auth, subtree, port, max_rows, _engine._resolve_target_ipv4)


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
        address = _engine._resolve_target_ipv4(auth)[0]
    except OSError as exc:
        return {"vantage": "helper_host", "ok": False, "target": auth.alias, "error": _engine._safe_error(exc, auth)}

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
        return {"vantage": "helper_host", "ok": False, "target": auth.alias, "error": _engine._safe_error(exc, auth)}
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
    address = _engine._resolve_target_ipv4(auth)[0]
    platform = auth.ssh_platform
    known_hosts_line = _engine.host_key_line(auth, address, platform)
    try:
        with _engine._paced_connection(address, auth.port, platform):
            return transport_probe._sftp_entry(
                address=address, port=auth.port, login=auth.login, credential=_engine.DeviceCredential(auth),
                known_hosts_line=known_hosts_line, path=path, legacy_ssh=auth.legacy_ssh,
                timeout_seconds=_engine._SSH_READ_TIMEOUT_SECONDS, roots=auth.sftp_roots)
    except core_ssh.SshError as exc:
        if platform not in _engine._IDENTITY_PLATFORMS and platform != "fortios":
            _engine._forget_host_key_line(address, auth.port)
        raise _engine._exec_failure(auth, exc) from exc


@_audit_device_call
async def sftp_stat(auth: TargetAuth, remote_path: str) -> dict[str, Any]:
    path = _safe_remote_path(auth, remote_path)
    try:
        entry = await asyncio.to_thread(_sftp_entry, auth, path)
    except Exception as exc:
        return {"ok": False, "target": auth.alias, "error": _engine._safe_error(exc, auth)}
    answer: dict[str, Any] = {
        "ok": True, "target": auth.alias, "path_sha256": _engine.digest_text(path),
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
        alias, unique_object=unique_object, pins_path=_engine.TLS_PINS_PATH, cert_dir=_engine.TLS_CERT_DIR)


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
        control_address = _engine._resolve_target_ipv4(auth)[0]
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
            "error": _engine._safe_error(exc, auth),
        }
    pin_digest: str | None = None
    security_warning: str | None = None
    if use_tls:
        context, pin_digest = _engine._ftps_context(auth.alias)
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
            "error": _engine._safe_error(exc, auth),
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
