"""FortiOS global backup for the local Admin operator."""
import base64
from collections.abc import Callable
from contextlib import contextmanager
import fcntl
import hashlib
from hmac import compare_digest
from http.client import HTTPException, HTTPSConnection
from http.cookies import CookieError, SimpleCookie
import ipaddress
import json
import os
from pathlib import Path
import re
from ssl import CERT_NONE, PROTOCOL_TLS_CLIENT, SSLContext
import stat
import time
from typing import Protocol
from uuid import uuid4

from netops_core import tested
from netops_core.api import Capability, CapabilityKind, PluginResources, Rejected
from netops_core.domain import Role
from netops_core.files import read_private, sync_directory, write_private
from netops_core.host import AdminHost
from netops_core.transport_rest import checked_framing

MAX_BYTES = 64 * 1024 * 1024
MAGIC = b"NETOPS-FORTIOS-BACKUP\x00\x01"
# Format 2 binds the device identity: MAGIC_V2, a two-byte length and a JSON binding (serial, model, version,
# build) that AES-GCM authenticates as associated data together with the magic. Format 1 (1.0.20) has no binding.
MAGIC_V2 = b"NETOPS-FORTIOS-BACKUP\x00\x02"
BINDING_MAX = 512
NONCE_BYTES = 12
AUTH = "/api/v2/authentication"
EXPORT = "/api/v2/monitor/system/config/backup?scope=global"
STATUS = "/api/v2/monitor/system/status"
RESTORE = "/api/v2/monitor/system/config/restore"
UPLOAD_SECONDS = 120
# the status values of the FortiOS monitor API answer kept in the journal (no free text)
RESTORE_STATUSES = frozenset(("success", "error"))
SERIAL = re.compile(r"[A-Z0-9]{10,20}")
HEADER = re.compile(rb"#config-version=(F[A-Z0-9_-]+)-([0-9]+\.[0-9]+\.[0-9]+)-FW-build([0-9]+)-[0-9]+:[^\r\n]+")
QUOTING = re.compile(rb'\\.|"')
MASKED_VALUE = re.compile(rb'set [a-z0-9_-]+ (?:FortinetPasswordMask|"FortinetPasswordMask")')
GLOBAL_SECTIONS = frozenset((b'system global', b'system interface', b'system admin'))


class BackupHost(AdminHost, Protocol):
    """Admin binds the archive library and optional inventory lookup for this operation."""

    aesgcm: type
    invalid_tag: type[Exception]
    ssh_identity: Callable[[], dict] | None


def _reject(code, text):
    return Rejected([text], reason_codes=[code])


def _private_directory(directory):
    try:
        info = directory.lstat()
        if stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid():
            return directory.resolve(strict=True)
    except OSError:
        pass
    raise _reject("backup_destination_unsafe", "Use an existing private directory owned by the operator")


def _backup_destination(directory):
    resolved = _private_directory(directory)
    requested = directory.absolute()
    for ancestor in dict.fromkeys((requested, *requested.parents, resolved, *resolved.parents)):
        try:
            (ancestor / '.git').lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise _reject("backup_destination_unsafe", "Could not verify the backup destination") from None
        raise _reject("backup_destination_unsafe", "Store backups and restore files outside Git worktrees")
    return resolved


def _plan(host, port, login, pin, directory, keep, device=None):
    if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}", host) or
            not 1 <= port <= 65535 or not re.fullmatch(r"[a-f0-9]{64}", pin) or
            (login and not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,128}", login)) or not 1 <= keep <= 365):
        raise _reject("backup_request_invalid", "Invalid FortiOS backup target, TLS pin or retention")
    directory = _backup_destination(directory)
    plan = dict(host=host, port=port, login=login, tls_sha256=pin, directory=str(directory), keep=keep)
    if device is not None:
        # the inventory FortiGate whose SSH identity proves the serial number when REST status does not report it
        plan["device"] = device
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    return plan, digest


def _key():
    value = os.environ.get("NETOPS_BACKUP_KEY", "")
    if not re.fullmatch(r"[A-Fa-f0-9]{64}", value):
        raise _reject("backup_credentials_unavailable", "Set NETOPS_BACKUP_KEY to a 32-byte key in hexadecimal")
    return bytes.fromhex(value)


def _request(host, port, pin, method, path, *, headers=None, body=None, maximum=65536):
    # Verify the configured leaf certificate before any credentials can reach the connection.
    context = SSLContext(PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = CERT_NONE
    connection = HTTPSConnection(host, port, timeout=20, context=context)
    try:
        connection.connect()
        actual = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
        if not compare_digest(actual, pin):
            raise _reject("backup_identity_mismatch", "FortiOS TLS certificate fingerprint did not match")
        connection.request(method, path, body=body, headers=headers or {})
        with connection.getresponse() as response:
            data = response.read(maximum + 1)
            length = response.getheader("Content-Length")
            if (len(data) > maximum or (length is not None and int(length) != len(data)) or
                    (path == EXPORT and response.status == 200 and length is None and not response.chunked)):
                raise _reject("backup_incomplete", "FortiOS returned an incomplete or oversized response")
            return response.status, response.getheaders(), data
    except (OSError, HTTPException, ValueError):
        raise _reject("backup_transport_failed", "FortiOS TLS connection or HTTP transfer failed") from None
    finally:
        connection.close()


class Session(dict):
    """The request headers of an authorized FortiOS REST session.  A login session ends with
    DELETE /api/v2/authentication when its block ends, unless ``keep()`` was called: FortiOS processes an accepted
    configuration restore after its answer, in the same session, and refuses it once that session is logged out
    (FortiGate-60F 7.6.9 build3752: "CMDB denied request from unauthenticated admin session", no restart)."""
    logout = True

    def keep(self):
        """Leave the login session open when the block ends (FortiOS ends it with the restart or when it expires)."""
        self.logout = False


def _credential(login):
    """The FortiOS backup credential of the operator environment (password for a login, else the API token);
    refuses a missing or malformed one without contacting the FortiGate."""
    secret = os.environ.get("NETOPS_BACKUP_PASSWORD" if login else "NETOPS_BACKUP_TOKEN", "")
    if not secret:
        raise _reject("backup_credentials_unavailable", "Set the FortiOS backup credential in the operator environment")
    if login is None and not re.fullmatch(r"[A-Za-z0-9_-]{1,512}", secret):
        raise _reject("backup_credentials_unavailable", "Invalid FortiOS API token syntax")
    return secret


@contextmanager
def _authorization(host, port, pin, login):
    secret = _credential(login)
    if login is None:
        yield Session({"Authorization": "Bearer " + secret})
        return

    status, headers, data = _request(host, port, pin, "POST", AUTH,
                                     headers={"Content-Type": "application/json"},
                                     body=json.dumps({"username": login, "password": secret}))
    cookies = SimpleCookie()
    try:
        for name, value in headers:
            if name.lower() == "set-cookie":
                cookies.load(value)
        csrf = next(c.value for name, c in cookies.items() if name.startswith("ccsrf_token_"))
        session = next(c for name, c in cookies.items() if name.startswith("session_key_"))
        if status != 200 or json.loads(data)["status_message"] != "LOGIN_SUCCESS":
            raise ValueError()
    except (ValueError, TypeError, KeyError, StopIteration, CookieError):
        raise _reject("backup_refused", "FortiOS refused the backup login") from None

    headers = Session({"Cookie": f"{session.key}={session.coded_value}", "X-CSRFTOKEN": csrf})
    try:
        yield headers
    finally:
        if headers.logout:
            try:
                _request(host, port, pin, "DELETE", AUTH, headers=dict(headers))
            except Rejected:
                # FortiOS expires the session. Preserve the export result or its original failure.
                pass


def _sections(data):
    lines = iter(data.split(b"\n"))
    header = next(lines).rstrip(b"\r")
    if (not 256 <= len(data) <= MAX_BYTES or not data.endswith(b"\n") or
            not HEADER.fullmatch(header)):
        raise _reject("backup_incomplete", "FortiOS returned an incomplete backup")
    stack = []
    quoted = False
    top_level, global_sections, vdom_sections = set(), set(), set()
    last_section = None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if not quoted:
            if line == b"#password_mask=1" or MASKED_VALUE.fullmatch(line):
                raise _reject("backup_incomplete", "FortiOS returned a password-masked backup")
            if line.startswith(b"#"):
                continue
            words = line.split(None, 1)
            word = words[0]
            if word == b"config" and len(words) == 2:
                stack.append((b"end", words[1]))
            elif word == b"edit" and len(words) == 2 and stack and stack[-1][0] == b"end":
                vdom = words[1].removeprefix(b'"').removesuffix(b'"') if stack == [(b"end", b"vdom")] else None
                stack.append((b"next", vdom))
            elif stack and stack[-1][0] == line:
                _, section = stack.pop()
                if line == b"end":
                    if not stack:
                        top_level.add(section)
                        last_section = section
                    elif stack == [(b"end", b"global")]:
                        global_sections.add(section)
                    elif len(stack) == 2 and stack[0] == (b"end", b"vdom") and stack[1][0] == b"next":
                        vdom_sections.add((stack[1][1], section))
            elif not stack or word in (b"config", b"edit", b"end", b"next"):
                raise _reject("backup_incomplete", "FortiOS backup framing is incomplete")
        quoted ^= sum(match[0] == b'"' for match in QUOTING.finditer(line)) % 2 == 1
    if stack or quoted or last_section is None:
        raise _reject("backup_incomplete", "FortiOS backup framing is incomplete")
    # Native exports without a footer can end cleanly at a truncated section boundary.
    # Require global settings, interfaces, administrators and the built-in address table.
    if top_level & {b"global", b"vdom"}:
        has_required_sections = (GLOBAL_SECTIONS <= global_sections and last_section == b"vdom" and
                                 any(section == b"firewall address" for _, section in vdom_sections))
    else:
        has_required_sections = GLOBAL_SECTIONS <= top_level and b"firewall address" in top_level
    sections = ({(section,) for section in top_level} | {(b"global", section) for section in global_sections} |
                {(b"vdom", vdom, section) for vdom, section in vdom_sections})
    return sections, has_required_sections


def _require_sections(has_required_sections):
    if not has_required_sections:
        raise _reject("backup_incomplete", "FortiOS backup is missing required global configuration sections")


def export_global(host, port, pin, credentials):
    """The global configuration of an authorized FortiOS REST session (POST, GET after a 405 answer)."""
    status, _, body = _request(host, port, pin, "POST", EXPORT, maximum=MAX_BYTES,
                                headers={**credentials, "Content-Type": "application/json"}, body=b"{}")
    if status == 405:
        status, _, body = _request(host, port, pin, "GET", EXPORT, maximum=MAX_BYTES, headers=credentials)
    if status != 200:
        raise _reject("backup_refused", "FortiOS refused the global backup")
    return body


def _restore_answer(status, reply):
    """The fields of a restore answer that carry no configuration or secret: the HTTP status and, from a JSON
    object, ``status`` when it is one of RESTORE_STATUSES and ``error`` when it is an integer.  Free text
    (``message``, any other string) is never kept, whatever its length: it could quote the configuration."""
    answer = {"http_status": status}
    try:
        document = json.loads(reply)
    except ValueError:
        return answer
    if not isinstance(document, dict):
        return answer
    if isinstance(document.get("status"), str) and document["status"] in RESTORE_STATUSES:
        answer["status"] = document["status"]
    if type(document.get("error")) is int:
        answer["error"] = document["error"]
    return answer


def upload_restore(host, port, pin, credentials, data, sent):
    """Send one global restore of data over a pinned connection (FortiOS REST monitor system/config/restore:
    source upload, scope global, base64 file_content). ``sent`` runs after the certificate check and before the
    request. Returns the outcome and the answer (``_restore_answer``, None without an answer). The outcome:
    'accepted', 'dropped' (no answer after the request or an answer with conflicting framing) or
    'refused-<HTTP status>'. Never retried."""
    body = json.dumps({"source": "upload", "scope": "global",
                       "file_content": base64.b64encode(data).decode("ascii")}).encode("ascii")
    context = SSLContext(PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = CERT_NONE
    connection = HTTPSConnection(host, port, timeout=UPLOAD_SECONDS, context=context)
    try:
        try:
            connection.connect()
            actual = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
        except (OSError, HTTPException, ValueError):
            raise _reject("backup_transport_failed", "FortiOS TLS connection failed before the restore was sent") from None
        if not compare_digest(actual, pin):
            raise _reject("backup_identity_mismatch", "FortiOS TLS certificate fingerprint did not match")
        sent()
        try:
            connection.request("POST", RESTORE, body=body, headers={**credentials, "Content-Type": "application/json"})
            with connection.getresponse() as response:
                checked_framing(response)
                status, reply = response.status, response.read(65537)
        except (OSError, HTTPException, ValueError):
            return "dropped", None
    finally:
        connection.close()
    answer = _restore_answer(status, reply)
    if status == 200 and answer.get("status") == "success":
        return "accepted", answer
    return "refused-%d" % status, answer


def seal_new(directory, name, data, key, binding, *, admin: BackupHost):
    """Write data sealed in format 2 as a new private file and require an authenticated readback of the same bytes
    and binding; returns the SHA-256 of the sealed file."""
    sealed = _seal(data, key, MAGIC, binding, admin=admin)
    path = Path(directory) / name
    try:
        write_private(path, sealed)
        readback = read_archive(path, key, admin=admin)
    except (OSError, RuntimeError):
        raise _reject("backup_storage_failed", "Could not publish the encrypted FortiOS archive") from None
    if readback != (data, binding):
        raise _reject("backup_storage_failed", "Encrypted archive readback did not match")
    return hashlib.sha256(sealed).hexdigest()


def rest_status(host, port, pin, credentials):
    """Serial number, version and build of the response envelope of GET /api/v2/monitor/system/status in an
    authorized session (version without its leading 'v'), or None when FortiOS does not report all three."""
    try:
        status, _, reply = _request(host, port, pin, "GET", STATUS, headers=credentials)
        document = json.loads(reply) if status == 200 else None
    except (Rejected, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    serial, version, build = document.get("serial"), document.get("version"), document.get("build")
    if (isinstance(serial, str) and SERIAL.fullmatch(serial) and isinstance(version, str)
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version) and type(build) is int):
        return {"serial": serial, "version": version[1:], "build": build}
    return None


def _rest_serial(host, port, pin, credentials, data):
    """The serial number of the REST status when its version and build equal the configuration header of the
    export, otherwise None."""
    status = rest_status(host, port, pin, credentials)
    header = HEADER.fullmatch(data.split(b"\n", 1)[0].rstrip(b"\r"))
    if status is None or header is None:
        return None
    if status["version"] == header[2].decode("ascii") and status["build"] == int(header[3]):
        return status["serial"]
    return None


def _export(host, port, login, pin):
    with _authorization(host, port, pin, login) as credentials:
        body = export_global(host, port, pin, credentials)
        serial = _rest_serial(host, port, pin, credentials, body)
    return body, serial


def header_identity(data):
    """Model, version and build of the configuration header of a FortiOS export."""
    header = HEADER.fullmatch(data.split(b"\n", 1)[0].rstrip(b"\r"))
    if header is None:
        raise _reject("backup_incomplete", "FortiOS returned an incomplete backup")
    model, version, build = (value.decode("ascii") for value in header.groups())
    return {"model": model, "version": version, "build": int(build)}


def _binding_bytes(binding):
    if (not isinstance(binding, dict) or set(binding) != {"serial", "model", "version", "build"}
            or not isinstance(binding["serial"], str) or not SERIAL.fullmatch(binding["serial"])
            or not isinstance(binding["model"], str) or not re.fullmatch(r"F[A-Z0-9_-]{1,40}", binding["model"])
            or not isinstance(binding["version"], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", binding["version"])
            or type(binding["build"]) is not int or not 0 <= binding["build"] <= 99999):
        raise ValueError("invalid FortiOS archive binding")
    return json.dumps(binding, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _metrics(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def _seal(data, key, magic, binding=None, *, admin: BackupHost):
    nonce = os.urandom(NONCE_BYTES)
    if binding is None:
        prefix = magic
    else:
        header = _binding_bytes(binding)
        prefix = MAGIC_V2 + len(header).to_bytes(2, "big") + header
    return prefix + nonce + admin.aesgcm(key).encrypt(nonce, data, prefix)


def _open(sealed, key, magic, *, admin: BackupHost):
    binding = None
    if magic == MAGIC and sealed.startswith(MAGIC_V2):
        start = len(MAGIC_V2)
        length = int.from_bytes(sealed[start:start + 2], "big")
        end = start + 2 + length
        if not 0 < length <= BINDING_MAX or len(sealed) < end + NONCE_BYTES + 16:
            raise ValueError()
        header = sealed[start + 2:end]
        binding = json.loads(header)
        if _binding_bytes(binding) != header:
            raise ValueError()
    elif sealed.startswith(magic) and len(sealed) >= len(magic) + NONCE_BYTES + 16:
        end = len(magic)
    else:
        raise ValueError()
    nonce = sealed[end:end + NONCE_BYTES]
    return admin.aesgcm(key).decrypt(nonce, sealed[end + NONCE_BYTES:], sealed[:end]), binding


def read_archive(source, key, *, admin: BackupHost, magic=MAGIC, maximum=MAX_BYTES):
    """The authenticated content of an archive and its identity binding (None for format 1 and other platforms)."""
    try:
        sealed = read_private(source, maximum + len(MAGIC_V2) + 2 + BINDING_MAX + NONCE_BYTES + 16,
                              owner=os.getuid())
        return _open(sealed, key, magic, admin=admin)
    except (OSError, RuntimeError, ValueError, admin.invalid_tag):
        kind = "FortiOS" if magic == MAGIC else "configuration"
        raise _reject("backup_invalid", f"Could not authenticate the encrypted {kind} backup") from None


def _read_backup(source, key, *, admin: BackupHost, magic=MAGIC, maximum=MAX_BYTES):
    return read_archive(source, key, admin=admin, magic=magic, maximum=maximum)[0]


def _save(directory, prefix, data, keep, key, *, admin: BackupHost, magic=MAGIC, verify_readback=False,
          read_previous=None, binding=None):
    if magic == MAGIC:
        sections, has_required_sections = _sections(data)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    name = f"{prefix}-{stamp}-{uuid4().hex}.netops-backup"
    pattern = re.compile(re.escape(prefix) + r"-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{32}\.netops-backup")
    retention_ok = True
    comparison_skipped = False
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            previous = []
            for path in directory.iterdir():
                if pattern.fullmatch(path.name):
                    info = path.lstat()
                    if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1:
                        previous.append((info.st_mtime_ns, path))
            previous.sort(reverse=True)
            if read_previous is not None:
                # Formats that carry device identity (IOS v2): authenticate every candidate and keep
                # archives that cannot be verified for this device; they are never pruned.
                retained_candidates = []
                for _, path in previous:
                    try:
                        read_previous(path)
                    except Rejected:
                        continue
                    retained_candidates.append(path)
            elif magic == MAGIC:
                retained_candidates = []
                for _, path in previous:
                    try:
                        prior_data = _read_backup(path, key, admin=admin)
                    except Rejected:
                        continue
                    if not retained_candidates:
                        previous_sections, _ = _sections(prior_data)
                        missing_sections = previous_sections - sections
                        if missing_sections:
                            missing = ", ".join(b" / ".join(section).decode("ascii", "backslashreplace")
                                                for section in sorted(missing_sections))
                            raise _reject("backup_incomplete", f"FortiOS backup is missing previously confirmed sections: {missing}")
                    retained_candidates.append(path)
                comparison_skipped = bool(previous and not retained_candidates)
                _require_sections(has_required_sections)
            elif verify_readback:
                retained_candidates = []
                for _, path in previous:
                    try:
                        _read_backup(path, key, admin=admin, magic=magic)
                    except Rejected:
                        # Preserve an archive whose key or contents cannot be verified.
                        retention_ok = False
                        continue
                    retained_candidates.append(path)
            else:
                # No device identity in the archive: an unverifiable newest archive stops publication.
                if previous:
                    # A changed key must not silently prune backups encrypted with the previous key.
                    _read_backup(previous[0][1], key, admin=admin, magic=magic)
                retained_candidates = [path for _, path in previous]
            sealed = _seal(data, key, magic, binding, admin=admin)
            published = directory / name
            write_private(published, sealed)
            if verify_readback:
                try:
                    matches = _read_backup(published, key, admin=admin, magic=magic) == data
                except Rejected:
                    matches = False
                if not matches:
                    published.unlink()
                    sync_directory(directory)
                    raise _reject("backup_storage_failed", "Encrypted backup readback did not match")
            try:
                for path in retained_candidates[keep - 1:]:
                    path.unlink()
                sync_directory(directory)
            except OSError:
                retention_ok = False
        finally:
            os.close(fd)
    except (OSError, RuntimeError):
        kind = "FortiOS" if magic == MAGIC else "configuration"
        raise _reject("backup_storage_failed", f"Could not publish the encrypted {kind} backup") from None
    return name, retention_ok, comparison_skipped, sealed


def same_target(host, address):
    """Whether the HTTPS host of the export and the inventory address of the SSH FortiGate name the same target:
    IP addresses compare as addresses (IPv6 in any notation, brackets ignored), host names case-insensitively
    without a trailing dot.  Another notation of a name that resolves to the same device is not proof."""
    def normal(value):
        if not isinstance(value, str):
            return None
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            value = value[1:-1]
        try:
            return ipaddress.ip_address(value).compressed
        except ValueError:
            value = value.lower().rstrip(".")
            return value or None
    first, second = normal(host), normal(address)
    return first is not None and first == second


def _serial_binding(identity, serial, ssh_identity, host=None, device_address=None):
    """The binding of a new archive (format 2).  The serial number comes from REST status of the export session; when
    FortiOS does not report it there, from the SSH identity of the named inventory FortiGate whose model, version and
    build equal the header of the export.  Without either, no archive is written: from 1.0.21 every new FortiOS
    archive binds its device.  When restoring with admin fortios-restore --input, format 1 (archives of NetOps
    1.0.20) requires --expected-serial.  With format 2, the
    flag is optional and its value, if supplied, must match the serial bound to the archive."""
    if serial:
        return dict(identity, serial=serial), "rest"
    if ssh_identity is None:
        raise _reject("backup_serial_unproven", "FortiOS REST status did not report the serial number of the export;"
                      " name the inventory FortiGate (--config, --device) whose SSH identity proves it")
    if not same_target(host, device_address):
        # only the FortiGate behind --host may lend its SSH identity: another one of the same firmware would bind
        # its serial number to this export
        raise _reject("backup_serial_unproven", "The inventory address of the named FortiGate is not the --host of"
                      " the export; no archive was written")
    observed = ssh_identity()
    if ({key: observed.get(key) for key in ("model", "version", "build")} != identity
            or not isinstance(observed.get("serial"), str) or not SERIAL.fullmatch(observed["serial"])):
        raise _reject("backup_serial_unproven", "The SSH identity of the named FortiGate does not match the model,"
                      " version and build of the export; no archive was written")
    return dict(identity, serial=observed["serial"]), "ssh"


def run(host, port, login, pin, directory, keep, confirmation, *, admin: BackupHost, device=None,
        device_address=None):
    """Preview or export.  ``admin.ssh_identity`` (with ``device``, the inventory name in the plan) returns the model of the
    configuration header, version, build and serial number that SSH reads from that FortiGate; it binds the archive
    only when ``device_address`` (its inventory address) is ``host``."""
    plan, digest = _plan(host, port, login, pin, directory, keep, device)
    if confirmation is None:
        return {"result": "ready", "plan_sha256": digest, "plan": plan}
    if not compare_digest(confirmation.encode(), digest.encode()):
        raise _reject("plan_changed", "The backup confirmation does not match the current plan")
    key = _key()
    data, serial = _export(host, port, login, pin)
    prefix = hashlib.sha256(f"{host.lower()}:{port}".encode()).hexdigest()[:32]
    destination = _backup_destination(directory)
    if destination != Path(plan["directory"]):
        raise _reject("backup_destination_unsafe", "The backup destination changed after confirmation")
    identity = header_identity(data)
    binding, serial_source = _serial_binding(identity, serial, admin.ssh_identity, host, device_address)
    name, retention_ok, comparison_skipped, sealed = _save(destination, prefix, data, keep, key,
                                                          admin=admin, binding=binding)
    model, version, build = identity["model"], identity["version"], str(identity["build"])
    support = tested.support("FortiOS", version + " build" + build, [("FGT60F", "7.6.8 build3744")],
                             model=model, function="configuration backup")
    result = {"result": "confirmed", "artifact": name, "retention_ok": retention_ok,
              "firmware_support": support, "serial_bound": True, "serial_source": serial_source, **_metrics(sealed)}
    warnings = []
    if comparison_skipped:
        warnings.append("FortiOS backup section comparison skipped: no previous archive could be authenticated"
                        " with the current key. Existing archives are preserved.")
    if warnings:
        result["warnings"] = warnings
    return result


def unseal(source, output, *, admin: BackupHost):
    directory = _backup_destination(output.parent)
    key = _key()
    try:
        _private_directory(source.parent)
    except (OSError, RuntimeError, ValueError):
        raise _reject("backup_invalid", "Could not authenticate the encrypted FortiOS backup") from None
    data = _read_backup(source, key, admin=admin)
    _, has_required_sections = _sections(data)
    _require_sections(has_required_sections)
    if _backup_destination(output.parent) != directory:
        raise _reject("backup_destination_unsafe", "The restore destination changed before writing")
    try:
        write_private(directory / output.name, data)
    except (OSError, RuntimeError):
        raise _reject("backup_storage_failed", "Could not create a private FortiOS restore file") from None
    return {"result": "confirmed", **_metrics(data)}


def _backup(resources: PluginResources, request):
    return run(admin=resources.services.host, **request)


def _unseal(resources: PluginResources, request):
    return unseal(admin=resources.services.host, **request)


CAPABILITIES = (
    Capability(Role.ADMIN, CapabilityKind.STEP_ADAPTER, "backup", handler=_backup),
    Capability(Role.ADMIN, CapabilityKind.STEP_ADAPTER, "backup-unseal", handler=_unseal),
)
