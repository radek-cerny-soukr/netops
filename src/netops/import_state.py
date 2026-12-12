"""Install a verified export into a new volume. The gateway config is the commit marker."""
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import __version__, access_tokens, auditor_delegation, bootstrap, certificates, init, operator, state_key, state_seal
from .audit import audit_limits
from .diagnostics import RoleConfigurationError
from .export_format import ExportFormatError, MAX_BYTES, check_payload, open_export
from .files import STATE, UIDS, sync_directory, write_private
from .state import OperatorAccessError, validate_syslog_host


class ImportRefused(OperatorAccessError):
    pass


@dataclass
class ImportReport:
    pending: list[tuple[str, str]]


NOT_EMPTY = ("Import refused: the state volume is not empty. Import into a new instance: a new directory "
             f"with the compose.yaml of NetOps {__version__} and a new state volume; do not run netops init "
             "before the import. Nothing was written.")
NO_INPUT = ("Import refused: no export on standard input; run: docker compose run --rm -T "
            "-v DIR:/run/netops-source-key:ro,z netops import --source-key /run/netops-source-key/state.key < FILE")


def read_source_key(path):
    path = Path(path)
    try:
        if path.resolve().is_relative_to(STATE.resolve()):
            raise ImportRefused("Import refused: keep the source state key outside the state volume. Nothing was written.")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 256:
                raise ValueError
            raw = os.read(fd, 257)
            if len(raw) != info.st_size:
                raise ValueError
            key = state_key._decode(raw)
        finally:
            os.close(fd)
    except ImportRefused:
        raise
    except (OSError, ValueError):
        raise ImportRefused(f"Import refused: {path} is not a state key (a regular file with 32 random bytes "
                            "in base64). Nothing was written.") from None
    if info.st_mode & 0o044:
        print("Warning: the source state key is readable by group or others.", file=sys.stderr)
    return key


def _invalid(role, message):
    return ImportRefused(f"Import refused: {role}: {message}. Nothing was written.")


def _check_ca(pair, name=None):
    try:
        ca, = x509.load_pem_x509_certificates(pair["certificate_pem"].encode())
        key = serialization.load_pem_private_key(pair["key_pem"].encode(), password=None)
        if (not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or not isinstance(key, ec.EllipticCurvePrivateKey) or key.public_key() != ca.public_key()):
            raise ValueError
        ca.verify_directly_issued_by(ca)
        if name is not None:
            now = datetime.now(timezone.utc)
            if ca.not_valid_before_utc > now or ca.not_valid_after_utc <= now + timedelta(days=7):
                raise ValueError
            constraints = ca.extensions.get_extension_for_class(x509.NameConstraints).value
            if certificates.server_name(name)[1] not in constraints.permitted_subtrees:
                raise ValueError
    except (AttributeError, KeyError, ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm,
            x509.ExtensionNotFound, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        raise _invalid("gateway", "Invalid CA certificate, validity, server name or private key") from None


def _check_gateway(payload):
    gateway = payload["gateway"]
    settings = gateway["settings"]
    audit = settings["audit"]
    name = settings["server_name"]
    try:
        init.validate_name(name)
        if (type(settings["external_port"]) is not int or type(settings["admin_enabled"]) is not bool
                or settings["admin_enabled"] != ("admin" in payload) or audit["mode"] not in ("local", "syslog")):
            raise ValueError
        budget, _, _ = audit_limits(audit)
        init.validate_limits(settings["external_port"], budget, audit.get("port", 6514))
        if audit["mode"] == "syslog":
            validate_syslog_host(audit["host"])
        if "ca_file" in audit and not gateway.get("syslog_ca_pem"):
            raise ValueError
        if gateway.get("syslog_ca_pem") is not None:
            cert = x509.load_pem_x509_certificate(gateway["syslog_ca_pem"].encode())
            if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError, x509.ExtensionNotFound, x509.DuplicateExtension):
        raise _invalid("gateway", "Invalid server name, port, Admin or audit settings") from None
    _check_ca(gateway["ca"], name)
    for retired, pair in gateway.get("retired_cas", {}).items():
        if not re.fullmatch(r"retired-ca-[0-9]+", retired):
            raise _invalid("gateway", "Invalid retired CA name")
        _check_ca(pair)

    profiles = payload["auditor"]["delegated"]
    grants = gateway["auditor_delegation"] or {}
    try:
        if any(not auditor_delegation.NAME.fullmatch(profile) for profile in profiles):
            raise ValueError
        for digest, entry in grants.items():
            if not auditor_delegation.DIGEST.fullmatch(digest) or auditor_delegation.Grant(**entry).profile not in profiles:
                raise ValueError
    except (ValueError, TypeError):
        raise _invalid("gateway", "Invalid Auditor delegation profiles or grants") from None
    seen = set(grants)
    for scope in ("owner", "read"):
        value = gateway["tokens"][scope]
        if scope == "read" and value is None:
            continue
        if not isinstance(value, str) or not auditor_delegation.TOKEN.fullmatch(value):
            raise _invalid("gateway", "Invalid " + scope + " token")
        digest = auditor_delegation.digest(value.encode("ascii"))
        if digest in seen:
            raise _invalid("gateway", "Access tokens must be distinct")
        seen.add(digest)


def _gateway(directory, data):
    key = state_key.key()

    def save_ca(path, pair):
        write_private(path / "ca.pem", pair["certificate_pem"].encode())
        write_private(path / "ca.key", state_seal.seal(pair["key_pem"].encode(), key, state_key.CA_KEY_PURPOSE))

    write_private(directory / "instance.lock", b"")
    save_ca(directory, data["ca"])
    for name, pair in data.get("retired_cas", {}).items():
        retired = directory / name
        retired.mkdir(mode=0o700)
        save_ca(retired, pair)
    certificates.renew(data["settings"]["server_name"], force=True, directory=directory)
    for scope, name in (("owner", access_tokens.OWNER_FILE), ("read", access_tokens.READ_FILE)):
        token = data["tokens"][scope]
        if token is not None:
            write_private(directory / name, access_tokens.record(token, key, name))
    if data.get("syslog_ca_pem") is not None:
        write_private(directory / "syslog-ca.pem", data["syslog_ca_pem"].encode())


def _auditor(directory, data):
    from netops_auditor.import_state import restore_profile
    settings = {name: data[name] for name in ("tenant", "catalog")}
    if data.get("inventory") is not None or data.get("vault") is not None:
        settings.update(inventory=data["inventory"], vault=data["vault"])
    operator.save_auditor(settings, directory)
    profiles = data["delegated"]
    delegated = directory / auditor_delegation.PROFILE_DIR
    if profiles:
        try:
            operator._prepare_delegated_profiles(delegated, profiles)
        except OSError:
            raise
        except Exception:
            raise RoleConfigurationError("Invalid Auditor delegation profile, inventory or vault") from None
    try:
        restore_profile(directory, data, settings["tenant"], write_private)
        for name, profile in profiles.items():
            restore_profile(delegated / name, profile, settings["tenant"], write_private)
    except ValueError as error:
        raise RoleConfigurationError(str(error)) from None


def _admin(directory, data):
    from netops_admin.import_state import pending
    target = STATE / "admin"
    config = data["config"]
    # init creates an unconfigured Admin. configure deliberately requires at least one device.
    if (config == {"version": 1, "devices": {}} and data["vault"] == {"version": 2, "credentials": {}}
            and data["notification"] is None):
        write_private(directory / "config.json", json.dumps(init.empty_admin(target)).encode())
        write_private(directory / "vault.json", operator._sealed_vault(data["vault"], "admin"))
        return []
    document = {"config": config, "vault": data["vault"]}
    notification = data["notification"]
    if notification is not None:
        if not isinstance(notification, str) or not notification.startswith("NTFY_TOPIC="):
            raise RoleConfigurationError("Invalid Admin notification")
        document["notification_topic"] = notification.removeprefix("NTFY_TOPIC=").removesuffix("\n")
    elif isinstance(config, dict) and config.get("notify") is not None:
        raise RoleConfigurationError("Missing Admin notification")
    return pending(operator.save_role("admin", document, directory, target=target))


def _helper(directory, data):
    if data.get("files"):
        raise RoleConfigurationError("Unexpected Helper files")
    operator.save_role("helper", {k: data[k] for k in ("inventory", "vault")}, directory, target=STATE / "helper")
    init.write_pseudonym_root(directory)


def _stage(role, directory, data):
    uid = UIDS[role]
    os.chown(directory, uid, uid)
    state_key.provide(uid)
    reader, writer = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        os.close(reader)
        os.close(writer)
        raise
    if pid == 0:
        try:
            os.close(reader)
            bootstrap.demote(uid)
            bootstrap.role_environment(role)
            save = {"gateway": _gateway, "helper": _helper, "auditor": _auditor, "admin": _admin}[role]
            try:
                result = save(directory, data)
            except RoleConfigurationError as error:
                result = str(error)
            except (ValueError, KeyError, TypeError, AttributeError):
                result = "Invalid role configuration"
            with os.fdopen(writer, "w") as stream:
                json.dump(result, stream)
        except BaseException:
            os._exit(1)
        os._exit(0)
    os.close(writer)
    try:
        with os.fdopen(reader, "rb") as stream:
            raw = stream.read()
    finally:
        _, status = os.waitpid(pid, 0)
    if status:
        raise OSError("Could not stage " + role + " files")
    result = json.loads(raw)
    if isinstance(result, str):
        raise _invalid(role, result)
    return result


def _remove(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def _remove_empty_role(path):
    try:
        path.rmdir()
    except FileNotFoundError:
        pass


def _install(payload):
    gateway = payload["gateway"]
    settings = dict(gateway["settings"], version=1, product_version=__version__)
    if gateway.get("syslog_ca_pem") is not None:
        settings["audit"] = dict(settings["audit"], ca_file=str(STATE / "gateway/syslog-ca.pem"))
    with ExitStack() as rollback:
        for role in UIDS:
            path = STATE / role
            if not path.exists():
                rollback.callback(_remove_empty_role, path)
        bootstrap.prepare()
        if not os.path.lexists(state_key.key_path()):
            rollback.callback(state_key.key_path().unlink, missing_ok=True)
        rollback.callback((STATE / "gateway" / state_key.RECORD).unlink, missing_ok=True)
        state_key.ensure(STATE)
        report = ImportReport([])
        stages = {}
        for role in UIDS:
            if role == "admin" and role not in payload:
                continue
            stage = Path(tempfile.mkdtemp(prefix=".import-", dir=STATE / role))
            rollback.callback(_remove, stage)
            stages[role] = stage
            runtime_key = state_key.RUNTIME / state_key.RUNTIME_KEYS / str(UIDS[role])
            if not os.path.lexists(runtime_key):
                rollback.callback(runtime_key.unlink, missing_ok=True)
            result = _stage(role, stage, payload[role])
            if role == "admin":
                report.pending = [tuple(entry) for entry in result]

        for role, stage in stages.items():
            for source in stage.iterdir():
                destination = stage.parent / source.name
                source.rename(destination)
                rollback.callback(_remove, destination)
            stage.rmdir()
            sync_directory(stage.parent)
        grants = gateway["auditor_delegation"]
        if grants:
            rollback.callback((STATE / auditor_delegation.CONFIG_NAME).unlink, missing_ok=True)
            auditor_delegation.publish(STATE, json.dumps(grants).encode(), replace=False)
        sync_directory(STATE)
        config = STATE / "gateway/config.json"
        rollback.callback(config.unlink, missing_ok=True)
        write_private(config, json.dumps(settings).encode(), UIDS["gateway"], replace=False)
        rollback.pop_all()
        return report


def apply_payload(payload: dict, *, check=False) -> ImportReport:
    """Apply schema-checked data from open_export, or perform only the in-memory preflight."""
    if os.geteuid() != 0:
        raise ImportRefused("Use the image default container user for this operator command; remove any --user override")
    try:
        with init.initialization_lock():
            if init.initialized() or init.partial_state(strict=True):
                raise ImportRefused(NOT_EMPTY)
            try:
                check_payload(payload)
                _check_gateway(payload)
            except ExportFormatError as error:
                raise ImportRefused(f"Import refused: {error} Nothing was written.") from None
            except (KeyError, TypeError, AttributeError):
                raise _invalid("gateway", "Invalid export settings") from None
            if check:
                return ImportReport([])
            return _install(payload)
    except ImportRefused:
        raise
    except (OSError, ValueError) as error:
        if isinstance(error, state_key.StateKeyError):
            detail = str(error)
        elif isinstance(error, OSError):
            detail = os.strerror(error.errno) if error.errno else str(error)
        else:
            detail = "invalid state or runtime directory"
        raise ImportRefused(f"Import failed while writing the state: {detail}. The files written by this import "
                            "were removed; fix the cause and run the import again.") from None


def summary(header, payload, report, digest, *, check):
    from netops_admin.import_state import enrollment_option

    gateway, helper, auditor = (payload[role] for role in ("gateway", "helper", "auditor"))
    settings = gateway["settings"]
    action = "Checked" if check else "Imported"
    print(f"{action} NetOps export: schema {header['schema']}, NetOps {header['product_version']}, "
          f"created {header['created']}, SHA-256 {digest}")
    print(f"Gateway: server name {settings['server_name']}, port {settings['external_port']}", end="")
    if check:
        print()
    else:
        tokens = "owner token and read token" if gateway["tokens"]["read"] is not None else "owner token"
        print(f"; CA, {tokens} imported (MCP clients keep their settings); server certificate issued again.")
    print(f"Helper: {len(helper['inventory']['devices'])} devices, {len(helper['vault']['credentials'])} credentials."
          + ("" if check else " Verify Helper reads after start."))
    count = len((auditor.get("inventory") or {}).get("devices", []))
    print(f"Auditor: {count} devices, {len(auditor['suppressions'])} suppressed findings, "
          f"{len(auditor['delegated'])} delegated profiles."
          + ("" if check else " Findings history was not imported; collect again."))
    if check:
        if "admin" in payload:
            print(f"Admin: {len(payload['admin']['config']['devices'])} devices will need enrollment.")
        print("Preflight only. Role configuration will be validated during import. Nothing was written.")
        return
    if report.pending:
        print(f"Admin: {len(report.pending)} devices wait for enrollment; changes are refused until a device is enrolled:")
        for name, platform in report.pending:
            print(f"  {name} ({platform}): netops admin enroll --device {name} {enrollment_option(platform)}")
    elif "admin" in payload:
        print("Admin: no devices configured.")
    print(f"State key: {state_key.key_path()} (netops-key/state.key beside compose.yaml). "
          "Back up the key directory separately.")
    print("Not imported: gateway audit, Admin journal (operations.jsonl, changes), configuration snapshots, "
          "findings history. Keep the old state volume for as long as you keep these records.")


def main(args) -> int:
    if os.geteuid() != 0:
        raise ImportRefused("Use the image default container user for this operator command; remove any --user override")
    if sys.stdin.isatty():
        raise ImportRefused(NO_INPUT)
    data = sys.stdin.buffer.read(MAX_BYTES + 1)
    if not data:
        raise ImportRefused(NO_INPUT)
    if len(data) > MAX_BYTES:
        raise ImportRefused("Import refused: the input is not a NetOps export file.")
    digest = hashlib.sha256(data).hexdigest()
    print("SHA-256 " + digest, file=sys.stderr)
    key = read_source_key(args.source_key)
    try:
        header, payload = open_export(data, key, source_key_path=args.source_key)
    except ExportFormatError as error:
        # The format layer authenticates the header, key identifier and ciphertext (I2, I4, I5, I7).
        message = str(error)
        if not message.startswith("Import refused:"):
            message = "Import refused: " + message
        raise ImportRefused(message) from None
    report = apply_payload(payload, check=args.check)
    summary(header, payload, report, digest, check=args.check)
    return 0
