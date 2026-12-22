"""Install a verified export into a new volume. The gateway config is the commit marker."""
from functools import partial
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from netops_core import transfer_import
from netops_core.transfer_import import ImportReport

from . import __version__, access_tokens, auditor_delegation, bootstrap, certificates, init, operator, state_key, state_seal
from .audit import audit_limits
from .diagnostics import RoleConfigurationError
from .export_format import ExportFormatError, MAX_BYTES, check_payload, open_export
from .files import STATE, UIDS, sync_directory, write_private
from .state import OperatorAccessError, validate_syslog_host


class ImportRefused(OperatorAccessError):
    pass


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


def _check_syslog_ca(pem):
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
        if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError
    except (x509.ExtensionNotFound, x509.DuplicateExtension, x509.UnsupportedGeneralNameType, UnsupportedAlgorithm):
        raise ValueError from None


def _check_gateway(payload):
    transfer_import.check_gateway(
        payload, validate_name=init.validate_name, audit_limits=audit_limits, validate_limits=init.validate_limits,
        validate_syslog_host=validate_syslog_host, check_syslog_ca=_check_syslog_ca, check_ca=_check_ca,
        delegation=auditor_delegation,
    )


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
    from netops_auditor import store, suppressions

    def restore(path, rows):
        with store.Store(path) as database:
            transfer_import.restore_baseline(database, rows, check_text=store._checked_text,
                                             check_moment=store._checked_moment, store_error=store.StoreError)

    profile = partial(transfer_import.restore_profile, restore=restore, write_private=write_private,
                      suppressions=suppressions)
    transfer_import.restore_auditor(directory, data, save_auditor=operator.save_auditor,
                                    profile_dir=auditor_delegation.PROFILE_DIR,
                                    prepare_profiles=operator._prepare_delegated_profiles, restore_profile=profile)


def _admin(directory, data):
    target = STATE / "admin"

    def save_empty(vault):
        write_private(directory / "config.json", json.dumps(init.empty_admin(target)).encode())
        write_private(directory / "vault.json", operator._sealed_vault(vault, "admin"))

    return transfer_import.restore_admin(
        data, save_empty=save_empty,
        save_role=lambda document: operator.save_role("admin", document, directory, target=target),
    )


def _helper(directory, data):
    transfer_import.restore_helper(
        data, save_role=lambda document: operator.save_role("helper", document, directory, target=STATE / "helper"),
        write_pseudonym_root=lambda: init.write_pseudonym_root(directory),
    )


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
            restore = {"gateway": _gateway, "helper": _helper, "auditor": _auditor, "admin": _admin}[role]
            try:
                result = restore(directory, data)
            except (RoleConfigurationError, transfer_import.RoleRefused) as error:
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


class _Target:
    """Host operations for the Core transaction, under the initialization lock."""

    def __init__(self):
        self.state = STATE

    def prepare(self, rollback):
        for role in UIDS:
            path = self.state / role
            if not path.exists():
                rollback.callback(_remove_empty_role, path)
        bootstrap.prepare()
        if not os.path.lexists(state_key.key_path()):
            rollback.callback(state_key.key_path().unlink, missing_ok=True)
        rollback.callback((self.state / "gateway" / state_key.RECORD).unlink, missing_ok=True)
        state_key.ensure(self.state)

    def stage(self, role, data, rollback):
        stage = Path(tempfile.mkdtemp(prefix=".import-", dir=self.state / role))
        rollback.callback(_remove, stage)
        runtime_key = state_key.RUNTIME / state_key.RUNTIME_KEYS / str(UIDS[role])
        if not os.path.lexists(runtime_key):
            rollback.callback(runtime_key.unlink, missing_ok=True)
        return stage, _stage(role, stage, data)

    def publish(self, stage, rollback):
        for source in stage.iterdir():
            destination = stage.parent / source.name
            source.rename(destination)
            rollback.callback(_remove, destination)
        stage.rmdir()
        sync_directory(stage.parent)

    def publish_grants(self, data, rollback):
        rollback.callback((self.state / auditor_delegation.CONFIG_NAME).unlink, missing_ok=True)
        auditor_delegation.publish(self.state, data, replace=False)

    def commit(self, settings, rollback):
        sync_directory(self.state)
        config = self.state / "gateway/config.json"
        rollback.callback(config.unlink, missing_ok=True)
        write_private(config, json.dumps(settings).encode(), UIDS["gateway"], replace=False)


def platform_ids():
    """The role functions that map a platform value of the payload to its canonical ID (one platforms table)."""
    from netops_admin import import_state as admin
    from netops_auditor import import_state as auditor
    from netops_helper import export_state as helper

    return {"helper": helper.platform, "auditor": auditor.platform, "auditor.catalog": auditor.catalog,
            "admin": admin.platform}


def apply_payload(payload: dict, *, check=False) -> ImportReport:
    """Apply schema-checked data from open_export, or perform only the in-memory preflight."""
    if os.geteuid() != 0:
        raise ImportRefused("Use the image default container user for this operator command; remove any --user override")
    try:
        with init.initialization_lock():
            if init.initialized() or init.partial_state(strict=True):
                raise ImportRefused(NOT_EMPTY)
            return transfer_import.apply_payload(payload, check_payload=check_payload, validate_gateway=_check_gateway,
                                                 target=_Target(), platform_ids=platform_ids(), check=check)
    except transfer_import.ImportRefused as error:
        raise ImportRefused(str(error)) from None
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
    from netops_admin.import_state import changed_profiles, enrollment_option

    transfer_import.summary(header, payload, report, digest, check=check, enrollment_option=enrollment_option,
                            key_path=state_key.key_path, changed_profiles=changed_profiles)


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
