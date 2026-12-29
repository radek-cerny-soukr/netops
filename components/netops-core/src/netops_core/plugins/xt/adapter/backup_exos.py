"""Private, versioned exports of native saved ExtremeXOS configurations."""

import hashlib
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
from xml.etree import ElementTree

from netops_core import hostkey, legacy_ssh, platforms, tested
from netops_core.domain import Role
from netops_core.files import read_private, write_private
from netops_core.host import current_host
from netops_core.sftp import DEFAULT_TIMEOUT_SECONDS, SftpError

from .sftp_exos import EXOS_CONFIG_FILE, EXOS_CONFIG_MAX_BYTES, read_exos_configuration

MAGIC = b"NETOPS-EXOS-BACKUP\x00\x01"
REQUIRED_MODULES = {"xos-module-aaa", "xos-module-cfgmgr", "xos-module-devmgr", "xos-module-vlan"}


def _identity(data):
    backup = current_host(Role.ADMIN).backup
    if (not 256 <= len(data) <= EXOS_CONFIG_MAX_BYTES or not data.startswith(b"<?xml version=")
            or not data.rstrip().endswith(b"</xos-configuration>")
            or b"<!DOCTYPE" in data or b"<!ENTITY" in data):
        raise backup.reject("backup_incomplete", "Switch Engine returned an incomplete native configuration")
    try:
        root = ElementTree.fromstring(data)
    except (ElementTree.ParseError, LookupError, ValueError):
        raise backup.reject("backup_incomplete", "Switch Engine configuration XML is invalid") from None
    model, version = root.get("platform", ""), root.get("version", "")
    if (root.tag != "xos-configuration" or not REQUIRED_MODULES <= {child.tag for child in root}
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}", model)
            or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}(?:-patch[0-9]+-[0-9]+)?", version)
            or not re.fullmatch(r"[0-9A-Fa-f]{1,64}", root.get("checksum", ""))):
        raise backup.reject("backup_incomplete", "Switch Engine configuration header or required modules are missing")
    return model, version


# the builds a backup was measured on (model, exact build)
TESTED_BUILDS = (("EXOS-VM", "33.6.1.14"), ("X440G2-12p-10G4", "33.7.1.6-patch1-11"))


def firmware(version, model):
    """The tested status of a backup and what its version proves.

    The ``version`` attribute of a saved file names the base release only (``33.7.1.6`` on 33.7.1.6-patch1-11,
    measured on X440-G2 2026-12-02), so a file without a ``-patchN-M`` suffix cannot tell a release from any patch
    build of it.  Only a build the file names exactly is compared with TESTED_BUILDS; a base release is never
    reported as tested.  ``firmware_release`` keeps the base release match apart from a verified build."""
    build_verified = "-patch" in version
    base = version.split("-patch", 1)[0]
    support = tested.support(platforms.display_name("exos"), version, TESTED_BUILDS, model=model,
                             function="saved configuration backup")
    if not build_verified:
        support = {**support, "status": tested.UNTESTED}
    release = {"source": "saved configuration version attribute", "base_release": base,
               "build": version if build_verified else None, "build_verified": build_verified,
               "base_release_tested": any(listed == model and build.split("-patch", 1)[0] == base
                                          for listed, build in TESTED_BUILDS)}
    return support, release


def _credential(login, identity):
    from netops_core import vault

    try:
        if identity is None:
            return vault.Credential("backup", "password", os.environ.get("NETOPS_BACKUP_PASSWORD", ""), login=login)
        key = read_private(identity, 65536, owner=os.getuid()).decode("utf-8")
        return vault.Credential("backup", "ssh-key", key, login=login)
    except (OSError, RuntimeError, ValueError, vault.VaultError):
        raise current_host(Role.ADMIN).backup.reject(
            "backup_credentials_unavailable", "Supply a private SSH identity or NETOPS_BACKUP_PASSWORD") from None


def run(host, port, login, pin, filename, directory, keep, confirmation, *, identity=None, legacy=None,
        host_key=None):
    """Preview (no confirmation) or export one saved configuration file. host_key, the OpenSSH public host key
    ('<type> <base64>', the host_key of the device entry) whose SHA-256 must be the pin, builds the known-hosts line
    without contacting the switch; without it the key is scanned (ssh-keyscan asks one key type per connection, and a
    switch with only an RSA key logs each other type as exsshd.RejctConnKeyExchgFail)."""
    backup = current_host(Role.ADMIN).backup
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", host) or not 1 <= port <= 65535
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", login) or not 1 <= keep <= 365
            or not EXOS_CONFIG_FILE.fullmatch(filename)):
        raise backup.reject("backup_request_invalid", "Invalid Switch Engine backup target, saved filename or retention")
    try:
        hostkey.checked_pin(pin)
        legacy_ssh.checked(legacy)
        if host_key is not None:
            hostkey.pinned_line(host, port, pin, host_key)
    except (hostkey.HostKeyError, legacy_ssh.LegacySshError):
        raise backup.reject("backup_request_invalid", "Invalid Switch Engine SSH pin, host key or legacy profile") from None
    destination = backup.backup_destination(directory)
    plan = dict(host=host, port=port, login=login, ssh_sha256=pin, file=filename, directory=str(destination),
                keep=keep, identity=str(identity.absolute()) if identity is not None else None, legacy_ssh=legacy)
    if host_key is not None:
        plan["host_key"] = host_key
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    if confirmation is None:
        return {"result": "ready", "plan_sha256": digest, "plan": plan}
    if not compare_digest(confirmation.encode(), digest.encode()):
        raise backup.reject("plan_changed", "The backup confirmation does not match the current plan")
    key = backup.key()
    credential = _credential(login, identity)
    try:
        if host_key is not None:
            pinned = hostkey.pinned_line(host, port, pin, host_key)
        else:
            pinned = hostkey.scan(host, port, pin, DEFAULT_TIMEOUT_SECONDS, legacy=legacy)
    except hostkey.HostKeyUnavailable:
        raise backup.reject("backup_transport_failed", "Could not obtain the Switch Engine SSH host key") from None
    except hostkey.HostKeyError:
        raise backup.reject("backup_identity_mismatch", "Could not verify the Switch Engine SSH host key") from None
    try:
        data = read_exos_configuration(host, port, credential, pinned, filename, legacy_ssh=legacy)
    except (OSError, SftpError):
        raise backup.reject("backup_transport_failed", "Switch Engine SFTP configuration transfer failed") from None
    model, version = _identity(data)
    if backup.backup_destination(directory) != Path(plan["directory"]):
        raise backup.reject("backup_destination_unsafe", "The backup destination changed after confirmation")
    prefix = "exos-" + hashlib.sha256(f"{host.lower()}:{port}/{filename}".encode()).hexdigest()[:32]
    name, retention_ok, _, sealed = backup.save(destination, prefix, data, keep, key, magic=MAGIC)
    support, release = firmware(version, model)
    result = {"result": "confirmed", "artifact": name, "retention_ok": retention_ok,
              "firmware_support": support, "firmware_release": release, **backup.metrics(sealed)}
    return result


def identity(data):
    """The platform and version of a native ExtremeXOS configuration; an incomplete one is refused."""
    return _identity(data)


def sealed_configuration(source):
    """The authenticated configuration of a sealed ExtremeXOS backup, kept in memory (the restore compares it with
    the saved file on the switch and never writes it out)."""
    backup = current_host(Role.ADMIN).backup
    backup.backup_destination(source.parent)
    data = backup.read_backup(source, backup.key(), magic=MAGIC)
    _identity(data)
    return data


def read_saved(host, port, credential, pinned, filename, legacy, *, session=None):
    """One saved configuration file of the switch over pinned SFTP (shared with the restore)."""
    try:
        return read_exos_configuration(host, port, credential, pinned, filename, legacy_ssh=legacy, session=session)
    except (OSError, SftpError):
        raise current_host(Role.ADMIN).backup.reject(
            "backup_transport_failed", "Switch Engine SFTP configuration transfer failed") from None


def unseal(source, output):
    backup = current_host(Role.ADMIN).backup
    directory = backup.backup_destination(output.parent)
    backup.backup_destination(source.parent)
    data = backup.read_backup(source, backup.key(), magic=MAGIC)
    _identity(data)
    if not EXOS_CONFIG_FILE.fullmatch(output.name):
        raise backup.reject("backup_request_invalid", "The Switch Engine restore filename must end in .cfg")
    if backup.backup_destination(output.parent) != directory:
        raise backup.reject("backup_destination_unsafe", "The restore destination changed before writing")
    try:
        write_private(directory / output.name, data)
    except (OSError, RuntimeError):
        raise backup.reject("backup_storage_failed", "Could not create the private Switch Engine restore file") from None
    return {"result": "confirmed", **backup.metrics(data)}
