"""The saved Fabric Engine configuration over pinned SFTP."""

from __future__ import annotations

import os
import re

from netops_core import ssh as ssh_module
from netops_core.transport_sftp import KIND_FILE, SftpError, _listed, _listing

from .sftp_exos import _exos_batch

FABRIC_ENGINE_CONFIG_PATH = re.compile(r"/intflash/[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.cfg")


def read_fabric_engine_configuration(host, port, credential, host_key_line, path, *, legacy_ssh=None):
    """Read one regular Fabric Engine configuration from intflash over pinned SFTP.

    OpenSSH writes the native bytes to an anonymous file. One connection lists
    the file, transfers it and lists it again. Both listings must be the same
    and the bytes must have the listed size.
    OpenSSH does not expose an atomic no-follow open, so the operator must
    exclude concurrent writers when this is used for a restore.
    """
    if not isinstance(path, str) or not FABRIC_ENGINE_CONFIG_PATH.fullmatch(path):
        raise SftpError("invalid Fabric Engine configuration path")
    target = (host, port, credential, host_key_line, legacy_ssh)
    try:
        list_command = f"ls -ln {path}\n"
        with os.fdopen(os.memfd_create("netops-fabric-engine-backup", os.MFD_CLOEXEC), "w+b") as output:
            fd = output.fileno()
            os.fchmod(fd, 0o600)
            result = _exos_batch(*target, list_command + f"get {path} /proc/self/fd/{fd}\n" + list_command,
                                 descriptor=fd)
            rows = _listing(result.stdout)
            entry = _listed(rows[0]) if rows else None
            if entry is None or entry[0] != KIND_FILE or entry[4] != path:
                raise SftpError("Fabric Engine did not list the requested regular configuration file")
            size = entry[2]
            if not 0 < size <= ssh_module.CAPTURE_MAX_BYTES:
                raise SftpError("Fabric Engine configuration size is out of bounds")
            if result.returncode or os.fstat(fd).st_size != size:
                raise SftpError("Fabric Engine configuration transfer was incomplete")
            if rows != [rows[0]] * 2:
                raise SftpError("Fabric Engine configuration listing changed during transfer")
            data = output.read(size + 1)
            if len(data) != size:
                raise SftpError("Fabric Engine configuration size changed during transfer")
            return data
    except OSError:
        raise SftpError("Fabric Engine configuration transfer is unavailable") from None
