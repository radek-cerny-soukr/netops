"""The identity of a Linux host from `uname -a`."""
from __future__ import annotations

import re

from netops_core.read.normalization import IdentityError

# A kernel release may carry `~`, which the version of no other platform does.
VERSION_PATTERN = r"[0-9][A-Za-z0-9_.()+:~-]*"


def read_identity(record, output, warnings):
    match = re.fullmatch(r'Linux[ \t]+(\S+)[ \t]+([0-9][A-Za-z0-9_.()+:~-]*)[ \t]+[^\r\n]+', output.strip())
    if not match:
        raise IdentityError('identity_os_mismatch')
    record.update(hostname=match[1], os_version=match[2])
