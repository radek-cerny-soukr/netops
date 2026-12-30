"""Linux uses the shared OpenSSH lines and has no saved configuration account reader."""

from netops_core.failed_login import _OPENSSH

LOGIN_PATTERNS = {"linux": (_OPENSSH, None)}
