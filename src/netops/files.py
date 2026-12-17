import os
from pathlib import Path

from netops_core.files import MAX_MESSAGE, check_regular, read_private, sync_directory, write_private

STATE = Path(os.environ.get("NETOPS_STATE_DIR", "/var/lib/netops"))
RUNTIME = Path(os.environ.get("NETOPS_RUNTIME_DIR", "/run/netops"))
UIDS = {"gateway": 51000, "helper": 51001, "auditor": 51002, "admin": 51003}
TARGET_LOCK_GID = 51004
TARGET_LOCK_ROLES = frozenset({"helper", "admin"})
TARGET_LOCK_DIR = RUNTIME / "target-locks"
