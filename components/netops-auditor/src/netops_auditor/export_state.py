"""Read accepted finding identities without opening a writable Auditor Store."""
from contextlib import closing, contextmanager
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile

from .import_state import catalog, platform
from .suppressions import ITEM_FIELDS, MOMENT_FORMAT, imported_path, load_for_tenant
from .store import SCHEMA_VERSION, schema_version


@contextmanager
def _snapshot(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Invalid Auditor store")
    wal = path.with_name(path.name + "-wal")
    try:
        info = wal.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and not stat.S_ISREG(info.st_mode):
        raise ValueError("Invalid Auditor write-ahead log")
    if info is None or not info.st_size:
        # Even mode=ro can create -wal and -shm files. Immutable is safe under
        # the instance lock only when no committed pages are waiting in WAL.
        yield path.absolute().as_uri() + "?mode=ro&immutable=1"
        return
    # Recover an interrupted shutdown on a private copy, never on the volume.
    with tempfile.TemporaryDirectory() as temporary:
        copy = Path(temporary) / path.name
        shutil.copyfile(path, copy)
        shutil.copyfile(wal, copy.parent / wal.name)
        yield copy.as_uri() + "?mode=ro"


def baseline(path):
    with _snapshot(path) as uri, closing(sqlite3.connect(uri, uri=True)) as connection:
        if schema_version(connection) != SCHEMA_VERSION:
            raise ValueError("Unsupported Auditor store")
        connection.row_factory = sqlite3.Row
        return [dict(row) for row in connection.execute(
            "SELECT tenant, device, fingerprint, rule_id, object_key, accepted_at, accepted_by, note "
            "FROM baseline ORDER BY tenant, device, fingerprint")]


def collect(directory, settings, read_json, read_vault, valid_profile):
    def profile(path, *, optional=False):
        try:
            inventory = read_json(path / "inventory.json")
        except FileNotFoundError:
            if not optional or (path / "vault.json").exists():
                raise
            inventory = vault = None
        else:
            vault = read_vault(path)
            # Use the same ID mapping as import, leaving unknown values for validation.
            for device in inventory.get("devices", []) if isinstance(inventory, dict) else ():
                if isinstance(device, dict) and (canonical := platform(device.get("platform"))) is not None:
                    device["platform"] = canonical
        result = {"inventory": inventory, "vault": vault, "suppressions": []}
        rows = baseline(path / "store.sqlite")
        if rows:
            result["baseline"] = rows
        # A delegate never inherits the instance operator's suppression file.
        configured = os.environ.get("NETOPS_AUDITOR_SUPPRESSIONS", "").strip() if optional else ""
        source = configured or imported_path(path)
        if source:
            _, entries = load_for_tenant(source, settings["tenant"])
            for entry in entries:
                row = {field: getattr(entry, field) for field in ITEM_FIELDS}
                for field in ("created", "expires"):
                    row[field] = row[field].strftime(MOMENT_FORMAT)
                result["suppressions"].append(row)
        return result

    delegated = {}
    root = directory / "delegated"
    if root.is_symlink():
        raise ValueError("Invalid Auditor delegation directory")
    if root.exists():
        for path in sorted(root.iterdir()):
            if valid_profile(path.name):
                if not stat.S_ISDIR(path.lstat().st_mode):
                    raise ValueError("Invalid Auditor profile")
                delegated[path.name] = profile(path)
    result = {**settings, **profile(directory, optional=True), "delegated": delegated}
    if (canonical := catalog(settings.get("catalog"))) is not None:
        result["catalog"] = canonical
    return result
