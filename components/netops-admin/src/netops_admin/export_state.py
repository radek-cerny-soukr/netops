"""Offline inspection of the Admin journal. Never initialize or repair the source."""
from dataclasses import dataclass
from pathlib import Path
import stat
from types import SimpleNamespace

from .config import CONFIG_FIELDS, DEVICE_FIELDS, DEVICE_NAME
from .state import Store


@dataclass(frozen=True)
class Problem:
    kind: str
    device: str
    operation: str | None = None
    reason: str | None = None


class _Journal(Store):
    """Use Store's readers without its mkdir, locks and temporary file cleanup."""

    def __init__(self, root):
        self.root = Path(root)
        self.operations = self.root / "operations"
        self.blocks = self.root / "blocked"
        for path in (self.root, self.operations, self.blocks):
            try:
                mode = path.lstat().st_mode
            except FileNotFoundError:
                continue
            if not stat.S_ISDIR(mode):
                raise self.unreadable(path)
            # Path.glob suppresses directory read errors. Never mistake one for an empty journal.
            next(path.iterdir(), None)


def _armed(record, index):
    # A crash while installing or canceling a timer leaves its outcome uncertain.
    if "pair_transactions" in record:
        transaction = record["pair_transactions"][index]
    else:
        transaction = record.get("fabric_engine_transaction")
    if transaction and transaction.get("mode") != "account":
        return transaction["phase"] in {"arming", "armed", "applying", "verified", "canceling",
                                        "unknown", "recovery_pending"}
    if "linux_transaction" in record:
        return record["linux_transaction"]["phase"] in {"staging", "armed", "writing", "reloaded",
                                                        "login_verified", "confirming", "reverting",
                                                        "awaiting_expiry", "restored"}
    # ZoneFlex and host-side compensation have no on-device timer.
    guard = record.get("safeguard")
    if not guard or guard["fire_at"] == "none" or guard.get("install") in ("refused", "candidate-discarded"):
        return False
    steps = [step["step"] for step in record.get("steps", [])]
    return "safeguard_removed" not in steps and "safeguard_token_revoked" not in steps


def _changesets(runtime):
    directory = runtime.store.root / "changesets" / "records"
    if directory.parent.is_symlink() or directory.is_symlink():
        raise runtime.store.unreadable(directory)
    if not directory.exists():
        return
    from .changeset import model
    from .changeset.journal import Journal

    for path in sorted(directory.iterdir()):
        if path.suffix != ".json":
            continue
        journal = Journal(runtime, model.identifier(path.stem))
        record = journal.read("records")
        # A changeset can be running between two device operations. The
        # interrupted marker is the operator's acknowledgement during recovery.
        for part in [record, *record["undo_runs"]]:
            if part["status"] == "running":
                for step in part["steps"]:
                    yield Problem("unfinished", step["device"], journal.id)


def _inspect(root):
    store = _Journal(root)
    runtime = SimpleNamespace(store=store)
    problems = []
    confirmed = 0
    # recover uses records() for pairs and running(device) for single devices. Scan
    # all records once, including devices removed from the current configuration.
    for record in store.records():
        if record["status"] == "finished":
            confirmed += record.get("result") == "confirmed"
            continue
        devices = record.get("pair_devices", [record["device"]])
        if not devices or not all(DEVICE_NAME.fullmatch(name) for name in devices):
            raise ValueError("Invalid Admin operation targets")
        for index, device in enumerate(devices):
            problems.append(Problem("unfinished", device, record["change_id"]))
            if _armed(record, index):
                problems.append(Problem("armed", device, record["change_id"]))
    problems.extend(_changesets(runtime))
    for path in sorted(store.blocks.glob("*.json")):
        block = store.blocked(path.stem)
        if not block or not DEVICE_NAME.fullmatch(path.stem) or block["device"] != path.stem:
            raise store.unreadable(path)
        reason = block["reason"]
        if not reason.isprintable():
            raise store.unreadable(path)
        if block["change_id"]:
            from .execute import _unverified_safeguard
            leftover = _unverified_safeguard(runtime, path.stem)
            if leftover:
                problems.append(Problem("armed", path.stem, leftover["change_id"]))
        problems.append(Problem("blocked", path.stem, reason=reason))
    return problems, confirmed


def ready(config) -> list[Problem]:
    return _inspect(config.state_dir)[0]


def collect(directory, read_json, read_vault, read_private, *, enabled):
    problems, confirmed = _inspect(directory / "changes")
    if problems or not enabled:
        return None, problems, confirmed
    document = read_json(directory / "config.json")
    config = {k: document[k] for k in CONFIG_FIELDS - {"state_dir", "audit_file"} if k in document}
    config["devices"] = {
        name: {k: device[k] for k in DEVICE_FIELDS - {"vault"} if k in device}
        for name, device in document["devices"].items()
    }
    if config.get("notify"):
        config["notify"].pop("topic_file", None)
    try:
        notification = read_private(directory / "notification.env").decode()
    except FileNotFoundError:
        notification = None
    return {"config": config, "vault": read_vault(directory), "notification": notification}, [], confirmed
