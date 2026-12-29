"""Named local configuration checkpoints and explicitly approved Cisco restores."""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import re

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from . import ios_save

TABLE = "cisco-checkpoint"
OP = "checkpoint"
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,30}")
IOS_STORAGE = ("flash:", "flash0:", "bootflash:", "unix:")
DIFF = "show diff rollback-patch running-config checkpoint "
EMPTY_PATCH = "Rollback Patch is Empty"
PATCH_PREAMBLE = {"Collecting Running-Config", "Generating Rollback Patch"}
MANAGEMENT = re.compile(r"(?:aaa|username|enable (?:password|secret)|ip ssh|ssh|line (?:vty|console)|"
                        r"interface (?:mgmt\d+|Management\S*)|vrf context management|"
                        r"(?:ip )?access-class)(?: |$)", re.I)


def refused(message, code="cisco_checkpoint_preflight"):
    return Rejected([message], reason_codes=[code])


def read(access, command, *, empty=False):
    """Keep device text private, including on an error path."""
    from ..plan import cisco_routing

    AccessError = current_host(Role.ADMIN).access.AccessError

    try:
        rc, output = access.query_status(command)
    except (AccessError, OSError) as exc:
        timeout = re.search(r"timeout|timed out|within", str(exc), re.I)
        raise refused("Cisco maintenance read failed", "cisco_read_timeout" if timeout else "cisco_read_unreadable") from None
    if rc or not (output.strip() or empty) or cisco_routing.READ_ERROR.search(output):
        raise refused("Cisco maintenance read returned incomplete or refused output", "cisco_read_unreadable")
    return output.replace("\r", "")


@dataclass(frozen=True)
class Target:
    platform: str
    key: str
    operation: str
    location: str | None = None
    rollback_checkpoint: str | None = None

    @property
    def path(self):
        return f"{self.location}netops-checkpoint-{self.key}.cfg"

    @property
    def recovery(self):
        if self.rollback_checkpoint is None:
            return None
        return Target(self.platform, self.rollback_checkpoint, "restore", self.location)

    @property
    def command(self):
        if self.platform == "nxos":
            return {"create": f"checkpoint {self.key}", "restore": f"rollback running-config checkpoint {self.key} atomic",
                    "delete": f"no checkpoint {self.key}"}[self.operation]
        return {"create": f"copy running-config {self.path}", "restore": f"configure replace {self.path} force",
                "delete": f"delete /force {self.path}"}[self.operation]


def _usable_name(platform, key):
    if not isinstance(key, str):
        return False
    lowered = key.casefold()
    return (NAME.fullmatch(key) and not lowered.startswith(("netops-", "user-checkpoint-"))
            and (platform != "nxos" or lowered not in {"all", "system", "user", "summary"}))


def target(platform, request):
    from ..plan import cisco_routing

    operation = request.changes.get("operation")
    if (platform not in cisco_routing.PLATFORMS or request.op != OP or request.table != TABLE
            or not _usable_name(platform, request.key)
            or operation not in ("create", "restore", "delete")):
        raise refused("checkpoint requires a user checkpoint name and operation create, restore or delete")
    expected = {"operation"} | ({"filesystem"} if platform != "nxos" else set())
    location = request.changes.get("filesystem")
    rollback_checkpoint = request.changes.get("rollback-checkpoint")
    if operation == "restore":
        expected.update(("console", "rollback-checkpoint"))
        if (not _usable_name(platform, rollback_checkpoint)
                or rollback_checkpoint.casefold() == request.key.casefold()):
            raise refused("restore requires a separate named rollback-checkpoint for the current configuration")
    if (set(request.changes) != expected or (platform != "nxos" and location not in IOS_STORAGE)
            or operation == "restore" and request.changes.get("console") != "verified"):
        raise refused("IOS checkpoints require a supported local filesystem; restore requires console=verified")
    if operation in ("restore", "delete") and request.endpoint_impact != request.key:
        raise refused("endpoint_impact must name the checkpoint", "endpoint_impact_required")
    return Target(platform, request.key, operation, location, rollback_checkpoint)


def _sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _ios_running(text, firmware):
    lines, _public = ios_save._lines(text, firmware)
    return _sha("\n".join(lines))


def _ios_file(text, firmware):
    # The named copy has a configuration body without the show running-config banner.
    from ..plan import ios

    if ios.BUILDING not in text.splitlines():
        text = f"{ios.BUILDING}\nCurrent configuration : 0 bytes\n{text}"
    return _ios_running(text, firmware), text


def _ios_listing(access, selected):
    output = read(access, f"dir {selected.location}")
    if not re.search(r"(?im)^Directory of .*:\s*/?\s*$", output) or not re.search(
            r"(?im)\bbytes (?:total|free|available)\b|\bbytes free\)", output):
        raise refused("the IOS checkpoint directory listing is incomplete")
    return any(line.split()[-1:] == [selected.path.split(":", 1)[1]] for line in output.splitlines())


def _nx_list(access):
    from . import exec_nxos

    text = read(access, exec_nxos.QUERY_CHECKPOINTS, empty=True)
    if not text.strip():
        return []
    if "User Checkpoint Summary" not in text:
        raise refused("the NX-OS user checkpoint listing is incomplete")
    names = exec_nxos.checkpoints(text)
    if (len(set(names)) != len(names)
            or (not names and not re.search(r"No user checkpoints", text, re.I))):
        raise refused("the NX-OS user checkpoint listing is incomplete")
    return names


def _nx_diff(access, name):
    patch = read(access, DIFF + name)
    # NX-OS prints progress before the empty marker or patch body.
    lines = [line.strip() for line in patch.splitlines() if line.strip() and not line.startswith("!")
             and line.strip() not in PATCH_PREAMBLE]
    if not lines:
        raise refused("the NX-OS rollback patch is incomplete", "cisco_read_unreadable")
    return _sha("\n".join(lines)), lines == [EMPTY_PATCH], lines


def _protected_command(platform, protected, line):
    from ..plan import ios, nxos

    line = line.removeprefix("no ")
    if MANAGEMENT.match(line):
        return True
    header = re.fullmatch(r"(interface|vlan) (\S+)", line, re.I)
    if not header:
        return False
    name = header[2].casefold()
    if header[1].casefold() == "vlan":
        return name in {item.casefold() for item in protected.get("vlan", ())}
    short_name = nxos.short_name if platform == "nxos" else ios.short_name
    excluded = {short_name(item).casefold() for table in ("interface", "ports") for item in protected.get(table, ())}
    return short_name(header[2]).casefold() in excluded


def configuration_digest(platform, firmware, text):
    from ..plan import nxos

    if platform == "nxos":
        nxos.load(text, firmware)
        return nxos.save_snapshot_digest(text)
    return _ios_running(text, firmware)


def observe(access, selected, running, firmware, *, protected=None):
    """Read existence, contents and (on NX-OS) the native rollback delta."""
    from ..plan import nxos

    run_sha = configuration_digest(selected.platform, firmware, running)
    state = {"running_sha256": run_sha, "checkpoint_sha256": "", "patch_sha256": "",
             "checkpoint_present": False, "matches": False}
    if selected.platform == "nxos":
        names = _nx_list(access)
        if selected.key not in names:
            return state, None
        text = read(access, f"show checkpoint {selected.key} all")
        # Normalize the show header for the shared auditor and hostname parser.
        lines = text.splitlines()
        start = next((i for i, line in enumerate(lines) if line.startswith("!Command:")), None)
        if start is None:
            start = next((i for i, line in enumerate(lines) if line.startswith("version ")), None)
        if start is None:
            raise refused("the NX-OS checkpoint configuration is incomplete")
        normalized = "\n".join([nxos.COMMAND_LINE, *(line for line in lines[start:] if not line.startswith("!Command:"))])
        nxos.load(normalized, firmware)
        patch_sha, matches, patch = _nx_diff(access, selected.key)
        if protected is not None and any(_protected_command("nxos", protected, line) for line in patch):
            raise refused("the NX-OS rollback patch would change a protected or management configuration section")
        state.update(checkpoint_present=True, checkpoint_sha256=configuration_digest("nxos", firmware, normalized),
                     patch_sha256=patch_sha, matches=matches)
        return state, normalized
    if not _ios_listing(access, selected):
        return state, None
    saved_sha, text = _ios_file(read(access, f"more {selected.path}"), firmware)
    state.update(checkpoint_present=True, checkpoint_sha256=saved_sha, matches=saved_sha == run_sha)
    return state, text


def prepare(access, device, selected, running, firmware):
    from ..plan import cisco_routing, ios, nxos

    guarded = {key.casefold() for key in device.protected.get(TABLE, ())}
    if selected.key.casefold() in guarded:
        raise refused("the checkpoint is protected")
    if selected.platform == "nxos" and selected.operation == "create":
        # The platform maintains up to ten user checkpoints and may rotate the oldest.
        if len(_nx_list(access)) >= 10:
            raise refused("the NX-OS user checkpoint store is full")
    if selected.platform != "nxos" and selected.operation == "create":
        # Inspect the automatic archive without rotating it. A named file is
        # independent of its retention policy and can be removed after use.
        archive = read(access, "show archive")
        if not re.search(r"archive feature is not enabled", archive, re.I):
            ios.archive(archive)
    restoring = selected.operation == "restore"
    before, saved = observe(access, selected, running, firmware,
                           protected=device.protected if restoring else None)
    if selected.operation == "create" and saved is not None:
        raise refused("the checkpoint already exists")
    if selected.operation != "create" and saved is None:
        raise refused("the checkpoint does not exist")
    if restoring:
        if before["matches"]:
            raise refused("the running configuration already matches the checkpoint")
        # Keep the transaction prompt identity and all protected configuration sections intact.
        loader = nxos.load if selected.platform == "nxos" else ios.load
        old, new = (loader(text, firmware) for text in (running, saved))
        if old.hostname != new.hostname:
            raise refused("the checkpoint would change the device hostname")
        if selected.platform != "nxos":
            def protected_paths(snapshot):
                return [path for path in cisco_routing.paths(snapshot)
                        if _protected_command(selected.platform, device.protected, path[0])]

            if protected_paths(old) != protected_paths(new):
                raise refused("the checkpoint would change a protected or management configuration section")
        recovery = selected.recovery
        if recovery.key.casefold() in guarded:
            raise refused("the rollback checkpoint is protected")
        rollback, _ = observe(access, recovery, running, firmware)
        if not rollback["checkpoint_present"] or not rollback["matches"]:
            raise refused("the rollback checkpoint must match the running configuration before restore")
        before.update(rollback_checkpoint=recovery.key, rollback_checkpoint_sha256=rollback["checkpoint_sha256"])
    present = selected.operation != "delete"
    after = {"checkpoint_present": present, "matches": present}
    if not restoring:
        after["running_sha256"] = before["running_sha256"]
    if selected.platform == "nxos" and present:
        after["patch_sha256"] = _sha(EMPTY_PATCH)
    if restoring:
        after["checkpoint_sha256"] = before["checkpoint_sha256"]
        if selected.platform != "nxos":
            after["running_sha256"] = before["checkpoint_sha256"]
    checks = ["Checkpoint presence and configuration were checked without exposing its contents."]
    if restoring:
        checks.append("The named rollback checkpoint matches the running configuration before restore.")
    return before, after, checks, saved if selected.operation == "restore" else running


def dispatch(access, selected, running, spec):
    spec = replace(spec, seconds=lambda _line: 90)
    command = selected.command
    if selected.platform != "nxos" and selected.operation == "create" and "file prompt quiet" not in running.splitlines():
        return access.apply([("ask", command, b"?]"), ""], spec)
    return access.apply([command], spec)


def verified(plan, actual):
    return all(actual.get(name) == value for name, value in plan["predicted"]["after"].items())


def valid_plan(plan):
    """Check that the journal can only represent a supported, bounded device command."""
    from ..plan import cisco_routing

    if plan["table"] != TABLE or plan["safeguard_id"] is not None:
        return False
    if len(plan["commands"]) != 1:
        return False
    key, platform = plan["key"], plan["platform"]
    if platform not in cisco_routing.PLATFORMS or not _usable_name(platform, key):
        return False
    filesystems = (None,) if platform == "nxos" else IOS_STORAGE
    before = plan["predicted"]["before"] or {}
    if "rollback_checkpoint" in before or "rollback_checkpoint_sha256" in before or plan["inverse"]:
        recovery, digest = before.get("rollback_checkpoint"), before.get("rollback_checkpoint_sha256")
        if (not _usable_name(platform, recovery) or recovery.casefold() == key.casefold()
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or before.get("running_sha256") != plan["snapshot_sha256"]
                or (platform != "nxos" and digest != before["running_sha256"])):
            return False
        return plan.get("endpoint_impact") == key and any(
            plan["commands"] == [Target(platform, key, "restore", filesystem).command]
            and plan["inverse"] == [Target(platform, recovery, "restore", filesystem).command]
            for filesystem in filesystems)
    # Keep historical restore records readable. A new restore request must name its rollback checkpoint.
    return any(plan["commands"] == [Target(platform, key, op, filesystem).command]
               and (op == "create" or plan.get("endpoint_impact") == key)
               for op in ("create", "restore", "delete")
               for filesystem in filesystems)
