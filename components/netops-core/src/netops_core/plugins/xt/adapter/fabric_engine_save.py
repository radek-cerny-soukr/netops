"""Read and compare Fabric Engine configuration before a separate startup save."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.secret_classes import ADMIN_SNAPSHOT_INPUTS, SECRET_CLASS_REDACTION_VERSION
from netops_core.session import SessionError

from ..disclosure import voss
from ..identity import fabric_engine_config

TABLE = "startup-config"
COMMAND = "save config"
BOOT_CHOICE = "show boot config choice"
RUNNING = "show running-config | no-more"
NO_UNDO = "Saving replaces the selected startup configuration. Admin has no undo for this operation."

_BOOT = re.compile(r'choice primary (config-file|backup-config-file) "(/intflash/(?:shared/)?'
                   r'[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.cfg)"')
_EXECUTION_BANNER = re.compile(
    r"(\*{3,})\nCommand Execution Time: [A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]{1,2} "
    r"[0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4} [A-Z]{2,6}\n\1"
)
SNAPSHOT_INPUT = ADMIN_SNAPSHOT_INPUTS[SECRET_CLASS_REDACTION_VERSION]

# Used only to identify a previously approved hash from the version 1 save preview.
_LEGACY_SAFE = re.compile(
    r'(?:vlan (?:create [0-9]+(?: name "[A-Za-z0-9_. -]+")? type port-mstprstp [0-9]+'
    r'|members (?:add|remove) [0-9]+ [0-9/,\-]+ portmember)'
    r'|interface (?:vlan [0-9]+|gigabitethernet [0-9/]+|mlt [0-9]+)'
    r'|(?:no )?(?:shutdown|ip routing|flex-uni enable|ipvpn enable)'
    r'|ip address [0-9. ]+|router isis|spbm [0-9]+|i-sid [0-9]+ (?:elan|etree)|mlt [0-9]+'
    r'|smlt|virtual-ist +peer-ip (?:[0-9]{1,3}\.){3}[0-9]{1,3} vlan [0-9]{1,4}'
    r'|spbm 1 smlt-(?:peer-system-id [0-9a-f]{4}(?:\.[0-9a-f]{4}){2}'
    r'|virtual-bmac [0-9a-f]{2}(?::[0-9a-f]{2}){5}))', re.I,
)


def reject(code, message):
    return Rejected([message], reason_codes=[code])


def digest(value):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def read(shell, command):
    """The Admin ACLI adapter supplies a complete, prompt-framed Privileged EXEC response."""
    try:
        result = shell.run(command)
    except SessionError as exc:
        code = ("fabric_engine_read_timeout" if exc.code in ("timeout", "idle_timeout")
                else "fabric_engine_read_unavailable")
        raise reject(code, "A Fabric Engine ACLI read could not complete") from None
    if result.rc or not result.complete or result.prompt is None or result.prompt.mode != "privileged_exec":
        raise reject("fabric_engine_read_unverified", "Fabric Engine refused or did not complete an ACLI read")
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise reject("fabric_engine_read_unverified", "Fabric Engine returned invalid ACLI text") from None


def command_output_lines(text):
    """Remove the optional, framed ACLI execution timestamp from a reply."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[3:] if _EXECUTION_BANNER.fullmatch("\n".join(lines[:3])) else lines


def boot_choice(text):
    """Read both choices and only permit commands over an unambiguous local path."""
    choices = {}
    for line in command_output_lines(text):
        match = _BOOT.fullmatch(line)
        if match is None or match[1] in choices:
            raise reject("fabric_engine_boot_unverified", "The Fabric Engine boot configuration choices are unclear")
        choices[match[1]] = match[2]
    if set(choices) != {"config-file", "backup-config-file"}:
        raise reject("fabric_engine_boot_unverified", "The Fabric Engine boot configuration choices are incomplete")
    return choices["config-file"], choices["backup-config-file"]


@dataclass(frozen=True)
class Configs:
    boot: tuple[str, str]
    running_sha256: str
    startup_sha256: str
    running: fabric_engine_config.Snapshot = field(repr=False, compare=False)
    startup: fabric_engine_config.Snapshot = field(repr=False, compare=False)
    running_text: str = field(repr=False, compare=False)
    startup_text: str = field(repr=False, compare=False)


def _parsed(text, origin, *, allow_unparsed=False):
    snapshot = fabric_engine_config.parse_config(text, origin=origin)
    return snapshot, fingerprint(snapshot, allow_unparsed=allow_unparsed)


def fingerprint(snapshot, *, allow_unparsed=False):
    key = snapshot.comparison_key()
    if key is None and allow_unparsed and snapshot.complete and snapshot.scope == "full":
        # A save copies the whole configuration. Bind opaque rows too, while guarded edits still require typed input.
        key = tuple((entry.path, entry.kind, entry.verb,
                     (entry.text,) if entry.kind == "unparsed" else fabric_engine_config._comparison_arguments(entry))
                    for entry in snapshot.entries)
    if key is None:
        raise reject("fabric_engine_snapshot_unverified", "Fabric Engine returned an incomplete or unrecognized configuration")
    rows = [(tuple((context.kind, context.key) for context in path), kind, verb, operands)
            for path, kind, verb, operands in key]
    return digest(rows)


def snapshot(shell, *, allow_unparsed=False, boot=None):
    """Read both configurations between two reads of the boot choices. With the choices of the previous phase in boot,
    one read at the end is enough: the result carries the observed choices, which the caller compares."""
    known = boot is not None
    if not known:
        boot = boot_choice(read(shell, BOOT_CHOICE))
    running_text = read(shell, RUNNING)
    read_startup = getattr(shell, "read_startup", None)
    startup_text = read(shell, "more " + boot[0]) if read_startup is None else read_startup(boot[0])
    running, running_hash = _parsed(running_text, "running", allow_unparsed=allow_unparsed)
    startup, startup_hash = _parsed(startup_text, "startup", allow_unparsed=allow_unparsed)
    observed = boot_choice(read(shell, BOOT_CHOICE))
    if observed != boot and not known:
        raise reject("fabric_engine_boot_changed", "Fabric Engine boot configuration choices changed during the read")
    return Configs(observed, running_hash, startup_hash, running, startup, running_text, startup_text)


def _row(entry):
    return entry.path, entry.kind, entry.verb, (entry.text,) if entry.kind == "unparsed" else entry.arguments


def _public(entry):
    return voss.mask_line(entry.text)


def _diff_rows(snapshot, text):
    if not text:
        return [(_row(entry), _public(entry)) for entry in snapshot.entries]
    original = text.split("\n")
    masked = voss.mask_text(text).split("\n")
    rows = {entry.line: (_row(entry), masked[entry.line - 1].strip(" \t\r")) for entry in snapshot.entries}
    in_config = False
    for number, line in enumerate(original, 1):
        body = line.strip(" \t\r")
        if body.casefold() in ("config terminal", "configure terminal"):
            in_config = True
        elif body.casefold() == "end":
            in_config = False
        elif in_config and body.startswith(("#", "!")):
            rows[number] = (((), "comment", None, (body,)), masked[number - 1].removesuffix("\r"))
    return [rows[number] for number in sorted(rows)]


def diff(before, after, *, before_text="", after_text=""):
    """Return bounded changed lines; only secret values are masked."""
    return _compare_rows(_diff_rows(before, before_text), _diff_rows(after, after_text))


def _compare_rows(before_entries, after_entries):
    result = []
    count = 0
    matcher = SequenceMatcher(None, [row for row, _ in before_entries], [row for row, _ in after_entries], autojunk=False)
    for op, i, j, k, l in matcher.get_opcodes():
        if op == "equal":
            continue
        count += j - i + l - k
        for sign, entries, start, end in (("-", before_entries, i, j), ("+", after_entries, k, l)):
            result.extend(sign + " " + text for _, text in entries[start:min(end, start + 100 - len(result))])
    return {"changed_lines": count, "diff": result}


def legacy_diff(before, after):
    rows = [[(_row(entry), entry.text if _LEGACY_SAFE.fullmatch(entry.text) else "[redacted]")
             for entry in snapshot.entries] for snapshot in (before, after)]
    return _compare_rows(*rows)


def preview(configs, *, target):
    """Bind the approved save to both configurations, the selected path and the enrolled target."""
    body = {"table": TABLE, "key": TABLE, "op": "save", "target": target, "selected": configs.boot[0],
            "backup": configs.boot[1], "startup_sha256": configs.startup_sha256,
            "running_sha256": configs.running_sha256, "commands": [COMMAND], "inverse": [],
            "rollback_evidence": NO_UNDO, "snapshot_input": SNAPSHOT_INPUT,
            **diff(configs.startup, configs.running, before_text=configs.startup_text, after_text=configs.running_text)}
    return {**body, "plan_sha256": digest(body)}


def verify_plan(configs, target, expected_plan_sha256):
    approved = preview(configs, target=target)
    if approved["plan_sha256"] == expected_plan_sha256:
        return approved
    if expected_plan_sha256:
        legacy = {key: value for key, value in approved.items() if key not in ("plan_sha256", "snapshot_input")}
        legacy.update(legacy_diff(configs.startup, configs.running))
        if digest(legacy) == expected_plan_sha256:
            raise current_host(Role.ADMIN).errors.redaction_changed()
    raise reject("plan_changed", "The approved Fabric Engine save plan is missing or stale")


def verify_saved(configs, plan):
    if (configs.boot != (plan["selected"], plan["backup"])
            or configs.startup_sha256 != plan["running_sha256"]
            or configs.running_sha256 != configs.startup_sha256):
        raise reject("fabric_engine_save_unverified", "Fabric Engine startup does not match the approved running configuration")
