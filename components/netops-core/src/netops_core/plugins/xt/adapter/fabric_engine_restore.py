"""Compare sealed Fabric Engine startup backups and prepare verified restore operations."""

import difflib
from dataclasses import dataclass, field
from hashlib import sha256
from hmac import compare_digest
import json
import re
from collections.abc import Callable

from netops_core.api import Refused, Rejected
from netops_core.domain import Role
from netops_core.files import write_private
from netops_core.host import current_host

from . import backup_fabric_engine as archive
from .sftp_fabric_engine import FABRIC_ENGINE_CONFIG_PATH

MAX_DIFF_LINES = 100
MAX_DIFF_INPUT_LINES = 4000
_PLAN_SHA = re.compile(r"[0-9a-f]{64}")
_VLAN_CREATE = re.compile(r'vlan create ([1-9][0-9]{0,3}) name "([A-Za-z0-9_.-]+)" type port-mstprstp 0', re.I)


@dataclass(frozen=True)
class GuardedVlanRestore:
    binding: str
    timer_minutes: int
    confirm_margin_seconds: int
    activate: Callable = field(compare=False, repr=False)
    audit: Callable = field(compare=False, repr=False)


@dataclass(frozen=True)
class RestartRestore:
    binding: str
    activate: Callable = field(compare=False, repr=False)
    audit: Callable = field(compare=False, repr=False)


def _reject(code, message):
    return Rejected([message], reason_codes=[code])


def _matches(left, right):
    left_key, right_key = left.parsed.comparison_key(), right.parsed.comparison_key()
    if left_key is None or right_key is None:
        raise _reject("fabric_engine_restore_comparison_unavailable",
                      "Complete parsed configurations are required to compare running and saved state")
    return left_key == right_key


def _running_sha256(running):
    # The parser retains meaningful arguments and context without timestamps,
    # progress output or comments that can change between read-only sessions.
    key = running.parsed.comparison_key()
    content = [([(context.kind, context.key) for context in path], kind, verb, arguments)
               for path, kind, verb, arguments in key]
    return sha256(json.dumps(content, ensure_ascii=True).encode("ascii")).hexdigest()


def _diff(running, staged):
    matches = _matches(running, staged)
    if matches:
        return {"identical": True, "lines": [], "truncated": False}
    before = archive.redact_configuration(running)
    after = archive.redact_configuration(staged)
    if len(before) + len(after) > MAX_DIFF_INPUT_LINES:
        return {"identical": False, "lines": [], "truncated": True}
    # Keep the display bounded before materializing any diff.
    before = [line[:512] for line in before]
    after = [line[:512] for line in after]
    lines = []
    for line in difflib.unified_diff(before, after, fromfile="running", tofile="saved", n=2, lineterm=""):
        if len(lines) == MAX_DIFF_LINES:
            return {"identical": False, "lines": lines, "truncated": True}
        lines.append(line)
    return {"identical": False, "lines": lines, "truncated": False}


def _require_same_device(snapshot, saved):
    if (snapshot.endpoint != saved.endpoint or not compare_digest(snapshot.pin, saved.pin)
            or not snapshot.identity.build or snapshot.identity != saved.identity):
        raise _reject("fabric_engine_restore_identity_mismatch",
                      "Restore requires the original Fabric Engine target, model and exact build")
    if not snapshot.configurations_complete:
        raise _reject("fabric_engine_restore_preflight_incomplete", "Fabric Engine configuration reads are incomplete")
    if snapshot.timer_pending is not False:
        raise _reject("fabric_engine_restore_reset_state", "Fabric Engine reset timer is pending or unverified")


def _saved_startup(source, load):
    saved = load(source)
    if not saved.configurations_complete:
        raise _reject("fabric_engine_restore_backup_partial", "Restore requires a complete running and startup capture")
    return saved


def guarded_vlan_delete(current, staged):
    """Only inverse a single standalone VLAN creation. All other restores require maintenance."""
    before, after = current.parsed.comparison_key(), staged.parsed.comparison_key()
    if before is None or after is None or len(before) != len(after) + 1:
        return None
    index = next((i for i, (left, right) in enumerate(zip(before, after)) if left != right), len(after))
    if before[:index] + before[index + 1:] != after:
        return None
    entry = current.parsed.entries[index]
    match = _VLAN_CREATE.fullmatch(entry.text)
    if match is None or not 2 <= int(match[1]) <= 4094:
        return None
    # Refuse visible references in any other context. Ranges can include the VLAN
    # without naming it individually, so check the numeric ranges as well.
    vid, name = match.groups()
    reference = re.compile(rf'(?<![A-Za-z0-9_.-]){re.escape(name)}(?![A-Za-z0-9_.-])', re.I)
    for row in staged.parsed.entries:
        if reference.search(row.text) or re.search(rf'(?<![0-9]){vid}(?![0-9])', row.text):
            return None
        if any(int(low) <= int(vid) <= int(high)
               for low, high in re.findall(r"(?<![0-9])([0-9]{1,4})-([0-9]{1,4})(?![0-9])", row.text)):
            return None
    return vid


def prepare_startup(source, output):
    """Write the validated native candidate to a new private local file for operator staging."""
    backup = current_host(Role.ADMIN).backup
    directory = backup.backup_destination(output.parent)
    if directory == backup.backup_destination(source.parent):
        raise _reject("backup_destination_unsafe", "Use a separate private directory for the plaintext restore file")
    if not FABRIC_ENGINE_CONFIG_PATH.fullmatch("/intflash/" + output.name):
        raise _reject("fabric_engine_restore_request_invalid", "The private candidate must have a valid .cfg filename")
    saved = _saved_startup(source, archive.load)
    if backup.backup_destination(output.parent) != directory:
        raise _reject("backup_destination_unsafe", "Fabric Engine restore destination changed")
    try:
        write_private(directory / output.name, saved.startup.data)
    except (OSError, RuntimeError):
        raise _reject("fabric_engine_restore_storage_failed", "Could not create the private restore file") from None
    return {"result": "confirmed", "warning": "This file is plaintext and may contain device credentials. "
            "Remove it after staging.", **saved.startup.metadata()}


def run(device, credential, source, candidate, *, expected_plan_sha256=None, collect=archive.capture,
        load=archive.load, read_candidate=archive.read_startup, guarded=None, restart=None):
    """Preview a maintenance restore of a verified, already staged startup file."""
    if not isinstance(candidate, str) or not FABRIC_ENGINE_CONFIG_PATH.fullmatch(candidate):
        raise _reject("fabric_engine_restore_request_invalid", "A new intflash .cfg file is required for restore")
    if expected_plan_sha256 is not None and (
        not isinstance(expected_plan_sha256, str) or not _PLAN_SHA.fullmatch(expected_plan_sha256)
    ):
        raise _reject("fabric_engine_restore_request_invalid", "The confirmation is not a plan SHA-256")
    saved = _saved_startup(source, load)
    current = collect(device, credential)
    # admin_gate: a backup of the build the switch runs is not gated; a backup of another build goes through the gate
    # first, and if the gate lets it pass, _require_same_device still refuses it: a restore needs the exact build
    gate = current_host(Role.ADMIN).gate
    try:
        gate.decide(gate.restore_kind(saved.identity.build, current.identity.build),
                    current.identity.firmware_support(), platform="fabric_engine",
                    device=getattr(device, "name", None), preview=expected_plan_sha256 is None)
    except Refused as refused:
        return gate.refused_reply(refused, action="restore", candidate=candidate,
                                  version=current.identity.version, build=current.identity.build,
                                  backup_build=saved.identity.build)
    _require_same_device(current, saved)
    if not _matches(current.running, current.startup):
        raise _reject("fabric_engine_restore_unsaved_changes", "Running and active startup configurations differ")
    if candidate.casefold() in {path.casefold() for _, _, path in current.choices}:
        raise _reject("fabric_engine_restore_candidate_in_use", "Stage the candidate under an unused startup filename")
    staged = read_candidate(device, credential, candidate)
    if not compare_digest(staged.data, saved.startup.data):
        raise _reject("fabric_engine_restore_candidate_mismatch", "The staged file differs from the authenticated backup")
    if current.startup_path is None:
        raise _reject("fabric_engine_restore_preflight_incomplete", "The current primary startup choice is unverified")

    vlan = guarded_vlan_delete(current.running, staged) if guarded is not None and restart is None else None
    activation = "guarded-running" if vlan is not None else "manual_maintenance"
    plan = {
        "platform": "fabric_engine", "action": "restore", "scope": "startup_configuration",
        "endpoint": current.endpoint, "ssh_sha256": current.pin,
        "model": current.identity.model, "version": current.identity.version, "build": current.identity.build,
        "candidate": candidate, "candidate_sha256": staged.metadata()["sha256"],
        "running_sha256": _running_sha256(current.running),
        "startup_sha256": current.startup.metadata()["sha256"], "boot_config_choices": current.choices,
        "may_interrupt_service": True, "snapshot_input": archive.PREVIEW_REDACTION,
    }
    if vlan is not None:
        plan.update(activation=activation, vlan=vlan, binding=guarded.binding,
                    timer_minutes=guarded.timer_minutes, confirm_margin_seconds=guarded.confirm_margin_seconds)
    if restart is not None:
        original = current.startup_path
        if ("primary", "backup-config-file", original) not in current.choices:
            raise _reject("fabric_engine_restore_fallback_unverified",
                          "Restart restore requires the original startup file as the verified standby choice")
        activation = "restart"
        plan.update(activation=activation, binding=restart.binding, expected_boot=(candidate, original),
                    candidate_running_sha256=_running_sha256(staged))
    digest = sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    if expected_plan_sha256 is not None:
        if not compare_digest(expected_plan_sha256, digest):
            previous = {key: value for key, value in plan.items() if key != "snapshot_input"}
            if compare_digest(expected_plan_sha256, sha256(json.dumps(previous, sort_keys=True).encode()).hexdigest()):
                raise current_host(Role.ADMIN).errors.redaction_changed()
            raise _reject("plan_changed", "Fabric Engine target, configuration or staged file changed since preview")
        if restart is not None:
            return restart.activate(plan, digest, current, staged)
        if vlan is None:
            raise _reject("fabric_engine_restore_automatic_unavailable",
                          "This Fabric Engine backup requires maintenance to activate")
        return guarded.activate(plan, digest, vlan, current, staged)
    result = {
        "result": "ready", "activation": activation, "plan": plan, "plan_sha256": digest,
        "difference": _diff(current.running, staged), "return": {"boot_config_choices": current.choices},
        "firmware_support": current.identity.firmware_support(),
        "uncaptured": saved.metadata()["uncaptured"],
    }
    if vlan is not None:
        _, result["audit_coverage"] = guarded.audit(vlan, current, staged)
    if restart is not None:
        _, result["audit_coverage"] = restart.audit(current, staged)
        result["warning"] = ("This operation restarts the switch and interrupts service and management access. "
                             "Keep an independent console available and verify after startup with recover.")
    return result


def verify_configuration(device, credential, source, candidate, *, collect=archive.capture, load=archive.load):
    """Check configuration after maintenance. Activation and service recovery are verified by the caller."""
    if not isinstance(candidate, str) or not FABRIC_ENGINE_CONFIG_PATH.fullmatch(candidate):
        raise _reject("fabric_engine_restore_request_invalid", "The staged intflash .cfg file is required")
    saved = _saved_startup(source, load)
    current = collect(device, credential)
    _require_same_device(current, saved)
    checks = {
        "primary_choice_matches": current.startup_path is not None
        and current.startup_path == candidate,
        "startup_matches": compare_digest(current.startup.data, saved.startup.data),
        "running_matches": _matches(current.running, saved.startup),
    }
    return {"result": "matched" if all(checks.values()) else "mismatch", **checks}
