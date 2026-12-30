"""ExtremeXOS restore of an approved saved configuration: verification, comparison, boot choice, restart.

ExtremeXOS boots the configuration file that ``show switch`` names as ``Config Selected``; ``use configuration
<name>`` changes only that choice (``Config Booted`` and the running configuration stay as they are until a
restart).  A restore therefore has three parts, each read back:

1. Verification of the saved file: it must be listed by ``ls``; Admin reads it over pinned SFTP and requires a
   complete native configuration (backup_exos.identity) of the same platform as ``System Type``.  With a sealed
   backup (``--backup``) the file must be byte for byte the authenticated backup.  Transferring a backup onto the
   switch is an operator step (backup-exos-unseal and a copy of that private file to the switch); Admin does not
   upload configuration files.
2. Comparison with the running configuration: ``show configuration difference <name> context 256 | count`` with
   credential lines redacted (the same read and preview rules as the save, exos_save.comparison).  The switch answers
   it for any saved file; the last line ``Total lines: N`` proves the complete answer, so an empty comparison means
   that the file holds the running configuration (``identical``).  Without that line (the one-shot read without the
   filter answered nothing for a comparison above about 8 KB, measured on X440-G2) the preview is refused
   (``exos_maintenance_unreadable``).
3. Boot choice: ``use configuration <name>``; the readback by the write and the check account requires
   ``Config Selected: <name>.cfg`` with ``Config Booted`` unchanged.  The return is the same command with the file
   selected before, shown as ``return``.

A restart (``--restart``) is the only step that loads the file into the running configuration.  It needs
``--console-verified-at`` (exos_maintenance.console_checked) and the restart preflight (no unsaved changes, no other
session, no scheduled reboot) before the boot choice and again right before the restart.  A refusal at that second
point is ``incomplete`` (``boot_choice`` names the choice already made, ``restart: refused``), never ``confirmed``.
The restart result follows the same transport checks as maintenance and is recorded as ``exos-restore`` in the
audit. Use ``admin exos-maintenance --action status`` to compare Boot Count and the booted configuration.
"""

from __future__ import annotations

import hashlib
from hmac import compare_digest
import json
import re

from netops_core.api import Refused, Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan import exos
from . import backup_exos, exos_maintenance, exos_save
from .fabric_engine_save import reject as _reject
from .sftp_exos import EXOS_CONFIG_FILE

KIND = "exos-restore"


RESTORE_POINT_FIELDS = ("sha256", "file", "system_mac", "system_type", "build")


def restore_points(device, path, read):
    # Older files may include additional fields. New points have an exact schema.
    document = read(path, ("device",), lambda found: found["device"] == device and isinstance(
        found.get("points"), list) and all(isinstance(point, dict) and all(
            isinstance(point.get(name), str) for name in RESTORE_POINT_FIELDS) for point in found["points"]))
    return [] if document is None else document["points"]


def record_restore_point(device, point, *, previous, path, write, limit):
    if set(point) != set(RESTORE_POINT_FIELDS) or not all(isinstance(value, str) for value in point.values()):
        raise ValueError("invalid restore point")
    points = [item for item in previous(device) if item["sha256"] != point["sha256"]]
    points = (points + [dict(point)])[-limit:]
    write(path(device), {"device": device, "points": points})


def _digest(value):
    data = value if isinstance(value, bytes) else json.dumps(value, sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest()


def difference(access, name):
    """The running configuration against the saved file, with the per-session header time left out."""
    try:
        diff, changes = exos_save.comparison(lambda command: exos_maintenance._read(access, command), name)
    except exos_save.IncompleteComparison:
        raise _reject("exos_maintenance_unreadable", "the switch did not confirm the complete comparison with %s.cfg "
                      "(no matching Total lines of | count)" % name) from None
    lines, count = exos_save._preview_lines(diff, changes)
    return diff, lines, count


def _difference_summary(diff, lines, count):
    """The comparison shown by the preview: the counted answer of the switch is complete, so an empty one proves that
    the saved file holds the running configuration, for the selected configuration as for any other file."""
    return {"changed_lines": count, "lines": lines, "identical": not diff.strip()}


def _read_file(access, device, filename):
    """The saved file over the open connection of the write account."""
    return backup_exos.read_saved(device.address, device.port, access.credential, access._host_key(), filename,
                                  device.legacy_ssh, session=access._ssh_connection(access.credential, device.address))


def _saved_file(access, device, filename, state, backup):
    """The verified saved file: its SHA-256 and size; it must belong to this switch model (and be the backup)."""
    data = _read_file(access, device, filename)
    try:
        platform, version = backup_exos.identity(data)
    except Rejected:
        raise _reject("exos_restore_file_invalid", "the saved file is no complete Switch Engine configuration") from None
    # measured: the platform attribute of a saved X440-G2 file equals System Type (X440G2-12p-10G4)
    if platform.casefold() != state["system_type"].casefold():
        raise _reject("exos_restore_model_mismatch", "the saved file was created on another switch model")
    if backup is not None and not compare_digest(_digest(backup_exos.sealed_configuration(backup)), _digest(data)):
        raise _reject("exos_restore_backup_mismatch", "the saved file is not the sealed backup")
    return {"sha256": _digest(data), "bytes": len(data), "platform": platform, "version": version}, data


def saved_build(runtime, device, state, saved):
    """The running build Admin recorded when it saved this very file on this switch, or None (not saved by Admin,
    another switch at this entry, another model, or a file whose release differs from the recorded build)."""
    mac = state.get("system_mac")
    if not mac:
        return None
    for point in runtime.store.exos_restore_points(device.name):
        if (compare_digest(point["sha256"], saved["sha256"]) and point["system_mac"] == mac
                and point["system_type"].casefold() == state["system_type"].casefold()
                and point["build"].split("-patch", 1)[0] == saved["version"].split("-patch", 1)[0]):
            return point["build"]
    return None


def record_save(runtime, name, access, filename=None):
    """After a confirmed exos-save or the automatic save of a confirmed change (``filename`` None: the selected file,
    which ``save configuration`` writes): remember the saved file with the identity and the running build of the switch
    (Store.record_exos_restore_point).  Never raises; a file without a record stays gated at its restore."""
    try:
        access = current_host(Role.ADMIN).execute.as_api(access)
        device = runtime.config.devices[name]
        # one read: show switch names the System MAC, the selected file and the build of the booted partition
        state = exos_maintenance.switch_state(exos_maintenance._read(access, exos.QUERY_SWITCH))
        build = state["versions"][state["image_booted"]]
        if filename is None:
            filename = state["config_selected"]
        if not state["system_mac"] or not filename or state["config_selected"] != filename:
            return False
        data = _read_file(access, device, filename)
        platform, _version = backup_exos.identity(data)
        if platform.casefold() != state["system_type"].casefold():
            return False
        runtime.store.record_exos_restore_point(device.name, {
            "sha256": _digest(data), "file": filename, "system_mac": state["system_mac"],
            "system_type": state["system_type"], "build": build})
        return True
    except Exception:
        return False


def run(runtime, device, filename, *, backup=None, restart=False, console_verified_at=None, confirm=None,
        progress=None):
    """Preview (no confirmation) or apply the restore of one saved configuration file."""
    host = current_host(Role.ADMIN)
    gate = host.gate

    if device.platform != "exos" or not isinstance(filename, str) or not EXOS_CONFIG_FILE.fullmatch(filename):
        raise _reject("exos_restore_request_invalid", "restore needs an Extreme Switch Engine (EXOS) device and a saved NAME.cfg")
    if confirm is not None and not re.fullmatch(r"[a-f0-9]{64}", confirm):
        raise _reject("exos_restore_request_invalid", "the confirmation is not a plan_sha256")
    if restart:
        exos_maintenance.console_checked(console_verified_at)
    name = filename[:-len(".cfg")]
    with runtime.store.lock(device.name), host.execute.device_lock(device):
        if confirm is not None:
            host.execute.write_preflight(runtime, device)
        access = host.execute.as_api(runtime.access_factory(device))
        with host.access.operation(access):
            state = exos_maintenance.read_state(access)
            if filename not in state["files"]:
                raise _reject("exos_restore_file_missing", "the switch does not list the saved file %s" % filename)
            saved, _data = _saved_file(access, device, filename, state, backup)
            diff, lines, count = difference(access, name)
            selected, booted = state["config_selected"], state["config_booted"]
            summary = _difference_summary(diff, lines, count)
            spec = exos_maintenance._spec(access)
            if restart:
                exos_maintenance.restart_preflight(access, spec, state)
            commands = [] if selected == filename else ["use configuration " + name]
            plan = {"device": device.name, "platform": "exos", "action": "restore", "file": filename,
                    "file_sha256": saved["sha256"], "config_selected": selected, "config_booted": booted,
                    "diff_sha256": _digest(diff.encode()), "commands": commands, "restart": bool(restart),
                    "console_verified_at": console_verified_at if restart else None,
                    "image_selected": state["image_selected"], "versions": state["versions"]}
            if restart:
                plan["boot_count"] = state.get("boot_count")
            support = exos_maintenance._support(device, state, "restart" if restart else "restore")
            # admin_gate: only a file that Admin saved on this switch (exos-save: same SHA-256, System MAC and System
            # Type) passes without the gate, and only on the build Admin recorded at that save; the version attribute
            # of the file (often only the base release) alone does not establish that build.  Any other file is gated.
            saved["admin_saved_build"] = saved_build(runtime, device, state, saved)
            try:
                decision = gate.decide(gate.restore_kind(saved["admin_saved_build"], state["running"]), support,
                                       platform="exos", device=device.name, preview=confirm is None)
            except Refused as refused:
                return gate.refused_reply(refused, device=device.name, file=filename, saved=saved,
                                          difference=summary, commands=commands, restart=bool(restart))
            if decision is not None:
                plan["security_modes"] = gate.plan_field(decision)
            digest = _digest(plan)
            result = {"device": device.name, "file": filename, "saved": saved,
                      "difference": summary,
                      "state": exos_maintenance.public_state(state), "plan": plan, "plan_sha256": digest,
                      "return": None if not commands else {"file": selected, "command": "use configuration "
                                                           + selected[:-len(".cfg")]},
                      "firmware_support": support}
            if confirm is None:
                return {"result": "ready", **result}
            if not compare_digest(confirm, digest):
                raise _reject("plan_changed", "the switch, the saved file or the request changed since the preview")
            if not commands and not restart:
                return {**result, "result": "confirmed", "changed": False}
            if restart:
                exos_maintenance._audit(runtime, device, "restart", digest, "started", event=KIND)
            outcome = {"result": "confirmed", "changed": bool(commands)}
            if commands:

                def verify(after):
                    if after["config_selected"] != filename or after["config_booted"] != booted:
                        raise _reject("exos_maintenance_readback_mismatch",
                                      "Config Selected is not the approved file")

                outcome = exos_maintenance._write(runtime, device, access, "restore", digest, commands, spec, verify)
                outcome["changed"] = True
                if outcome["result"] != "confirmed":
                    if restart:
                        exos_maintenance._audit(runtime, device, "restart", digest, outcome["result"],
                                                outcome["reason_codes"][0], event=KIND)
                    return {**result, **outcome}
            if restart:
                try:
                    exos_maintenance.restart_preflight(access, spec, exos_maintenance.read_state(access))
                except Rejected as exc:
                    exos_maintenance._audit(runtime, device, "restart", digest, "refused",
                                            exc.reason_codes[0] if exc.reason_codes else None)
                    exos_maintenance._audit(runtime, device, "restart", digest, "incomplete",
                                            exc.reason_codes[0] if exc.reason_codes else None, event=KIND)
                    # The boot choice may already be done and read back, but the requested restart was refused (no
                    # restart was sent): the operation is incomplete, never confirmed.  "boot_choice" says what holds.
                    return {**result, **outcome, "result": "incomplete",
                            "boot_choice": "confirmed" if commands else "unchanged", "restart": "refused",
                            "reason_codes": exc.reason_codes}
                outcome = exos_maintenance._restart(runtime, device, access, digest, spec, progress=progress)
                exos_maintenance._audit(runtime, device, "restart", digest, outcome["result"],
                                        next(iter(outcome.get("reason_codes", ())), None), event=KIND,
                                        reboot_answer_acknowledged=outcome["reboot_answer_acknowledged"])
                outcome["changed"] = bool(commands)
                if commands:
                    outcome["boot_choice"] = "confirmed"
            return {**result, **outcome}
