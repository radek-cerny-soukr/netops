"""ExtremeXOS maintenance: boot state, image slots, the choice of the boot image and a restart (X37).

Measured on X440-G2-12p-10G4 with ExtremeXOS 33.7.1.6-patch1-11 (restart measured, download and use image not, see
docs/admin-configuration.md#extremexos-maintenance):

* ``show switch`` names ``System Type``, ``Image Selected``/``Image Booted`` (``primary`` or ``secondary``),
  ``Primary ver``/``Secondary ver`` (the patch build on the next line), ``Config Selected``/``Config Booted``
  (``<name>.cfg``) and ``Next Reboot``.  The layout of the slots is read from the switch, never derived from a model.
* ``show version images`` lists one row per partition: card, partition, installation date, version, image file name
  and branch.
* ``ls`` lists the saved files of the configuration directory and ends with the ``1K-blocks Used Available Use%``
  table of its file system.

The image actions write only after a confirmed preview (``plan_sha256``):

* ``download``: ``download image <server> <file> vr <vr> <partition>`` into the partition that did NOT boot, answered
  ``y`` to the question whether to install it; the readback requires exactly the approved build in that
  partition (``show switch`` version and patch line and the branch of ``show version images``), the booted
  partition unchanged and ``Image Selected`` unchanged.  The syntax follows the ExtremeXOS 33 command reference;
  Admin has not measured a download live (no image file was available for the lab model).  No direct return.
* ``select-image``: ``use image <partition>``; the readback is ``Image Selected``; the return is ``use image`` with
  the partition selected before.
* ``restart``: ``reboot`` answered ``y``; ``restarting`` only when the question matched, the switch echoed the
  answer as ``Yes`` and the SSH connection was lost during the wait.  A timeout or another transport failure yields
  ``unknown``.  A session closed right after the answer can leave the switch running.  No direct return.
  A restart and a change of the boot image need ``console_verified_at``:
  the operator states the UTC time when a separate console of this switch was last proven to answer; it must
  lie within the last CONSOLE_HOURS hours.  Without it the preflight refuses (``exos_console_unverified``).
  Use ``status`` afterwards to compare Boot Count and the booted image and configuration with the selected ones.
"""

from __future__ import annotations

import datetime
import hashlib
from hmac import compare_digest
import json
import re

from netops_admin import exos, gate
from netops_admin.errors import Rejected
from netops_core import tested

KIND = "exos-maintenance"
ACTIONS = ("status", "download", "select-image", "restart")
PARTITIONS = ("primary", "secondary")
# measured live: the boot state reads, the boot configuration choice and the restart (with a separate console);
# download and use image were not run (no image file for the lab model)
VERSIONS = (("X440G2-12p-10G4", "33.7.1.6-patch1-11"),)
MEASURED_ACTIONS = ("status", "restore", "restart")
CONSOLE_HOURS = 12
QUERY_IMAGES = "show version images"
QUERY_FILES = "ls"
QUERY_SESSIONS = "show session"
# a free space of the configuration file system below this is refused before any write (KiB)
MIN_FREE_KIB = 1024
IMAGE_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}\.xos")
SERVER = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")
VR = re.compile(r"VR-(?:Mgmt|Default)")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){3}(?:-patch[0-9]+-[0-9]+)?")
CONFIG_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")

_FIELD = r"^%s:[^\S\n]+(\S[^\n]*?)\s*$"
FIELDS = {
    "system_type": "System Type", "image_selected": "Image Selected", "image_booted": "Image Booted",
    "config_selected": "Config Selected", "config_booted": "Config Booted", "next_reboot": "Next Reboot",
    "boot_count": "Boot Count",
}
SYSTEM_MAC = re.compile(r"^System MAC:[^\S\n]+((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})[^\S\n]*$", re.MULTILINE)
SLOT_VERSION = re.compile(r"^(Primary|Secondary) ver:[^\S\n]+(\S+)[^\S\n]*\n(?:[^\S\n]+(patch\S+)[^\S\n]*\n)?",
                          re.MULTILINE)
IMAGE_ROW = re.compile(r"^(\S+)\s+(primary|secondary)\s+(.+?)\s+([0-9]+(?:\.[0-9]+){3})\s+(\S+\.xos)\s+(\S+)\s*$",
                       re.MULTILINE)
FILE_ROW = re.compile(r"^-[-rwx]{9}\s+\d+\s+\S+\s+\S+\s+(\d+)\s+\w{3}\s+\d{1,2}\s+\S+\s+(\S+)\s*$", re.MULTILINE)
FREE_ROW = re.compile(r"^\s*1K-blocks\s+Used\s+Available\s+Use%\s*\n\s*(\d+)\s+(\d+)\s+(\d+)\s+\d+%\s*$", re.MULTILINE)
INSTALL_QUESTION = re.compile(rb"install[^\n]*\?[^\n]*\(y")
REBOOT_QUESTION = re.compile(rb"reboot[^\n]*\?[^\n]*\(y/N\)", re.IGNORECASE)
# measured on the X440-G2 (33.7.1.6-patch1-11): the answer y is echoed as "Yes"; the switch keeps the session open and
# goes down later. A session closed right after the answer left the switch running. OpenSSH took over 136 seconds
# after the echo to report EOF, so allow four minutes for the connection to end.
REBOOT_ANSWERED = re.compile(rb"\bYes\r?\n")
REBOOT_LINGER_SECONDS = 240


def restart_steps() -> list:
    """The session steps of a restart: the question, the answer y with its echo, the session kept open."""
    return [("ask", "reboot", REBOOT_QUESTION), ("ask", "y", REBOOT_ANSWERED), ("linger", REBOOT_LINGER_SECONDS)]


def _reject(code, message):
    return Rejected([message], reason_codes=[code])


def _digest(document):
    return hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()


def switch_state(text: str) -> dict:
    """The boot state of ``show switch``; a missing or doubled field is unreadable, never guessed."""
    state = {}
    for name, label in FIELDS.items():
        found = re.findall(_FIELD % re.escape(label), text, re.MULTILINE)
        if len(found) != 1:
            if name == "boot_count":
                continue
            raise _reject("exos_maintenance_unreadable", "show switch does not name %s exactly once" % label)
        state[name] = " ".join(found[0].split())
    for name in ("image_selected", "image_booted"):
        if state[name] not in PARTITIONS:
            raise _reject("exos_maintenance_unreadable", "show switch names an unknown image partition")
    for name in ("config_selected", "config_booted"):
        if not re.fullmatch(CONFIG_NAME.pattern + r"\.cfg", state[name]):
            raise _reject("exos_maintenance_unreadable", "show switch names no saved configuration file")
    slots = {}
    for slot, version, patch in SLOT_VERSION.findall(text if text.endswith("\n") else text + "\n"):
        slots[slot.casefold()] = version + ("-" + patch if patch else "")
    if set(slots) != set(PARTITIONS):
        raise _reject("exos_maintenance_unreadable", "show switch does not name the version of both partitions")
    state["versions"] = slots
    # the hardware identity of the switch (measured on X440-G2: "System MAC:       00:00:5E:00:53:67"); kept apart
    # from FIELDS (the boot state), None when it is not named exactly once
    mac = SYSTEM_MAC.findall(text)
    state["system_mac"] = mac[0].casefold() if len(mac) == 1 else None
    return state


def images(text: str) -> dict:
    """``show version images``: partition -> {version, file, branch}; exactly the two partitions of one card."""
    rows = {}
    for card, partition, _date, version, name, branch in IMAGE_ROW.findall(text):
        if partition in rows:
            raise _reject("exos_maintenance_unreadable", "show version images names a partition twice")
        rows[partition] = {"card": card, "version": version, "file": name, "branch": branch}
    if set(rows) != set(PARTITIONS):
        raise _reject("exos_maintenance_unreadable", "show version images does not list both partitions")
    return rows


def files(text: str) -> tuple[dict, int]:
    """``ls``: saved file name -> size, and the free KiB of the configuration file system."""
    listed = {name: int(size) for size, name in FILE_ROW.findall(text)}
    free = FREE_ROW.findall(text)
    if len(free) != 1:
        raise _reject("exos_maintenance_unreadable", "ls does not report the free space")
    return listed, int(free[0][2])


def _read(access, command, *, check=False):
    from netops_admin.access import AccessError

    try:
        status, text = (access.check_query_status if check else access.query_status)(command)
    except AccessError as exc:
        timed = "timeout" in str(exc).casefold() or "timed out" in str(exc).casefold()
        raise _reject("exos_maintenance_read_timeout" if timed else "exos_maintenance_unreadable",
                      "Switch Engine maintenance state could not be read (%s)" % command) from None
    except Rejected:
        raise
    except Exception:
        raise _reject("exos_maintenance_unreadable",
                      "Switch Engine maintenance state could not be read (%s)" % command) from None
    if status or "�" in text or exos.cli_error(text) is not None:
        raise _reject("exos_maintenance_unreadable", "Switch Engine refused the maintenance read (%s)" % command)
    return text


SESSION_HEADER = re.compile(r"^\s*#\s+Login Time\s+User\s+Type\b")
SESSION_RULE = re.compile(r"^\s*=+\s*$")
SESSION_ROW = re.compile(r"^\s*(\*)?(\d+)\s+\w{3} \w{3}\s+\d{1,2} \d\d:\d\d:\d\d \d{4}\s+\S+\s+\S+")


def foreign_sessions(text: str) -> int:
    """Sessions in ``show session`` other than the own one (marked with ``*``).

    Only the complete measured table counts as proof: the column header, the rule under it, exactly one own row
    (``*``) and nothing but session rows after the rule.  An empty, cut or unrecognised answer proves nothing and is
    unreadable, so a write that needs "no other session" stops (fail closed)."""
    lines = text.splitlines()
    headers = [number for number, line in enumerate(lines) if SESSION_HEADER.match(line)]
    if len(headers) != 1 or headers[0] + 1 >= len(lines) or not SESSION_RULE.match(lines[headers[0] + 1]):
        raise _reject("exos_maintenance_unreadable", "show session does not list the session table")
    rows = [line for line in lines[headers[0] + 2:] if line.strip()]
    found = [SESSION_ROW.match(line) for line in rows]
    if not rows or not all(found):
        raise _reject("exos_maintenance_unreadable", "show session lists a line that is no session row")
    own = sum(1 for match in found if match.group(1))
    if own != 1:
        raise _reject("exos_maintenance_unreadable", "show session does not mark exactly one own session")
    return len(found) - own


def read_state(access, *, independent=True) -> dict:
    """The maintenance state read by the write account; the check account must see the same ``show switch``."""
    state = switch_state(_read(access, exos.QUERY_SWITCH))
    state["images"] = images(_read(access, QUERY_IMAGES))
    state["files"], state["free_kib"] = files(_read(access, QUERY_FILES))
    base, build = exos.image_versions(_read(access, exos.QUERY_VERSION))
    state["running"] = build or base
    booted = state["images"][state["image_booted"]]
    if booted["branch"] != state["running"] and booted["version"] != state["running"]:
        raise _reject("exos_maintenance_unreadable", "the booted partition does not hold the running image")
    if independent:
        check = switch_state(_read(access, exos.QUERY_SWITCH, check=True))
        if any(check[name] != state[name] for name in FIELDS if name != "boot_count" and name in check) \
                or check["versions"] != state["versions"]:
            raise _reject("exos_maintenance_check_denied", "the check account sees another boot state")
    return state


def public_state(state) -> dict:
    return {name: state[name] for name in ("system_type", "image_selected", "image_booted", "config_selected",
                                           "config_booted", "next_reboot", "versions", "running", "free_kib")} | {"boot_count": state.get("boot_count"),
        "images": state["images"], "configurations": sorted(name for name in state["files"] if name.endswith(".cfg"))}


def pending_restart(state) -> list:
    """What a restart would change: the selected image or configuration differs from the booted one."""
    pending = []
    if state["image_selected"] != state["image_booted"]:
        pending.append("image")
    if state["config_selected"] != state["config_booted"]:
        pending.append("configuration")
    return pending


def console_checked(value, now=None) -> str:
    """The operator statement that a separate console answered: a UTC time within the last CONSOLE_HOURS hours."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        moment = datetime.datetime.strptime(value or "", "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        raise _reject("exos_console_unverified", "a restart or a change of the boot image needs "
                      "--console-verified-at with the UTC time (YYYY-MM-DDTHH:MM:SSZ) when a separate console of "
                      "this switch was last proven to answer") from None
    if not now - datetime.timedelta(hours=CONSOLE_HOURS) <= moment <= now + datetime.timedelta(minutes=5):
        raise _reject("exos_console_unverified", "the console check is older than %d hours or in the future; "
                      "prove the separate console again" % CONSOLE_HOURS)
    return value


def restart_preflight(access, spec, state) -> None:
    """Shared refusals before a restart: unsaved changes, other sessions, a scheduled reboot, a missing boot file."""
    from netops_admin.access import AccessError

    try:
        dirty = b"*" in access.login_prefix(spec)
    except AccessError:
        raise _reject("exos_maintenance_unreadable", "the Switch Engine unsaved indicator could not be read") from None
    if dirty:
        raise _reject("exos_maintenance_unsaved", "the switch has unsaved changes; a restart would lose them")
    if foreign_sessions(_read(access, QUERY_SESSIONS)):
        raise _reject("exos_maintenance_sessions", "other sessions are open on the switch")
    if state["next_reboot"] != "None scheduled":
        raise _reject("exos_maintenance_reboot_scheduled", "a reboot is already scheduled on the switch")
    if state["config_selected"] not in state["files"]:
        raise _reject("exos_maintenance_unreadable", "the selected configuration file is not listed by ls")


def _plan(device, action, state, **fields):
    plan = {"device": device.name, "platform": "exos", "action": action, "system_type": state["system_type"],
            "image_selected": state["image_selected"], "image_booted": state["image_booted"],
            "versions": state["versions"], "config_selected": state["config_selected"],
            "config_booted": state["config_booted"], **fields}
    return plan, _digest(plan)


def _support(device, state, action="status"):
    if action not in MEASURED_ACTIONS:
        # no live measurement: untested on every version (as profiles.firmware_support for an unmeasured operation)
        return {"status": tested.UNTESTED, "platform": "Switch Engine", "device_version": state["running"],
                "model": state["system_type"], "tested_versions": [], "message": None}
    return tested.support("Switch Engine", state["running"], VERSIONS, model=state["system_type"],
                          function="maintenance")


def _spec(access):
    from netops_admin import exec_exos

    return exec_exos.prompt_spec(exec_exos.hostname(access, ""))


def _audit(runtime, device, action, digest, status, error_code=None, *, event=KIND, **fields):
    runtime.audit.event(event, device=device.name, action=action, plan_sha256=digest, status=status,
                        error_code=error_code, **fields)


def _restart(runtime, device, access, digest, spec, *, progress=None):
    from netops_admin.access import AccessError

    steps = restart_steps()
    _audit(runtime, device, "restart", digest, "started")
    try:
        accepted = access.apply(steps, spec, linger_progress=progress) if progress else access.apply(steps, spec)
        disconnected = accepted == len(steps)
    except AccessError as exc:
        accepted = exc.accepted_lines
        disconnected = False
    acknowledged = accepted >= len(steps) - 1
    outcome = {"restart_sent": acknowledged, "reboot_answer_acknowledged": acknowledged}
    if disconnected:
        _audit(runtime, device, "restart", digest, "restarting", reboot_answer_acknowledged=True)
        return {**outcome, "result": "restarting"}
    code = "exos_maintenance_write_failed"
    _audit(runtime, device, "restart", digest, "unknown", code, reboot_answer_acknowledged=acknowledged)
    return {**outcome, "result": "unknown", "reason_codes": [code],
            "message": "Run admin exos-maintenance --action status and compare Boot Count with the value "
                       "before this attempt before repeating the restart."}


def _write(runtime, device, access, action, digest, steps, spec, verify):
    """Send the approved steps once and verify the result by a fresh readback; an unverified write is unknown."""
    from netops_admin.access import AccessError

    _audit(runtime, device, action, digest, "started")
    try:
        access.apply(steps, spec)
    except AccessError:
        _audit(runtime, device, action, digest, "unknown", "exos_maintenance_write_failed")
        return {"result": "unknown", "reason_codes": ["exos_maintenance_write_failed"]}
    try:
        after = read_state(access)
        verify(after)
    except Rejected as exc:
        _audit(runtime, device, action, digest, "unknown", exc.reason_codes[0] if exc.reason_codes else None)
        return {"result": "unknown", "reason_codes": exc.reason_codes or ["exos_maintenance_readback_mismatch"]}
    _audit(runtime, device, action, digest, "confirmed")
    # derived from the state read back after the write, never from the state before it
    return {"result": "confirmed", "after": public_state(after), "pending_restart": pending_restart(after)}


def run(runtime, device, action, *, server=None, image=None, vr="VR-Mgmt", version=None, partition=None,
        console_verified_at=None, confirm=None, progress=None):
    """Preview (no confirmation) or apply one maintenance action on a configured ExtremeXOS device."""
    from netops_admin import execute
    from netops_admin.access import operation

    if device.platform != "exos" or action not in ACTIONS:
        raise _reject("exos_maintenance_request_invalid", "maintenance needs an Extreme Switch Engine (EXOS) device and one of %s"
                      % ", ".join(ACTIONS))
    if confirm is not None and not re.fullmatch(r"[a-f0-9]{64}", confirm):
        raise _reject("exos_maintenance_request_invalid", "the confirmation is not a plan_sha256")
    if action == "download" and not (server and SERVER.fullmatch(server) and image and IMAGE_FILE.fullmatch(image)
                                      and VR.fullmatch(vr or "") and version and VERSION.fullmatch(version)):
        raise _reject("exos_maintenance_request_invalid", "download needs --server, --image NAME.xos, --vr and the "
                      "--version the image installs")
    if action == "select-image" and partition not in PARTITIONS:
        raise _reject("exos_maintenance_request_invalid", "select-image needs --partition primary or secondary")
    if action in ("select-image", "restart"):
        console_checked(console_verified_at)
    with runtime.store.lock(device.name), execute._target_lock(device):
        if confirm is not None:
            execute._write_preflight(runtime, device)
        access = runtime.access_factory(device)
        with operation(access):
            state = read_state(access)
            result = {"device": device.name, "action": action, "state": public_state(state),
                      "pending_restart": pending_restart(state), "firmware_support": _support(device, state, action)}
            if action == "status":
                return {"result": "read", **result}
            spec = _spec(access)
            booted = state["image_booted"]
            if action == "download":
                target = "secondary" if booted == "primary" else "primary"
                # the exact build of the target partition (show switch: version and patch line, and the branch of
                # show version images); a base release alone never matches a patch build or the other way round
                if state["versions"][target] == version and state["images"][target]["branch"] == version:
                    raise _reject("exos_maintenance_no_change", "the inactive partition already holds that build")
                if state["free_kib"] < MIN_FREE_KIB:
                    raise _reject("exos_maintenance_space", "the switch file system has too little free space")
                if foreign_sessions(_read(access, QUERY_SESSIONS)):
                    raise _reject("exos_maintenance_sessions", "other sessions are open on the switch")
                command = "download image %s %s vr %s %s" % (server, image, vr, target)
                plan, digest = _plan(device, action, state, partition=target, command=command, version=version,
                                     replaced=state["versions"][target])
                steps = [("ask", command, INSTALL_QUESTION), "y"]
                result["return"] = None
                result["return_note"] = ("no direct return: the download overwrites the inactive partition; the "
                                         "build it held (%s) comes back only by a new download of that image"
                                         % state["versions"][target])

                def verify(after):
                    held = after["images"][target]
                    if after["versions"][target] != version or held["branch"] != version:
                        raise _reject("exos_maintenance_readback_mismatch",
                                      "the inactive partition does not hold the approved build")
                    if (after["image_booted"] != booted or after["images"][booted] != state["images"][booted]
                            or after["versions"][booted] != state["versions"][booted]):
                        raise _reject("exos_maintenance_readback_mismatch", "the booted partition changed")
                    if after["image_selected"] != state["image_selected"]:
                        # the boot image choice has its own approval and console proof (select-image)
                        raise _reject("exos_maintenance_readback_mismatch",
                                      "the download changed Image Selected; that choice needs select-image")
            elif action == "select-image":
                if partition == state["image_selected"]:
                    raise _reject("exos_maintenance_no_change", "that partition is already selected")
                restart_preflight(access, spec, state)
                command = "use image %s" % partition
                plan, digest = _plan(device, action, state, partition=partition, command=command,
                                     console_verified_at=console_verified_at)
                steps = [command]
                result["return"] = {"partition": state["image_selected"],
                                    "command": "use image %s" % state["image_selected"]}

                def verify(after):
                    if after["image_selected"] != partition or after["image_booted"] != booted:
                        raise _reject("exos_maintenance_readback_mismatch", "Image Selected is not the approved one")
            else:
                restart_preflight(access, spec, state)
                plan, digest = _plan(device, action, state, command="reboot", console_verified_at=console_verified_at,
                                     boot_count=state.get("boot_count"))
                result["return"] = None
                result["return_note"] = ("no direct return: a restart cannot be undone; the switch boots Image "
                                         "Selected and Config Selected")
            # admin_gate: an image download, a boot image choice and a restart are maintenance actions; the plan
            # binds the mode and the basis of the decision
            try:
                decision = gate.decide(gate.MAINTENANCE, result["firmware_support"], platform="exos",
                                       device=device.name, preview=confirm is None)
            except gate.Refused as refused:
                return gate.refused_reply(refused, device=device.name, action=action, state=result["state"],
                                          commands=[plan["command"]])
            plan["security_modes"] = gate.plan_field(decision)
            digest = _digest(plan)
            result.update(plan=plan, plan_sha256=digest)
            if confirm is None:
                return {"result": "ready", **result}
            if not compare_digest(confirm, digest):
                raise _reject("plan_changed", "the switch or the request changed since the preview")
            if action == "restart":
                outcome = _restart(runtime, device, access, digest, spec, progress=progress)
            else:
                outcome = _write(runtime, device, access, action, digest, steps, spec, verify)
            if "pending_restart" not in outcome:
                # without a readback the state after the write is not known: keep the value only as the state before
                result["pending_restart_before"] = result.pop("pending_restart")
                result["pending_restart"] = None
            return {**result, **outcome}
