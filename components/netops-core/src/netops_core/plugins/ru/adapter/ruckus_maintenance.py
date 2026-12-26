"""Ruckus Unleashed restore of an approved backup and firmware upgrade: preflight, plan, opt-in execution.

Both operations change the whole Unleashed network at once and have no inverse Admin could write, so they are not
profile changes: ``admin ruckus-maintenance`` reads the device, checks the preconditions and returns a plan bound by
``plan_sha256``. Nothing is written without the explicit opt-in (``--execute`` with the ``plan_sha256`` of the preview,
recomputed from a new read of the device).

Preflight (both): the firmware version and model (``show sysinfo``) and the MAC addresses of approved APs
(``show ap all``) as the return target. Upgrade also binds the count and model of approved APs. A backup of the
current configuration must exist
(a regular, non-empty local file whose SHA-256 the plan records; Unleashed 200.15 documents no CLI backup command, the
backup is taken in the web interface).

Restore: the Unleashed 200.15 CLI reference documents ``restore [all | failover | policy] <IP-ADDR> <FILE-NAME>`` in
the ``debug`` context (the device downloads the backup file from that host and answers ``** Checking if memory is
sufficient**``, ``** Downloading backup file **``, ``** Verifying the backup file **`` or ``Invalid backup file``). The
preflight also needs the local copy of the served backup file (its SHA-256 is in the plan). The execution types the two
lines and then reads, with the check account, until the restore is proven: the restore line was sent (the transport
reports every sent line), the controller was observed down (the session ended after the restore line, or a read
failed), it answers again with an uptime shorter than the time since the restore line (a restart after it, not an
earlier one) and every AP of the preflight is listed and counted. Only then the result is ``confirmed``. A session that
ends after ``debug`` (the restore line not sent), an answer Admin does not know, a controller that never went down or
did not restart, or a deadline that passes give ``unknown``: the operator checks the network; Admin cannot return a
restore. Every execution is written to the Admin audit (``administrative`` events ``ruckus-restore started`` and
``ruckus-restore <result>`` with the ``plan_sha256`` and an own change ID) before the device is contacted and after the
outcome is known.

Upgrade: the plan names the checked local image, binds the approved AP inventory and gives the Local Upgrade
steps in the web interface. Verify checks the controller version and the return of every AP in the plan.

Controller and AP inventory reads were verified on Unleashed 200.15.6.212 build 27. Restore execution and upgrade
return are covered by replay. Use the vendor web workflow for the actual upgrade.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from contextlib import nullcontext
from pathlib import Path
from uuid import uuid4

from netops_core import tested
from netops_core.admin_gate import MAINTENANCE
from netops_core.api import ANSWER_UNREADABLE, AccessError, Refused, Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from . import exec_ruckus
from .device_access_ruckus import operation
from ..plan import ruckus

FORMAT = "netops-ruckus-maintenance-v1"
SCOPES = ("all", "failover", "policy")
FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VERSION = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+) build ([0-9]+)$")
TARGET = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$")
MAC = re.compile(r"^\s+MAC Address=\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s*$")
APPROVED = re.compile(r"^\s+Approved=\s*(\S.*?)\s*$")
AP_MODEL = re.compile(r"^\s+Model=\s*([A-Za-z0-9._-]+)\s*$")
AP_COUNT = re.compile(r"(?m)^\s*Number of APs=\s*([0-9]+)\s*$")
PROGRESS = re.compile(r"^\*\* .*\*\*$")
UPTIME = re.compile(r"(?m)^\s*Uptime=\s*(.*?)\s*$")
UPTIME_PART = re.compile(r"([0-9]+)([dhms])")
RESTORE_FAILED = "Invalid backup file"
CODE_OPT_IN = "ruckus_maintenance_opt_in_required"
CODE_PLAN = "ruckus_maintenance_plan_changed"
CODE_PRECHECK = "ruckus_maintenance_precheck"
CODE_UPGRADE = "ruckus_upgrade_image_unbound"
UPGRADE_REASON = ("apfw_upgrade uses TFTP, which cannot bind the transferred file to the checked local image;"
                  " use Local Upgrade in the Unleashed web interface and verify the saved plan")
RETURN_SECONDS = 900
POLL_SECONDS = 30
# the uptime is listed in minutes: a restart is proven when the uptime is at most the time since the restore line plus
# this margin (rounding of the listing and the clock of the reads)
RESTART_MARGIN_SECONDS = 120
AUDIT_ACTION = "ruckus-restore"


def _reject(reasons, code=CODE_PRECHECK):
    raise Rejected(reasons if isinstance(reasons, list) else [reasons], reason_codes=[code])


def _read(query, command: str) -> str:
    return exec_ruckus.read(query, command)


def uptime_seconds(sysinfo: str):
    """The Uptime of show sysinfo (``42d 0h 46m``) in seconds, or None when it is not listed exactly once."""
    found = UPTIME.findall(sysinfo.replace("\r", ""))
    if len(found) != 1:
        return None
    text = found[0].replace(" ", "")
    parts = UPTIME_PART.findall(text)
    if not parts or "".join(number + unit for number, unit in parts) != text or len({unit for _n, unit in parts}) != len(parts):
        return None
    return sum(int(number) * {"d": 86400, "h": 3600, "m": 60, "s": 1}[unit] for number, unit in parts)


def device_state(query, *, upgrade=False) -> dict:
    """Firmware, model, AP count, the approved AP MAC addresses and the uptime as the controller reports them (the uptime
    is never part of a plan: it changes every minute)."""
    sysinfo = _read(query, "show sysinfo")
    firmware = ruckus.sysinfo_firmware(sysinfo)
    model = ruckus.sysinfo_model(sysinfo)
    counts = AP_COUNT.findall(sysinfo)
    if model is None or len(counts) != 1:
        raise Rejected(["show sysinfo does not report one model and one number of APs"],
                       reason_codes=[ANSWER_UNREADABLE])
    aps = {}
    current = None
    for row in _read(query, "show ap all").replace("\r", "").split("\n"):
        found = MAC.match(row)
        if found:
            current = found.group(1).lower()
            if current in aps:
                _reject("show ap all lists an AP twice")
            aps[current] = {}
            continue
        if current is None:
            continue
        for field, pattern in (("approved", APPROVED), ("model", AP_MODEL)):
            if found := pattern.match(row):
                if field in aps[current]:
                    _reject("show ap all lists an AP %s twice" % field)
                aps[current][field] = found.group(1)
    approved = sorted(mac for mac, ap in aps.items() if ap.get("approved") == "Yes")
    state = {"firmware": firmware, "model": model, "aps": int(counts[0]), "approved": approved,
             "uptime": uptime_seconds(sysinfo)}
    if upgrade:
        if any(ap.get("approved") not in ("Yes", "No") for ap in aps.values()):
            _reject("show ap all is missing an AP approval state")
        if not len(approved) <= state["aps"] <= len(aps):
            _reject("the AP count is inconsistent with the approved and total AP listings")
        if any("model" not in aps[mac] for mac in approved):
            _reject("show ap all is missing an approved AP model")
        state["aps"] = len(approved)
        state["ap_models"] = {mac: aps[mac]["model"].lower() for mac in approved}
    return state


def _file(path, label: str) -> dict:
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        _reject("%s %s is not a regular file" % (label, path.name))
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        size = stream.tell()
    if not size:
        _reject("%s %s is empty" % (label, path.name))
    return {"name": path.name, "bytes": size, "sha256": digest}


def _digest(plan: dict) -> str:
    bound = {name: value for name, value in plan.items() if name != "plan_sha256"}
    return hashlib.sha256(json.dumps(bound, sort_keys=True).encode("utf-8")).hexdigest()


def _base(device: str, operation: str, state: dict, current_backup) -> dict:
    if not state["approved"]:
        _reject("the controller lists no approved AP")
    if state["aps"] < len(state["approved"]):
        _reject("the controller counts fewer APs than it lists as approved; the AP inventory is not settled")
    before = {name: value for name, value in state.items() if name != "uptime"}
    return {"format": FORMAT, "device": device, "operation": operation, "before": before,
            "current_backup": _file(current_backup, "the backup of the current configuration")}


def restore_plan(device: str, state: dict, scope: str, server: str, file_name: str, backup, current_backup) -> dict:
    reasons = []
    if scope not in SCOPES:
        reasons.append("scope is one of %s" % ", ".join(SCOPES))
    try:
        if ipaddress.ip_address(server).version != 4:
            reasons.append("the backup server is an IPv4 address")
    except ValueError:
        reasons.append("the backup server is an IPv4 address")
    if not FILE_NAME.fullmatch(file_name or ""):
        reasons.append("the backup file name has letters, digits, '.', '_' or '-' only (at most 64)")
    if reasons:
        _reject(reasons)
    plan = _base(device, "restore", state, current_backup)
    served = _file(backup, "the backup to restore")
    if served["name"] != file_name:
        _reject("the local copy of the backup must have the served file name %s" % file_name)
    if served["sha256"] == plan["current_backup"]["sha256"]:
        _reject("the backup to restore is the backup of the current configuration")
    plan.update(scope=scope, server=server, backup=served,
                commands=["debug", "restore %s %s %s" % (scope, server, file_name)],
                warnings=["the controller restarts after the restore; every AP rejoins",
                          "Admin cannot return a restore; return with the backup of the current configuration"
                          if scope != "policy" else
                          "Admin cannot return a restore; the policy scope replaces WLANs, ACLs, roles and users"])
    plan["plan_sha256"] = _digest(plan)
    return plan


def _version(text: str):
    found = VERSION.fullmatch(text) or TARGET.fullmatch(text)
    return tuple(int(part) for part in found.groups()) if found else None


def upgrade_plan(device: str, state: dict, image, target: str, current_backup) -> dict:
    plan = _base(device, "upgrade", state, current_backup)
    running, wanted = _version(state["firmware"]), _version(target)
    reasons = []
    if wanted is None:
        reasons.append("the target version is written like 200.15.6.212.27")
    elif running is None or wanted[:1] != running[:1]:
        reasons.append("the target version is not on the running 200 release line")
    elif wanted <= running:
        reasons.append("the target version is not newer than the running %s" % state["firmware"])
    if set(state["ap_models"].values()) != {state["model"].lower()}:
        reasons.append("the single-image plan requires all approved APs to use the controller model")
    image_file = _file(image, "the firmware image")
    lowered = image_file["name"].lower()
    # exact tokens: the model and the version stand alone in the name (200.15.6.212.3 is not 200.15.6.212.30)
    model_token = re.search(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(state["model"].lower()), lowered)
    target_token = re.search(r"(?<![0-9.])%s(?![0-9]|\.[0-9])" % re.escape(target), lowered)
    if model_token is None or target_token is None:
        reasons.append("the image file name does not carry the model %s and the target version %s"
                       % (state["model"], target))
    if reasons:
        _reject(reasons)
    plan.update(target=target, image=image_file, commands=[],
                manual=["select Local Upgrade under Admin & Services > Administer > Upgrade",
                        "select the checked Unleashed image and click Upgrade",
                        "wait for Success 100% on every AP, then click Reboot",
                        "then run: admin ruckus-maintenance verify with this plan"],
                refused=UPGRADE_REASON)
    plan["plan_sha256"] = _digest(plan)
    return plan


def verify_return(query, plan: dict, *, sleep=time.sleep, seconds=RETURN_SECONDS, poll=POLL_SECONDS,
                  restart=None, clock=time.monotonic, access=None) -> dict:
    """Reads until the controller lists and counts every AP of the preflight (and runs the target version of an
    upgrade). ``returned``, or ``unknown`` with the last difference when the deadline passes. With ``access`` the two
    reads of a round share one session, which ends before the wait: it would keep other users out of ``enable``.

    ``restart`` (a restore): {"started": clock value when the restore line was sent, "outage": whether the controller
    was already observed down}. Then ``returned`` also needs an observed outage and an uptime shorter than the time
    since the restore line (plus RESTART_MARGIN_SECONDS): a controller that keeps answering, or answers again without a
    restart, is never taken for a restored one."""
    waited, last = 0, "the controller did not answer"
    outage = bool(restart and restart["outage"])
    upgrade = plan["operation"] == "upgrade"
    while True:
        try:
            with nullcontext() if access is None else operation(access):
                state = device_state(query, upgrade=upgrade)
        except Rejected as exc:
            last = exc.reasons[0]
            outage = True
        except Exception as exc:  # a restarting controller closes the session or answers incompletely
            last = "the controller did not answer: %s" % type(exc).__name__
            outage = True
        else:
            missing = sorted(set(plan["before"]["approved"]) - set(state["approved"]))
            elapsed = clock() - restart["started"] if restart else None
            if restart and not outage:
                last = "the controller has not been observed down after the restore line (no restart yet)"
            elif restart and (state["uptime"] is None or state["uptime"] > elapsed + RESTART_MARGIN_SECONDS):
                last = ("the controller answers again but its uptime shows no restart after the restore line"
                        if state["uptime"] is not None else "show sysinfo lists no uptime; the restart is not proven")
            elif upgrade and _version(state["firmware"]) != _version(plan["target"]):
                last = "the controller runs %s, not %s" % (state["firmware"], plan["target"])
            elif missing or state["aps"] < plan["before"]["aps"]:
                last = "%d of %d APs returned" % (plan["before"]["aps"] - len(missing), plan["before"]["aps"])
            elif upgrade and any(state["ap_models"].get(mac) != model
                                 for mac, model in plan["before"]["ap_models"].items()):
                last = "an approved AP returned with a different model"
            else:
                return {"result": "returned", "after": state}
        if waited >= seconds:
            return {"result": "unknown", "reason": last}
        sleep(poll)
        waited += poll


def restore_spec():
    def error(text):
        rows = text.replace("\r", "").split("\n")[1:]
        for row in rows:
            bare = row.strip()
            if not bare or exec_ruckus.PROMPT_LINE.fullmatch(bare) or PROGRESS.fullmatch(bare):
                continue
            if bare == "You have all rights in this mode.":
                continue
            return bare
        return None

    base = exec_ruckus.prompt_spec()
    return exec_ruckus.PromptSpec(anchor=base.anchor, ends=base.ends, continuation=None, error=error,
                                  login=base.login, seconds=lambda _text: 600)


def _restore(access, plan: dict, *, sleep, seconds, clock) -> dict:
    access = current_host(Role.ADMIN).execute.as_api(access)
    sent, sent_at, earlier = [], {}, getattr(access, "line_sent", None)
    restore_line = len(plan["commands"])

    def line_sent(number=None):
        sent.append(number)
        sent_at.setdefault(number, clock())
        if earlier is not None:
            earlier(number)

    def answer(result, reason, **fields):
        return {"result": result, "plan_sha256": plan["plan_sha256"], "operation": "restore", "reason": reason,
                **fields}

    outage, refused = False, None
    access.line_sent = line_sent
    try:
        access.apply(plan["commands"], restore_spec())
    except Rejected as exc:  # the login: another session holds the privileged mode, no line was sent
        return {"result": "rejected", "reasons": exc.reasons, "reason_codes": exc.reason_codes,
                "plan_sha256": plan["plan_sha256"]}
    except AccessError as exc:
        text = str(exc)
        if RESTORE_FAILED in text:
            # the controller refused the file before restoring anything
            return {"result": "rejected", "reasons": [text], "plan_sha256": plan["plan_sha256"]}
        if exc.accepted_lines < 1:
            # debug was not accepted: the restore line is typed only after it
            return {"result": "rejected", "reasons": [text], "plan_sha256": plan["plan_sha256"]}
        if restore_line not in sent:
            # the session ended after debug: the restore line was not sent and nothing proves the state of the
            # controller; the operator checks it (never confirmed)
            return answer("unknown", "the session ended before the restore line was sent: %s" % text)
        if "was refused" in text:
            refused = text  # an answer Admin does not know after the restore line: the outcome is not known
        outage = True  # the session ended (or was cut) after the restore line
    finally:
        access.line_sent = earlier
    if restore_line not in sent:
        return answer("unknown", "the transport did not report the restore line as sent; the restore is not proven")
    outcome = verify_return(access.check_query, plan, sleep=sleep, seconds=seconds,
                            restart={"started": sent_at[restore_line], "outage": outage}, clock=clock, access=access)
    result = "confirmed" if outcome["result"] == "returned" and refused is None else "unknown"
    document = {"result": result, "plan_sha256": plan["plan_sha256"], "operation": "restore",
                **{name: value for name, value in outcome.items() if name != "result"}}
    if refused is not None:
        document["reason"] = refused
    return document


def execute_restore(access, plan: dict, confirm: str | None, *, sleep=time.sleep, seconds=RETURN_SECONDS,
                    clock=time.monotonic, audit=None) -> dict:
    """The opt-in restore. ``audit`` (an AuditLog): the start and the outcome are written as ``administrative`` events
    with the plan_sha256; the start is written before the device is contacted (an unwritable audit stops the restore)."""
    if not confirm:
        _reject("the restore runs only with --execute and the plan_sha256 of the preview", CODE_OPT_IN)
    if confirm != plan["plan_sha256"] or _digest(plan) != plan["plan_sha256"]:
        _reject("the device or the files changed since the preview (plan_sha256 differs)", CODE_PLAN)
    change_id = uuid4().hex
    if audit is not None:
        audit.event("administrative", device=plan["device"], change_id=change_id,
                    action="%s started plan_sha256=%s" % (AUDIT_ACTION, plan["plan_sha256"]))
    result = "unknown"
    try:
        document = _restore(access, plan, sleep=sleep, seconds=seconds, clock=clock)
        result = document["result"]
    finally:
        if audit is not None:
            audit.event("administrative", device=plan["device"], change_id=change_id,
                        action="%s %s plan_sha256=%s" % (AUDIT_ACTION, result, plan["plan_sha256"]))
    document["change_id"] = change_id
    return document


def run(access, device: str, action: str, *, scope=None, server=None, file_name=None, backup=None, current_backup=None,
        image=None, target=None, plan=None, execute=False, confirm=None, wait=0, sleep=time.sleep, clock=time.monotonic,
        audit=None) -> dict:
    """The operator command: ``restore`` and ``upgrade`` preview (or, restore only, execute with the opt-in);
    ``verify`` reads the return of every AP of a plan (after a manual upgrade)."""
    if action == "verify":
        if not isinstance(plan, dict) or plan.get("format") != FORMAT or plan.get("device") != device \
                or _digest(plan) != plan.get("plan_sha256"):
            _reject("the plan is not an unchanged Ruckus maintenance plan of this device", CODE_PLAN)
        if plan.get("operation") == "upgrade":
            before = plan.get("before")
            if not isinstance(before, dict):
                _reject("the upgrade plan does not bind the models of all approved APs", CODE_PLAN)
            models = before.get("ap_models")
            approved = before.get("approved")
            if (not isinstance(models, dict) or not models
                    or not isinstance(approved, list) or not all(isinstance(mac, str) for mac in approved)
                    or sorted(models) != sorted(approved)
                    or not all(isinstance(model, str) and model for model in models.values())):
                _reject("the upgrade plan does not bind the models of all approved APs", CODE_PLAN)
        outcome = verify_return(access.check_query, plan, sleep=sleep, seconds=wait, access=access)
        return {"result": "confirmed" if outcome["result"] == "returned" else "unknown",
                "plan_sha256": plan["plan_sha256"], **{k: v for k, v in outcome.items() if k != "result"}}
    if current_backup is None:
        _reject("name the backup of the current configuration (--current-backup)")
    with operation(access):
        state = device_state(access.query, upgrade=action == "upgrade")
    if action == "restore":
        if backup is None:
            _reject("name the local copy of the backup to restore (--backup)")
        built = restore_plan(device, state, scope, server, file_name, backup, current_backup)
    elif action == "upgrade":
        if image is None or target is None:
            _reject("name the firmware image (--image) and the target version (--target)")
        built = upgrade_plan(device, state, image, target, current_backup)
        if execute:
            _reject(UPGRADE_REASON, CODE_UPGRADE)
    else:
        _reject("the maintenance action is restore, upgrade or verify")
    # admin_gate: the restore and the upgrade plan are maintenance actions, decided before the restore is typed
    gate = current_host(Role.ADMIN).gate
    try:
        decision = gate.decide(MAINTENANCE, support(state["firmware"]), platform="ruckus", device=device,
                               preview=not execute)
    except Refused as refused:
        return gate.refused_reply(refused, device=device, operation=action, commands=built["commands"])
    built["security_modes"] = gate.plan_field(decision)
    built["plan_sha256"] = _digest(built)
    if execute:
        return execute_restore(access, built, confirm, sleep=sleep, clock=clock, audit=audit)
    return {"result": "ready", "plan_sha256": built["plan_sha256"], "plan": built}


def support(firmware) -> dict:
    """firmware_support of a restore or an upgrade: the controller reads are verified, the restore and the upgrade
    return only by replay, so both are untested on every build (no tested versions)."""
    return {"status": tested.UNTESTED if firmware else tested.UNKNOWN, "platform": "Ruckus Unleashed",
            "device_version": firmware or None, "model": None, "tested_versions": [], "message": None}
