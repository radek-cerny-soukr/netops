"""Human approval of an Admin change from MCP (1.0.22).

A ready preview of an MCP tool with an apply (admin_preview, admin_schema_preview, admin_fabric_engine_pair_preview,
the preview of admin_fortios_maintenance and admin_changeset_preview) is stored in the Admin state directory
(``approvals/PREVIEW_ID.json``) with the apply tool, the device, the SHA-256 of the request without its request_id
(``subject``), the plan_sha256 and a summary for the person. The MCP client has no tool that writes there. A person
approves the preview on the Admin host with the operator command ``netops admin approve PREVIEW_ID`` within
APPROVE_SECONDS of the preview. The MCP apply of the same request and plan_sha256 is accepted only with such an
approval, within APPLY_SECONDS of it, and it consumes the approval before the device is contacted; otherwise it is
refused with ``admin_approval_required``.

The mode is ``enforce`` (the default; also when the mode file is missing or unreadable). The operator command
``netops admin approval-mode off --reason ...`` restores the behaviour of 1.0.21, where the plan_sha256 of the preview
is the only binding; the change of the mode and every apply without an approval are written to the Admin audit.
The way back (admin_undo, admin_unblock, admin_changeset_undo: opt-in with mcp_undo in the Admin configuration and bound
to the one-time ticket of their own preview) and the operator commands on the host need no approval.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import unicodedata

from netops.redaction import redact as core_redact
from netops_admin import plugin_host
from netops_admin import state
from netops_admin.errors import Rejected, StateUnreadable, VALUE_INVALID

CODE = "admin_approval_required"
ENFORCE, OFF = "enforce", "off"
MODES = (ENFORCE, OFF)
# the mode without a mode file; the test configuration sets OFF for the tests that do not test the approval
DEFAULT = ENFORCE
APPROVE_SECONDS = 3600
APPLY_SECONDS = 900
MAX_RECORDS = 64
MAX_SUMMARY_BYTES = 32 * 1024
MAX_REASON = 500
DIRECTORY = "approvals"
MODE_FILE = "approval-mode.json"
PREVIEW_ID = re.compile(r"^[0-9a-f]{32}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
APPROVE_COMMAND = "docker compose exec netops netops admin approve "
# the MCP apply tools and the field of their preview that carries the hash the apply binds
APPLY_TOOLS = {"admin_apply": "plan_sha256", "admin_schema_apply": "plan_sha256",
               "admin_fabric_engine_pair_apply": "plan_sha256", **plugin_host.exports("state").APPLY_TOOLS,
               "admin_changeset_apply": "changeset_sha256"}
RECORD_FIELDS = ("preview_id", "tool", "device", "subject", "plan_sha256")
REASON_INVALID = "--reason must be text of 1 to %d characters without control characters" % MAX_REASON
UNREADABLE = ("the stored preview %s in the Admin state directory cannot be read (damaged or edited by hand); it "
              "approves nothing. Remove this file on the Admin host and run the preview again if it is still needed.")
NO_DEVICE = ("the device of this apply cannot be determined, so no approval of a person can be checked; the apply is "
             "refused. Run the preview again with a configured device and ask the person to approve it on the Admin host.")
PENDING = ("a person has not approved preview %s on the Admin host yet. Show the preview to the person; after review "
           "they run on the Admin host: " + APPROVE_COMMAND + "%s. Then repeat this apply with the same request and "
           "expected hash.")
MISSING = ("this apply needs a preview of exactly this request and hash that a person approved on the Admin host. "
           "An approval is used once and expires (%d s to approve, %d s to apply). Run the preview again, show it to the "
           "person and ask them to run on the Admin host: " + APPROVE_COMMAND + "PREVIEW_ID (the preview_id of the "
           "preview). The operator can turn the approval off with netops admin approval-mode off --reason \"...\".")


def _audit(audit, **fields):
    """One approval event in the Admin audit; an audit that cannot be written refuses (fail closed)."""
    audit.check_writable()
    audit.event("approval", **fields)


def _reason(text) -> str:
    """Reject controls before strip() can discard a leading tab or trailing newline."""
    if not isinstance(text, str) or any(not c.isprintable() and unicodedata.category(c) != "Zs" for c in text):
        raise Rejected([REASON_INVALID], reason_codes=[VALUE_INVALID])
    text = text.strip()
    if not 1 <= len(text) <= MAX_REASON:
        raise Rejected([REASON_INVALID], reason_codes=[VALUE_INVALID])
    return text


_without_request_id = plugin_host.exports("state").without_request_id


def subject(tool: str, body: dict) -> str:
    """The SHA-256 of the request of an apply tool without its request_id (preview and apply may use different ones)."""
    request = {name: value for name, value in _without_request_id(body).items() if value is not None}
    data = json.dumps({"tool": tool, "request": request}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def _directory(store):
    try:
        return state._directory(store.root / DIRECTORY)
    except OSError:
        raise store.unreadable(store.root / DIRECTORY) from None


def _path(directory, preview_id):
    return directory / ("%s.json" % preview_id)


def _valid(document):
    return (isinstance(document, dict) and all(isinstance(document.get(name), str) for name in RECORD_FIELDS)
            and PREVIEW_ID.fullmatch(document["preview_id"]) is not None and document["tool"] in APPLY_TOOLS
            and state._number(document.get("issued_at"))
            and (document.get("approved_at") is None or state._number(document["approved_at"])))


def _read(store, path):
    try:
        document = state.read_json(path)
    except (OSError, ValueError):
        document = False
    if document is False or document is not None and (not _valid(document)
                                                       or path.name != document["preview_id"] + ".json"):
        raise store.unreadable(path)
    return document


def _records(store, directory, unreadable=None):
    """The readable stored previews. A damaged file approves nothing: it is skipped (and named in unreadable) so that
    the other previews stay usable; approve of exactly that preview ID refuses with the guidance."""
    records = []
    for path in sorted(directory.glob("*.json")):
        if PREVIEW_ID.fullmatch(path.stem):
            try:
                document = _read(store, path)
            except StateUnreadable:
                if unreadable is not None:
                    unreadable.append(path.name)
                continue
            if document is not None:
                records.append((path, document))
    return records


def _expired(document, now):
    issued = document["issued_at"]
    if not 0 <= now - issued <= APPROVE_SECONDS + APPLY_SECONDS:
        return True
    approved = document.get("approved_at")
    if approved is None:
        return now - issued > APPROVE_SECONDS
    return not issued <= approved <= now or now - approved > APPLY_SECONDS


def mode(store) -> dict:
    """The approval mode of this state directory: {"mode", "source"}; a missing or unreadable file is the default."""
    path = store.root / MODE_FILE
    try:
        document = state.read_json(path)
    except (OSError, ValueError):
        return {"mode": ENFORCE, "source": "unreadable"}
    if document is None:
        return {"mode": DEFAULT, "source": "default"}
    if not isinstance(document, dict) or document.get("mode") not in MODES:
        return {"mode": ENFORCE, "source": "unreadable"}
    return {"mode": document["mode"], "source": "operator", **{name: document[name] for name in ("reason", "changed_at")
                                                               if isinstance(document.get(name), str)}}


def set_mode(store, audit, value: str, reason: str) -> dict:
    """Operator command only: set the approval mode and write it to the Admin audit."""
    if value not in MODES:
        raise Rejected(["the approval mode is enforce or off"], reason_codes=[VALUE_INVALID])
    text = _reason(reason)
    from netops_admin.audit import now_utc

    document = {"mode": value, "reason": text, "changed_at": now_utc()}
    _audit(audit, action="mode-set", mode=value, reason_characters=len(text))
    state.write_atomic(store.root / MODE_FILE, document)
    return dict(document, source="operator")


# the reviewed fields of a preview, and those of the plan of a preview that returns its plan as one document (Fabric
# Engine, its pair, Linux and FortiOS maintenance): there the commands and the difference are only inside the plan
SUMMARY_FIELDS = ("platform", "firmware", "table", "op", "key", "commands", "predicted", "return_mechanism",
                  "operation", "steps", "firmware_support")
# the target, the backup and what cannot be returned: short, kept also in a summary over MAX_SUMMARY_BYTES
NOTICE_FIELDS = ("selected", "backup", "boot", "rollback_evidence", "return_note", "rescue", "timer_minutes")
# the same beside the plan: of Linux, of Fabric Engine and its pair, of a preview without a plan document (every other
# platform) and of each step of a changeset
PREVIEW_NOTICES = ("rollback_evidence", "return_mechanism", "warnings", "service_outage")
# built from data of the device; the way back is text of the product, which the masking would damage
DEVICE_NOTICES = ("warnings", "service_outage")
RETURN_FIELDS = ("inverse", "recovery_command", "safeguard")
PLAN_FIELDS = (*SUMMARY_FIELDS, *NOTICE_FIELDS, *RETURN_FIELDS, "diff", "changed_lines", "security_modes",
               # Linux
               "file", "drop_in", "extra_files", "reload", "link_delete_after_reload", "link_delete_on_return",
               "restore_reload", "prechecks",
               # FortiOS maintenance ("target" also names the enrolled target of a Fabric Engine save)
               "target", "inventory", "cluster", "image", "evidence", "endpoint_impact", "observed_impact",
               "management_path_declared")
PEER_FIELDS = ("device", "commands", "diff", "changed_lines", "boot", "timer_minutes", "inverse", "recovery_command",
               "peer_precondition")


def _fields(document, names):
    return {name: document[name] for name in names
            if name in document and isinstance(document[name], (str, int, list, tuple, dict))}


def _notices(preview):
    """The way back, the warnings and the service outage of a preview, with secrets masked in the device data."""
    return {name: core_redact(value)[0] if name in DEVICE_NOTICES else value
            for name, value in _fields(preview, PREVIEW_NOTICES).items()}


def _step_notices(steps):
    """The notices of each changeset step, for a summary over the limit; the steps of another plan have none."""
    shown = [{**_fields(step, ("index", "device")), **_notices(step)} for step in steps if _notices(step)]
    return {"steps": shown} if shown else {}


def _cycle(preview):
    """Both steps of a port bounce or PoE cycle and the pause between them; commands holds only the first step."""
    if isinstance(preview.get("oneshot"), dict):
        return {"oneshot": preview["oneshot"]}
    return _fields(preview, ("cycle_commands", "hold_seconds"))


def _summary(tool, body, preview):
    """What the person reviews before approving: the request without request_id and the planned commands."""
    summary = {"request": _without_request_id(body)}
    plan = preview.get("plan")
    if isinstance(plan, dict):
        summary.update(_fields(plan, PLAN_FIELDS))
        if isinstance(plan.get("peers"), list):
            summary["peers"] = [_fields(peer, PEER_FIELDS) for peer in plan["peers"]]
    summary.update(_fields(preview, SUMMARY_FIELDS))
    summary.update(_notices(preview))
    summary.update(_cycle(preview))
    steps = [step for step in summary.get("steps") or () if isinstance(step, dict)]
    if steps:
        summary["steps"] = [{**step, **_notices(step)} for step in steps]
    if len(json.dumps(summary, ensure_ascii=True, default=str)) > MAX_SUMMARY_BYTES:
        commands = summary.get("commands")
        # a pair has its commands under each peer
        peers = [{"device": peer.get("device"), "commands": len(peer.get("commands") or ())}
                 for peer in summary.get("peers", ())]
        summary = {"request": summary["request"], "truncated": True,
                   "commands": len(commands) if isinstance(commands, list) else
                   sum(peer["commands"] for peer in peers) if peers else None,
                   **({"peers": peers} if peers else {}),
                   **_fields(summary, NOTICE_FIELDS), **_notices(summary), **_step_notices(steps)}
    return summary


def issue(store, tool: str, device: str, body: dict, preview: dict) -> dict:
    """Store a ready preview of an MCP apply tool and return the approval block of the preview answer."""
    current = mode(store)
    if current["mode"] == OFF:
        return {"status": "not-required", "mode": OFF}
    digest = preview.get(APPLY_TOOLS[tool])
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        return {"status": "unavailable"}
    directory = _directory(store)
    now = store.budget_now()
    preview_id = secrets.token_hex(16)
    record = {"preview_id": preview_id, "tool": tool, "device": device, "subject": subject(tool, body),
              "plan_sha256": digest, "issued_at": now, "approved_at": None,
              "summary": json.loads(json.dumps(_summary(tool, body, preview), default=str))}
    with state._atomic_lock(directory):
        kept = []
        for path, document in _records(store, directory):
            if _expired(document, now):
                store._removed(path)
            else:
                kept.append((document["issued_at"], path))
        for _, path in sorted(kept)[:max(0, len(kept) - MAX_RECORDS + 1)]:
            store._removed(path)
        state._write_atomic(_path(directory, preview_id), record)
    return {"status": "required", "preview_id": preview_id, "approve_command": APPROVE_COMMAND + preview_id,
            "approve_within_seconds": APPROVE_SECONDS, "apply_within_seconds": APPLY_SECONDS}


def _shown(document, now):
    approved = document.get("approved_at")
    return {"preview_id": document["preview_id"], "tool": document["tool"], "device": document["device"],
            "plan_sha256": document["plan_sha256"], "age_seconds": int(now - document["issued_at"]),
            "state": "pending" if approved is None else "approved", "summary": document.get("summary")}


def listing(store, unreadable=None) -> list:
    """Operator command: the stored previews that are not expired, newest first; the names of damaged files are
    appended to unreadable."""
    directory = _directory(store)
    now = store.budget_now()
    with state._atomic_lock(directory):
        records = [document for _, document in _records(store, directory, unreadable) if not _expired(document, now)]
    return [_shown(document, now) for document in sorted(records, key=lambda item: -item["issued_at"])]


def unreadable_guide(names) -> dict:
    """The part of the operator output that names damaged stored previews and what to do."""
    if not names:
        return {}
    return {"unreadable": [DIRECTORY + "/" + name for name in names],
            "next_action": UNREADABLE % ("file(s) listed in unreadable",)}


def approve(store, audit, preview_id: str, reason: str | None = None) -> dict:
    """Operator command: approve one stored preview. Returns what was approved."""
    if not isinstance(preview_id, str) or not PREVIEW_ID.fullmatch(preview_id):
        raise Rejected(["the preview ID is the 32 hexadecimal characters of preview_id in the preview answer"],
                       reason_codes=["admin_approval_required"])
    if reason is not None:
        reason = _reason(reason)
    directory = _directory(store)
    now = store.budget_now()
    path = _path(directory, preview_id)
    with state._atomic_lock(directory):
        try:
            document = _read(store, path)
        except StateUnreadable:
            raise Rejected([UNREADABLE % (DIRECTORY + "/" + path.name)], reason_codes=["state_unreadable"]) from None
        if document is None:
            raise Rejected(["no stored preview has this ID (it was used, replaced or expired); run a new preview"],
                           reason_codes=["admin_approval_required"])
        if document.get("approved_at") is not None:
            raise Rejected(["this preview is already approved; an approval is used once by its apply"],
                           reason_codes=["admin_approval_required"])
        if _expired(document, now):
            store._removed(path)
            raise Rejected(["this preview is older than %d seconds; run a new preview" % APPROVE_SECONDS],
                           reason_codes=["admin_approval_required"])
        document = dict(document, approved_at=now)
        _audit(audit, action="approved", preview_id=preview_id, device=document["device"], tool=document["tool"],
               plan_sha256=document["plan_sha256"], reason_characters=len(reason) if reason else 0)
        state._write_atomic(path, document)
    return dict(_shown(document, now), apply_within_seconds=APPLY_SECONDS)


def redeem(store, audit, tool: str, device: str, body: dict, plan_sha256: str) -> dict:
    """Before an MCP apply contacts the device: consume the approval of this request and hash, or refuse."""
    current = mode(store)
    if current["mode"] == OFF:
        # the operator turned the approval off (approval-mode off): every such apply is in the audit
        if current["source"] == "operator":
            _audit(audit, action="not-required", device=device, tool=tool, plan_sha256=plan_sha256, mode=OFF)
        return {"status": "not-required", "mode": OFF}
    if not isinstance(device, str):
        # fail closed: without the device no stored preview can match; never skip the approval
        _audit(audit, action="refused", device=None, tool=tool, plan_sha256=plan_sha256, preview_id=None)
        raise Rejected([NO_DEVICE], reason_codes=["admin_approval_required"],
                       reason_details=[{"code": CODE, "state": "missing", "preview_id": None}])
    wanted = subject(tool, body)
    directory = _directory(store)
    now = store.budget_now()
    found = pending = None
    with state._atomic_lock(directory):
        for path, document in _records(store, directory):
            if (document["tool"], document["device"], document["subject"], document["plan_sha256"]) != (
                    tool, device, wanted, plan_sha256):
                continue
            if _expired(document, now):
                store._removed(path)
            elif document.get("approved_at") is not None:
                if found is None:
                    found = document
                    store._removed(path)
            elif pending is None or document["issued_at"] > pending["issued_at"]:
                pending = document
    if found is not None:
        _audit(audit, action="redeemed", preview_id=found["preview_id"], device=device, tool=tool,
               plan_sha256=plan_sha256)
        return {"status": "approved", "preview_id": found["preview_id"]}
    _audit(audit, action="refused", device=device, tool=tool, plan_sha256=plan_sha256,
           preview_id=pending["preview_id"] if pending else None)
    if pending is not None:
        raise Rejected([PENDING % (pending["preview_id"], pending["preview_id"])], reason_codes=["admin_approval_required"],
                       reason_details=[{"code": CODE, "state": "pending", "preview_id": pending["preview_id"]}])
    raise Rejected([MISSING % (APPROVE_SECONDS, APPLY_SECONDS)], reason_codes=["admin_approval_required"],
                   reason_details=[{"code": CODE, "state": "missing", "preview_id": None}])
