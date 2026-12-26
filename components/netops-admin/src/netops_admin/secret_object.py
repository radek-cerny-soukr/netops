"""The create of a FortiOS object with a vault secret and the undo of that create.

``secret-create`` (slots.SECRET_CREATE) has no safeguard and no inverse: a timed ``delete <key>`` after a crash could
remove a foreign object of the same name, and the object it creates is always inactive (no Phase 2, route or policy on
a gateway, no wtp-profile on a VAP, no group of a user, an SNMP user disabled), so a create that stays on the device
does not change the traffic or the management. The flow (after the admission of execute: hash, locks, accounts,
audit gate):

``change_start`` -> in the same held session, the target and its derived interface are read again (one of them
present = ``rejected`` ``fortios_derived_object_conflict``, nothing written) -> the write, the vault value resolved
only in the transport -> the readback by both accounts (the managed attributes as planned, every secret attribute
encrypted, ``marks == enc``; the derived interface in its form; the rest of the configuration and its secrets as
before) -> the journal ``identity`` -> ``confirmed``. ``confirmed`` of a secret attribute means "an encrypted value is
set", never that it is the vault value. A failure after ``change_start`` removes nothing: ``unknown`` and a
blocked device; the object goes only by the undo below. Recover only reads: target and interface missing and the rest
as before -> ``rejected`` ``interrupted_before_mutation``, otherwise ``unknown``.

``secret-remove`` (slots.SECRET_REMOVE) is the undo of a confirmed secret-create. Its preview needs the identity of the
create (the tags of the encrypted values, which FortiOS draws anew on every set, and the last verified state of the
managed attributes), an inactive object and no foreign reference anywhere in the public snapshot.
The plan is the delete, without an inverse, bound by plan_sha256 to its attempt ``undo-<change_id>`` or
``undo-<change_id>-<n>``; the hash is required also in the CLI (``secret_undo_hash_required``). Its execution checks
identity and references again under the lock in the same session, journals ``removal_boundary``, then
``change_start`` and the delete, and reads back by both accounts: ``removed`` (object and derived interface gone, the
rest as before), ``not_removed`` (the device refused the delete and the configuration is exactly the boundary), or
``unknown`` with a blocked device. Recover reads only, by the same criteria.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import secrets
import time

from netops_admin import plugin_host
from netops_admin import admin_accounts, audit, engine
from netops_admin.access import operation
from netops_admin.errors import (
    DEVICE_STATE_CHANGED, OBJECT_MISSING, OPERATION_UNFINISHED, Rejected, SnapshotRejected, StateUnreadable,
)
from netops_admin.profiles import find_profile
from netops_admin.slots import RESULT_NOT_REMOVED, RESULT_REMOVED, SECRET_CREATE, SECRET_REMOVE

fortios = plugin_host.exports("fortios")
fortios_redact = plugin_host.exports("fortios_redact")
fortios_secrets = plugin_host.exports("fortios_secrets")
fortios_tables = plugin_host.exports("fortios_tables")
fortios_write_scope = plugin_host.exports("fortios_write_scope")

CHANGED = "secret_object_changed"
ACTIVE = "secret_object_active"
HASH_REQUIRED = "secret_undo_hash_required"
CONFLICT = "fortios_derived_object_conflict"
IN_USE = "fortios_derived_object_in_use"
UNVERIFIED = "secret_readback_unverified"
TARGET_UNREADABLE = "secret_target_read_unreadable"
MANUAL = ("the object can be removed only by hand outside NetOps; the operation record stays as it is")
CONFIRMED_MEANING = "encrypted-value-set"
COMMUNITY = fortios_redact.SNMP_COMMUNITY


def _secret_mark(table):
    return "plain" if table == COMMUNITY else "enc"


_ft = plugin_host.exports("secret_object")
matching_community_tag = _ft.matching_community_tag
_modules = _ft._modules
derived = _ft.derived


def in_use_code(table) -> str:
    for module in _modules():
        if table in module.IN_USE_CODE:
            return module.IN_USE_CODE[table]
    return ACTIVE


def _active_rule(table):
    for module in _modules():
        rule = getattr(module, "ACTIVE", {}).get(table)
        if rule is not None:
            return rule
    return None


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                          .encode("ascii")).hexdigest()


def _path(table, key) -> str:
    return "%s/=%s" % (table, key)


def _own_paths(table, key) -> tuple:
    paths = [_path(table, key)]
    item = derived(table)
    if item is not None:
        paths.append(_path(item[0], key))
    return tuple(paths)


def _under(path, own) -> bool:
    return any(path == item or path.startswith(item + "/") for item in own)


_secret_names = _ft._secret_names


def _object_secret_identity(tags, path, names, known):
    found = {name: tags[(path, name)] for name in known if (path, name) in tags}
    if found.keys() == set(names) and names:
        return _digest(found)
    return None


# ------------------------------------------------------------------------------------------- reading


def _identity(result, table, key):
    value, inputs = result
    if inputs is None:
        return value
    tags, names, known = inputs
    return _object_secret_identity(tags, _path(table, key), names, known)


class Observation:
    def __init__(self, text, plan):
        with plugin_host.converting():
            self._source = plugin_host.ConvertingObject(
                _ft.Observation(text, plan, host=plugin_host.host()), plugin_host.to_role)

    def __getattr__(self, name):
        return getattr(self._source, name)

    def secret_marks(self):
        return self._source.secret_marks(_path(self.table, self.key))

    def secret_identity(self):
        return _identity(self._source.secret_identity(), self.table, self.key)

    def rest_secrets(self):
        own = _own_paths(self.table, self.key)
        kept = {item: tag for item, tag in (self.tags or {}).items() if not _under(item[0], own)}
        return self._source.rest_secrets(kept)


def _balanced_target_body(lines) -> bool:
    """Check the body of the one outer edit; the snapshot parser is lenient about closing commands."""
    closing = []
    for line in lines:
        if line.startswith("set "):
            continue
        if line.startswith("config "):
            closing.append("end")
        elif line.startswith("edit ") and closing and closing[-1] == "end":
            closing.append("next")
        elif closing and line == closing[-1]:
            closing.pop()
        else:
            return False
    return not closing


def _target_show(query, command, table, key, *, registered=False):
    from netops_admin.access import _fortios_missing

    try:
        status, answer = query(command)
        missing = status in (0, 1) and _fortios_missing(answer)
        balanced = status == 0 and not missing and _balanced_target_body(_ft.target_lines(answer)[2:-2])
    except Exception:
        raise Rejected(["the targeted FortiOS read did not return a complete object or a confirmed absence"],
                       reason_codes=[TARGET_UNREADABLE]) from None
    return _ft._target_show(status, answer, table, key, missing=missing, balanced=balanced,
                            registered=registered, requests=plugin_host.host().request)


def read_target(query, plan):
    return _target_show(query, _ft.target_command(plan), plan["table"], plan["key"], registered=True)


def _interface_read(query, plan):
    item = derived(plan["table"])
    if item is None:
        return None
    attributes, _ = _target_show(query, 'show %s "%s"' % (item[0], plan["key"]), item[0], plan["key"])
    return attributes


def _check_read(access, plan, *, unsupported=None):
    """The check account read of the object's state and secret marks, and of its derived interface."""
    attributes, answer = read_target(access.check_query_status, plan)
    state, marks, extra = _ft._check_read(attributes, answer, plan, _path(plan["table"], plan["key"]),
                                           host=plugin_host.host(), collect_unsupported=unsupported is not None)
    if unsupported is not None:
        unsupported.extend(extra)
    return state, marks, _interface_read(access.check_query_status, plan), answer


def _target_now(access, plan):
    attributes, text = read_target(access.query_status, plan)
    secret = _identity(_ft._target_now(attributes, text, plan), plan["table"], plan["key"])
    return attributes, secret, _interface_read(access.query_status, plan)

# ------------------------------------------------------------------------------------------- create


class VaultValueInPlan(Rejected):
    default_code = fortios_secrets.REF_UNUSABLE


def _checked_bundle(access, plan, secret_refs):
    profile = find_profile("fortios", plan["table"], plan["firmware"])
    refs = _ft.bundle_references(profile, secret_refs)
    bundle = plugin_host.plugin_call(
        "secret_bundle.load", "fortios", dict(access=plugin_host.as_api(access),
        refs=refs))
    with plugin_host.converting():
        try:
            return plugin_host.native("admin.secret_object")._checked_bundle(bundle, plan)
        except _ft.VaultValueInPlan as exc:
            raise VaultValueInPlan(exc.reasons, reason_codes=exc.reason_codes,
                                   reason_details=exc.reason_details) from None


def bind_create(runtime, device, access, plan) -> None:
    """In the preview and the apply alike, after the plan: the device addresses are no gateway, the vault values are
    read once (SecretBundle, kept on the held access for the write) and the plan binds their tags."""
    if plan["table"] == "vpn ipsec phase1-interface":
        gateway = (plan["predicted"]["after"] or {}).get("remote-gw")
        if gateway in {device.address, getattr(device, "check_address", None)}:
            raise Rejected(["the remote gateway %s is the management address of the device" % gateway],
                           reason_codes=["port_protected"])
    bundle = _checked_bundle(access, plan, plan["secret_refs"])
    plan["secret_tags"] = bundle.tags(runtime.store.secret_tag_key())
    plan["plan_sha256"] = engine.plan_digest(plan)
    access.secret_bundle = bundle
    if plan["table"] == COMMUNITY:
        plan["prechecks"].append("both accounts verify the vaulted community name by its keyed tag")
    else:
        plan["prechecks"].append("the secret is written from the vault on create only; confirmed means that an encrypted"
                                 " value is set (the value itself is proved only by a live test)")


def _absent_as_before(observation, plan) -> bool:
    return (observation.entry is None and observation.derived is None
            and observation.rest() == plan["rest_sha256"] and observation.rest_secrets() == plan["secret_digest"])


def execute_create(runtime, adapter, access, record, plan, device):
    from netops_admin import execute as ex
    from netops_admin.access import AccessError

    bundle = getattr(access, "secret_bundle", None)
    if bundle is None:
        return ex._finish(runtime, record, "rejected", "the vault values were not read", reason_code=fortios_secrets.REF_UNUSABLE)
    spec = fortios_secrets.SecretSpec(adapter.prompt_spec(record["hostname"]), bundle)
    ex._step(runtime, record, "change_start")
    try:
        current = Observation(access.snapshot(), plan)
    except Exception as exc:
        ex._step(runtime, record, "target_read_failed", type(exc).__name__)
        return ex._finish(runtime, record, "rejected", "the target could not be read before the write",
                          reason_code=exc.reason_codes[0] if isinstance(exc, Rejected) else TARGET_UNREADABLE)
    if current.entry is not None or current.derived is not None:
        ex._step(runtime, record, "derived_object_conflict")
        return ex._finish(runtime, record, "rejected", "the target or its interface exists already", reason_code=CONFLICT)
    if current.rest() != plan["rest_sha256"] or current.rest_secrets() != plan["secret_digest"] \
            or current.snapshot.in_use(plan["key"], plan["table"]):
        ex._step(runtime, record, "configuration_changed")
        return ex._finish(runtime, record, "rejected", "the configuration changed after the preview",
                          reason_code=CONFLICT)
    try:
        # An edit can create a missing object. Recheck the target and its interface immediately before editing.
        target, _secret, interface = _target_now(access, plan)
    except Exception as exc:
        ex._step(runtime, record, "target_read_failed", type(exc).__name__)
        return ex._finish(runtime, record, "rejected", "the target could not be read right before the write",
                          reason_code=TARGET_UNREADABLE)
    if target is not None or interface is not None:
        ex._step(runtime, record, "derived_object_conflict")
        return ex._finish(runtime, record, "rejected", "the target or its interface appeared right before the write",
                          reason_code=CONFLICT)
    try:
        access.apply(plan["commands"], spec)
        ex._step(runtime, record, "change_applied")
    except AccessError as exc:
        unusable = fortios_secrets.REF_UNUSABLE in str(exc) and getattr(exc, "accepted_lines", 0) == 0
        ex._step(runtime, record, "change_failed", "%s after %d lines" % (
            fortios_secrets.REF_UNUSABLE if unusable else type(exc).__name__, getattr(exc, "accepted_lines", 0)))
        if unusable:
            return ex._finish(runtime, record, "rejected", "a vault value could not be used; nothing was sent",
                              reason_code=fortios_secrets.REF_UNUSABLE)
        return ex._finish(runtime, record, "unknown", "write failed after change_start; the object is removed only by"
                          " its undo")
    except Exception as exc:
        ex._step(runtime, record, "change_failed", type(exc).__name__)
        return ex._finish(runtime, record, "unknown", "write failed after change_start")
    return _readback_create(ex, runtime, adapter, access, record, plan, device)


def _readback_difference(label, actual, expected, unsupported):
    if actual is None:
        return label + " object is missing"
    fields = {name for name in actual.keys() | expected.keys() if actual.get(name) != expected.get(name)}
    # The snapshot/profile validators can append a value or structural detail to an attribute name.
    # Publish only the name, or a generic structural diagnostic for other entries.
    for detail in unsupported:
        match = re.match(r"^([a-z][a-z0-9-]*)(?=[: ]|$)", detail)
        fields.add(match[1] if match and match[1] not in {"line", "nested", "unset"} else "object structure")
    return label + " differs in " + ", ".join(sorted(fields)) if fields else None


def _derived_difference(plan, attributes):
    item = derived(plan["table"])
    if item is None:
        return None
    if attributes is None:
        return "derived interface is missing"
    if attributes.get("type") != item[1]:
        return "derived interface differs in type"
    parent = plan["predicted"]["after"].get("interface")
    if parent is not None and attributes.get("interface") not in (None, parent):
        return "derived interface differs in interface"
    return None


def _readback_create(ex, runtime, adapter, access, record, plan, device):
    source = "write account snapshot"
    try:
        text = access.snapshot()
        source = "administrator accounts"
        accounts = admin_accounts.observe(runtime, adapter, access, device, text)
        if not admin_accounts.match(record, accounts):
            raise Rejected(["the administrator accounts changed during the operation"],
                           reason_codes=[DEVICE_STATE_CHANGED])
        source = "write account object"
        after = Observation(text, plan)
        state, unsupported = after.state()
        marks = after.secret_marks()
        source = "check account object or derived interface"
        check_unsupported = []
        check_state, check_marks, check_interface, check_answer = _check_read(access, plan, unsupported=check_unsupported)
    except Exception as exc:
        ex._step(runtime, record, "readback_failed", "%s (%s)" % (source, type(exc).__name__))
        return ex._finish(runtime, record, "unknown", "readback unavailable after the write: " + source)
    expected = plan["predicted"]["after"]
    problems = [problem for problem in (
        _readback_difference("write account", state, expected, unsupported),
        _readback_difference("check account", check_state, engine.check_view(plan, expected), check_unsupported),
    ) if problem]
    write_interface = fortios._shown_attributes(after.derived, requests=plugin_host.host().request) if after.derived is not None else None
    for account, interface in (("write account", write_interface), ("check account", check_interface)):
        if problem := _derived_difference(plan, interface):
            problems.append(account + " " + problem)
    if after.rest() != plan["rest_sha256"] or after.rest_secrets() != plan["secret_digest"]:
        problems.append("configuration outside the object changed")
    expected_mark = _secret_mark(plan["table"])
    identity = after.secret_identity()
    unverified = _ft.unverified_marks(plan, after, marks, check_marks, check_answer, expected_mark, identity)
    if unverified or identity is None:
        ex._step(runtime, record, "secret_readback_unverified", ", ".join(unverified) or "no tag")
        record["reason_codes"] = [UNVERIFIED]
        problems.append("secret value could not be verified for %s"
                        % ", ".join(unverified or fortios_tables.secret_attrs(plan["table"])))
    if problems:
        reason = "readback after the write: " + "; ".join(problems)
        if len(reason) > 200:
            reason = reason[:197].rsplit(" ", 1)[0] + "..."
        ex._step(runtime, record, "postcheck_failed", reason)
        return ex._finish(runtime, record, "unknown", reason)
    if "sae-password" in after.secret_names:
        try:
            _attributes, target_secret, _interface = _target_now(access, plan)
        except Rejected:
            target_secret = None
        if target_secret != identity:
            ex._step(runtime, record, "secret_readback_unverified", "SAE ciphertext differs between reads")
            record["reason_codes"] = [UNVERIFIED]
            return ex._finish(runtime, record, "unknown", "the SAE credential cannot be identified for undo")
    record["identity"] = {"secret": identity, "interface": after.derived_identity(),
                          "versions": [{"change_id": record["change_id"], "state": state}]}
    ex._step(runtime, record, "identity_journaled")
    record["secret_confirmed"] = "keyed-tag-match" if plan["table"] == COMMUNITY else CONFIRMED_MEANING
    return ex._finish(runtime, record, "confirmed", verified_measurement=True)


def recover_create(ex, runtime, device, record):
    steps = {step["step"] for step in record.get("steps", [])}
    ex._step(runtime, record, "recovery_start")
    if "change_start" not in steps:
        return ex._finish(runtime, record, "rejected", "interrupted before any mutation",
                          reason_code="interrupted_before_mutation")
    plan = ex._stored_plan(runtime, record)
    try:
        fortios_write_scope.require_plan(device, plan)
        with operation(runtime.access_factory(device)) as access:
            observation = Observation(access.snapshot(), plan)
            check_state, _marks, check_derived, _answer = _check_read(access, plan)
    except Exception as exc:
        ex._step(runtime, record, "recovery_read_failed", type(exc).__name__)
        return ex._finish(runtime, record, "unknown", "interrupted; the device could not be read")
    if _absent_as_before(observation, plan) and check_state is None and check_derived is None:
        return ex._finish(runtime, record, "rejected", "interrupted before any mutation",
                          reason_code="interrupted_before_mutation")
    return ex._finish(runtime, record, "unknown", "interrupted after change_start; the object is removed only by its"
                      " undo")


# ------------------------------------------------------------------------------------------- identity versions


def _creation_time(record):
    # Successful creates of this target are serialized. Their confirmation order is their creation order.
    for field in ("finished_at_epoch", "created_at_epoch"):
        if record.get(field) is not None:
            return record[field]
    try:
        stamp = datetime.datetime.fromisoformat(record.get("created_at") or "")
    except ValueError:
        return None
    return stamp.replace(tzinfo=datetime.timezone.utc).timestamp() if stamp.tzinfo is None else stamp.timestamp()


def _latest_create(runtime, device_name, table, key, vdom):
    """Find the latest confirmed create; a later create supersedes earlier ones even after its removal."""
    found = []
    for record in runtime.store.records():
        plan = record.get("plan") or {}
        if (record.get("kind") == SECRET_CREATE and record.get("device") == device_name
                and record.get("result") == "confirmed" and plan.get("table") == table and plan.get("key") == key
                and plan.get("vdom") == vdom):
            found.append(record)
    if not found:
        return None
    if len(found) > 1:
        times = [_creation_time(record) for record in found]
        if None in times or times.count(latest := max(times)) != 1:
            raise StateUnreadable(["the journal cannot determine the latest confirmed create of this object"])
        newest = found[times.index(latest)]
    else:
        newest = found[0]
    if isinstance(newest.get("identity"), dict) and not _removed(runtime, newest["change_id"]):
        return newest
    return None


def check_update(runtime, access, plan) -> None:
    creation = _latest_create(runtime, plan["device"], plan["table"], plan["key"], plan.get("vdom"))
    if creation is not None:
        refs = creation["plan"].get("secret_refs")
        if refs:
            _checked_bundle(access, plan, refs)


def _attempts(runtime, change_id) -> list:
    return sorted((record for record in runtime.store.records()
                   if record.get("kind") == SECRET_REMOVE and (record.get("plan") or {}).get("undo_of") == change_id),
                  key=lambda record: record.get("created_at_epoch") or 0)


def _removed(runtime, change_id) -> bool:
    return any(record.get("result") == RESULT_REMOVED for record in _attempts(runtime, change_id))


def note_update(runtime, record) -> None:
    """A confirmed update (also its undo) of an object whose create journaled its identity writes the new
    version of the non-secret part, the verified after of the update bound to its change_id; the tags stay."""
    plan = record.get("plan") or {}
    if not _ft.tracks_update(record):
        return
    creation = _latest_create(runtime, record["device"], plan["table"], plan["key"], plan.get("vdom"))
    if creation is None:
        return
    state = plan["predicted"]["after"]

    def change(current):
        versions = current["identity"].setdefault("versions", [])
        if not any(item.get("change_id") == record["change_id"] for item in versions):
            versions.append({"change_id": record["change_id"], "state": state})
        return True

    runtime.store.update(creation["change_id"], change)


# ------------------------------------------------------------------------------------------- remove


def _request_id(change_id, attempt) -> str:
    return "undo-%s" % change_id if attempt == 1 else "undo-%s-%d" % (change_id, attempt)


def _next_attempt(runtime, original) -> int:
    attempts = _attempts(runtime, original["change_id"])
    if any(record.get("result") == RESULT_REMOVED for record in attempts):
        raise Rejected(["undo of this change has already been performed; the object was removed"],
                       reason_codes=["undo_already_done"])
    if any(record.get("status") == "running" for record in attempts):
        raise Rejected(["an unfinished removal of this object exists; run recover first"],
                       reason_codes=["operation_unfinished"])
    for record in attempts:
        if record.get("result") not in (RESULT_NOT_REMOVED, "rejected"):
            raise Rejected(["the earlier removal of this object ended %s; a person investigates and unblocks first"
                            % record.get("result")], reason_codes=["device_blocked"])
    return len(attempts) + 1


def _original(runtime, original):
    from netops_admin import execute as ex

    if original is None or original.get("status") != "finished" or original.get("result") != "confirmed":
        raise Rejected(["only a confirmed operation can be undone"], reason_codes=["undo_not_applicable"])
    if not isinstance(original.get("identity"), dict):
        raise Rejected(["the create journaled no identity of the object; " + MANUAL], reason_codes=[CHANGED])
    return ex._stored_plan(runtime, original)


def remove_plan(runtime, original, stored, text, request_id, reason, user_request, *, measurement_pin=None):
    """The plan of the removal over a fresh public read (preview, admission and the check right before the delete)."""
    observation = Observation(text, stored)
    table = stored["table"]
    return _ft.remove_plan(observation, original, stored, request_id, reason, user_request,
                           secret_identity=observation.secret_identity(), marks=observation.secret_marks(),
                           rest_secrets=observation.rest_secrets(), expected_mark=_secret_mark(table),
                           rule=_active_rule(table), in_use_code=in_use_code(table), measurement_pin=measurement_pin)


def _device(runtime, original):
    device = runtime.config.devices.get(original["device"])
    if device is None:
        raise Rejected(["device %s is not configured" % original["device"]], reason_codes=[OBJECT_MISSING])
    return device


def _prepared_remove(ex, runtime, device, access, original, stored, request_id, reason, *, preview, measurement):
    fortios_write_scope.require_plan(device, stored)
    adapter = ex._adapter("fortios")
    text = access.snapshot()
    accounts = ex._check_accounts(runtime, adapter, access, device, text, preview=preview)
    leftovers = adapter.leftovers(access)
    if leftovers:
        raise Rejected(["a safeguard of an earlier operation is still installed: %s" % ", ".join(leftovers)],
                       reason_codes=[OPERATION_UNFINISHED])
    hostname = adapter.hostname(access, text)
    user_request = "undo of operation %s" % original["change_id"]
    plan = remove_plan(runtime, original, stored, text, request_id, reason, user_request,
                       measurement_pin=device.host_key_fingerprint if measurement else None)
    if plan["table"] == COMMUNITY:
        adapter.plan_prechecks(access, device, plan, text)
    from netops_admin import enrollment
    enrollment.require(runtime, device, accounts, plan["firmware"])
    target = plugin_host.exports("actions").measurement_target(text, "undo") if measurement else None
    return plan, accounts, hostname, target, text


def preview_undo(runtime, original, reason, issue=False, *, allow_lab=False) -> dict:
    from netops_admin import execute as ex

    stored = _original(runtime, original)
    device = _device(runtime, original)
    measurement = bool(original.get("profile_measurement")) and ex._profile_measurement(
        runtime, device, stored["table"], allow_lab=allow_lab)
    with runtime.store.lock(device.name), ex._target_lock(device):
        attempt = _next_attempt(runtime, original)
        request_id = _request_id(original["change_id"], attempt)
        ex._write_preflight(runtime, device)
        if issue:
            runtime.store.withdraw_preview(device.name, "undo")
        try:
            with operation(runtime.access_factory(device)) as access:
                plan, _accounts, _hostname, _target, text = _prepared_remove(
                    ex, runtime, device, access, original, stored, request_id, reason, preview=True,
                    measurement=measurement)
        except Rejected as exc:
            return {"result": "rejected", "device": device.name, "reasons": list(exc.reasons),
                    "reason_codes": list(exc.reason_codes), "reason_details": list(exc.reason_details),
                    "undo_of": original["change_id"], "request_id": request_id, "kind": SECRET_REMOVE}
        if issue:
            ex._issue_preview(runtime, device.name, "undo", original["change_id"], plan["plan_sha256"])
    warnings = plugin_host.family_layer("fortios", "adapter.apply_fortinet").preview_warnings(plan, text)
    return {"result": "ready", "reasons": [], "reason_codes": [], "reason_details": [], "device": device.name,
            "platform": "fortios", "firmware": plan["firmware"], "firmware_support": plan.get("firmware_support"),
            "table": plan["table"], "op": "delete", "key": plan["key"], "predicted": plan["predicted"],
            "commands": list(plan["commands"]), "inverse_commands": 0, "prechecks": list(plan["prechecks"]),
            "rollback_evidence": plan["rollback_evidence"], **({"warnings": warnings} if warnings else {}),
            "plan_sha256": plan["plan_sha256"],
            "safeguard_seconds": None, "return_mechanism": "irreversible", "kind": SECRET_REMOVE,
            **({"lab_measurement": True} if measurement else {}),
            "undo_of": original["change_id"], "request_id": request_id}


def undo(runtime, original, reason, expected_plan_sha256, *, allow_lab=False) -> dict:
    from netops_admin import execute as ex

    stored = _original(runtime, original)
    if expected_plan_sha256 is None:
        raise Rejected(["the undo of a create with a secret requires the plan_sha256 of its approved undo preview, in"
                        " the CLI too (admin undo --preview, then --expect-plan-sha256)"],
                       reason_codes=[HASH_REQUIRED])
    expected = ex._expected_plan(None, expected_plan_sha256)
    device = _device(runtime, original)
    measurement = bool(original.get("profile_measurement")) and ex._profile_measurement(
        runtime, device, stored["table"], allow_lab=allow_lab)
    for record in _attempts(runtime, original["change_id"]):
        if (record.get("plan") or {}).get("plan_sha256") == expected:
            # the same approved hash again: the result of that attempt
            return record
    with runtime.store.lock(device.name), ex._target_lock(device):
        attempt = _next_attempt(runtime, original)
        request_id = _request_id(original["change_id"], attempt)
        ex._write_preflight(runtime, device)
        with operation(runtime.access_factory(device)) as access:
            plan, accounts, hostname, target, _text = _prepared_remove(
                ex, runtime, device, access, original, stored, request_id, reason, preview=False,
                measurement=measurement)
            ex._redeem_preview(runtime, device.name, "undo", original["change_id"], expected, "plan_changed")
            if plan["plan_sha256"] != expected:
                raise Rejected([ex.PLAN_CHANGED], reason_codes=["plan_changed"],
                               reason_details=[{"code": "plan_changed", "expected": expected}])
            change_id = secrets.token_hex(16)
            record = {
                "change_id": change_id, "request_id": request_id, "request_sha256": plan["request_sha256"],
                "device": device.name, "status": "running", "result": None, "hostname": hostname, "plan": plan,
                "steps": [], "created_at": audit.now_utc(), "created_at_epoch": time.time(),
                "budget_at_epoch": runtime.store.budget_now(), "kind": SECRET_REMOVE, "budget_changes": 1,
                "audit_before": {}, "audit_policy": device.audit_policy, "audit_coverage": {},
                **admin_accounts.journal_fields(accounts),
            }
            if target is not None:
                record["profile_measurement"] = target
            with runtime.store.admission():
                if _next_attempt(runtime, original) != attempt or runtime.store.request(request_id) is not None:
                    raise Rejected([ex.PLAN_CHANGED], reason_codes=["plan_changed"])
                ex._budgets(runtime, device, 1)
                runtime.store.save(record)
                admin_accounts.save_baseline(runtime, device.name, accounts)
                runtime.store.remember_request(request_id, change_id, plan["request_sha256"], device.name)
            ex._audit_start(
                runtime, record, platform="fortios",
                firmware=plan["firmware"], table=plan["table"], op="delete", key=plan["key"],
                request_sha256=plan["request_sha256"], plan_sha256=plan["plan_sha256"],
                snapshot_sha256=plan["snapshot_sha256"], reason_characters=plan["reason_characters"],
                user_request_characters=plan["user_request_characters"], changes={}, commands=len(plan["commands"]),
                inverse_commands=0, safeguard=None)
            return _execute_remove(ex, runtime, access, record, plan, original, stored, reason)


def _execute_remove(ex, runtime, access, record, plan, original, stored, reason):
    from netops_admin.access import AccessError

    adapter = ex._adapter("fortios")
    try:
        # under the lock, in the same session: identity and references once more, right before the delete
        again = remove_plan(runtime, original, stored, access.snapshot(), plan["request_id"], reason,
                            "undo of operation %s" % original["change_id"],
                            measurement_pin=plan.get("lab_measurement_pin"))
    except SnapshotRejected as exc:
        # An unreadable snapshot right before the delete proves nothing: unknown, nothing written
        ex._step(runtime, record, "removal_read_failed", ", ".join(exc.reason_codes) or "unreadable")
        return ex._finish(runtime, record, "unknown", "the configuration could not be read before the delete;"
                          " nothing was written")
    except Rejected as exc:
        ex._step(runtime, record, "removal_refused", ", ".join(exc.reason_codes) or "refused")
        return ex._finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception as exc:
        ex._step(runtime, record, "removal_read_failed", type(exc).__name__)
        return ex._finish(runtime, record, "unknown", "the configuration could not be read before the delete;"
                          " nothing was written")
    if again["plan_sha256"] != plan["plan_sha256"]:
        ex._step(runtime, record, "removal_refused", "plan_changed")
        return ex._finish(runtime, record, "rejected", ex.PLAN_CHANGED, reason_code="plan_changed")
    record["removal_boundary"] = {"secret_identity": plan["secret_identity"], "rest_sha256": plan["rest_sha256"],
                                  "secret_digest": plan["secret_digest"]}
    ex._step(runtime, record, "removal_boundary")
    try:
        # Delete names the object only; compare the targeted read with the approved public state and secret tags.
        target, secret, interface = _target_now(access, plan)
        state = None if target is None else engine.observed_state(plan, target)
    except Exception as exc:
        ex._step(runtime, record, "removal_read_failed", type(exc).__name__)
        return ex._finish(runtime, record, "rejected", "the target could not be read right before the delete;"
                          " nothing was written", reason_code=TARGET_UNREADABLE)
    if not _ft.removal_matches(plan, original, target, state, secret, interface):
        ex._step(runtime, record, "removal_refused", CHANGED)
        return ex._finish(runtime, record, "rejected", "%s %s is no longer the object the operation created; %s"
                          % (plan["table"], plan["key"], MANUAL), reason_code=CHANGED)
    ex._step(runtime, record, "change_start")
    refused = False
    try:
        access.apply(plan["commands"], adapter.prompt_spec(record["hostname"]))
        ex._step(runtime, record, "change_applied")
    except AccessError as exc:
        refused = "was refused by the device" in str(exc)
        ex._step(runtime, record, "change_failed", "%s after %d lines" % (type(exc).__name__,
                                                                          getattr(exc, "accepted_lines", 0)))
    except Exception as exc:
        ex._step(runtime, record, "change_failed", type(exc).__name__)
    return _settle_remove(ex, runtime, access, record, plan, original, stored, reason, refused=refused)


def _removal_state(access, record, plan, original, stored, reason):
    """'removed', 'boundary' or None for the reads of both accounts."""
    observation = Observation(access.snapshot(), plan)
    check_state, _marks, check_derived, _answer = _check_read(access, plan)
    if (observation.entry is None and observation.derived is None and check_state is None and check_derived is None
            and observation.rest() == plan["rest_sha256"] and observation.rest_secrets() == plan["secret_digest"]):
        return "removed"
    try:
        again = remove_plan(None, original, stored, observation.public, plan["request_id"], reason,
                            "undo of operation %s" % original["change_id"],
                            measurement_pin=plan.get("lab_measurement_pin"))
    except Rejected:
        return None
    if (again["plan_sha256"] == plan["plan_sha256"] and check_state is not None
            and (derived(plan["table"]) is None or check_derived is not None)):
        return "boundary"
    return None


def _settle_remove(ex, runtime, access, record, plan, original, stored, reason, *, refused):
    try:
        found = _removal_state(access, record, plan, original, stored, reason)
    except Exception as exc:
        ex._step(runtime, record, "readback_failed", type(exc).__name__)
        found = None
    if found == "removed":
        ex._step(runtime, record, "postcheck_passed")
        return ex._finish(runtime, record, RESULT_REMOVED, verified_measurement=True)
    if found == "boundary" and refused:
        ex._step(runtime, record, "postcheck_boundary")
        return ex._finish(runtime, record, RESULT_NOT_REMOVED, "the device refused the delete; the configuration is"
                          " exactly the one before it")
    ex._step(runtime, record, "postcheck_failed", found or "neither removed nor the boundary")
    return ex._finish(runtime, record, "unknown", "the removal could not be verified")


def recover_remove(ex, runtime, device, record):
    steps = {step["step"] for step in record.get("steps", [])}
    ex._step(runtime, record, "recovery_start")
    if "change_start" not in steps:
        return ex._finish(runtime, record, "rejected", "interrupted before any mutation",
                          reason_code="interrupted_before_mutation")
    plan = ex._stored_plan(runtime, record)
    original = runtime.store.operation(plan["undo_of"])
    try:
        stored = _original(runtime, original)
        with operation(runtime.access_factory(device)) as access:
            found = _removal_state(access, record, plan, original, stored, "recover")
    except Exception as exc:
        ex._step(runtime, record, "recovery_read_failed", type(exc).__name__)
        return ex._finish(runtime, record, "unknown", "interrupted; the device could not be read")
    if found == "removed":
        return ex._finish(runtime, record, RESULT_REMOVED)
    if found == "boundary":
        return ex._finish(runtime, record, RESULT_NOT_REMOVED, "interrupted; the configuration is exactly the one"
                          " before the delete")
    return ex._finish(runtime, record, "unknown", "interrupted after change_start; the removal is unverified")


def recover(runtime, device, record):
    from netops_admin import execute as ex

    if record.get("kind") == SECRET_CREATE:
        return recover_create(ex, runtime, device, record)
    return recover_remove(ex, runtime, device, record)
