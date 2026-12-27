"""EOS SNMPv3 authPriv user registration and rotation with an EOS commit timer."""
import hashlib
from hmac import compare_digest
import json
import re

from collections.abc import Callable
from types import SimpleNamespace

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host, role_callback

from . import eos_management_profiles


fortios_secrets: SimpleNamespace
canonical_changes: Callable
load_bundle: Callable
UserSpec: Callable


def bind_snmp(*, placeholder, reference, unusable, value_unsupported, canonical, load, user_spec) -> None:
    """Bind only the shared vault grammar and stateless Admin functions, never an operation's access."""
    global fortios_secrets, canonical_changes, load_bundle, UserSpec
    fortios_secrets = SimpleNamespace(placeholder=role_callback(placeholder), REFERENCE=reference,
                                      SecretUnusable=unusable, VALUE_UNSUPPORTED=value_unsupported)
    canonical_changes = role_callback(canonical)
    load_bundle = role_callback(load)
    UserSpec = role_callback(user_spec)


TABLE = "snmpv3-user"
KIND = "eos-snmpv3-user"
SLOTS = ("auth-pwd", "priv-pwd")
VAULT = "eos_snmp_vault"
READ = "show snmp user | json"
NAME = re.compile(eos_management_profiles.USER)
HEX = r"(?:0x)?"
USER_LINE = re.compile(
    rf"snmp-server user ({NAME.pattern}) ({NAME.pattern}) v3 localized ({HEX}[0-9a-fA-F]{{10,64}})"
    rf" auth sha256 ({HEX}[0-9a-fA-F]{{64}}) priv aes ({HEX}[0-9a-fA-F]{{32}})"
)
GROUP_LINE = re.compile(rf"snmp-server group ({NAME.pattern}) v3 priv(?: [^?\r\n]+)?")
ENGINE_PREFIX = "snmp-server engineID local"
ENGINE_LINE = re.compile(rf"{ENGINE_PREFIX} ({HEX}[0-9a-fA-F]{{10,64}})")
UNSUPPORTED = "eos_snmp_user_unsupported"
UNVERIFIED = "eos_snmp_user_unverified"
RETURN = "Abort the unconfirmed EOS session; after confirmation, restore the previous group and credentials from their vault slots."


def _refuse(message, code=UNSUPPORTED):
    from ..adapter import eos_maintenance as maintenance

    return maintenance.refusal(message, code)


def _line_prefix(key):
    return "snmp-server user " + key


def _user_block(snapshot, key):
    prefix = _line_prefix(key).casefold()
    rows = [block for block in snapshot.blocks if block.header.casefold().split(" ", 3)[:3] == prefix.split()]
    if not rows:
        return None
    if len(rows) == 1 and not rows[0].children:
        parsed = USER_LINE.fullmatch(rows[0].header)
        if parsed and parsed[1] == key and len(parsed[3].removeprefix("0x")) % 2 == 0:
            try:
                keys = tuple(bytes.fromhex(value.removeprefix("0x")) for value in parsed.groups()[2:])
            except ValueError:
                pass
            else:
                return parsed[2], keys
    raise _refuse("the selected EOS SNMP user has an ambiguous or unsupported configuration")


def _runtime_user(access, key, *, check=False):
    from ..adapter import eos_maintenance as maintenance

    try:
        data = json.loads(maintenance._read(access, READ, check=check))["usersByVersion"]
        if not isinstance(data, dict):
            raise ValueError
        versions = data.get("v3")
        if versions is None and "v3" not in data:
            return None
        users = versions["users"]
        if not isinstance(users, dict) or any(name.casefold() == key.casefold() and name != key for name in users):
            raise ValueError
        if key not in users:
            return None
        user = users[key]
        group = user["groupName"]
        params = user["v3Params"]
        if (user.get("groupConfigured") is not True or not isinstance(group, str) or not NAME.fullmatch(group)
                or params["authType"] != "SHA-256" or params["privType"] != "AES-128"):
            raise ValueError
        return group
    except (ValueError, KeyError, TypeError):
        raise _refuse("EOS did not report a complete local SHA-256/AES-128 user", UNVERIFIED) from None


def _read_user(access, snapshot, key):
    local = _user_block(snapshot, key)
    group = local[0] if local else None
    if any(_runtime_user(access, key, check=check) != group for check in (False, True)):
        raise _refuse("the two SSH accounts and the EOS configuration disagree on the selected SNMP user", UNVERIFIED)
    return local


def _local_engine(snapshot):
    rows = [block for block in snapshot.blocks if block.header.startswith(ENGINE_PREFIX + " ")]
    if not rows:
        return None
    if len(rows) == 1 and not rows[0].children:
        parsed = ENGINE_LINE.fullmatch(rows[0].header)
        if parsed and len(parsed[1].removeprefix("0x")) % 2 == 0:
            return bytes.fromhex(parsed[1].removeprefix("0x"))
    raise _refuse("the local EOS SNMP engine ID is ambiguous or invalid", UNVERIFIED)


def _engine_tag(engine_id):
    return hashlib.sha256(engine_id).hexdigest() if engine_id is not None else None


def _rest(snapshot, key):
    prefixes = (_line_prefix(key) + " ", ENGINE_PREFIX + " ")
    rest = [(block.header, block.children) for block in snapshot.blocks if not block.header.startswith(prefixes)]
    return hashlib.sha256(json.dumps(rest, ensure_ascii=False).encode()).hexdigest()


def _setter(key, group, refs):
    auth, priv = (fortios_secrets.placeholder(refs[name]) for name in SLOTS)
    return f"snmp-server user {key} {group} v3 auth sha256 {auth} priv aes {priv}"


def _remove(key, group):
    return f"no snmp-server user {key} {group} v3"


def _commands(key, before, after, refs):
    commands = []
    if before and before != after:
        commands.append(_remove(key, before))
    if after:
        commands.append(_setter(key, after, refs))
    return commands


def _referenced(snapshot, key):
    for block in snapshot.blocks:
        line = block.header
        if line.startswith("snmp-server host ") and key.casefold() in line.casefold().split()[3:]:
            return True
    return False


def _session_preflight(access):
    from ..adapter import eos_maintenance as maintenance

    state = maintenance._quiet(access)
    if state.get("mergeOnCommit") is not False or state.get("saveToStartupConfigOnCommit") is not False:
        raise _refuse("the EOS session must support an isolated timed commit without an automatic save", UNVERIFIED)


def prepare(runtime, access, device, request, running):
    from . import eos
    from ..adapter import eos_maintenance as maintenance

    host = current_host(Role.ADMIN)
    engine = host.engine
    find_profile = host.profiles.find_profile

    key = request.key
    protected = {name.casefold() for name in (*device.accounts, *device.protected.get(TABLE, ()))}
    if not NAME.fullmatch(key) or key.casefold() in protected:
        raise _refuse("the EOS SNMP user name is invalid or protected")
    _session_preflight(access)
    snapshot = eos.load(running, device.firmware)
    local = _read_user(access, snapshot, key)
    engine_id = _local_engine(snapshot)
    if local and engine_id is not None and local[1][0] != engine_id:
        raise _refuse("the selected user has another SNMP engine ID", UNVERIFIED)
    before = local[0] if local else None
    if (before is None) != (request.op == "create"):
        raise _refuse("create requires an unused name and update or delete an existing authPriv user")
    if (before or _referenced(snapshot, key)) and request.endpoint_impact != key:
        raise _refuse("acknowledge the effect on the selected SNMP user and its receivers", "endpoint_impact_required")
    profile = find_profile("eos", TABLE, snapshot.firmware)
    if request.op == "delete":
        if request.changes or _referenced(snapshot, key):
            raise _refuse("delete takes empty changes and requires removing the user's trap receivers first")
        after, refs, tags = None, {}, {}
    else:
        changes = canonical_changes(profile, request.changes)
        after = changes.get("group")
        refs = {name: changes.get(name + "-ref") for name in SLOTS}
        if (not after or not all(refs.values()) or len(set(refs.values())) != len(SLOTS)
                or not any((match := GROUP_LINE.fullmatch(block.header)) and match[1] == after
                           for block in snapshot.blocks)):
            raise _refuse("select a configured v3 priv group and two distinct vault slots")
        bundle = load_bundle(
            access=host.execute.as_api(access),
            refs={name: (ref, profile.attributes[name + "-ref"]) for name, ref in refs.items()})
        try:
            bundle.check_public_values((key, after, request.reason, request.user_request, request.request_id,
                                        device.name, *refs.values(), *_commands(key, before, after, refs)))
        except fortios_secrets.SecretUnusable:
            raise _refuse("a public request field contains a vault value", fortios_secrets.VALUE_UNSUPPORTED) from None
        tags = bundle.tags(runtime.store.secret_tag_key())
        access.secret_bundle = bundle
    switch_id, version, stamp = maintenance._two_logins(access)
    if version != snapshot.firmware:
        raise _refuse("EOS changed release while planning the SNMP operation", UNVERIFIED)
    before_state = {"group": before, "switch_id": switch_id, "boot_timestamp": stamp,
                    "engine_id_sha256": _engine_tag(engine_id)}
    after_state = {"group": after}
    changes = _commands(key, before, after, refs)
    plan = maintenance._operation_plan(
        device, request, running, before_state, after_state, ["configure session", *changes, "commit timer"],
        [_remove(key, after)] if before is None else [], ["both SSH views corroborate the current user",
         "checks compare the localized authentication and privacy keys in memory during the timed session",
         "creating the first user or deleting the last can change the presence of the local engine ID"], RETURN,
    )
    plan["rest_sha256"] = _rest(snapshot, key)
    plan[VAULT] = {"refs": refs, "tags": tags}
    plan["plan_sha256"] = engine.plan_digest(plan)
    return plan


def validate_plan(plan):
    before, after = (plan["predicted"][side] for side in ("before", "after"))
    binding = plan.get(VAULT)
    key, op = plan["key"], plan["op"]
    if (plan["platform"] != "eos" or plan["table"] != TABLE or op not in ("create", "update", "delete")
            or not NAME.fullmatch(key) or not isinstance(before, dict) or not isinstance(after, dict)
            or set(before) != {"group", "switch_id", "boot_timestamp", "engine_id_sha256"} or set(after) != {"group"}
            or before["engine_id_sha256"] is not None and (not isinstance(before["engine_id_sha256"], str)
                   or not re.fullmatch(r"[a-f0-9]{64}", before["engine_id_sha256"]))
            or plan.get("safeguard_id") is not None
            or not isinstance(before["switch_id"], str) or not re.fullmatch(r"[a-f0-9]{64}", before["switch_id"])
            or type(before["boot_timestamp"]) not in (int, float) or before["boot_timestamp"] <= 0
            or not isinstance(binding, dict) or set(binding) != {"refs", "tags"}):
        raise _refuse("the EOS SNMP user journal is invalid", UNVERIFIED)
    old, new = before["group"], after["group"]
    refs, tags = binding["refs"], binding["tags"]
    slots = set() if op == "delete" else set(SLOTS)
    if (any(group is not None and (not isinstance(group, str) or not NAME.fullmatch(group)) for group in (old, new))
            or (old is None) != (op == "create") or (new is None) != (op == "delete")
            or old is not None and plan.get("endpoint_impact") != key
            or not all(isinstance(item, dict) and set(item) == slots for item in (refs, tags))
            or any(not isinstance(ref, str) or not fortios_secrets.REFERENCE.fullmatch(ref) for ref in refs.values())
            or len(set(refs.values())) != len(slots)
            or any(not isinstance(tag, str) or not re.fullmatch(r"[a-f0-9]{64}", tag) for tag in tags.values())
            or plan["commands"] != ["configure session", *_commands(key, old, new, refs), "commit timer"]
            or plan["inverse"] != ([_remove(key, new)] if old is None else [])):
        raise _refuse("the EOS SNMP user journal is inconsistent", UNVERIFIED)


def _localized(passphrase, engine_id):
    # RFC 3414 password-to-key localization with the SHA-256 hash for the USM SHA-2 auth protocol.
    raw = passphrase.encode("utf-8")
    repeated = (raw * (1048576 // len(raw) + 1))[:1048576]
    digest = hashlib.sha256(repeated).digest()
    return hashlib.sha256(digest + engine_id + digest).digest()


def _after(access, plan, spec):
    from . import eos
    from ..adapter import eos_maintenance as maintenance

    text = access.snapshot()
    snapshot = eos.load(text, plan["firmware"])
    key = plan["key"]
    expected = plan["predicted"]["after"]["group"]
    current = _read_user(access, snapshot, key)
    if _rest(snapshot, key) != plan["rest_sha256"] or (current[0] if current else None) != expected:
        raise _refuse("the selected EOS SNMP state or the surrounding configuration differs", UNVERIFIED)
    engine = _local_engine(snapshot)
    approved = plan["predicted"]["before"]["engine_id_sha256"]
    if approved is not None:
        if _engine_tag(engine) != approved:
            # cEOS can stop exposing its generated local ID after removing the last user.
            if (engine is not None or plan["op"] != "delete" or any(
                    block.header.startswith(("snmp-server user ", "snmp-server host ")) for block in snapshot.blocks)):
                raise _refuse("the configured local SNMP engine ID differs from the previous state", UNVERIFIED)
    elif engine is not None and (plan["op"] != "create" or current is None or engine != current[1][0]):
        raise _refuse("a new local SNMP engine ID does not match the created user", UNVERIFIED)
    if current:
        _, (engine_id, auth, priv) = current
        if engine is not None and engine_id != engine:
            raise _refuse("the selected user has another SNMP engine ID", UNVERIFIED)
        for slot, stored in zip(SLOTS, (auth, priv)):
            secret = spec.value(slot, plan[VAULT]["refs"][slot])
            if not compare_digest(_localized(secret, engine_id)[:len(stored)], stored):
                raise _refuse("the localized SNMPv3 keys did not match the approved vault slots", UNVERIFIED)
    return maintenance.config_hash(text)


def _same_boot(access, plan):
    from ..adapter import eos_maintenance as maintenance

    before = plan["predicted"]["before"]
    return maintenance._two_logins(access) == (before["switch_id"], plan["firmware"], before["boot_timestamp"])


def _settle(runtime, access, record):
    from ..adapter import eos_maintenance as maintenance, exec_eos

    execute = current_host(Role.ADMIN).execute

    plan, spec = record["plan"], execute.spec(record)
    label = exec_eos.safeguard_label(record["change_id"])
    try:
        data, state = maintenance._restore_session(label, access)
        if state in ("pending", "timer_active"):
            access.apply([f"configure session {label} abort"], spec)
            data, state = maintenance._restore_session(label, access)
        if not data.get("commitTimerSessionName") and _same_boot(access, plan):
            digest = maintenance.config_hash(access.snapshot())
            if state in (None, "aborted") and digest == plan["snapshot_sha256"]:
                maintenance._quiet(access)
                if maintenance._erase_inactive_session(access, spec, label):
                    return execute.finish(runtime, record, "reverted", "the original EOS SNMP configuration was verified")
            if (state in (None, "committed") and digest == record.get("eos_snmp_verified_hash")
                    and not maintenance._read(access, exec_eos.QUERY_DIFFS).strip()):
                if maintenance._erase_inactive_session(access, spec, label):
                    return execute.finish(runtime, record, "confirmed")
    except Exception:
        pass
    return execute.finish(runtime, record, "unknown", RETURN, reason_code=UNVERIFIED, block=True)


def apply(runtime, access, record):
    from ..adapter import eos_maintenance as maintenance, exec_eos

    execute = current_host(Role.ADMIN).execute

    plan, spec = record["plan"], execute.spec(record)
    label = exec_eos.safeguard_label(record["change_id"])
    try:
        _session_preflight(access)
        if not _same_boot(access, plan) or maintenance.config_hash(access.snapshot()) != plan["snapshot_sha256"]:
            raise _refuse("the device state changed since the approved preview", "plan_changed")
        commands = plan["commands"][1:-1]
        if refs := plan[VAULT]["refs"]:
            bundle = access.secret_bundle
            if bundle.tags(role_callback(runtime.store.secret_tag_key)()) != plan[VAULT]["tags"]:
                raise _refuse("the SNMP credentials changed since the approved preview", "plan_changed")
            spec = UserSpec(spec, {"commands": ["", commands[-1]], "secret_refs": refs}, bundle)
    except Exception as exc:
        code = exc.reason_codes[0] if isinstance(exc, Rejected) else UNVERIFIED
        return execute.finish(runtime, record, "rejected", "EOS SNMP preflight failed", reason_code=code)
    execute.step(runtime, record, "change_start")
    phase = "stage"
    try:
        steps = [f"configure session {label}", *commands, f"commit timer {maintenance.TIMER}"]
        if access.apply(steps, spec) != len(steps):
            raise _refuse("EOS did not acknowledge the SNMP user session", UNVERIFIED)
        phase = "timer readback"
        _, state = maintenance._restore_session(label, access)
        if state != "timer_active" or not _same_boot(access, plan):
            raise _refuse("the SNMP return timer could not be verified", UNVERIFIED)
        execute.step(runtime, record, "timer_readback")
        phase = "user and key readback"
        digest = _after(access, plan, spec)
        if maintenance._restore_session(label, access)[1] != "timer_active":
            raise _refuse("the SNMP return timer expired before confirmation", UNVERIFIED)
        record["eos_snmp_verified_hash"] = digest
        execute.step(runtime, record, "confirm_started")
        phase = "confirmation"
        access.apply([f"configure session {label} commit"], execute.spec(record))
        if (maintenance._restore_session(label, access)[0].get("commitTimerSessionName")
                or not _same_boot(access, plan) or _after(access, plan, spec) != digest):
            raise _refuse("the EOS SNMP user changed after confirmation", UNVERIFIED)
        access.apply(["write memory"], execute.spec(record))
    except Exception as exc:
        codes = ", ".join(getattr(exc, "reason_codes", ()))
        accepted = getattr(exc, "accepted_lines", None)
        detail = f"{phase}: {type(exc).__name__}"
        if codes:
            detail += f" ({codes})"
        if accepted is not None:
            detail += f", {accepted} lines acknowledged"
        execute.step(runtime, record, "eos_snmp_verification_failed", detail)
    return _settle(runtime, access, record)


def recover(runtime, access, record):
    execute = current_host(Role.ADMIN).execute

    if not any(step["step"] == "change_start" for step in record["steps"]):
        return execute.finish(runtime, record, "rejected", "interrupted before any mutation",
                               reason_code="interrupted_before_mutation")
    return _settle(runtime, access, record)
