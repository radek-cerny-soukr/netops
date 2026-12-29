"""Account planning, verification and enrollment shared by Cisco and EOS."""
from dataclasses import replace
import re

import netops_admin
from netops_admin import plugin_host


_cisco = plugin_host.cisco_layer("plan.cisco_accounts")
management = plugin_host.cisco_layer("plan.cisco_management_auth")
snmp = plugin_host.cisco_layer("plan.cisco_snmp_profile")
_eos_accounts = plugin_host.family_layer("eos", "adapter.aacct")
_secret_exports = plugin_host.exports("fortios_secrets")
secrets = plugin_host._secret_services()

USER = _cisco.USER
ROLE = _cisco.ROLE
AAA = _cisco.AAA
TABLES = (*_cisco.TABLES, *_eos_accounts.cisco_accounts__TABLES)
FIELD = _cisco.FIELD


def supports(platform, table):
    return _cisco.cisco_accounts__supports(platform, table) or _eos_accounts.cisco_accounts__supports(platform, table)


def secret_slot(platform, table, op):
    if op not in ("create", "update"):
        return None
    if (slot := _eos_accounts.cisco_accounts__secret_slot(platform, table)) is not None:
        return slot
    return _cisco.cisco_accounts__secret_slot(platform, table)


def load(platform, text, firmware):
    result = _eos_accounts.cisco_accounts__load(platform, text, firmware)
    if result is not NotImplemented:
        return result
    return _cisco.cisco_accounts__load(platform, text, firmware)


def scope(snapshot, table, key):
    result = _eos_accounts.cisco_accounts__scope(snapshot, table, key)
    if result is not NotImplemented:
        return result
    return _cisco.cisco_accounts__scope(snapshot, table, key)


def read(platform, table, key, lines):
    result = _eos_accounts.cisco_accounts__read(platform, table, key, lines)
    if result is not NotImplemented:
        return result
    return _cisco.cisco_accounts__read(platform, table, key, lines)


def names(snapshot):
    return sorted({line.split()[1] for line in snapshot.lines if line.startswith("username ") and len(line.split()) >= 2})


def identity_scope(platform, snapshot, table, key):
    if platform == "eos":
        return scope(snapshot, table, key)
    return _cisco.identity_scope(platform, snapshot, table, key)


def render(platform, table, key, before, after, *, ref=None):
    result = _eos_accounts.cisco_accounts__render(platform, table, key, before, after, ref=ref)
    if result is not NotImplemented:
        return result
    return _cisco.cisco_accounts__render(platform, table, key, before, after, ref=ref)


def validate(access, device, snapshot, table, key, before, after, *, undo=False):
    result = _eos_accounts.cisco_accounts__validate(plugin_host.as_api(access), device, snapshot, table, key, before, after)
    if result is not NotImplemented:
        return result
    return _cisco.cisco_accounts__validate(plugin_host.as_api(access), device, snapshot, table, key, before, after, undo=undo)


def plan_change(runtime, access, device, request, text, *, undo=False):
    from netops_admin import engine
    from netops_admin.profiles import find_profile, firmware_support

    platform, table, key, op = device.platform, request.table, request.key, request.op
    snapshot = load(platform, text, device.firmware)
    profile = find_profile(platform, table, snapshot.firmware)
    if (op not in profile.ops or not profile.key_pattern.fullmatch(key)
            or _eos_accounts.unexpected_impact(platform, request)
            or any(key.casefold() == name.casefold() for name in device.protected.get(table, ()))):
        raise management.refuse("the Cisco identity target or operation is outside the profile")
    before_lines = scope(snapshot, table, key)
    before = read(platform, table, key, before_lines)
    _eos_accounts.cisco_accounts__plan_change(platform, before, request, key)
    if (before is None) != (op == "create"):
        raise management.refuse("the Cisco identity is already present or missing")
    changes = engine.canonical_changes(profile, request.changes)
    normalize_local = _eos_accounts.normalize_local(platform) or (platform == "nxos" and not undo)
    if table == AAA and normalize_local and changes.get("login-method") == "local":
        # EOS and NX-OS omit the default local authentication order.
        changes["login-method"] = None
    slot = secret_slot(platform, table, op)
    ref = changes.pop(slot + "-ref", None) if slot else None
    if op == "delete":
        if request.changes:
            raise management.refuse("Cisco identity deletion takes empty changes")
        after = None
    else:
        after = dict(before or {})
        for name, value in changes.items():
            if value is None:
                after.pop(name, None)
            else:
                after[name] = value
        _eos_accounts.require_key_ref(table, ref)
        if table == USER and (ref is None or not after):
            raise management.refuse("an account write requires a password slot and a privilege or role")
        if table == ROLE and not after:
            raise management.refuse("the role requires one permitted show command")
        if after == before and not ref:
            raise management.refuse("the Cisco identity already has the requested state")
    validate(access, device, snapshot, table, key, before, after, undo=undo)
    commands = render(platform, table, key, before, after, ref=ref)
    inverse = ([] if (table == USER or _eos_accounts.cisco_accounts__check_plan(table)) and op != "create"
               else render(platform, table, key, after, before))
    rest = snapshot.rest_digest(table, key)
    tag_key = runtime.store.secret_tag_key()
    binding = {"before": scope_tag(tag_key, identity_scope(platform, snapshot, table, key))}
    if platform == "nxos" and table == USER and snmp.NX_SYNC_OFF not in snapshot.lines:
        binding["nxos_sync"] = True
    if ref:
        bundle = secrets.load(
            access=plugin_host.as_api(access), refs={slot: (ref, profile.attributes[slot + "-ref"])})
        try:
            bundle.check_public_values((key, device.name, request.request_id, request.reason, request.user_request, ref, *commands))
        except secrets.SecretUnusable:
            raise management.refuse("a public field contains the loaded password") from None
        binding.update(ref=ref, tag=bundle.tags(tag_key)[slot])
        access.secret_bundle = bundle
    plan = {
        "format": engine.PLAN_FORMAT, "admin_version": netops_admin.__version__, "platform": platform,
        "firmware": snapshot.firmware, "firmware_support": firmware_support(profile, snapshot.firmware),
        "table": table, "op": op, "key": key, "device": device.name, "request_id": request.request_id,
        "request_sha256": request.fingerprint(), "reason_characters": len(request.reason),
        "user_request_characters": len(request.user_request), "snapshot_sha256": rest, "rest_sha256": rest,
        "prechecks": ["the selected scope and its existing credential are bound without publishing the credential"],
        "commands": commands, "inverse": inverse, "safeguard_id": None,
        "predicted": {"before": before, "after": after}, "ignored_attributes": [], "inverse_identity_changes": [],
        "rollback_evidence": profile.rollback_evidence, FIELD: binding,
        **({"endpoint_impact": request.endpoint_impact} if request.endpoint_impact else {}),
    }
    plan["plan_sha256"] = engine.plan_digest(plan)
    return plan


def scope_tag(key, lines):
    return _secret_exports.value_tag(key, "cisco-account-scope", "\n".join(lines))


def check_plan(plan):
    supported = supports(plan["platform"], plan["table"])
    if not supported and FIELD not in plan:
        return
    binding = plan.get(FIELD)
    if not supported or not isinstance(binding, dict):
        raise management.refuse("invalid Cisco identity plan")
    with_secret = secret_slot(plan["platform"], plan["table"], plan["op"]) is not None
    keys = {"before", "ref", "tag"} if with_secret else {"before"}
    if "nxos_sync" in binding:
        if (binding["nxos_sync"] is not True or (plan["platform"], plan["table"]) != ("nxos", USER)
                or plan["op"] not in ("create", "delete")):
            raise management.refuse("invalid NX-OS account synchronization binding")
        keys.add("nxos_sync")
    if set(binding) != keys or any(not isinstance(value, str) or not re.fullmatch(
            secrets.REFERENCE if name == "ref" else r"[0-9a-f]{64}", value)
            for name, value in binding.items() if name != "nxos_sync"):
        raise management.refuse("invalid Cisco identity credential binding")
    from netops_admin.profiles import find_profile

    platform, table, key, op = (plan[field] for field in ("platform", "table", "key", "op"))
    profile = find_profile(platform, table, plan["firmware"])
    fields = {name: attribute for name, attribute in profile.attributes.items() if attribute.type != "secret-ref"}
    before, after = (plan["predicted"][side] for side in ("before", "after"))
    if (op not in profile.ops or not profile.key_pattern.fullmatch(key) or (before is None) != (op == "create")
            or (after is None) != (op == "delete") or (before == after and not with_secret)):
        raise management.refuse("invalid Cisco identity operation")
    for state in (before, after):
        if state is None or table == AAA and state == {}:
            continue
        if set(state) != set(fields) or any(not isinstance(value, str) or not fields[name].pattern.fullmatch(value)
                                           for name, value in state.items()):
            raise management.refuse("invalid Cisco identity state")
    inverse = ([] if (table == USER or _eos_accounts.cisco_accounts__check_plan(table)) and op != "create"
               else render(platform, table, key, after, before))
    if plan["commands"] != render(platform, table, key, before, after, ref=binding.get("ref")) or plan["inverse"] != inverse:
        raise management.refuse("invalid Cisco identity command scope")


def verify_before(runtime, plan, text):
    snapshot = load(plan["platform"], text.decode(), plan["firmware"])
    lines = identity_scope(plan["platform"], snapshot, plan["table"], plan["key"])
    return scope_tag(runtime.store.secret_tag_key(), lines) == plan[FIELD]["before"]


def predicted_lines(plan):
    table, key = plan["table"], plan["key"]
    after = plan["predicted"]["after"]
    if not after:
        return []
    platform = plan["platform"]
    result = _eos_accounts.cisco_accounts__predicted_lines(platform, plan)
    if result is not NotImplemented:
        return result
    return _cisco.cisco_accounts__predicted_lines(platform, plan)


def omit_scope(lines, table, key, *, platform=None):
    result = _eos_accounts.cisco_accounts__omit_scope(platform, lines, table, key)
    if result is not NotImplemented:
        return result
    return _cisco.cisco_accounts__omit_scope(platform, lines, table, key)


def observe(access, plan):
    platform, table, key = (plan[field] for field in ("platform", "table", "key"))
    result = _eos_accounts.cisco_accounts__observe(platform, plugin_host.as_api(access), plan)
    if result is not NotImplemented:
        return result
    return _cisco.cisco_accounts__observe(platform, plugin_host.as_api(access), plan)


def fresh_check(access, platform):
    return _cisco.fresh_check(plugin_host.as_api(access), platform)


def fresh_subject(access, spec, plan, text):
    binding = plan[FIELD]
    if "ref" not in binding:
        return
    result = _eos_accounts.cisco_accounts__fresh_subject(plugin_host.as_api(access), spec, plan, text, binding)
    if result is not NotImplemented:
        return result
    return _cisco.cisco_accounts__fresh_subject(plugin_host.as_api(access), spec, plan, text, binding)


class UserSpec:
    """Resolve the approved slots only while typing the single sensitive command."""

    sensitive_answers = True

    def __init__(self, base, plan, bundle):
        self.base = base
        self.plan = plan
        self.bundle = bundle

    def __getattr__(self, name):
        return getattr(self.base, name)

    def value(self, attribute, ref):
        placeholder = secrets.placeholder

        return self.bundle.resolve('set %s "%s"' % (attribute, placeholder(ref))).split('"', 2)[1]

    def resolve(self, line, _access):
        placeholder = secrets.placeholder

        if line != self.plan["commands"][1]:
            return line
        for attribute, ref in self.plan["secret_refs"].items():
            slot = placeholder(ref)
            line = line.replace(slot, self.value(attribute, ref), 1)
        return line


def spec_for_write(access, spec, plan):
    binding = plan[FIELD]
    if "ref" not in binding:
        return _cisco.spec_for_write(plugin_host.as_api(access), spec, plan)
    slot = secret_slot(plan["platform"], plan["table"], plan["op"])
    return UserSpec(spec, {**plan, "secret_refs": {slot: binding["ref"]}}, access.secret_bundle)


def observed_transition(adapter, access, device, plan, text):
    present = names(load(device.platform, text, plan["firmware"]))
    if not {access.credential.login, access.check_credential.login} <= set(present):
        raise management.refuse("the enrolled write and check accounts must remain present")
    return {"accounts": adapter.accounts_check(access, replace(device, accounts=tuple(present)), text), "names": present}


def plan_start(runtime, adapter, access, device, record, plan, text):
    observed = observed_transition(adapter, access, device, plan, text)
    if observed["accounts"] != record["accounts"] or not verify_before(runtime, plan, text.encode()):
        raise management.refuse("the Cisco account configuration changed before the write")
    current = load(device.platform, text, plan["firmware"])
    validate(access, device, current, plan["table"], plan["key"], *(
        plan["predicted"][side] for side in ("before", "after")),
        undo=bool(plan[FIELD].get("nxos_sync") and plan["op"] == "delete"))
    record["cisco_before"] = {**observed, "configured": sorted(device.accounts)}


def plan_after(runtime, adapter, access, device, record, plan, text):
    observed = observed_transition(adapter, access, device, plan, text)
    expected_names = set(record["cisco_before"]["names"])
    if plan["table"] == USER:
        if plan["op"] == "create":
            expected_names.add(plan["key"])
        elif plan["op"] == "delete":
            expected_names.remove(plan["key"])
    if expected_names != set(observed["names"]):
        raise management.refuse("the Cisco account inventory changed outside the selected account")
    observed["target"] = target_tag(runtime, plan, text)
    return observed


def target_tag(runtime, plan, text):
    snapshot = load(plan["platform"], text, plan["firmware"])
    if plan[FIELD].get("nxos_sync"):
        _cisco.check_companion_config(
            _cisco.companion_lines(snapshot.lines, plan["key"]), plan["key"], plan["predicted"]["after"])
    lines = identity_scope(plan["platform"], snapshot, plan["table"], plan["key"])
    return scope_tag(runtime.store.secret_tag_key(), lines)


def matches_after(runtime, adapter, access, device, record, plan, text):
    return record.get("cisco_after") == plan_after(runtime, adapter, access, device, record, plan, text)


def inventory(device, baseline):
    if baseline and (binding := baseline.get("cisco_inventory")) is not None:
        if binding["configured"] != sorted(device.accounts):
            raise management.refuse("the configured Cisco account inventory changed since enrollment")
        return binding["names"]
    return sorted(device.accounts)


def transition(runtime, device, baseline, fingerprint, names_now=None):
    if not baseline:
        return None
    expected = {"accounts": baseline["accounts"], "names": inventory(device, baseline),
                "configured": sorted(device.accounts)}
    matches = [record["cisco_after"] for record in runtime.store.records()
               if record["device"] == device.name and record.get("result") == "confirmed"
               and record.get("cisco_before") == expected and {"cisco_management_login_verified", "confirm_start"} <=
               {step["step"] for step in record.get("steps", [])}
               and (record.get("cisco_after") or {}).get("accounts") == fingerprint
               and (names_now is None or record["cisco_after"]["names"] == names_now)]
    return matches[0] if len(matches) == 1 else None


def finalize(runtime, device, observed):
    baseline = runtime.store.baseline_document(device.name)
    anchor = (baseline.get("cisco_inventory") or {}).get("enrolled_accounts", baseline["accounts"])
    runtime.store.save_baseline(device.name, observed["accounts"],
                                cisco_inventory={"names": observed["names"], "configured": sorted(device.accounts),
                                                 "enrolled_accounts": anchor})


plugin_host.family_layer("eos", "plan.eos_identity").bind_accounts(
    placeholder_for=secrets.placeholder, slot=secret_slot, write_spec=spec_for_write)
