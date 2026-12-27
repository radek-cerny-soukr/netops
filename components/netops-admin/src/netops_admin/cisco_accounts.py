"""Cisco local identity changes under the platform's timed configuration return."""
from dataclasses import replace
import re

from netops_admin import plugin_host
import netops_admin
from netops_admin import cisco_management_auth as management, cisco_snmp_profile as snmp
_eos_accounts = plugin_host.family_layer("eos", "adapter.aacct")
fortios_secrets = plugin_host.exports("fortios_secrets")

USER = "local-account"
ROLE = "management-role"
AAA = "management-aaa"
TABLES = (USER, ROLE, AAA, *_eos_accounts.cisco_accounts__TABLES)
SLOT = "password"
FIELD = "cisco_account"
AAA_PREFIX = "aaa authentication login default"
AAA_CONSOLE = "aaa authentication login console"
AAA_METHOD = re.compile(r"(?:local|group " + management.NAME.pattern + r")")
ROLE_RULE = re.compile(r"show(?: [A-Za-z0-9_-]+){1,12}")
PRIVILEGE = re.compile(r"(?:[0-9]|1[0-5])")
IOS_USER = re.compile(r"(?:privilege (" + PRIVILEGE.pattern + r") )?secret [589] \S+")
NX_USER = re.compile(r"password [5689] \S+ +role (" + management.NAME.pattern + r")")
NX_DEFAULT_PASSPHRASE = re.compile(r"passphrase +lifetime 99999 warntime 14 gracetime 3")
NX_ROLES = {"network-admin", "network-operator"}
NX_COMPANION = re.compile(r"snmp-server user (\S+) (\S+) auth md5 \S+ priv \S+ localizedV2key")


def supports(platform, table):
    return (platform in ("ios", "iosxe", "nxos") and table == USER
            or platform == "nxos" and table in (ROLE, AAA)
            or _eos_accounts.cisco_accounts__supports(platform, table))


def secret_slot(platform, table, op):
    if op not in ("create", "update"):
        return None
    if (slot := _eos_accounts.cisco_accounts__secret_slot(platform, table)) is not None:
        return slot
    return SLOT if table == USER else None


def load(platform, text, firmware):
    from netops_admin import ios, nxos

    result = _eos_accounts.cisco_accounts__load(platform, text, firmware)
    if result is not NotImplemented:
        return result

    snapshot = (nxos if platform == "nxos" else ios).load(text, firmware)
    if platform != "nxos":
        snapshot.platform = platform
    return snapshot


def scope(snapshot, table, key):
    result = _eos_accounts.cisco_accounts__scope(snapshot, table, key)
    if result is not NotImplemented:
        return result
    if table == ROLE:
        return [line for block in snapshot.blocks if block.header == "role name " + key
                for line in (block.header, *block.children)]
    prefix = "username " + key if table == USER else AAA_PREFIX
    return [line for line in snapshot.lines if (line == prefix or line.startswith(prefix + " "))
            and (table != AAA or not line.startswith(prefix + " fallback "))]


def read(platform, table, key, lines):
    result = _eos_accounts.cisco_accounts__read(platform, table, key, lines)
    if result is not NotImplemented:
        return result
    if table == AAA:
        if not lines:
            return {}
        method = lines[0].removeprefix(AAA_PREFIX + " ")
        if len(lines) == 1 and AAA_METHOD.fullmatch(method):
            return {"login-method": method}
    elif not lines:
        return None
    elif table == ROLE:
        if lines[0] == "role name " + key and len(lines) == 2:
            command = lines[1].strip().removeprefix("rule 1 permit command ")
            if lines[1].strip() == "rule 1 permit command " + command and ROLE_RULE.fullmatch(command):
                return {"permit-command": command}
    else:
        nx = platform == "nxos"
        prefix = "username " + key + " "
        fields = [line[len(prefix):] for line in lines if line.startswith(prefix)]
        if len(fields) == len(lines):
            if nx and len(fields) == 2:
                fields = [field for field in fields if not NX_DEFAULT_PASSPHRASE.fullmatch(field)]
            pattern = NX_USER if nx else IOS_USER
            if len(fields) == 1 and (parsed := pattern.fullmatch(fields[0])):
                return {"role" if nx else "privilege": parsed[1] or "1"}
    raise management.refuse("the selected Cisco identity has unsupported or ambiguous configuration")


def names(snapshot):
    return sorted({line.split()[1] for line in snapshot.lines if line.startswith("username ") and len(line.split()) >= 2})


def companion_lines(lines, key):
    prefix = "snmp-server user " + key.casefold()
    return [line for line in lines if line.casefold() == prefix or line.casefold().startswith(prefix + " ")]


def identity_scope(platform, snapshot, table, key):
    lines = scope(snapshot, table, key)
    if platform == "nxos" and table == USER:
        lines += companion_lines(snapshot.lines, key)
    return lines


def verify_companion(access, key, state):
    text = snmp._read_users(access, "nxos", "show snmp user", check=True)
    local, marker, remote = text.partition("NOTIFICATION TARGET USERS")
    if (not marker or not re.search(r"^\s*SNMP USERS\s*$", local, re.M)
            or not re.search(r"^\s*User\s+Auth\s+Priv\(enforce\)\s+Groups", local, re.M)
            or not re.search(r"^\s*User\s+Auth\s+Priv\s*$", remote, re.M)):
        raise management.refuse("the NX-OS SNMP user inventory is incomplete")

    def matching(section):
        return [fields for line in section.splitlines() if (fields := line.split())
                and fields[0].casefold() == key.casefold()]

    expected = [[key, "md5", "des(no)", state["role"]]] if state is not None else []
    if matching(remote) or matching(local) != expected:
        raise management.refuse("the NX-OS SNMP companion does not match the local user")


def render(platform, table, key, before, after, *, ref=None):
    result = _eos_accounts.cisco_accounts__render(platform, table, key, before, after, ref=ref)
    if result is not NotImplemented:
        return result
    if table == USER:
        if after is None:
            lines = ["no username " + key]
        else:
            slot = fortios_secrets.placeholder(ref)
            if platform == "nxos":
                lines = [f"username {key} password 0 {slot} role {after['role']}"]
                if before and before["role"] != after["role"]:
                    lines.append(f"no username {key} role {before['role']}")
            else:
                lines = [f"username {key} privilege {after['privilege']} secret 0 {slot}"]
    elif table == ROLE:
        if after is None:
            lines = ["no role name " + key]
        else:
            lines = ["role name " + key, *(["no rule 1"] if before else []),
                     "rule 1 permit command " + after["permit-command"]]
    else:
        lines = [AAA_PREFIX + " " + after["login-method"] if after else "no " + AAA_PREFIX + " " + before["login-method"]]
    return ["configure terminal", *lines, "end"]


def validate(access, device, snapshot, table, key, before, after, *, undo=False):
    result = _eos_accounts.cisco_accounts__validate(plugin_host.as_api(access), device, snapshot, table, key, before, after)
    if result is not NotImplemented:
        return result
    if table == USER:
        logins = [getattr(getattr(access, name, None), "login", None) for name in ("credential", "check_credential")]
        if not all(logins) or key.casefold() in ({name.casefold() for name in logins} | {"admin"}):
            raise management.refuse("the write account, check account and built-in admin account are protected")
        if any(name.casefold() == key.casefold() and name != key for name in names(snapshot)):
            raise management.refuse("the selected account name has an ambiguous spelling")
        if device.platform == "nxos":
            if after and (role := after["role"]) not in NX_ROLES and not scope(snapshot, ROLE, role):
                raise management.refuse("the selected NX-OS role does not exist")
            companions = companion_lines(snapshot.lines, key)
            if snmp.NX_SYNC_OFF not in snapshot.lines:
                if before is not None and (not undo or after is not None):
                    raise management.refuse("updating synchronized NX-OS accounts requires SNMP and AAA synchronization disabled")
                if before is not None:
                    check_companion_config(companions, key, before)
                elif companions:
                    raise management.refuse("the name is also configured as an SNMP user")
                verify_companion(access, key, before)
            elif companions:
                raise management.refuse("the name is also configured as an SNMP user")
    elif table == ROLE:
        if (key.casefold() in NX_ROLES or re.fullmatch(r"vdc-(?:admin|operator)|priv-[0-9]+", key, re.I)
                or any(key.casefold() in line.casefold().split()[2:] for line in snapshot.lines
                       if line.startswith(("username ", "snmp-server user ", "aaa ")))):
            raise management.refuse("the role is built in or assigned to a user or AAA policy")
    else:
        if "no aaa authentication login default fallback error local" in snapshot.lines:
            raise management.refuse("the NX-OS default login must retain its local fallback")
        for state in (before, after):
            if (method := (state or {}).get("login-method", "local")).startswith("group "):
                console = [line for line in snapshot.lines if line.startswith(AAA_CONSOLE + " ")
                           and not line.startswith(AAA_CONSOLE + " fallback ")]
                if console not in ([], [AAA_CONSOLE + " local"]):
                    raise management.refuse("remote default login requires a local console policy")
                group = method.removeprefix("group ")
                if not any(block.header in ("aaa group server radius " + group, "aaa group server tacacs+ " + group)
                           and any(item.strip().startswith("server ") for item in block.children)
                           for block in snapshot.blocks):
                    raise management.refuse("the default login requires an existing AAA group with a server")


def check_companion_config(lines, key, state):
    if state is None and not lines:
        return
    if state is not None and len(lines) == 1 and (entry := NX_COMPANION.fullmatch(lines[0])):
        if entry.groups() == (key, state["role"]):
            return
    raise management.refuse("the NX-OS SNMP companion configuration is ambiguous or has changed")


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
        bundle = plugin_host.plugin_call(
            "secret_bundle.load", "fortios", dict(access=plugin_host.as_api(access),
            refs={slot: (ref, profile.attributes[slot + "-ref"])}))
        try:
            bundle.check_public_values((key, device.name, request.request_id, request.reason, request.user_request, ref, *commands))
        except fortios_secrets.SecretUnusable:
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
    return fortios_secrets.value_tag(key, "cisco-account-scope", "\n".join(lines))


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
            fortios_secrets.REFERENCE if name == "ref" else r"[0-9a-f]{64}", value)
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
    if table == USER:
        # Auditor rules need the account and privilege, never the vault value.
        if platform == "nxos":
            lines = [f"username {key} password 5 <redacted> role {after['role']}"]
            if plan.get(FIELD, {}).get("nxos_sync"):
                lines.append(f"snmp-server user {key} {after['role']} auth md5 <redacted> priv <redacted> localizedV2key")
            return lines
        return [f"username {key} privilege {after['privilege']} secret 9 <redacted>"]
    if table == ROLE:
        return ["role name " + key, "  rule 1 permit command " + after["permit-command"]]
    return [AAA_PREFIX + " " + after["login-method"]]


def omit_scope(lines, table, key, *, platform=None):
    result = _eos_accounts.cisco_accounts__omit_scope(platform, lines, table, key)
    if result is not NotImplemented:
        return result
    prefix = {USER: "username " + key, ROLE: "role name " + key, AAA: AAA_PREFIX}[table]
    kept, in_role = [], False
    for line in lines:
        if table == ROLE:
            if not line.startswith(" "):
                in_role = line == prefix
            omit = in_role
        else:
            omit = (line == prefix or line.startswith(prefix + " ")) and (
                table != AAA or not line.startswith(prefix + " fallback "))
        if not omit:
            kept.append(line)
    if platform == "nxos" and table == USER:
        derived = set(companion_lines(kept, key))
        return [line for line in kept if line not in derived]
    return kept


def observe(access, plan):
    from netops_admin.cisco_port_settings import _check_query

    platform, table, key = (plan[field] for field in ("platform", "table", "key"))
    result = _eos_accounts.cisco_accounts__observe(platform, plugin_host.as_api(access), plan)
    if result is not NotImplemented:
        return result
    if table == ROLE:
        pattern = f"^hostname |^role name {key}$"
        text = _check_query(access, platform, f'show running-config | section "{pattern}"')
    else:
        prefix = "username " + key if table == USER else AAA_PREFIX
        expression = (f"^hostname |^{prefix} (local|group)( |$)" if table == AAA
                      else f"^hostname |^{prefix}( |$)")
        if platform == "nxos":
            expression = '"' + expression + '"'
        text = _check_query(access, platform, "show running-config | include " + expression)
    rows = [line.rstrip() for line in text.splitlines() if line.strip()]
    hosts = [row for row in rows if re.fullmatch(r"hostname \S+", row)]
    if len(hosts) != 1:
        raise management.refuse("the scoped Cisco identity readback is incomplete")
    lines = [row for row in rows if row != hosts[0]]
    state = read(platform, table, key, lines)
    if plan.get(FIELD, {}).get("nxos_sync"):
        verify_companion(access, key, state)
    return state


def fresh_check(access, platform):
    # These methods open fresh SSH exec sessions with the pinned check identity.
    login = access.check_credential.login
    if platform == "nxos":
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", login):
            raise management.refuse("the check login cannot be verified")
        rc, answer = access.check_query_status("show user-account " + login)
        valid = bool(management.nxos_login_roles(answer, login))
    else:
        rc, answer = access.check_query_status("show privilege")
        valid = bool(re.fullmatch(r"Current privilege level is (?:[0-9]|1[0-5])", answer.strip()))
    if rc or not valid:
        raise management.refuse("a new SSH session could not verify the check identity")


def fresh_subject(access, spec, plan, text):
    binding = plan[FIELD]
    if "ref" not in binding:
        return
    result = _eos_accounts.cisco_accounts__fresh_subject(plugin_host.as_api(access), spec, plan, text, binding)
    if result is not NotImplemented:
        return result
    from netops_admin import cisco_port_settings, ios, nxos

    platform = plan["platform"]
    state = plan["predicted"]["after"]
    if platform == "nxos":
        role = state["role"]
        rules = scope(load(platform, text, plan["firmware"]), ROLE, role)
        command = "show clock" if role in NX_ROLES else read(platform, ROLE, role, rules)["permit-command"]
    else:
        command = "help" if state["privilege"] == "0" else "show privilege"
    password = spec_for_write(access, spec, plan).value(SLOT, binding["ref"])
    rc, answer = access.cisco_password_query(plan["key"], password, command)
    if (rc or not answer.strip() or cisco_port_settings.INCOMPLETE.search(answer)
            or (nxos.cli_error("\n" + answer) if platform == "nxos"
                else ios.refused(answer) or (command == "show privilege"
                                             and answer.strip() != "Current privilege level is " + state["privilege"]))):
        raise management.refuse("a new SSH session could not verify the changed local account")


def spec_for_write(access, spec, plan):
    binding = plan[FIELD]
    if "ref" not in binding:
        if plan["platform"] in ("ios", "iosxe") and plan["table"] == USER and plan["op"] == "delete":
            return replace(spec, command_confirmation=(plan["commands"][1], b"[confirm]"))
        return spec
    slot = secret_slot(plan["platform"], plan["table"], plan["op"])
    return snmp.UserSpec(spec, {**plan, "secret_refs": {slot: binding["ref"]}}, access.secret_bundle)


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
        check_companion_config(companion_lines(snapshot.lines, plan["key"]), plan["key"], plan["predicted"]["after"])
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
    placeholder_for=fortios_secrets.placeholder, slot=secret_slot, write_spec=spec_for_write)
