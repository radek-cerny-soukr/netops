"""Cisco local identity rules used by the shared switch account workflow."""
from dataclasses import replace
import re

from netops_core.domain import Role
from netops_core.host import current_host

from . import cisco_management_auth as management, cisco_snmp_profile as snmp

USER = "local-account"
ROLE = "management-role"
AAA = "management-aaa"
TABLES = (USER, ROLE, AAA)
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
            or platform == "nxos" and table in (ROLE, AAA))


def secret_slot(platform, table, op):
    if op not in ("create", "update"):
        return None
    return cisco_accounts__secret_slot(platform, table)


def load(platform, text, firmware):
    from . import ios, nxos

    snapshot = (nxos if platform == "nxos" else ios).load(text, firmware)
    if platform != "nxos":
        snapshot.platform = platform
    return snapshot


def scope(snapshot, table, key):
    if table == ROLE:
        return [line for block in snapshot.blocks if block.header == "role name " + key
                for line in (block.header, *block.children)]
    prefix = "username " + key if table == USER else AAA_PREFIX
    return [line for line in snapshot.lines if (line == prefix or line.startswith(prefix + " "))
            and (table != AAA or not line.startswith(prefix + " fallback "))]


def read(platform, table, key, lines):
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
    if table == USER:
        if after is None:
            lines = ["no username " + key]
        else:
            slot = current_host(Role.ADMIN).secrets.placeholder(ref)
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


def normalize_login(platform, table, changes, *, undo, local_default):
    # A default local order has no configuration line. Preserve an explicit NX-OS order during undo.
    if table == AAA and (local_default or (platform == "nxos" and not undo)) and changes.get("login-method") == "local":
        changes["login-method"] = None


def require_identity(table, ref, after):
    if table == USER and (ref is None or not after):
        raise management.refuse("an account write requires a password slot and a privilege or role")
    if table == ROLE and not after:
        raise management.refuse("the role requires one permitted show command")


def omit_inverse(table, op, *, key_table):
    return (table == USER or key_table) and op != "create"


def default_state(table, state):
    return table == AAA and state == {}


def bind_sync(platform, table, snapshot, binding):
    if platform == "nxos" and table == USER and snmp.NX_SYNC_OFF not in snapshot.lines:
        binding["nxos_sync"] = True


def check_binding(plan, binding, with_secret, reference):
    keys = {"before", "ref", "tag"} if with_secret else {"before"}
    if "nxos_sync" in binding:
        if (binding["nxos_sync"] is not True or (plan["platform"], plan["table"]) != ("nxos", USER)
                or plan["op"] not in ("create", "delete")):
            raise management.refuse("invalid NX-OS account synchronization binding")
        keys.add("nxos_sync")
    if set(binding) != keys or any(not isinstance(value, str) or not re.fullmatch(
            reference if name == "ref" else r"[0-9a-f]{64}", value)
            for name, value in binding.items() if name != "nxos_sync"):
        raise management.refuse("invalid Cisco identity credential binding")


def synchronized_undo(plan):
    return bool(plan[FIELD].get("nxos_sync") and plan["op"] == "delete")


def check_target(plan, snapshot):
    if plan[FIELD].get("nxos_sync"):
        check_companion_config(companion_lines(snapshot.lines, plan["key"]), plan["key"], plan["predicted"]["after"])


def update_expected_names(expected, plan):
    if plan["table"] == USER:
        if plan["op"] == "create":
            expected.add(plan["key"])
        elif plan["op"] == "delete":
            expected.remove(plan["key"])


def secret_command(attribute, placeholder):
    return 'set %s "%s"' % (attribute, placeholder)


def plan_change(runtime, access, device, request, text, *, undo=False):
    return current_host(Role.ADMIN).admin_accounts.plan_change(runtime, access, device, request, text, undo=undo)


def scope_tag(key, lines):
    return current_host(Role.ADMIN).admin_accounts.scope_tag(key, lines)


def check_plan(plan):
    return current_host(Role.ADMIN).admin_accounts.check_plan(plan)


def verify_before(runtime, plan, text):
    return current_host(Role.ADMIN).admin_accounts.verify_before(runtime, plan, text)


def predicted_lines(plan):
    table, key = plan["table"], plan["key"]
    after = plan["predicted"]["after"]
    if not after:
        return []
    platform = plan["platform"]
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
    from .cisco_port_settings import _check_query

    platform, table, key = (plan[field] for field in ("platform", "table", "key"))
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
    from . import cisco_port_settings, ios, nxos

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
    return current_host(Role.ADMIN).admin_accounts.spec_for_write(access, spec, plan)


def observed_transition(adapter, access, device, plan, text):
    return current_host(Role.ADMIN).admin_accounts.observed_transition(adapter, access, device, plan, text)


def plan_start(runtime, adapter, access, device, record, plan, text):
    return current_host(Role.ADMIN).admin_accounts.plan_start(runtime, adapter, access, device, record, plan, text)


def plan_after(runtime, adapter, access, device, record, plan, text):
    return current_host(Role.ADMIN).admin_accounts.plan_after(runtime, adapter, access, device, record, plan, text)


def target_tag(runtime, plan, text):
    return current_host(Role.ADMIN).admin_accounts.target_tag(runtime, plan, text)


def matches_after(runtime, adapter, access, device, record, plan, text):
    return current_host(Role.ADMIN).admin_accounts.matches_after(runtime, adapter, access, device, record, plan, text)


def inventory(device, baseline):
    if baseline and (binding := baseline.get("cisco_inventory")) is not None:
        if binding["configured"] != sorted(device.accounts):
            raise management.refuse("the configured Cisco account inventory changed since enrollment")
        return binding["names"]
    return sorted(device.accounts)


def transition(runtime, device, baseline, fingerprint, names_now=None):
    return current_host(Role.ADMIN).admin_accounts.transition(runtime, device, baseline, fingerprint, names_now)


def save_inventory(device, baseline, observed, *, save_baseline):
    """Keep the original enrollment anchor across successive account changes."""
    anchor = (baseline.get("cisco_inventory") or {}).get("enrolled_accounts", baseline["accounts"])
    save_baseline(device.name, observed["accounts"],
                  cisco_inventory={"names": observed["names"], "configured": sorted(device.accounts),
                                   "enrolled_accounts": anchor})


def finalize(runtime, device, observed):
    return current_host(Role.ADMIN).admin_accounts.finalize(runtime, device, observed)


# The shared dispatcher uses the same hook names as EOS. The layer also
# exposes the original single-platform signatures to Cisco callers.
cisco_accounts__supports = supports
cisco_accounts__load = load
cisco_accounts__scope = scope
cisco_accounts__read = read
cisco_accounts__render = render
cisco_accounts__validate = validate


def cisco_accounts__secret_slot(platform, table):
    return SLOT if table == USER else None


def cisco_accounts__predicted_lines(platform, plan):
    return predicted_lines(plan)


def cisco_accounts__omit_scope(platform, lines, table, key):
    return omit_scope(lines, table, key, platform=platform)


def cisco_accounts__observe(platform, access, plan):
    return observe(access, plan)


def cisco_accounts__fresh_subject(access, spec, plan, text, binding):
    return fresh_subject(access, spec, plan, text)
