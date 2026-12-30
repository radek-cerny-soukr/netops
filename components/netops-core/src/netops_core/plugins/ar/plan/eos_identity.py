"""EOS local identities, restricted command roles, SSH keys and login order."""
from base64 import b64decode
import re

from collections.abc import Callable

from netops_core.api import Rejected
from netops_core.host import role_callback


placeholder: Callable
secret_slot: Callable
spec_for_write: Callable


def bind_accounts(*, placeholder_for: Callable, slot: Callable, write_spec: Callable) -> None:
    """Bind the host's shared account functions when assembling the Admin adapter."""
    global placeholder, secret_slot, spec_for_write
    placeholder = role_callback(placeholder_for)
    secret_slot = role_callback(slot)
    spec_for_write = role_callback(write_spec)



USER = "local-account"
ROLE = "management-role"
AAA = "management-aaa"
KEY = "account-ssh-key"
TABLES = (USER, ROLE, AAA, KEY)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
ROLE_RULE = re.compile(r"show(?: [A-Za-z0-9_-]+){1,5}")
AUTH = "aaa authentication login default"
LOCAL_CONSOLE = "aaa authentication login console local"
METHOD = re.compile(r"local|group (?:" + NAME.pattern + r"|tacacs\+) local")
BUILTIN_GROUPS = {"radius": "radius-server host ", "tacacs+": "tacacs-server host "}
BUILTIN_ROLES = {"network-admin", "network-operator"}
PUBLIC_SLOT = "public-key"
PUBLIC_KEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]{68}")
SSH_BLOB = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
LOGIN = re.compile(r"(?:privilege (\d{1,2}) )?(?:role (" + NAME.pattern +
                   r") )?secret (?:5|8|9|sha512) \S+")
KEY_LINE = "ssh-key "
USER_ROLE = re.compile(r"username \S+ (?:privilege \d{1,2} )?role (" + NAME.pattern + r")(?: |$)")
AAA_ROLE = re.compile(r"aaa authorization policy local default-role (" + NAME.pattern + r")$")


def refuse(message, code="eos_identity_scope"):
    return Rejected([message], reason_codes=[code])


def owned(table, key, line):
    if table == ROLE:
        return line == "role " + key
    if table == AAA:
        return line == AUTH or line.startswith(AUTH + " ") or line.startswith("no " + AUTH + " ")
    prefix = "username " + key + " "
    if not line.startswith(prefix):
        return False
    return line.startswith(prefix + KEY_LINE) == (table == KEY)


def uses_local_scope(platform):
    """EOS binds only the selected account, role, login order or SSH key."""
    return platform == "eos"


def scope(snapshot, table, key):
    return [line for block in snapshot.blocks if owned(table, key, block.header)
            for line in (block.header, *block.children)]


def public_key(value):
    if not isinstance(value, str) or not PUBLIC_KEY.fullmatch(value):
        return False
    raw = b64decode(value.split()[1])
    return len(raw) == len(SSH_BLOB) + 32 and raw.startswith(SSH_BLOB)


def read(table, key, lines):
    if table == AAA:
        if not lines:
            return {}
        method = lines[0].removeprefix(AUTH + " ")
        if len(lines) == 1 and METHOD.fullmatch(method):
            return {"login-method": method}
    elif not lines:
        return None
    elif table == ROLE:
        if len(lines) == 2 and lines[0] == "role " + key and lines[1].startswith("   10 permit command "):
            command = lines[1].removeprefix("   10 permit command ")
            if ROLE_RULE.fullmatch(command):
                return {"permit-command": command}
    elif table == KEY:
        if len(lines) == 1 and public_key(lines[0].removeprefix("username " + key + " " + KEY_LINE)):
            return {}
    elif len(lines) == 1:
        if match := LOGIN.fullmatch(lines[0].removeprefix("username " + key + " ")):
            privilege, role = match[1] or "1", match[2] or "network-operator"
            if privilege in {"1", "15"}:
                return {"privilege": privilege, "role": role}
    raise refuse("the EOS account, role or login statement is unsupported or ambiguous")


def omit(lines, table, key):
    skipping = False
    for line in lines:
        if not line.startswith(" "):
            skipping = owned(table, key, line)
        if not skipping:
            yield line


def render(table, key, before, after, *, ref=None):
    if table == USER:
        line = (f"username {key} privilege {after['privilege']} role {after['role']} secret 0 {placeholder(ref)}"
                if after is not None else "no username " + key)
        lines = [line]
    elif table == KEY:
        line = (f"username {key} ssh-key {placeholder(ref)}" if after is not None else f"no username {key} ssh-key")
        lines = [line]
    elif table == ROLE:
        if after is None:
            lines = ["no role " + key]
        else:
            lines = ["role " + key, "10 permit command " + after["permit-command"], "exit"]
    else:
        lines = [AUTH + " " + after["login-method"] if after else "no " + AUTH]
    return ["configure terminal", *lines, "end"]


def validate(access, device, snapshot, table, key, before, after):
    logins = {getattr(getattr(access, name, None), "login", "")
              for name in ("credential", "check_credential")}
    if "" in logins or len(logins) != 2:
        raise refuse("the two enrolled SSH identities are required")
    if table in (USER, KEY):
        names = {line.split()[1] for line in snapshot.lines if line.startswith("username ")}
        if key.casefold() in ({name.casefold() for name in logins} | {"admin"}):
            raise refuse("the enrolled writer, check account and built-in admin account are protected")
        if any(name.casefold() == key.casefold() and name != key for name in names):
            raise refuse("the account name has an ambiguous spelling")
        if table == KEY:
            if key not in names or not scope(snapshot, USER, key):
                raise refuse("configure the local account before managing its primary SSH key")
        elif after is None and scope(snapshot, KEY, key):
            raise refuse("remove the account's primary SSH key before deleting the account")
        elif after is not None:
            if set(after) != {"privilege", "role"}:
                raise refuse("an EOS account needs both a privilege and a role")
            role = after["role"]
            if role not in BUILTIN_ROLES and (not role or not read(ROLE, role, scope(snapshot, ROLE, role))):
                raise refuse("the EOS role must exist and have a supported command rule")
    elif table == ROLE:
        assigned = {match[1].casefold() for line in snapshot.lines
                    if (match := USER_ROLE.match(line) or AAA_ROLE.fullmatch(line))}
        if key.casefold() in BUILTIN_ROLES or key.casefold() in assigned:
            raise refuse("the EOS role is built in or assigned to an existing account or policy")
    else:
        method = (after or {}).get("login-method", "local")
        if method.startswith("group "):
            group = method.split()[1]
            if LOCAL_CONSOLE not in snapshot.lines:
                raise refuse("remote login requires an explicit local console authentication method")
            if group in BUILTIN_GROUPS:
                configured = any(line.startswith(BUILTIN_GROUPS[group]) for line in snapshot.lines)
            else:
                configured = any(block.header in (f"aaa group server radius {group}", f"aaa group server tacacs+ {group}")
                                 and any(line.strip().startswith("server ") for line in block.children)
                                 for block in snapshot.blocks)
            if not configured:
                raise refuse("select a configured AAA group with a server and retain local login fallback")


def observe(access, plan):
    from . import eos

    snapshot = eos.load(access.snapshot(), plan["firmware"])
    table, key = plan["table"], plan["key"]
    return read(table, key, scope(snapshot, table, key))


def fresh_logins(access):
    from . import eos
    from ..adapter import eos_maintenance

    eos_maintenance._two_logins(access)
    if eos.privilege(eos_maintenance._read(access, "show privilege")) != 15:
        raise refuse("a new EOS writer login did not prove privilege 15", "eos_identity_login_unverified")


def verify_remote_logins(access, plan, snapshot_text):
    method = (plan["predicted"]["after"] or {}).get("login-method", "local")
    if plan["table"] != AAA or not method.startswith("group "):
        return False
    expected_group = method.removesuffix(" local")

    from . import eos
    from ..adapter import eos_maintenance, exec_eos

    spec = exec_eos.prompt_spec(exec_eos.hostname(access, snapshot_text))
    prompt_anchor = spec.anchor.decode("ascii")

    def answer(read, command):
        # An interactive reader returns the echoed command and consumes through the prompt anchor.
        text = read(command).removesuffix(prompt_anchor).strip()
        if text.partition("\n")[0].strip() == command:
            return text.partition("\n")[2]
        return text

    def evidence(read):
        rows = exec_eos._json(answer(read, exec_eos.QUERY_SSH_SESSIONS), "SSH sessions").get("vtys")
        if not isinstance(rows, dict) or any(not isinstance(row, dict) for row in rows.values()):
            raise refuse("the EOS SSH authentication evidence is unreadable", "eos_identity_login_unverified")
        return {(name, row.get("sessionStartTime"), row.get("username")): row.get("authMethod")
                for name, row in rows.items()
                if row.get("service") == "sshd" and row.get("state") == "established"}

    before = evidence(access.query)

    def writer(read):
        if eos.privilege(answer(read, "show privilege")) != 15:
            raise refuse("a new EOS writer login did not prove privilege 15", "eos_identity_login_unverified")
        observed = eos_maintenance.version_identity(answer(read, eos_maintenance.VERSION_JSON))

        def check(check_read):
            if eos.privilege(answer(check_read, "show privilege")) != 1:
                raise refuse("a new EOS check login did not prove privilege 1", "eos_identity_login_unverified")
            if eos_maintenance.version_identity(answer(check_read, eos_maintenance.VERSION_JSON)) != observed:
                raise refuse("the two SSH accounts did not report the same EOS identity and boot",
                             "eos_identity_login_unverified")
            after = evidence(read)
            for login in (access.credential.login, access.check_credential.login):
                methods = [auth for session, auth in after.items()
                           if session[2] == login and session not in before]
                if methods != [expected_group]:
                    raise refuse("fresh EOS logins must prove authentication through the requested AAA group",
                                 "eos_identity_login_unverified")

        access.with_interactive_reader(spec, check, check=True)

    access.with_interactive_reader(spec, writer)
    return True


def fresh_subject(access, spec, plan, text, binding):
    from hmac import compare_digest
    from . import eos

    slot = secret_slot("eos", plan["table"], plan["op"])
    if not slot:
        return
    value = spec_for_write(access, spec, plan).value(slot, binding["ref"])
    snapshot = eos.load(text, plan["firmware"])
    key = plan["key"]
    if plan["table"] == KEY:
        expected = "username " + key + " ssh-key " + value
        lines = scope(snapshot, KEY, key)
        if len(lines) != 1 or not compare_digest(lines[0], expected):
            raise refuse("the stored primary SSH key did not match the approved vault slot",
                         "eos_identity_login_unverified")
        return
    state = plan["predicted"]["after"]
    role = state["role"]
    if role in BUILTIN_ROLES:
        command = "show version"
    else:
        command = read(ROLE, role, scope(snapshot, ROLE, role))["permit-command"]
    rc, answer = access.cisco_password_query(key, value, command)
    if (rc or not answer.strip() or eos.cli_error("\n" + answer) is not None
            or "--More--" in answer or (role in BUILTIN_ROLES and "Software image version:" not in answer)):
        raise refuse("the changed EOS account could not log in with the approved credential",
                     "eos_identity_login_unverified")


def predicted_lines(plan):
    table, key = plan["table"], plan["key"]
    state = plan["predicted"]["after"]
    if state is None:
        return []
    if table == USER:
        return [f"username {key} privilege {state['privilege']} role {state['role']} secret sha512 <redacted>"]
    if table == KEY:
        return [f"username {key} ssh-key <redacted>"]
    if table == ROLE:
        return ["role " + key, "   10 permit command " + state["permit-command"]]
    return [AUTH + " " + state["login-method"]] if state else []
