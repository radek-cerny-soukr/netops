"""Scoped Cisco VTY and SSH changes with a fresh management login check."""
import re

from netops_admin.errors import Rejected

VTY = "management-vty"
SSH = "management-ssh"
CLEAR = "vty-session"
TABLES = (VTY, SSH)
IOS_VTY = re.compile(r"[0-9]{1,3}(?: [0-9]{1,3})?")
IOS_VTY_TIMEOUT = re.compile(r"(?:[1-9][0-9]{0,2}|0) [0-5]?[0-9]")
NX_VTY_TIMEOUT = re.compile(r"(?:0|[1-9][0-9]{0,5})")
NX_MAX_TIMEOUT = 525600
NX_VTY_DEFAULT_TIMEOUT = "30"
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
USER_HEADER = re.compile(r"Line\s+User\s+Host\(s\)\s+Idle\s+Location")
USER_ROW = re.compile(
    r"(?P<own>\*)?\s*(?P<absolute>[0-9]+)\s+(?P<type>vty|con|aux|tty)\s+(?P<line>[0-9]+)\s+"
    r"(?P<user>\S+)\s+(?P<host>\S+)\s+(?P<idle>\S+)(?:\s+(?P<peer>\S+))?"
)


def refuse(message):
    return Rejected([message], reason_codes=["action_unsupported"])


def settings(platform, table):
    from netops_admin.cisco_port_settings import Setting

    if table == VTY:
        pattern = NX_VTY_TIMEOUT if platform == "nxos" else IOS_VTY_TIMEOUT
        scope = {"idle-timeout": Setting("exec-timeout", "no exec-timeout", pattern=pattern)}
        if platform != "nxos":
            scope["login-list"] = Setting("login authentication", "no login authentication", pattern=NAME)
        return scope
    if platform == "nxos":
        return {"login-attempts": Setting("ssh login-attempts", "no ssh login-attempts",
                                         pattern=re.compile(r"(?:[1-9]|10)"))}
    return {
        "login-attempts": Setting("ip ssh authentication-retries", "no ip ssh authentication-retries",
                                  pattern=re.compile(r"[1-5]")),
        "login-timeout": Setting("ip ssh time-out", "no ip ssh time-out",
                                 pattern=re.compile(r"(?:[1-9]|[1-9][0-9]|1[01][0-9]|120)")),
    }


def canonical_changes(platform, table, changes):
    # NX-OS omits the VTY default from ordinary running-config.
    if platform == "nxos" and table == VTY and changes.get("idle-timeout") == NX_VTY_DEFAULT_TIMEOUT:
        return {**changes, "idle-timeout": None}
    return changes


def header(platform, table, key):
    if table != VTY:
        return None
    if platform == "nxos":
        if key == "vty":
            return "line vty"
    elif IOS_VTY.fullmatch(key):
        bounds = [int(value) for value in key.split()]
        if bounds == sorted(set(bounds)):
            return "line vty " + key
    raise refuse("key must name exactly one configured VTY block")


def parse(platform, table, lines):
    state = {}
    for name, setting in settings(platform, table).items():
        matches = [line for line in lines if setting.owns(line)]
        if matches:
            try:
                if len(matches) != 1:
                    raise ValueError
                state[name] = setting.read(matches[0])
                if platform == "nxos" and name == "idle-timeout" and int(state[name]) > NX_MAX_TIMEOUT:
                    raise ValueError
            except ValueError:
                raise refuse("the VTY or SSH setting cannot be restored exactly") from None
    return state


def _safe_login_list(snapshot, name):
    prefix = "aaa authentication login " + name + " "
    lines = [line.removeprefix(prefix) for line in snapshot.lines if line.startswith(prefix)]
    return len(lines) == 1 and (lines[0] == "local" or bool(
        re.fullmatch(r"group (?:radius|tacacs\+|" + NAME.pattern + r") local", lines[0])))


def validate(platform, table, snapshot, key, before, after, *, undo=False):
    if table == VTY:
        line = header(platform, table, key)
        matches = [block for block in snapshot.blocks if block.header == line]
        if len(matches) != 1:
            raise refuse("the VTY block is absent or ambiguous")
        timeout = after.get("idle-timeout")
        if timeout is not None and not undo and timeout != before.get("idle-timeout"):
            if not any(map(int, timeout.split())):
                raise refuse("an unlimited VTY timeout is outside this profile")
            if platform != "nxos" and timeout.startswith("0 "):
                raise refuse("the VTY timeout must be at least one minute")
        if platform == "nxos" and timeout is not None and int(timeout) > NX_MAX_TIMEOUT:
            raise refuse("NX-OS accepts at most 525600 minutes")
        for state in (before, after):
            if name := state.get("login-list"):
                if not _safe_login_list(snapshot, name):
                    raise refuse("use an existing named AAA login list with local authentication or local fallback")
        if platform != "nxos" and "login-list" in before.keys() | after.keys():
            if ("aaa new-model" not in snapshot.lines
                    or any(child.strip() in ("login local", "login", "no login") for child in matches[0].children)):
                raise refuse("the VTY block has a conflicting or unverified login configuration")
            if "login-list" not in before or "login-list" not in after:
                # The default list must also select the already enrolled local accounts.
                if not _safe_login_list(snapshot, "default"):
                    raise refuse("changing an implicit VTY login list requires a verified default with local fallback")


def render(platform, table, key, before, after):
    mode = header(platform, table, key)
    changes = [setting.write(after.get(name)) for name, setting in settings(platform, table).items()
               if before.get(name) != after.get(name)]
    return ["configure terminal", *([mode] if mode else []), *changes, "end"]


def nxos_login_roles(answer, login):
    users = re.findall(r"^user:[ \t]*(\S+)[ \t]*$", answer, re.M)
    roles = re.findall(r"^[ \t]+roles:[ \t]*([^\r\n]+)", answer, re.M)
    return roles[0].split() if users == [login] and len(roles) == 1 else []


def fresh_logins(access, platform, plan, spec):
    before, after = (plan["predicted"][side] for side in ("before", "after"))
    if platform != "nxos" and plan["table"] == VTY and before.get("login-list") != after.get("login-list"):
        target = [int(value) for value in plan["key"].split()]

        def read_vty(read):
            privilege = read("show privilege")
            if not any(line.strip() == "Current privilege level is 15" for line in privilege.splitlines()):
                return False
            users = read("show users")
            if re.search(r"--More--|[\x08\x1b\ufffd]", users):
                return False
            own = [row for line in users.splitlines() if (row := USER_ROW.fullmatch(line.strip())) and row["own"]]
            return len(own) == 1 and own[0]["type"] == "vty" and target[0] <= int(own[0]["line"]) <= target[-1]

        if not access.with_interactive_reader(spec, read_vty):
            raise refuse("a new privileged SSH login did not use the affected VTY block")
        return
    if platform == "nxos":
        login = access.credential.login
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", login):
            raise refuse("the enrolled administrator login cannot be verified")
        rc, answer = access.query_status("show user-account " + login)
        valid = "network-admin" in nxos_login_roles(answer, login)
    else:
        rc, answer = access.query_status("show privilege")
        valid = answer.strip() == "Current privilege level is 15"
    if rc or not valid:
        raise refuse("a new SSH session did not prove the enrolled administrator privilege")


def target(key, changes):
    from netops_admin import ios

    if changes or not re.fullmatch(r"(?:0|[1-9][0-9]{0,2})", key):
        raise Rejected(["a VTY clear takes one numeric VTY and empty changes"],
                       reason_codes=["clear_scope_unverified"])
    return ios.ClearTarget(CLEAR, key, "show users", "clear line vty " + key)


def sessions(text, key, *, interactive=False):
    from netops_admin import cisco_port_settings, ios

    if cisco_port_settings.INCOMPLETE.search(text):
        raise ios.clear_unreadable()
    rows = [line.strip() for line in text.splitlines() if line.strip()]
    if interactive and rows[:1] == ["show users"]:
        rows.pop(0)
    if not rows or not USER_HEADER.fullmatch(rows.pop(0)):
        raise ios.clear_unreadable()
    entries, others, own = [], [], 0
    lines = set()
    for line in rows:
        row = USER_ROW.fullmatch(line)
        if not row:
            # IOS lists an unused console with no username.
            if re.fullmatch(r"[0-9]+\s+con\s+0\s+idle(?:\s+[0-9:]+)?", line):
                continue
            raise ios.clear_unreadable()
        identity = row["type"], row["line"]
        if identity in lines:
            raise ios.clear_unreadable()
        lines.add(identity)
        own += row["own"] is not None
        if row["type"] != "vty" or row["own"]:
            continue
        if not row["peer"]:
            raise ios.clear_unreadable()
        entry = {"line": row["line"], "absolute": row["absolute"], "user": row["user"], "peer": row["peer"]}
        (entries if row["line"] == key else others).append(entry)
    if interactive and own != 1:
        raise ios.clear_unreadable()
    return {"entries": entries, "other_entries": others}
