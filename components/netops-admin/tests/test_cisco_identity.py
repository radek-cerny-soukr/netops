"""Apply the planned Cisco identity commands to the existing device models."""
import hashlib
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import plugin_host
from netops_admin import execute, switch_accounts
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from test_cisco_port_settings import SettingsIos, SettingsNxos, outcome, return_change
from test_ios import make_runtime as ios_runtime, request as ios_request
from test_nxos import make_runtime as nxos_runtime, request as nxos_request
from netops_core.plugins.cs.adapter import exec_nxos

cisco_accounts = plugin_host.cisco_layer("plan.cisco_accounts")
cisco_port_auth = plugin_host.cisco_layer("plan.cisco_port_auth")
snmp = plugin_host.cisco_layer("plan.cisco_snmp_profile")
exec_ios = plugin_host.cisco_layer("adapter.exec_ios")

IOS_SNMP_USER = """User name: monitor
Engine ID: 800000090300AABBCCDDEEFF
storage-type: nonvolatile        active
Authentication Protocol: SHA
Privacy Protocol: AES128
Group-name: monitors
"""
NX_SNMP_USER = """______________________________________________________________
                  SNMP USERS
______________________________________________________________
User                Auth      Priv(enforce) Groups              acl_filter
____                ____      _____________ ______              __________
monitor             sha       aes-128(no)   network-operator
______________________________________________________________
 NOTIFICATION TARGET USERS (configured  for sending V3 Inform)
______________________________________________________________
User                          Auth      Priv
____                          ____      ____
"""
SNMP_FIXTURES = Path(__file__).parent / "fixtures/cisco_identity"
IOSXE_GROUP_ROW = re.compile(
    r"snmp-server group (\S+) v3 (\S+) read (\S+)(?: write (\S+))?(?: notify (\S+))?")
PORT_COMMANDS = ("switchport port-security maximum", "switchport port-security violation",
                 "switchport port-security", "dot1x pae", "mab", "authentication port-control")
GLOBAL = ("ip ssh authentication-retries", "ip ssh time-out", "ssh login-attempts")
VTY_SETTINGS = ("exec-timeout", "login authentication")
# IOS XE 17.x table layout and footer:
# https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9500/software/release/17-17/command_reference/b_1717_9500_cr/security_commands.html
XE_SESSION_FOOTER = ["Key to Session Events Blocked Status Flags:", "  A - Applying Policy",
                     "  D - Awaiting Deletion", "Runnable methods list:", "  Handle  Priority  Name",
                     "      14        15  mab"]


def matches(row, command):
    return row == command or row.startswith(command + " ")


class IdentityCLI:
    fail_login = False
    section_refused = False
    fail_subject = False
    mode = "legacy"

    def secret_value(self, name):
        return self.vault[name]

    def _apply_user(self, steps, spec, apply):
        found = [step for step in steps if isinstance(step, str)
                 and step.startswith(("snmp-server user ", "username "))]
        assert len(found) == 1
        assert all(value not in found[0] for value in self.vault.values())
        return apply([spec.resolve(line, self) for line in steps], spec)

    def cisco_password_query(self, login, password, command):
        body = self.body if self.platform == "nxos" else self.lines
        token = hashlib.sha256(password.encode()).hexdigest()
        rows = [line.split() for line in body if line.startswith("username " + login + " ")]
        if self.fail_subject or not any(token in words for words in rows):
            return 255, ""
        if self.platform == "nxos":
            return 0, "configured command output"
        row, = rows
        return 0, "Current privilege level is " + row[3]

    def _account(self, rows, line):
        nx = self.platform == "nxos"
        pattern = (r"username (\S+) password 0 (\S+) role (\S+)" if nx
                   else r"username (\S+) privilege (\d+) secret 0 (\S+)")
        if user := re.fullmatch(pattern, line):
            name, privilege, password = (user[1], user[3], user[2]) if nx else user.groups()
            token = hashlib.sha256(password.encode()).hexdigest()
            matching = [item for item in rows if item.startswith("username " + name + " ")]
            rows[:] = [item for item in rows if item not in matching]
            where = rows.index("end") if "end" in rows else len(rows)
            if nx:
                roles = {item.split()[-1] for item in matching if " role " in item}
                new = [f"username {name} password 5 {token}  role {role}" for role in sorted({privilege} | roles)]
                policies = [item for item in matching if item.startswith(f"username {name} passphrase ")]
                new.extend(policies or [f"username {name} passphrase  lifetime 99999 warntime 14 gracetime 3"])
            else:
                new = [f"username {name} privilege {privilege} secret 9 {token}"]
            rows[where:where] = new
            return True
        if user := re.fullmatch(r"no username (\S+)(?: role (\S+))?", line):
            rows[:] = [item for item in rows if not (item.startswith("username " + user[1] + " ")
                       and (user[2] is None or item.endswith(" role " + user[2])))]
            return True
        return False

    def _global(self, rows, line):
        body = line.removeprefix("no ")
        command = next((name for name in GLOBAL if matches(body, name)), None)
        if body.startswith("snmp-server host "):
            tokens = body.split()
            command = " ".join(tokens[:3])
            if self.platform == "nxos":
                assert (snmp.NX_HOST.fullmatch(body) or snmp.NX_HOST_VRF.fullmatch(body))
                command = " ".join(tokens[:4])
        elif body.startswith("snmp-server group "):
            command = " ".join(body.split()[:3])
        if command is None:
            return False
        rows[:] = [row for row in rows if not matches(row, command)]
        if line == body:
            index = rows.index("end") if "end" in rows else len(rows)
            rows.insert(index, line)
        return True

    def _vty(self, rows, mode, line, indent):
        if line.startswith("line vty") and mode[0] == "config":
            assert line in rows
            mode[0] = line
            return True
        if not mode[0].startswith("line vty") or line == "end":
            return False
        body = line.removeprefix("no ")
        command = next(name for name in VTY_SETTINGS if matches(body, name))
        if command == "exec-timeout" and line == body:
            timeout = body.removeprefix("exec-timeout ")
            allowed = (re.fullmatch(r"(?:0|[1-9][0-9]{0,5})", timeout) and int(timeout) <= 525600
                       if self.platform == "nxos" else re.fullmatch(r"[0-9]{1,3} [0-5]?[0-9]", timeout))
            if not allowed:
                return "% Invalid input detected at '^' marker."
        start, end = self._block(mode[0])
        kept = [row for row in rows[start + 1:end] if not matches(row.strip(), command)]
        if line == body:
            kept.append(indent + line)
        rows[start + 1:end] = kept
        return True

    def check_query_status(self, command):
        if command.startswith("show running-config | include "):
            self.check_queries.append(command)
            pattern = command.split(" | include ", 1)[1].strip('"')
            return 0, "\n".join(line for line in self.snapshot().splitlines() if re.match(pattern, line))
        if command.startswith("show running-config | section "):
            self.check_queries.append(command)
            if self.section_refused:
                return 0, "Line has invalid autocommand"
            rows = self.body if self.platform == "nxos" else self.lines
            expression = command.split(" | section ", 1)[1].strip('"')
            headers = [row for row in rows if re.match(expression, row)]
            sections = []
            for header in headers:
                start, end = self._block(header)
                sections.extend(rows[start:end])
            return 0, "\n".join(sections)
        if command == "show snmp user monitor" and self.platform != "nxos":
            return 0, IOS_SNMP_USER
        if command == "show snmp user" and self.platform == "nxos":
            return 0, NX_SNMP_USER
        return super().check_query_status(command)


class IdentityIos(IdentityCLI, SettingsIos):
    vty = "line vty 0 4"

    def __init__(self, node):
        super().__init__(node)
        self.sessions = []
        self.vty_users = []
        self.keep_session = False
        self.snmp_users = {}
        self.login_on_other_vty = False
        self.check_credential = SimpleNamespace(login="netops-ro")
        self.session_status = "Auth" if self.platform == "iosxe" else "Authz Success"
        self.replacement_statuses = [self.session_status]

    def query(self, command):
        if command == cisco_port_auth.IBNS_MODE:
            return "Current configuration mode is " + self.mode
        return super().query(command)

    def with_interactive_reader(self, spec, callback, *, check=False):
        assert not check
        def read(command):
            if command == "show users":
                shown = self._users()
                if self.login_on_other_vty and " login authentication r-admin" in self.lines:
                    return shown.replace("vty 0", "vty 5")
                return shown
            return self.query(command)
        return callback(read)

    def _snmp_groups(self):
        fixture = (SNMP_FIXTURES / "iosxe-snmp-group-17.18.2.txt").read_text()
        model = fixture.split("groupname: ")[1].rstrip()
        output = []
        for line in self.lines:
            if row := IOSXE_GROUP_ROW.fullmatch(line):
                group, level, read, write, notify = row.groups()
                output.append("groupname: " + model.replace("ExamplePeer", group)
                              .replace("v3 priv", "v3 " + level).replace("example-other", read)
                              .replace("<no writeview specified>", write or "<no writeview specified>")
                              .replace("<no notifyview specified>", notify or "<no notifyview specified>"))
        return "\n".join(output)

    def query_status(self, command):
        if command == "show snmp group" and self.platform == "iosxe":
            return 0, self._snmp_groups()
        if command == "show snmp user":
            return 0, self._snmp_users()
        assert command == "show privilege"
        return (255, "") if self.fail_login else (0, self.query(command))

    def _line(self, line, mode):
        if mode[0].startswith("interface:"):
            body = line.removeprefix("no ")
            command = next((name for name in PORT_COMMANDS if matches(body, name)), None)
            if command is not None:
                key = mode[0].split(":", 1)[1]
                # The enable statement owns only itself. Per-command max and violation lines are independent.
                pattern = re.compile(r"^" + command + (r"$" if command == "switchport port-security" else r"(?: |$)"))
                self._set(key, pattern, line if line == body else None)
                return ""
        vty = self._vty(self.lines, mode, line, " ")
        if vty:
            return "" if vty is True else vty
        if mode[0] == "config" and self._account(self.lines, line):
            return ""
        if mode[0] == "config" and (removed := re.fullmatch(r"no snmp-server user (\S+) (\S+) v3", line)):
            assert self.snmp_users[removed[1]] == removed[2]
            del self.snmp_users[removed[1]]
            return ""
        user = re.fullmatch(r"snmp-server user (\S+) (\S+) v3 auth sha (\S+) priv aes 128 (\S+)", line)
        if mode[0] == "config" and user:
            name, group, auth, priv = user.groups()
            assert auth == self.vault["DEMO_AUTH"] and priv == self.vault["DEMO_PRIV"]
            assert name not in self.snmp_users
            self.snmp_users[name] = group
            return ""
        if mode[0] == "config" and self._global(self.lines, line):
            return ""
        return super()._line(line, mode)

    def _exec(self, words, mode):
        if words[:4] == ["clear", "authentication", "sessions", "session-id"]:
            selected, = (row for row in self.sessions if row[2] == words[4])
            if not self.keep_session:
                self.sessions.remove(selected)
                self.sessions.append((selected[0], selected[1], "A" * 24))
                self.session_status = self.replacement_statuses.pop(0)
            return ""
        return super()._exec(words, mode)

    def _users(self):
        return ("    Line       User       Host(s)              Idle       Location\n"
                "*  2 vty 0    operator   idle                 00:00:00   192.0.2.3\n"
                + "\n".join("   4 vty 2    %s   idle                 00:30:01   192.0.2.6" % user
                            for user in self.vty_users))

    def _snmp_users(self):
        return "".join(IOS_SNMP_USER.replace("monitor", name, 1).replace("Group-name: monitors", "Group-name: " + group)
                       for name, group in self.snmp_users.items())

    def apply(self, steps, spec):
        if isinstance(spec, switch_accounts.UserSpec):
            return self._apply_user(steps, spec, super().apply)
        if len(steps) != 3 or steps[0] != "show users":
            return super().apply(steps, spec)
        self.applied_blocks.append(list(steps))
        self.last_answers = []
        assert self.line_guard()
        self.sent_lines.append(steps[0])
        self.last_answers.append("show users\n" + self._users())
        if not self.line_guard():
            from netops_admin.access import AccessError
            raise AccessError("VTY clear scope changed", 1)
        assert steps[1] == ("ask", "clear line vty 2", b"[confirm]") and steps[2] == ""
        self.sent_lines.append(steps[1][1])
        self.last_answers.append("[confirm]")
        assert self.line_guard()
        self.vty_users.clear()
        return 3

    def check_query_status(self, command):
        if command == "show snmp group" and self.platform == "iosxe":
            return 0, self._snmp_groups()
        if command == "show privilege":
            return (255, "") if self.fail_login else (0, "Current privilege level is 1")
        if command == "show users":
            return 0, self._users()
        if command == "show authentication sessions interface " + self.port:
            status = self.session_status
            if self.platform == "ios" and self.sessions:
                return 0, "\n".join(
                    f"Interface: {self.port}\nMAC Address: {mac}\nStatus: {status}\n"
                    f"Common Session ID: {ident}\nRunnable methods list:\nMethod State\n{method} Authc Success"
                    for mac, method, ident in self.sessions)
            if not self.sessions:
                return 0, "No sessions match supplied criteria."
            if self.sessions[0][2] == "A" * 24 and self.replacement_statuses:
                self.session_status = self.replacement_statuses.pop(0)
            status, _, flags = status.partition(" ")
            rows = ["Interface                MAC Address    Method  Domain  Status Fg  Session ID", "-" * 92]
            rows.extend(f"{self.port:25}{mac:16}{method:8}{'UNKNOWN' if method == 'N/A' else 'DATA':8}"
                        f"{status:7}{flags:4}{ident}" for mac, method, ident in self.sessions)
            return 0, "\n".join([*rows, f"Session count = {len(self.sessions)}", *XE_SESSION_FOOTER])
        if command == "show snmp user":
            return 0, self._snmp_users()
        return super().check_query_status(command)


class IdentityNxos(IdentityCLI, SettingsNxos):
    vty = "line vty"

    def __init__(self):
        super().__init__()
        self.credential = SimpleNamespace(login="user02")
        self.check_credential = SimpleNamespace(login="user01")

    def _snmp_users(self):
        users = []
        for line in self.body:
            if row := re.match(r"snmp-server user (\S+) (\S+) auth sha ", line):
                users.append(f"{row[1]} sha aes-128(no) {row[2]}\n")
        return NX_SNMP_USER.replace("monitor             sha       aes-128(no)   network-operator\n",
                                    "".join(users))

    def apply(self, steps, spec):
        if isinstance(spec, switch_accounts.UserSpec):
            return self._apply_user(steps, spec, super().apply)
        return super().apply(steps, spec)

    def check_query_status(self, command):
        if command == "show user-account " + self.check_credential.login:
            return self._login_answer("check", self.check_credential.login)
        if command == "show snmp user" and snmp.NX_SYNC_OFF in self.body:
            return 0, self._snmp_users()
        return super().check_query_status(command)

    def query_status(self, command):
        if command == "show snmp user":
            return 0, self._snmp_users()
        if command == "show user-account " + self.credential.login:
            return self._login_answer("write", self.credential.login)
        return super().query_status(command)

    def _login_answer(self, account, login):
        fixtures = Path(__file__).parent / "fixtures" / "cisco_identity"
        answers = json.loads((fixtures / "nxos-role-readback.json").read_text())
        return (255, "") if self.fail_login else (0, answers[account].replace("operator-example", login))

    def _line(self, line, mode):
        vty = self._vty(self.body, mode, line, "  ")
        if vty:
            return "" if vty is True else vty
        if mode[0] == "config" and self._account(self.body, line):
            return ""
        if mode[0] == "config" and (role := re.fullmatch(r"(no )?role name (\S+)", line)):
            header = "role name " + role[2]
            if role[1]:
                start, end = self._block(header)
                del self.body[start:end]
            else:
                if header not in self.body:
                    self.body.append(header)
                mode[0] = header
            return ""
        if mode[0].startswith("role name ") and line != "end":
            start, end = self._block(mode[0])
            if line == "no rule 1":
                del self.body[start + 1:end]
            elif re.fullmatch(r"rule 1 permit command show(?: [A-Za-z0-9_-]+)*", line):
                assert end == start + 1
                self.body.insert(end, "  " + line)
            else:
                return "% Invalid input detected at '^' marker."
            return ""
        if mode[0] == "config" and re.fullmatch(
                r"(?:no )?aaa authentication login default (?:local|group \S+)", line):
            self.body[:] = [row for row in self.body if not row.startswith("aaa authentication login default ")]
            if not line.startswith("no "):
                self.body.append(line)
            return ""
        if mode[0] == "config" and (removed := re.fullmatch(r"no snmp-server user (\S+)", line)):
            self.body[:] = [row for row in self.body if not row.startswith("snmp-server user " + removed[1] + " ")]
            return ""
        user = re.fullmatch(r"snmp-server user (\S+) (\S+) auth sha (\S+) priv aes-128 (\S+)", line)
        if mode[0] == "config" and user:
            name, role, auth, priv = user.groups()
            assert auth == self.vault["DEMO_AUTH"] and priv == self.vault["DEMO_PRIV"]
            assert snmp.NX_SYNC_OFF in self.body
            self.body.append(f"snmp-server user {name} {role} auth sha <auth> priv aes-128 <priv> localizedkey")
            return ""
        if mode[0] == "config" and self._global(self.body, line):
            return ""
        return super()._line(line, mode)


@pytest.fixture(params=("ios", "iosxe", "nxos"))
def subject(request, tmp_path, monkeypatch):
    platform = request.param
    if platform == "nxos":
        device = IdentityNxos()
        monkeypatch.setattr(exec_nxos, "PAUSE", device.advance)
        return device, nxos_runtime(tmp_path, device), "lab-nxos", nxos_request
    device = IdentityIos("iosvl2" if platform == "ios" else "iolxe-l2")
    return device, ios_runtime(tmp_path, device), "lab-ios", lambda **fields: ios_request(device, **fields)


def apply(subject, req):
    _, runtime, name, _ = subject
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    return execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])


def test_invalid_local_account_vault_ref_retains_refusal_code(subject):
    device, runtime, name, request = subject
    fixture = Path(__file__).parent / "fixtures" / "cisco_identity" / "invalid-account-ref.json"
    fields = json.loads(fixture.read_text())
    changes = {**fields.pop("changes"), **({"role": "network-operator"} if device.platform == "nxos"
                                        else {"privilege": "7"})}
    refused = execute.preview(runtime, name, request(**fields, changes=changes))
    assert refused["result"] == "rejected"
    assert refused["reason_codes"] == ["secret_ref_unusable"]
    assert not device.applied_blocks


@pytest.mark.parametrize("table", ["management-ssh", "management-vty"])
def test_management_confirmation_and_undo(subject, table):
    device, runtime, name, request = subject
    key, changes = ("global", {"login-attempts": "2"}) if table.endswith("ssh") else (
        ("vty", {"idle-timeout": "8"}) if device.platform == "nxos" else ("0 4", {"idle-timeout": "8 0"}))
    before = device.snapshot()
    req = request(table=table, key=key, changes=changes)
    with pytest.raises(Rejected, match="requires the approved"):
        execute.apply(runtime, name, req)
    record = apply(subject, req)
    assert record["result"] == "confirmed", outcome(record)
    assert device.snapshot() != before
    steps = [step["step"] for step in record["steps"]]
    assert steps.index("cisco_management_login_verified") < steps.index("confirm_start")
    return_change(runtime, record)
    assert "login-attempts 2" not in device.snapshot()
    assert "authentication-retries 2" not in device.snapshot()
    assert not re.search(r"^\s*exec-timeout 8(?: 0)?$", device.snapshot(), re.M)


def test_failed_new_login_returns_original_settings(subject):
    device, runtime, name, request = subject
    req = request(table="management-ssh", key="global", changes={"login-attempts": "2"})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    real = device.query_status

    def fail_after_write(command):
        if any(line.endswith(("login-attempts 2", "authentication-retries 2"))
               for line in device.snapshot().splitlines()):
            return 255, ""
        return real(command)

    device.query_status = fail_after_write
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", outcome(record)
    assert "cisco_management_login_failed" in [step["step"] for step in record["steps"]]
    assert "confirm_start" not in [step["step"] for step in record["steps"]]
    assert not any(line.endswith(("login-attempts 2", "authentication-retries 2"))
                   for line in device.snapshot().splitlines())


def test_snmp_receiver_apply_then_undo(subject):
    device, runtime, _, request = subject
    if device.platform != "nxos":
        device.lines.insert(device.lines.index("end"), "snmp-server host 192.0.2.109 version 3 priv monitor")
        device.saved = list(device.lines)
    req = request(op="create", table="snmpv3-host", key="192.0.2.108", changes={"user": "monitor"})
    record = apply(subject, req)
    assert record["result"] == "confirmed", outcome(record)
    assert re.search(r"^snmp-server host 192\.0\.2\.108 .*version 3 priv monitor$", device.snapshot(), re.M)
    return_change(runtime, record)
    assert "snmp-server host 192.0.2.108" not in device.snapshot()
    if device.platform != "nxos":
        assert "snmp-server host 192.0.2.109 version 3 priv monitor" in device.snapshot()


def ios_subject(node, tmp_path):
    device = IdentityIos(node)
    return device, ios_runtime(tmp_path, device), "lab-ios", lambda **fields: ios_request(device, **fields)


@pytest.mark.parametrize("node", ("iosvl2", "iolxe-l2"))
@pytest.mark.parametrize("changes", ({"port-security": "enabled", "maximum": "3", "violation": "restrict"},
                                     {"port-control": "auto", "mab": "enabled", "dot1x": "authenticator"}))
def test_port_authentication_apply_then_undo(node, changes, tmp_path):
    equipment = ios_subject(node, tmp_path)
    device, runtime, _, request = equipment
    for line in ("aaa new-model", "aaa authentication dot1x default group radius", "dot1x system-auth-control"):
        if line not in device.lines:
            device.lines.insert(device.lines.index("end"), line)
    device.saved = list(device.lines)
    from enrollment_helpers import certify
    certify(runtime, device, "lab-ios")
    before = device.interface(device.port)
    record = apply(equipment, request(table="port-authentication", changes=changes))
    assert record["result"] == "confirmed", outcome(record)
    assert device.interface(device.port) != before
    return_change(runtime, record)
    assert device.interface(device.port) == before


@pytest.mark.parametrize("node", ("iosvl2", "iolxe-l2"))
def test_port_reauthentication_verifies_a_replacement_session(node, tmp_path):
    equipment = ios_subject(node, tmp_path)
    device, _, _, request = equipment
    device._set(device.port, re.compile(r"^shutdown$"))
    device.saved = list(device.lines)
    device.link_up.add(device.port)
    device.learned_macs[device.port] = 1
    device.sessions.append(("0011.2233.4455", "mab", "B" * 24))
    record = apply(equipment, request(table="port-reauthentication", op="clear", changes={},
                                      endpoint_impact=device.port))
    assert record["result"] == "confirmed", outcome(record)
    assert device.sessions[0][2] == "A" * 24
    assert "clear authentication sessions session-id " + "B" * 24 in device.sent_lines


@pytest.mark.parametrize("node", ("iosvl2", "iolxe-l2"))
def test_vty_clear_keeps_the_issuing_session(node, tmp_path):
    equipment = ios_subject(node, tmp_path)
    device, _, _, request = equipment
    device.vty_users = ["other-admin"]
    record = apply(equipment, request(table="vty-session", op="clear", changes={}, key="2", endpoint_impact="2"))
    assert record["result"] == "confirmed", outcome(record)
    assert device.vty_users == []
    assert "clear line vty 2" in device.sent_lines


@pytest.mark.parametrize("node", ("iosvl2", "iolxe-l2"))
def test_snmp_group_apply_then_undo(node, tmp_path):
    equipment = ios_subject(node, tmp_path)
    device, runtime, _, request = equipment
    device.lines.insert(device.lines.index("end"), "snmp-server view status-view iso included")
    device.saved = list(device.lines)
    record = apply(equipment, request(op="create", table="snmpv3-group", key="readers",
                                      changes={"read-view": "status-view"}))
    assert record["result"] == "confirmed", outcome(record)
    assert "snmp-server group readers v3 priv read status-view" in device.lines
    return_change(runtime, record)
    assert not any(line.startswith("snmp-server group readers") for line in device.lines)


def snmp_request(subject):
    from uuid import uuid4

    device, _, _, request = subject
    device.vault = {"DEMO_AUTH": uuid4().hex, "DEMO_PRIV": uuid4().hex}
    if device.platform == "nxos":
        device.body.append(snmp.NX_SYNC_OFF)
        device.saved = device._config()
        group = "network-operator"
    else:
        group = "readers"
        index = device.lines.index("end")
        device.lines[index:index] = ["snmp-server view status-view iso included",
                                    "snmp-server group readers v3 priv read status-view"]
        device.saved = list(device.lines)
    return request(op="create", table="snmpv3-user", key="telemetry", changes={
        "group": group, "auth-pwd-ref": "DEMO_AUTH", "priv-pwd-ref": "DEMO_PRIV",
    })


def test_snmp_user_slots_and_independent_readback(subject):
    import json
    from netops_admin import engine

    device, runtime, name, _ = subject
    req = snmp_request(subject)
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    assert "DEMO_AUTH" in " ".join(preview["commands"])
    assert "telemetry" not in device._snmp_users()
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", outcome(record)
    assert "telemetry" in device._snmp_users()
    if device.platform != "nxos":
        assert "telemetry" not in device.snapshot()
    engine._read_plan(record["plan"])
    public = json.dumps([preview, record]) + runtime.store.operations.joinpath(
        record["change_id"] + ".json").read_text()
    assert all(value not in public for value in device.vault.values())
    assert "localizedkey" not in public and "<auth>" not in public and "<priv>" not in public
    with pytest.raises(Rejected, match="no independent credential identity"):
        execute.preview_undo(runtime, record["change_id"], "Remove the created user")


@pytest.mark.parametrize("subject", ("ios", "iosxe"), indirect=True)
def test_ios_snmp_create_requires_complete_inventory_even_for_another_user(subject, monkeypatch):
    device, runtime, name, _ = subject
    req = snmp_request(subject)
    sample = Path(__file__).parent / "fixtures/cisco_identity/iosxe-snmp-user.txt"
    native = sample.read_text(encoding="utf-8")
    original = device._snmp_users

    def show_users():
        return "User name: unrelated\nAuthentication Protocol: SHA\n"

    monkeypatch.setattr(device, "_snmp_users", show_users)
    refused = execute.preview(runtime, name, req)
    assert refused["reason_codes"] == ["secret_readback_unverified"]
    assert not device.applied_blocks

    monkeypatch.setattr(device, "_snmp_users", lambda: native + original())
    assert execute.preview(runtime, name, req)["result"] == "ready"
    monkeypatch.setattr(device, "_snmp_users", lambda: "%SNMP agent not enabled\n")
    assert execute.preview(runtime, name, req)["reason_codes"] == ["snmp_agent_disabled"]


def test_snmp_user_rejects_stale_secret_slots(subject):
    from uuid import uuid4

    device, runtime, name, _ = subject
    req = snmp_request(subject)
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    device.vault["DEMO_PRIV"] = uuid4().hex
    with pytest.raises(Rejected, match="plan"):
        execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert "telemetry" not in device._snmp_users()


def test_sensitive_cisco_ssh_answers_are_fully_suppressed():
    from types import SimpleNamespace
    from uuid import uuid4
    from netops_admin import access, profiles
    from netops_core.plugins.ft.plan import fortios_secrets
    from test_access import Shell, device_access

    refs = dict(zip(snmp.USER_SLOTS, ("DEMO_AUTH", "DEMO_PRIV"), strict=True))
    values = {ref: uuid4().hex for ref in refs.values()}
    profile = profiles.find_profile("ios", snmp.USER, "15.9(3)M12")
    bundle = fortios_secrets.SecretBundle.load(SimpleNamespace(secret_value=values.__getitem__), {
        attribute: (ref, profile.attributes[attribute + "-ref"]) for attribute, ref in refs.items()
    }, profiles=plugin_host.host().profiles)
    command = snmp.user_command("ios", "telemetry", "readers", refs)
    plan = {"commands": ["configure terminal", command, "end"], "secret_refs": refs}
    spec = snmp.UserSpec(exec_ios.prompt_spec("switch"), plan, bundle)
    first, second = values.values()
    shell = Shell([b"switch#", b"configure terminal\nswitch(config)#",
                   (f"{first[:5]}\n% Invalid input detected at '^' marker. {second[-6:]}\nswitch(config)#").encode()])
    handle = device_access(shell)
    sent, answered = [], []
    handle.line_sent = lambda *event: sent.append(event)
    handle.line_answered = lambda *event: answered.append(event)
    with pytest.raises(access.AccessError) as failure:
        handle.apply(plan["commands"], spec)
    assert failure.value.accepted_lines == 1
    assert first in shell.sent[1] and second in shell.sent[1]
    assert handle.last_answers == ["<redacted>", "<redacted>"]
    assert sent == [(1,), (2,)]
    assert answered == [(1, "<redacted>")]
    assert first[:5] not in str(failure.value) and second[-6:] not in str(failure.value)


@pytest.mark.parametrize("other_vty", [False, True])
def test_ios_aaa_binding_requires_fresh_login_on_changed_range(tmp_path, other_vty):
    from enrollment_helpers import certify

    equipment = ios_subject("iosvl2", tmp_path)
    device, runtime, name, request = equipment
    index = device.lines.index("end")
    device.lines[index:index] = [
        line for line in ("aaa new-model", "aaa authentication login default local",
                          "aaa authentication login r-admin group tacacs+ local")
        if line not in device.lines
    ]
    # The fixture has login local. In this scenario IOS already uses the default AAA method list.
    start, end = device._block(device.vty)
    device.lines[start:end] = [line for line in device.lines[start:end] if line.strip() != "login local"]
    device.saved = list(device.lines)
    certify(runtime, device, name)
    device.login_on_other_vty = other_vty
    record = apply(equipment, request(table="management-vty", key="0 4", changes={"login-list": "r-admin"}))
    assert record["result"] == ("reverted" if other_vty else "confirmed"), outcome(record)
    assert (" login authentication r-admin" in device.lines) is not other_vty
    if not other_vty:
        return_change(runtime, record)
        assert " login authentication r-admin" not in device.lines


def test_ios_active_port_authentication_requires_impact_and_refuses_discovery_peer(tmp_path):
    device, runtime, name, request = ios_subject("iosvl2", tmp_path)
    device._set(device.port, re.compile(r"^shutdown$"))
    device.saved = list(device.lines)
    device.link_up.add(device.port)
    device.learned_macs[device.port] = 1
    req = request(table="port-authentication", changes={"port-security": "enabled"})
    result = execute.preview(runtime, name, req)
    assert result["reason_codes"] == ["endpoint_impact_required"], result
    device.cdp_extra.append(device.port)
    req = request(table="port-authentication", changes={"port-security": "enabled"}, endpoint_impact=device.port)
    result = execute.preview(runtime, name, req)
    assert result["reason_codes"] == ["port_lldp_neighbor"], result


def test_ios_reauthentication_does_not_confirm_unchanged_session(tmp_path):
    equipment = ios_subject("iosvl2", tmp_path)
    device, _, _, request = equipment
    device._set(device.port, re.compile(r"^shutdown$"))
    device.saved = list(device.lines)
    device.link_up.add(device.port)
    device.learned_macs[device.port] = 1
    device.sessions.append(("0011.2233.4455", "mab", "B" * 24))
    device.keep_session = True
    record = apply(equipment, request(table="port-reauthentication", op="clear", changes={},
                                      endpoint_impact=device.port))
    assert record["result"] == "unknown", outcome(record)
    assert device.sessions[0][2] == "B" * 24


def test_iosxe_iol_l2_native_session_command_refuses_reset_in_preview(tmp_path, monkeypatch):
    device, runtime, name, request = ios_subject("iolxe-l2", tmp_path)
    device.replay_iol_l2_image = True
    original = device.check_query_status
    command = "show authentication sessions interface " + device.port

    def check_query_status(value):
        if value == command:
            return 0, f'Line has invalid autocommand "{command}"'
        return original(value)

    monkeypatch.setattr(device, "check_query_status", check_query_status)
    req = request(table="port-reauthentication", op="clear", changes={}, endpoint_impact=device.port)
    preview = execute.preview(runtime, name, req)
    assert preview["reason_codes"] == ["iosxe_iol_l2_auth_sessions_unsupported"]
    assert not any(line.startswith("clear authentication sessions") for line in device.sent_lines)


def test_nxos_refuses_snmp_user_with_aaa_synchronization(tmp_path):
    device = IdentityNxos()
    runtime = nxos_runtime(tmp_path, device)
    req = nxos_request(op="create", table="snmpv3-user", key="telemetry", changes={
        "group": "network-operator", "auth-pwd-ref": "DEMO_AUTH", "priv-pwd-ref": "DEMO_PRIV",
    })
    result = execute.preview(runtime, "lab-nxos", req)
    assert result["result"] == "rejected" and "synchronization disabled" in result["reasons"][0]
    assert not any(line.startswith("snmp-server user telemetry") for line in device.body)


def test_ios_refuses_first_receiver_that_would_create_a_notification_view(tmp_path):
    device, runtime, name, request = ios_subject("iosvl2", tmp_path)
    req = request(op="create", table="snmpv3-host", key="192.0.2.108", changes={"user": "monitor"})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "rejected" and "first IOS trap recipient" in preview["reasons"][0]
    assert not device.applied_blocks


def test_vty_timeout_syntax_and_exact_return(subject):
    device, runtime, name, request = subject
    nx = device.platform == "nxos"
    key = "vty" if nx else "0 4"
    rows = device.body if nx else device.lines
    indent, zero, positive, invalid = (("  ", "0", "525600", "8 0") if nx else (" ", "0 0", "8 10", "8"))
    start, end = device._block(device.vty)
    rows[start + 1:end] = [row for row in rows[start + 1:end] if not row.strip().startswith("exec-timeout ")]
    rows.insert(start + 1, indent + "exec-timeout " + zero)
    device.saved = device._config() if nx else list(rows)
    mode = [device.vty]
    assert "Invalid input" in device._line("exec-timeout " + invalid, mode)
    for value in (invalid, zero, *(["525601"] if nx else ["0 5", "0 59"])):
        refused = execute.preview(runtime, name, request(table="management-vty", key=key, changes={"idle-timeout": value}))
        assert refused["result"] == "rejected", refused
    record = apply(subject, request(table="management-vty", key=key, changes={"idle-timeout": positive}))
    assert record["result"] == "confirmed", outcome(record)
    assert record["plan"]["predicted"]["before"] == {"idle-timeout": zero}
    return_change(runtime, record)
    assert indent + "exec-timeout " + zero in device.snapshot()


def test_ios_xe_vty_undo_restores_existing_subminute_timeout(tmp_path):
    equipment = ios_subject("iolxe-l2", tmp_path)
    device, runtime, _, request = equipment
    start, end = device._block(device.vty)
    device.lines[start + 1:end] = [row for row in device.lines[start + 1:end]
                                  if not row.strip().startswith("exec-timeout ")]
    device.lines.insert(start + 1, " exec-timeout 0 5")
    device.saved = list(device.lines)
    record = apply(equipment, request(table="management-vty", key="0 4", changes={"idle-timeout": "1 0"}))
    assert record["result"] == "confirmed", outcome(record)
    return_change(runtime, record)
    assert " exec-timeout 0 5" in device.lines


@pytest.mark.parametrize("statuses,expected", [(["Unauth"], "unknown"), (["Auth A"], "unknown"),
                                                (["Unauth"] * 4 + ["Auth A"] * 4 + ["Auth"], "confirmed")])
def test_xe_reauth_waits_for_authorization(tmp_path, statuses, expected):
    equipment = ios_subject("iolxe-l2", tmp_path)
    device, runtime, name, request = equipment
    device._set(device.port, re.compile(r"^shutdown$"))
    device.saved = list(device.lines)
    device.link_up.add(device.port)
    device.learned_macs[device.port] = 1
    device.sessions.append(("0011.2233.4455", "mab", "B" * 24))
    device.replacement_statuses = list(statuses)
    req = request(table="port-reauthentication", op="clear", changes={}, endpoint_impact=device.port)
    started = device.uptime
    record = apply(equipment, req)
    assert record["result"] == expected, outcome(record)
    assert record["readback"]["entries"][0]["authorized"] == (expected == "confirmed")
    assert device.uptime - started >= (10 if expected == "confirmed" else 59)
    assert device.sent_lines.count("clear authentication sessions session-id " + "B" * 24) == 1


def test_xe_reauth_retries_a_lost_readback_without_clearing_again(tmp_path, monkeypatch):
    equipment = ios_subject("iolxe-l2", tmp_path)
    device, _, _, request = equipment
    device._set(device.port, re.compile(r"^shutdown$"))
    device.saved = list(device.lines)
    device.link_up.add(device.port)
    device.learned_macs[device.port] = 1
    old_session = "B" * 24
    device.sessions.append(("0011.2233.4455", "mab", old_session))
    clear = "clear authentication sessions session-id " + old_session
    read = "show authentication sessions interface " + device.port
    check_query_status = device.check_query_status
    readbacks = 0

    def query(command):
        nonlocal readbacks
        if command == read and clear in device.sent_lines:
            readbacks += 1
            if readbacks == 1:
                raise AccessError("Connection closed by remote host")
        return check_query_status(command)

    monkeypatch.setattr(device, "check_query_status", query)
    before = device.snapshot()
    req = request(table="port-reauthentication", op="clear", changes={}, endpoint_impact=device.port)
    record = apply(equipment, req)

    assert record["result"] == "confirmed", outcome(record)
    entry, = record["readback"]["entries"]
    assert entry["authorized"] and entry["session"] != old_session
    assert readbacks == 2 and device.sent_lines.count(clear) == 1
    assert device.snapshot() == before


@pytest.mark.parametrize("method,status", [("N/A", "Unauth"), ("mab", "Auth D")])
def test_xe_reauth_refuses_an_unauthorized_or_blocked_initial_session(tmp_path, method, status):
    device, runtime, name, request = ios_subject("iolxe-l2", tmp_path)
    device._set(device.port, re.compile(r"^shutdown$"))
    device.saved = list(device.lines)
    device.link_up.add(device.port)
    device.learned_macs[device.port] = 1
    device.sessions.append(("0011.2233.4455", method, "B" * 24))
    device.session_status = status
    req = request(table="port-reauthentication", op="clear", changes={}, endpoint_impact=device.port)
    preview = execute.preview(runtime, name, req)
    assert preview["reason_codes"] == ["clear_scope_unverified"], preview
    assert "exactly one authorized" in preview["reasons"][0]
    assert not any(line.startswith("clear authentication sessions") for line in device.sent_lines)


@pytest.mark.parametrize("active", [False, True])
def test_xe_new_style_is_refused_before_sending(tmp_path, active):
    device, runtime, name, request = ios_subject("iolxe-l2", tmp_path)
    from enrollment_helpers import certify

    for line in ("aaa new-model", "aaa authentication dot1x default group radius", "dot1x system-auth-control"):
        if line not in device.lines:
            device.lines.insert(device.lines.index("end"), line)
    if active:
        device._set(device.port, re.compile(r"^shutdown$"))
        device.link_up.add(device.port)
        device.learned_macs[device.port] = 1
    device.saved = list(device.lines)
    certify(runtime, device, name)
    req = request(table="port-authentication", endpoint_impact=device.port if active else None,
                  changes={"port-control": "auto", "mab": "enabled"})
    approved = execute.preview(runtime, name, req)
    assert approved["result"] == "ready", approved
    device.mode = "new-style"
    sent = list(device.sent_lines)
    result = execute.preview(runtime, name, req)
    assert result["result"] == "rejected"
    assert "legacy IBNS" in str(result["reasons"])
    with pytest.raises(Rejected, match="legacy IBNS"):
        execute.apply(runtime, name, req, expected_plan_sha256=approved["plan_sha256"])
    assert sent == device.sent_lines


def test_snmp_user_delete_uses_both_inventories(subject):
    device, runtime, name, request = subject
    create = apply(subject, snmp_request(subject))
    assert create["result"] == "confirmed", outcome(create)
    delete = request(op="delete", table=snmp.USER, key="telemetry", changes={}, request_id="remove-snmp-user")
    record = apply(subject, delete)
    assert record["result"] == "confirmed", outcome(record)
    assert "telemetry" not in device._snmp_users()
    assert execute._stored_plan(runtime, record)["predicted"]["after"] is None
    with pytest.raises(Rejected, match="irreversible"):
        execute.preview_undo(runtime, record["change_id"], "Check return availability")
    public = runtime.store.operations.joinpath(record["change_id"] + ".json").read_text()
    assert "localizedkey" not in public and all(value not in public for value in device.vault.values())


def account_request(subject, *, op="create", key="operator-demo", request_id="manage-local-account"):
    from uuid import uuid4

    device, _, _, request = subject
    sample = uuid4().hex
    device.vault = {"DEMO_LOCAL": sample if device.platform == "nxos" else sample[:25]}
    if device.platform == "nxos" and snmp.NX_SYNC_OFF not in device.body:
        device.body.append(snmp.NX_SYNC_OFF)
        device.saved = device._config()
    scopes = {"role": "network-operator"} if device.platform == "nxos" else {"privilege": "1"}
    return request(op=op, table=cisco_accounts.USER, key=key, request_id=request_id,
                   changes={} if op == "delete" else {**scopes, "password-ref": "DEMO_LOCAL"})


def test_local_account_lifecycle_and_inventory(subject):
    device, runtime, name, _ = subject
    create = apply(subject, account_request(subject))
    assert create["result"] == "confirmed", outcome(create)
    assert "operator-demo" in runtime.store.baseline_document(name)["cisco_inventory"]["names"]
    steps = [step["step"] for step in create["steps"]]
    assert steps.index("cisco_management_login_verified") < steps.index("confirm_start")
    rotate = apply(subject, account_request(subject, op="update", request_id="rotate-local-password"))
    assert rotate["result"] == "confirmed", outcome(rotate)
    drop = apply(subject, account_request(subject, op="delete", request_id="remove-local-account"))
    assert drop["result"] == "confirmed", outcome(drop)
    assert "operator-demo" not in runtime.store.baseline_document(name)["cisco_inventory"]["names"]
    assert "username operator-demo " not in device.snapshot()
    for record in (create, rotate, drop):
        execute._stored_plan(runtime, record)
        saved = runtime.store.operations.joinpath(record["change_id"] + ".json").read_text()
        assert all(value not in saved for value in device.vault.values())


@pytest.mark.parametrize("companions", [
    ["passphrase lifetime 365 warntime 14 gracetime 3"],
    ["passphrase lifetime 99999 warntime 14 gracetime 3"] * 2,
    ["role network-admin"],
])
def test_nxos_account_rejects_nondefault_or_ambiguous_companions(companions):
    lines = ["username operator-demo password 5 example  role network-operator",
             *("username operator-demo " + line for line in companions)]
    with pytest.raises(Rejected, match="unsupported or ambiguous"):
        cisco_accounts.read("nxos", cisco_accounts.USER, "operator-demo", lines)


def test_local_account_write_and_check_logins_are_protected(subject):
    device, runtime, name, _ = subject
    for credential in (device.credential, device.check_credential):
        result = execute.preview(runtime, name, account_request(subject, op="delete", key=credential.login))
        assert result["result"] == "rejected", result


@pytest.mark.parametrize("subject", ("ios", "iosxe"), indirect=True)
def test_ios_local_account_password_length_is_checked_before_write(subject):
    device, runtime, name, _ = subject
    req = account_request(subject)
    device.vault["DEMO_LOCAL"] = "A" * 25
    assert execute.preview(runtime, name, req)["result"] == "ready"
    device.vault["DEMO_LOCAL"] = "A" * 26
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "rejected"
    assert preview["reason_codes"] == ["secret_value_unsupported"]
    assert not device.applied_blocks


def test_local_account_new_login_failure_returns_starting_state(subject):
    device, runtime, name, _ = subject
    req = account_request(subject)
    device.fail_subject = True
    record = apply(subject, req)
    assert record["result"] == "reverted", outcome(record)
    assert "operator-demo" not in device.snapshot()
    assert "cisco_inventory" not in runtime.store.baseline_document(name)


def test_nxos_role_and_aaa_apply_and_undo(tmp_path, monkeypatch):
    from enrollment_helpers import certify

    device = IdentityNxos()
    monkeypatch.setattr(exec_nxos, "PAUSE", device.advance)
    device.body.extend(["aaa group server radius staff", "  server radius-lab"])
    device.saved = device._config()
    runtime = nxos_runtime(tmp_path, device)
    name = "lab-nxos"
    certify(runtime, device, name)
    subject = device, runtime, name, nxos_request
    role = apply(subject, nxos_request(table=cisco_accounts.ROLE, op="create", key="inventory-read",
                                      changes={"permit-command": "show version"}, request_id="create-show-role"))
    assert role["result"] == "confirmed", outcome(role)
    return_change(runtime, role)
    aaa = apply(subject, nxos_request(table=cisco_accounts.AAA, key="default", changes={"login-method": "group staff"},
                                     request_id="update-default-aaa"))
    assert aaa["result"] == "confirmed", outcome(aaa)
    return_change(runtime, aaa)
    assert "aaa authentication login default group staff" not in device.snapshot()


def test_nxos_snmp_host_vrf_returns_without_short_no_form(tmp_path, monkeypatch):
    device = IdentityNxos()
    monkeypatch.setattr(exec_nxos, "PAUSE", device.advance)
    runtime = nxos_runtime(tmp_path, device)
    subject = device, runtime, "lab-nxos", nxos_request
    record = apply(subject, nxos_request(table=snmp.HOST, key="192.0.2.108", op="create",
                                       changes={"user": "monitor", "use-vrf": "management"}))
    assert record["result"] == "confirmed", outcome(record)
    assert "snmp-server host 192.0.2.108 use-vrf management" in device.body
    return_change(runtime, record)
    sent = [line for block in device.applied_blocks for line in block]
    assert "no snmp-server host 192.0.2.108 traps version 3 priv monitor" in sent
    assert "no snmp-server host 192.0.2.108 use-vrf management" in sent
    assert not any(line.startswith("snmp-server host 192.0.2.108 ") for line in device.body)
    assert any("192[.]0[.]2[.]108( |$)" in query for query in device.check_queries)


def test_cisco_account_baseline_advances_after_interrupted_finalization(tmp_path, monkeypatch):
    device, runtime, name, request = subject = ios_subject("iosvl2", tmp_path)
    req = account_request(subject)
    accounts = plugin_host.host().admin_accounts
    finalize = accounts.finalize

    def interrupted(*args):
        raise OSError("simulated interruption after the confirmed journal write")

    monkeypatch.setattr(accounts, "finalize", interrupted)
    with pytest.raises(OSError, match="simulated interruption"):
        apply(subject, req)
    monkeypatch.setattr(accounts, "finalize", finalize)
    result = execute.preview(runtime, name, request(table="management-ssh", key="global",
                                                  changes={"login-attempts": "2"}))
    assert result["result"] == "ready", result
    record = execute.apply(runtime, name, request(table="management-ssh", key="global",
                                                 changes={"login-attempts": "2"}),
                           expected_plan_sha256=result["plan_sha256"])
    assert record["result"] == "confirmed", outcome(record)
    assert "operator-demo" in runtime.store.baseline_document(name)["cisco_inventory"]["names"]


@pytest.mark.parametrize("node", ("iosvl2", "iolxe-l2"))
def test_vty_clear_requires_impact_for_the_exact_key(tmp_path, node):
    from dataclasses import replace

    device, runtime, name, request = ios_subject(node, tmp_path)
    device.vty_users = ["other-admin"]
    prior = list(device.sent_lines)
    with pytest.raises(Rejected, match="endpoint_impact must explicitly name the affected object"):
        request(table="vty-session", op="clear", key="2", endpoint_impact="3", changes={})
    valid = request(table="vty-session", op="clear", key="2", endpoint_impact="2", changes={})
    outcome = execute.preview(runtime, name, replace(valid, endpoint_impact="3"))
    assert outcome["reason_codes"] == ["endpoint_impact_required"]
    assert device.sent_lines == prior


def test_local_account_create_can_be_undone(subject):
    device, runtime, name, _ = subject
    record = apply(subject, account_request(subject))
    assert record["result"] == "confirmed", outcome(record)
    return_change(runtime, record)
    assert "operator-demo" not in device.snapshot()
    assert "operator-demo" not in runtime.store.baseline_document(name)["cisco_inventory"]["names"]


def test_nxos_synchronized_account_and_snmp_companion_return_together(tmp_path, monkeypatch):
    class SynchronizedNxos(IdentityNxos):
        def _account(self, rows, line):
            applied = super()._account(rows, line)
            if applied and line.startswith("username operator-demo "):
                rows.append("snmp-server user operator-demo network-operator auth md5 fixture-auth"
                            " priv fixture-priv localizedV2key")
            elif applied and line == "no username operator-demo":
                rows[:] = [row for row in rows if not row.startswith("snmp-server user operator-demo ")]
            return applied

        def check_query_status(self, command):
            if command == "show snmp user":
                row = ("operator-demo       md5       des(no)       network-operator\n"
                       if any(line.startswith("snmp-server user operator-demo ") for line in self.body) else "")
                return 0, NX_SNMP_USER.replace("monitor             sha       aes-128(no)   network-operator\n", row)
            return super().check_query_status(command)

    device = SynchronizedNxos()
    monkeypatch.setattr(exec_nxos, "PAUSE", device.advance)
    runtime = nxos_runtime(tmp_path, device)
    subject = device, runtime, "lab-nxos", nxos_request
    req = account_request(subject)
    device.body.remove(snmp.NX_SYNC_OFF)
    device.saved = device._config()
    before = device._config()
    record = apply(subject, req)
    assert record["result"] == "confirmed", outcome(record)
    assert "operator-demo" in device.check_query_status("show snmp user")[1]
    journal = runtime.store.operations.joinpath(record["change_id"] + ".json").read_text()
    assert "fixture-auth" not in journal and "fixture-priv" not in journal
    return_change(runtime, record)
    assert "operator-demo" not in device.check_query_status("show snmp user")[1]
    assert device._config() == before


@pytest.mark.parametrize("failure,code", [
    (AccessError("query failed: private"), "port_usage_unreadable"),
    (AccessError("query timed out"), "nxos_l2_read_timeout"),
])
def test_nxos_companion_read_failure_keeps_its_refusal(tmp_path, monkeypatch, failure, code):
    device = IdentityNxos()
    monkeypatch.setattr(exec_nxos, "PAUSE", device.advance)
    runtime = nxos_runtime(tmp_path, device)
    req = account_request((device, runtime, "lab-nxos", nxos_request))
    device.body.remove(snmp.NX_SYNC_OFF)
    device.saved = device._config()
    read = device.check_query_status

    def unavailable(command):
        if command == "show snmp user":
            raise failure
        return read(command)

    monkeypatch.setattr(device, "check_query_status", unavailable)
    refused = execute.preview(runtime, "lab-nxos", req)
    assert refused["result"] == "rejected"
    assert refused["reason_codes"] == [code], refused
    assert "private" not in json.dumps(refused)


def test_nxos_explicit_vty_default_predicts_reset_then_restores_override(tmp_path, monkeypatch):
    device = IdentityNxos()
    start = device.body.index("line vty")
    device.body.insert(start + 1, "  exec-timeout 8")
    device.saved = device._config()
    monkeypatch.setattr(exec_nxos, "PAUSE", device.advance)
    runtime = nxos_runtime(tmp_path, device)
    subject = device, runtime, "lab-nxos", nxos_request
    before = device._config()
    record = apply(subject, nxos_request(table="management-vty", key="vty", changes={"idle-timeout": "30"}))
    assert record["result"] == "confirmed", outcome(record)
    assert record["plan"]["commands"] == ["configure terminal", "line vty", "no exec-timeout", "end"]
    assert record["plan"]["predicted"]["after"] == {}
    return_change(runtime, record)
    assert device._config() == before


def test_nxos_local_aaa_default_predicts_omitted_statement(tmp_path, monkeypatch):
    device = IdentityNxos()
    device.body.extend(["aaa authentication login console local", "aaa group server radius staff",
                        "  server radius-lab", "aaa authentication login default group staff"])
    device.saved = device._config()
    monkeypatch.setattr(exec_nxos, "PAUSE", device.advance)
    runtime = nxos_runtime(tmp_path, device)
    subject = device, runtime, "lab-nxos", nxos_request
    record = apply(subject, nxos_request(table="management-aaa", key="default", changes={"login-method": "local"}))
    assert record["result"] == "confirmed", outcome(record)
    assert record["plan"]["predicted"]["after"] == {}
    assert "aaa authentication login default" not in device.snapshot()
    return_change(runtime, record)
    assert "aaa authentication login default group staff" in device.snapshot()
