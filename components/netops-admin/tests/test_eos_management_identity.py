"""EOS identity and SNMP mutations through the Admin MCP request and journal path."""
import base64
import json
from types import SimpleNamespace

import pytest

from netops_admin import execute, mcp_server, plugin_host
from netops_core.plugins.cs.plan import cisco_accounts
from netops_admin.request import parse_request
from netops_core.plugins.ar.adapter.eos_maintenance import config_hash
from test_eos import make_runtime
from test_mcp_server import call
from test_eos_boot_operation import BootDevice
from test_eos_e21_maintenance import fixture

identity = plugin_host.family_layer("eos", "plan.eos_identity")
snmp = plugin_host.family_layer("eos", "plan.eos_snmp_user")
exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")

ACCOUNT = "sample-account"
AUTH = "SAMPLE_AUTH"
PRIV = "SAMPLE_PRIV"
PASSWORD = "SAMPLE_PASSWORD"
KEY = "SAMPLE_KEY"


class ManagementDevice(BootDevice):
    def __init__(self):
        super().__init__()
        self.check_credential = SimpleNamespace(login="netops-ro")
        self.vault_values = {AUTH: "Synthetic-auth-2026", PRIV: "Synthetic-privacy-2026",
                             PASSWORD: "Synthetic-password-2026", KEY: "ssh-ed25519 " +
                             base64.b64encode(identity.SSH_BLOB + b"x" * 32).decode()}
        self.lines.insert(self.lines.index("end"), "snmp-server group sample-group v3 priv")
        self.saved = list(self.lines)
        self.subject_queries = []
        self.pending_snmp = None
        self.key_readback_mismatch = False
        self.materialize_engine_id = False
        self.hide_engine_id_without_user = False
        self.active_logins = {}
        self.fallback = None
        self.check_privilege = 1

    def secret_value(self, name):
        return self.vault_values[name]

    def cisco_password_query(self, user, password, command):
        self.subject_queries.append((user, command))
        assert user == ACCOUNT and password == self.vault_values[PASSWORD]
        return 0, "Software image version: 4.36.1F\n"

    def query(self, command):
        if command == exec_eos.QUERY_SSH_SESSIONS:
            return json.dumps({"vtys": self.active_logins})
        if command == snmp.READ:
            for row in self.lines:
                if row.startswith("snmp-server user sample-user "):
                    return fixture("show-snmp-user-json__ceos.json").replace('"sample-group"', json.dumps(row.split()[3]))
            return '{"usersByVersion": {}}'
        return super().query(command)

    def check_query(self, command):
        if command == snmp.READ:
            return self.query(command)
        if command == "show privilege":
            return f"Current privilege level is {self.check_privilege}"
        return super().check_query(command)

    def with_interactive_reader(self, spec, inspect, *, check=False):
        login = self.check_credential.login if check else self.credential.login
        method = next((line.removeprefix(identity.AUTH + " ").removesuffix(" local")
                       for line in self.lines if line.startswith(identity.AUTH + " group ")), "local")
        self.active_logins[login] = {"username": login, "service": "sshd", "state": "established",
                                     "sessionStartTime": self.epoch, "authMethod": method}
        if self.fallback is not None and method != "local":
            self.active_logins[login] = {**self.fallback, "username": login}
        query = self.check_query if check else self.query

        def read(command):
            return command + "\r\n" + query(command).rstrip() + "\r" + spec.anchor.decode("ascii")

        try:
            return inspect(read)
        finally:
            self.active_logins.pop(login)

    def _line(self, line, mode):
        words = line.split()
        current = mode[0]
        if current.startswith("session:"):
            if words[:2] == ["snmp-server", "user"]:
                engine = bytes.fromhex("800000000102030405")
                actual_auth = "different-auth" if self.key_readback_mismatch else words[7]
                auth = snmp._localized(actual_auth, engine).hex()
                priv = snmp._localized(words[10], engine)[:16].hex()
                self.pending_snmp = f"snmp-server user {words[2]} {words[3]} v3 localized {engine.hex()} auth sha256 {auth} priv aes {priv}"
                return ""
            if words[:3] == ["no", "snmp-server", "user"]:
                self.pending_snmp = ""
                return ""
            if line.startswith("commit timer ") and self.pending_snmp is not None:
                answer = super()._line(line, mode)
                if self.materialize_engine_id and self.pending_snmp and not any(
                        row.startswith(snmp.ENGINE_PREFIX) for row in self.lines):
                    engine = self.pending_snmp.split()[6]
                    self.lines.insert(self.lines.index("end"), snmp.ENGINE_PREFIX + " " + engine)
                self._replace(lambda row: row.startswith("snmp-server user sample-user "), self.pending_snmp)
                if self.hide_engine_id_without_user and not self.pending_snmp:
                    self._replace(lambda row: row.startswith(snmp.ENGINE_PREFIX))
                self.pending_snmp = None
                return answer
        if current == "config":
            if words[:2] == ["username", ACCOUNT] and words[2] == "privilege":
                self._replace(lambda row: row.startswith(f"username {ACCOUNT} privilege "),
                              " ".join(words[:6]) + " secret sha512 synthetic-server-hash")
                return ""
            if words[:2] == ["username", ACCOUNT] and words[2] == "ssh-key":
                self._replace(lambda row: row.startswith(f"username {ACCOUNT} ssh-key "), line)
                return ""
            if words[:3] == ["no", "username", ACCOUNT]:
                self._replace(lambda row: row.startswith(f"username {ACCOUNT} " + ("ssh-key " if len(words) == 4 else "")))
                return ""
            if words[0] == "role":
                self._replace(lambda row: row == line, line)
                mode[0] = "role:" + line
                return ""
            if words[:2] == ["no", "role"]:
                name = line.removeprefix("no ")
                start, stop = self._block(name)
                del self.lines[start:stop]
                return ""
            if line.startswith(identity.AUTH + " "):
                self._replace(lambda row: identity.owned(identity.AAA, "default", row), line)
                return ""
            if line == "no " + identity.AUTH:
                self._replace(lambda row: identity.owned(identity.AAA, "default", row))
                return ""
        if current.startswith("role:"):
            if line == "exit":
                mode[0] = "config"
            else:
                start, stop = self._block(current[5:])
                self.lines[start + 1:stop] = ["   " + line]
            return ""
        return super()._line(line, mode)

    def _replace(self, drop, value=None):
        self.lines = [row for row in self.lines if not drop(row)]
        if value:
            self.lines.insert(self.lines.index("end"), value)

    def apply(self, steps, spec):
        resolver = getattr(spec, "resolve", None)
        if resolver is None:
            return super().apply(steps, spec)
        try:
            return super().apply([resolver(line, self) for line in steps], spec)
        finally:
            self.applied_blocks[-1] = list(steps)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    device = ManagementDevice()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    return runtime, device


def request(table, key, op, changes, *, number=0, impact=None):
    return dict(device="lab-ceos", table=table, key=key, op=op, changes=changes, endpoint_impact=impact,
                reason="scope test", user_request="Apply the approved configuration.", request_id=f"eos-id-{number:04d}")


def change(args):
    preview = call("admin_preview", args)
    assert preview["result"] == "ready", preview
    result = call("admin_apply", {**args, "expected_plan_sha256": preview["plan_sha256"]})
    assert result["result"] == "confirmed", (result["reason"], result["steps"])
    return preview, result


def test_snmp_create_rotate_and_remove_with_slots(lab):
    runtime, device = lab
    before = config_hash(device.snapshot())
    settings = {"group": "sample-group", "auth-pwd-ref": AUTH, "priv-pwd-ref": PRIV}
    args = request(snmp.TABLE, "sample-user", "create", settings)
    preview, created = change(args)
    assert call("admin_status", {"change_id": created["change_id"]})["result"] == "confirmed"
    assert device.saved_while_pending == 0
    assert device.vault_values[AUTH] not in json.dumps(preview)
    denied = request(snmp.TABLE, "sample-user", "update", settings, number=1)
    assert call("admin_preview", denied)["reason_codes"] == ["endpoint_impact_required"]
    device.vault_values[AUTH] += "-new"
    change(denied | {"endpoint_impact": "sample-user"})
    change(request(snmp.TABLE, "sample-user", "delete", {}, number=2, impact="sample-user"))
    assert config_hash(device.snapshot()) == before
    for secret in device.vault_values.values():
        assert secret not in json.dumps(runtime.store.records())


def test_recover_snmp_after_timer_readback(lab, monkeypatch):
    class Interrupted(BaseException):
        pass

    runtime, device = lab
    before = config_hash(device.snapshot())
    args = request(snmp.TABLE, "sample-user", "create", {
        "group": "sample-group", "auth-pwd-ref": AUTH, "priv-pwd-ref": PRIV,
    })
    preview = call("admin_preview", args)
    assert preview["result"] == "ready", preview
    step = execute._step

    def interrupt(run, record, name, detail=None):
        step(run, record, name, detail)
        if name == "timer_readback":
            raise Interrupted

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", interrupt)
        with pytest.raises(Interrupted):
            execute.apply(runtime, "lab-ceos", parse_request(json.dumps(args).encode()),
                          expected_plan_sha256=preview["plan_sha256"])

    [record] = runtime.store.running("lab-ceos")
    label = exec_eos.safeguard_label(record["change_id"])
    assert exec_eos.sessions(device)["sessions"][label]["state"] == "timer_active"
    assert config_hash(device.snapshot()) != before
    [result] = execute.recover(runtime, "lab-ceos")
    assert result["result"] == "reverted", result
    assert [f"configure session {label} abort"] in device.applied_blocks
    assert device.timer is None and not device.sessions and device.saves == 0
    assert config_hash(device.snapshot()) == before


def test_snmp_update_changes_the_user_group(lab):
    _, device = lab
    device.lines.insert(device.lines.index("end"), "snmp-server group next-group v3 priv")
    device.saved = list(device.lines)
    settings = {"group": "sample-group", "auth-pwd-ref": AUTH, "priv-pwd-ref": PRIV}
    change(request(snmp.TABLE, "sample-user", "create", settings))
    args = request(snmp.TABLE, "sample-user", "update", settings | {"group": "next-group"},
                   number=1, impact="sample-user")
    change(args)
    assert any(line.startswith("snmp-server user sample-user next-group ") for line in device.lines)


@pytest.mark.parametrize("hide_engine_id", [False, True])
def test_first_snmp_user_can_materialize_only_its_engine_id(lab, hide_engine_id):
    _, device = lab
    device.materialize_engine_id = True
    device.hide_engine_id_without_user = hide_engine_id
    settings = {"group": "sample-group", "auth-pwd-ref": AUTH, "priv-pwd-ref": PRIV}
    change(request(snmp.TABLE, "sample-user", "create", settings))
    [engine] = [row for row in device.lines if row.startswith(snmp.ENGINE_PREFIX)]
    change(request(snmp.TABLE, "sample-user", "delete", {}, number=1, impact="sample-user"))
    assert (engine in device.lines) == (not hide_engine_id)
    assert not any(row.startswith("snmp-server user ") for row in device.lines)


def test_snmp_reverts_if_engine_id_disappears_with_another_receiver(lab):
    _, device = lab
    device.materialize_engine_id = True
    device.hide_engine_id_without_user = True
    device.lines.insert(device.lines.index("end"), "snmp-server host 192.0.2.10 version 3 priv another-user")
    device.saved = list(device.lines)
    settings = {"group": "sample-group", "auth-pwd-ref": AUTH, "priv-pwd-ref": PRIV}
    change(request(snmp.TABLE, "sample-user", "create", settings))
    before = config_hash(device.snapshot())
    args = request(snmp.TABLE, "sample-user", "delete", {}, number=1, impact="sample-user")
    preview = call("admin_preview", args)
    assert preview["result"] == "ready", preview
    result = call("admin_apply", {**args, "expected_plan_sha256": preview["plan_sha256"]})
    assert result["result"] == "reverted", result
    assert config_hash(device.snapshot()) == before


def test_snmp_reverts_after_a_localized_key_mismatch(lab):
    _, device = lab
    before = config_hash(device.snapshot())
    settings = {"group": "sample-group", "auth-pwd-ref": AUTH, "priv-pwd-ref": PRIV}
    args = request(snmp.TABLE, "sample-user", "create", settings)
    preview = call("admin_preview", args)
    assert preview["result"] == "ready", preview
    device.key_readback_mismatch = True
    result = call("admin_apply", {**args, "expected_plan_sha256": preview["plan_sha256"]})
    assert result["result"] == "reverted", result
    assert device.timer is None and not device.sessions and device.saves == 0
    assert config_hash(device.snapshot()) == before


def test_accounts_roles_ssh_key_and_enrollment(lab):
    runtime, device = lab
    before = config_hash(device.snapshot())
    role_args = request(identity.ROLE, "sample-role", "create", {"permit-command": "show clock"})
    change(role_args)
    account_args = request(identity.USER, ACCOUNT, "create", {
        "privilege": "1", "role": "network-operator", "password-ref": PASSWORD,
    }, number=1)
    change(account_args)
    assert device.subject_queries == [(ACCOUNT, "show version")]
    key_args = request(identity.KEY, ACCOUNT, "create", {"public-key-ref": KEY}, number=2)
    change(key_args)
    _, remove_key = change(request(identity.KEY, ACCOUNT, "delete", {}, number=3, impact=ACCOUNT))
    assert call("admin_status", {"change_id": remove_key["change_id"]})["result"] == "confirmed"
    change(request(identity.USER, ACCOUNT, "delete", {}, number=4, impact=ACCOUNT))
    change(request(identity.ROLE, "sample-role", "delete", {}, number=5, impact="sample-role"))
    assert config_hash(device.snapshot()) == before
    for secret in device.vault_values.values():
        assert secret not in json.dumps(runtime.store.records())


@pytest.mark.parametrize(("group", "server"), [
    ("sample-aaa", ["aaa group server radius sample-aaa", "   server 192.0.2.14"]),
    ("radius", ["radius-server host 192.0.2.14"]),
    ("tacacs+", ["tacacs-server host 192.0.2.14"]),
])
def test_aaa_retains_both_logins_and_protects_admin(tmp_path, monkeypatch, group, server):
    device = ManagementDevice()
    index = device.lines.index("end")
    device.lines[index:index] = [
        "aaa authentication login console local",
        *server,
    ]
    device.saved = list(device.lines)
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    before = config_hash(device.snapshot())
    args = request(identity.AAA, "default", "update", {"login-method": "local"}, impact="default")
    assert call("admin_preview", args)["result"] == "rejected"
    assert not device.applied_blocks
    change(args | {"changes": {"login-method": f"group {group} local"}, "request_id": "eos-aaa-remote"})
    change(args | {"request_id": "eos-aaa-restore"})
    assert config_hash(device.snapshot()) == before
    refused = request(identity.USER, "netops-admin", "delete", {}, number=2, impact="netops-admin")
    assert call("admin_preview", refused)["result"] == "rejected"


def test_aaa_can_return_to_local_without_console_or_server(lab):
    runtime, device = lab
    device.lines.insert(device.lines.index("end"), identity.AUTH + " group tacacs+ local")
    device.saved = list(device.lines)
    from enrollment_helpers import certify

    certify(runtime, device, "lab-ceos")
    args = request(identity.AAA, "default", "update", {"login-method": "local"}, impact="default")
    change(args)
    assert not any(line.startswith(identity.AUTH) for line in device.lines)


@pytest.mark.parametrize("failure", ["fallback", "elevated_check", "fresh_check"])
def test_aaa_remote_verification_failure_reverts(lab, monkeypatch, failure):
    runtime, device = lab
    device.lines[device.lines.index("end"):device.lines.index("end")] = [
        identity.LOCAL_CONSOLE, "radius-server host 192.0.2.14",
    ]
    device.saved = list(device.lines)
    if failure == "fallback":
        device.fallback = json.loads(fixture("show-users-detail-fallback__ceos.json"))["vtys"]["vty1"]
        assert device.fallback["authMethod"] == "local"
    elif failure == "elevated_check":
        device.check_privilege = 15
    else:
        def unreadable_check(access, platform):
            raise identity.refuse("check readback refused", "eos_identity_login_unverified")

        monkeypatch.setattr(cisco_accounts, "fresh_check", unreadable_check)
    from enrollment_helpers import certify

    certify(runtime, device, "lab-ceos")
    before = config_hash(device.snapshot())
    args = request(identity.AAA, "default", "update", {"login-method": "group radius local"}, impact="default")
    preview = call("admin_preview", args)
    assert preview["result"] == "ready", preview
    result = call("admin_apply", args | {"expected_plan_sha256": preview["plan_sha256"]})
    assert result["result"] == "reverted", result
    assert config_hash(device.snapshot()) == before
    record = runtime.store.operation(result["change_id"])
    assert any(step["step"] == "cisco_management_login_failed" for step in record["steps"])


@pytest.mark.parametrize("assignment", ["", "aaa authorization policy local default-role local",
                                        "username sample role local nopassword"])
def test_role_guard_uses_assignment_fields(lab, assignment):
    runtime, device = lab
    extra = [identity.LOCAL_CONSOLE, "role local", "   10 permit command show clock"]
    if assignment:
        extra.append(assignment)
    device.lines[device.lines.index("end"):device.lines.index("end")] = extra
    device.saved = list(device.lines)
    if assignment.startswith("username "):
        from dataclasses import replace

        configured = runtime.config.devices["lab-ceos"]
        runtime.config.devices["lab-ceos"] = replace(configured, accounts=(*configured.accounts, "sample"))
    from enrollment_helpers import certify

    certify(runtime, device, "lab-ceos")
    args = request(identity.ROLE, "local", "update", {"permit-command": "show version"}, impact="local")
    preview = call("admin_preview", args)
    assert preview["result"] == ("rejected" if assignment else "ready"), preview
