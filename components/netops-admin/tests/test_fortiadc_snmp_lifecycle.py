import asyncio
from dataclasses import replace
import json
from pathlib import Path
import re
import socket

import pytest


from fortiadc_audit_fixture import EXPORT, _insert
from netops_admin import plugin_host
from netops_admin import execute, mcp_server
from netops_admin.fortinet_execution import fortiadc_snmp
from netops_admin.access import AuditSessionLost
from netops_admin.errors import Rejected
from netops_core.plugins.ft.plan.fortios_secrets import value_tag
from test_fortiadc_admin_runtime import FakeADC, make_runtime


KEY = "observer"
MANAGER = "192.0.2.88"
FIXTURE = Path(__file__).with_name("fixtures") / "fortiadc_snmp" / "scoped.out"
PROCESSES = FIXTURE.parents[1] / "fortiadc_admin_session_scope" / "sessions.out"
SLOTS = {"ADC_AUTH": "authValueFixture42", "ADC_PRIV": "privValueFixture42"}
REFERENCES = {"auth-pwd-ref": "ADC_AUTH", "priv-pwd-ref": "ADC_PRIV"}


def measured_section(section):
    export = EXPORT.read_text()
    return re.search(rf"(?ms)^config {re.escape(section)}\n.*?^end(?=\nconfig )", export)[0] + "\n"


def full_user():
    # This one-entry stanza is from the measured full export. Only identity and encrypted tokens change.
    stanza = measured_section("system snmp user")
    stanza = stanza.replace("netops-lab-v3", KEY).replace("192.0.2.20/32", MANAGER + "/32")
    stanza = re.sub(r"<REDACTED:credential#\d+>", "ENC fixture", stanza)
    return "\n".join(stanza.splitlines()[1:-1]) + "\n"


class FakeSNMP(FakeADC):
    def __init__(self):
        super().__init__()
        self.keys = None
        self.vault_values = dict(SLOTS)
        self.writes = []
        self.proofs = []
        self.foreign_scope_changed = False
        self.agents = "status : enable\n"
        self.interface = measured_section("system interface")
        self.extra_sources = ""
        self.other_user = ""
        self.discovery = True
        self.discovered = []

    def query(self, command):
        if command == "show system snmp user":
            return self.snmp()
        if command == "get system snmp sysinfo":
            return self.agents
        if command == "diagnose system ps":
            captured = PROCESSES.read_text().replace("cli admin", f"cli {self.credential.login}")
            return captured.replace("192.0.2.66", MANAGER) + self.extra_sources
        if command == "show system interface":
            return self.interface
        return super().query(command)

    def check_query(self, command):
        if command == "show system snmp user":
            self.check_queries.append(command)
            return self.snmp()
        return super().check_query(command)

    def secret_value(self, name):
        return self.vault_values[name]

    def snmp(self):
        if self.keys is None:
            text = "config system snmp user\nend\n"
        else:
            text = FIXTURE.read_text().replace("user01", KEY)
        return _insert(text, "system snmp user", self.other_user)

    def audit_export(self):
        text = super().audit_export()
        if self.foreign_scope_changed:
            text = _insert(text, "system dns", "    set measurement 192.0.2.53\n")
        text = _insert(text, "system snmp user", self.other_user)
        if self.keys is None:
            return text
        return _insert(text, "system snmp user", full_user())

    def apply(self, steps, spec):
        if steps[0] != "config system snmp user":
            return super().apply(steps, spec)
        wire = spec.secret_bundle.resolve_all(steps)
        if wire[1].startswith("delete "):
            assert wire == ["config system snmp user", f'delete "{KEY}"', "end"]
            self.keys = None
        else:
            assert wire[1] == f'edit "{KEY}"'
            assert wire[-4:] == ["next", "end", "next", "end"]
            assert "set ip " + MANAGER + "/32" in wire
            self.keys = tuple(next(line.split('"')[1] for line in wire if line.startswith("set " + field))
                              for field in fortiadc_snmp.SLOTS)
        self.writes.append(steps)
        return len(wire)


@pytest.fixture
def appliance(tmp_path, monkeypatch):
    device = FakeSNMP()
    runtime = make_runtime(tmp_path, device, opt_in=(fortiadc_snmp.TABLE,))
    runtime.config = replace(runtime.config, mcp_undo=True)
    device.device = runtime.config.devices["adc"]
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)

    async def poll(snmp, address, user, bundle):
        device.proofs.append((len(device.writes), user))
        tags = bundle.tags(b"test")
        if device.keys is None:
            return False
        stored = {field: value_tag(b"test", field, value) for field, value in zip(fortiadc_snmp.SLOTS, device.keys)}
        return address == device.device.address and user == KEY and stored == tags

    async def discover(snmp, address):
        device.discovered.append(address)
        return device.discovery

    monkeypatch.setattr(plugin_host.native("admin.fortiadc_snmp", "fortiadc"), "_poll", poll)
    monkeypatch.setattr(plugin_host.native("admin.fortiadc_snmp", "fortiadc"), "_discover", discover, raising=False)
    return device, runtime


def request(op, suffix):
    return dict(device="adc", table=fortiadc_snmp.TABLE, op=op, key=KEY,
                changes={**REFERENCES, **({"manager": MANAGER} if op == "create" else {})},
                user_request="manage a monitoring user", reason="monitoring change", request_id="snmp-" + suffix,
                endpoint_impact=KEY)


def apply(op, suffix):
    args = request(op, suffix)
    ready = mcp_server.admin_preview(**args)
    assert ready["result"] == "ready", ready
    result = mcp_server.admin_apply(**args, expected_plan_sha256=ready["plan_sha256"])
    assert result["result"] == "confirmed", result
    return ready, result


def undo(result):
    change = result["change_id"]
    ready = mcp_server.admin_undo_preview(change, "restore earlier state")
    assert ready["result"] == "ready", ready
    result = mcp_server.admin_undo(change, "restore earlier state", ready["plan_sha256"])
    assert result["result"] == "confirmed", result
    return ready, result


def test_vault_create_delete_restore_remove_through_mcp(appliance):
    device, runtime = appliance
    missing_hash = mcp_server.admin_apply(**request("create", "missing-hash"))
    assert missing_hash["result"] == "rejected" and not device.writes
    create_preview, created = apply("create", "create")
    assert len(device.check_queries) >= 2
    assert device.keys
    delete_preview, deleted = apply("delete", "delete")
    assert device.keys is None
    restore_preview, restored = undo(deleted)
    assert device.keys
    remove_preview, removed = undo(restored)
    assert device.keys is None
    for result in (create_preview, created, delete_preview, deleted, restore_preview, restored, remove_preview, removed):
        assert all(value not in json.dumps(result) for value in SLOTS.values())
    record = runtime.store.operation(created["change_id"])
    assert all(value not in json.dumps(record) for value in SLOTS.values())
    # the plan publishes the manager only (fortiadc_plan.PROJECTED_FIELDS), and the two password lines of its
    # commands carry a vault placeholder
    plan = record["plan"]
    assert plan["predicted"]["after"] == {"manager": MANAGER}
    assert not [name for name in plan["predicted"]["after"] if re.search(r"pass|pwd", name, re.I)]
    secret_lines = [line for line in plan["commands"] if re.match(r"set (auth|priv)-pwd ", line)]
    assert len(secret_lines) == 2 and all(re.fullmatch(r'set (auth|priv)-pwd "<vault-secret:[A-Z_]+>"', line)
                                          for line in secret_lines), secret_lines
    assert len(device.writes) == 4


def test_delete_with_changed_live_credentials_is_refused(appliance):
    device, _ = appliance
    apply("create", "create")
    ready = mcp_server.admin_preview(**request("delete", "delete"))
    assert ready["result"] == "ready", ready
    device.keys = ("different-authentication", "different-privacy")
    refused = mcp_server.admin_apply(**request("delete", "delete"), expected_plan_sha256=ready["plan_sha256"])
    assert refused["result"] == "rejected" and "secret_readback_unverified" in refused["reason_codes"]
    assert len(device.writes) == 1


def test_usm_username_length_is_checked_before_writing(appliance):
    device, _ = appliance
    key = "a" * 33
    args = {**request("create", "long-name"), "key": key, "endpoint_impact": key}
    refused = mcp_server.admin_preview(**args)
    assert refused["result"] == "rejected" and not device.writes


def test_undo_delete_refuses_rotated_vault_reference(appliance):
    # A new bundle alone is valid. Only comparison with the previous plan can reject the rotation.
    device, _ = appliance
    apply("create", "create")
    _, deleted = apply("delete", "delete")
    device.vault_values["ADC_AUTH"] = "different-vault-value"
    refused = mcp_server.admin_undo_preview(deleted["change_id"], "restore earlier state")
    assert refused["result"] == "rejected" and "secret_object_changed" in refused["reason_codes"]
    assert device.keys is None and len(device.writes) == 2


def test_undo_without_approval_hash_is_refused(appliance):
    device, _ = appliance
    _, created = apply("create", "create")
    refused = mcp_server.admin_undo(created["change_id"], "restore earlier state", None)
    assert refused["result"] == "rejected" and "secret_undo_hash_required" in refused["reason_codes"]
    assert device.keys and len(device.writes) == 1


@pytest.mark.parametrize(("change", "code", "attempted"), [
    ("agent", "fortiadc_snmp_agent_unavailable", False),
    ("interface", "fortiadc_snmp_interface_access", False),
    ("source", "fortiadc_snmp_manager_source", False),
    ("udp", "fortiadc_snmp_agent_unavailable", True),
])
def test_create_preflight_blocks_unverified_polling_path(appliance, change, code, attempted):
    device, _ = appliance
    if change == "agent":
        device.agents = "status : disable\n"
    elif change == "interface":
        device.interface = device.interface.replace("https ping ssh snmp", "https ping ssh")
    elif change == "source":
        device.extra_sources = f"4417 root 337m S cli {device.credential.login} 0 admin SSH(192.0.2.89)\n"
    else:
        device.discovery = False
    result = mcp_server.admin_preview(**request("create", change))
    assert result["result"] == "rejected" and code in result["reason_codes"]
    assert device.discovered == ([device.device.address] if attempted else [])
    assert not device.writes


def test_another_unsupported_user_does_not_block_the_target(appliance):
    device, _ = appliance
    device.other_user = full_user().replace(KEY, "another-user").replace("authpriv", "authnopriv")
    apply("create", "separate")
    apply("delete", "separate-delete")
    assert device.keys is None and "another-user" in device.snmp()


@pytest.mark.parametrize(("conflict", "running_loop"), [
    (None, False), (None, True), ("scope", False), ("target", False), ("reader", False),
])
def test_failed_proof_compensates_only_the_owned_create(appliance, monkeypatch, tmp_path, conflict, running_loop):
    device, runtime = appliance
    calls = []

    async def fail(snmp, address, user, bundle):
        calls.append((address, user))
        if conflict == "scope":
            device.foreign_scope_changed = True
        elif conflict == "target":
            show = device.snmp
            monkeypatch.setattr(device, "snmp", lambda: show().replace(MANAGER, "192.0.2.89"))
        elif conflict == "reader":
            query = device.check_query
            monkeypatch.setattr(device, "check_query", lambda cmd: query(cmd).replace(MANAGER, "192.0.2.89"))
        raise RuntimeError(SLOTS["ADC_AUTH"])

    monkeypatch.setattr(plugin_host.native("admin.fortiadc_snmp", "fortiadc"), "_poll", fail)
    args = request("create", "probe-failed")
    ready = mcp_server.admin_preview(**args)
    assert ready["result"] == "ready", ready

    async def call_tool():
        return mcp_server.admin_apply(**args, expected_plan_sha256=ready["plan_sha256"])

    if running_loop:
        result = asyncio.run(call_tool())
    else:
        result = mcp_server.admin_apply(**args, expected_plan_sha256=ready["plan_sha256"])
    record = runtime.store.operation(result["change_id"])
    if conflict is None:
        assert result["result"] == "reverted", result
        assert device.keys is None and len(device.writes) == 2
        assert any(step["step"] == "compensation_verified" for step in record["steps"])
    else:
        assert result["result"] == "unknown", result
        assert device.keys and len(device.writes) == 1
    assert calls == [(device.device.address, KEY)]
    assert "RuntimeError" in json.dumps(record)
    assert all(value not in json.dumps((result, record)) for value in SLOTS.values())
    assert all(value not in (tmp_path / "audit" / "audit.jsonl").read_text() for value in SLOTS.values())


def test_recovery_after_a_lost_session_still_requires_credential_proof(appliance, monkeypatch):
    device, runtime = appliance
    read_audit = device.fortiadc_audit_read

    def disconnect_after_create():
        if device.keys:
            monkeypatch.setattr(device, "fortiadc_audit_read", read_audit)
            raise AuditSessionLost("timeout")
        return read_audit()

    calls = []

    async def fail_poll(snmp, address, user, bundle):
        calls.append((address, user))
        return False

    monkeypatch.setattr(device, "fortiadc_audit_read", disconnect_after_create)
    monkeypatch.setattr(plugin_host.native("admin.fortiadc_snmp", "fortiadc"), "_poll", fail_poll)
    args = request("create", "disconnected")
    ready = mcp_server.admin_preview(**args)
    result = mcp_server.admin_apply(**args, expected_plan_sha256=ready["plan_sha256"])
    assert result["result"] == "unknown" and not calls
    recovered, = execute.recover(runtime, "adc")
    assert recovered["result"] == "unknown"
    assert calls == [(device.device.address, KEY)] and device.keys and len(device.writes) == 1


def test_real_snmpv3_responder_from_an_active_event_loop(monkeypatch):
    def discover(address):
        plugin_host.plugin_call("fortiadc_snmp.require_discovery", "fortiadc", dict(address=address))

    def prove(access, plan):
        plugin_host.plugin_call("fortiadc_snmp.prove_credentials", "fortiadc",
                                dict(access=plugin_host.as_api(access), plan=plan))

    from types import SimpleNamespace

    from pysnmp.carrier.asyncio.dgram import udp
    from pysnmp.entity import config
    from pysnmp.entity.rfc3413 import cmdrsp, context
    from pysnmp.hlapi.v3arch.asyncio import SnmpEngine, UdpTransportTarget

    address = "127.0.0.1"
    auth, priv = SLOTS.values()
    create_transport = UdpTransportTarget.create
    access = SimpleNamespace(device=SimpleNamespace(address=address))
    plan = {"key": KEY}

    def client():
        async def running_loop():
            discover(address)
            for keys in ((auth, priv), (priv, priv), (auth, auth)):
                access.secret_bundle = SimpleNamespace(value_for=dict(zip(fortiadc_snmp.SLOTS, keys)).__getitem__)
                if keys == (auth, priv):
                    prove(access, plan)
                else:
                    with pytest.raises(Rejected, match="credentials could not be verified"):
                        prove(access, plan)

        asyncio.run(running_loop())

    async def run():
        agent = SnmpEngine()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listen, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
            listen.bind((address, 0))
            silent.bind((address, 0))
            destination = listen.getsockname()

            async def local_transport(target, **_options):
                assert target == (address, 161)
                return await create_transport(destination, timeout=0.25, retries=0)

            monkeypatch.setattr(UdpTransportTarget, "create", local_transport)
            try:
                config.add_transport(agent, udp.DOMAIN_NAME, udp.UdpAsyncioTransport().open_server_mode(sock=listen))
                config.add_v3_user(agent, KEY, config.USM_AUTH_HMAC192_SHA256, auth, config.USM_PRIV_CFB128_AES, priv)
                config.add_vacm_user(agent, 3, KEY, "authPriv", readSubTree=(1, 3, 6, 1, 2, 1))
                cmdrsp.GetCommandResponder(agent, context.SnmpContext(agent))
                await asyncio.to_thread(client)
                destination = silent.getsockname()
                with pytest.raises(Rejected, match="discovery report was not received"):
                    await asyncio.to_thread(discover, address)
                with pytest.raises(Rejected, match="credentials could not be verified"):
                    await asyncio.to_thread(prove, access, plan)
            finally:
                agent.close_dispatcher()

    asyncio.run(run())


def test_delete_compensates_after_foreign_configuration_change(appliance, monkeypatch):
    device, _ = appliance
    apply("create", "create")
    write = device.apply

    def change_other_state(commands, spec):
        result = write(commands, spec)
        if commands[1].startswith("delete "):
            device.foreign_scope_changed = True
        return result

    monkeypatch.setattr(device, "apply", change_other_state)
    args = request("delete", "delete")
    ready = mcp_server.admin_preview(**args)
    assert ready["result"] == "ready", ready
    result = mcp_server.admin_apply(**args, expected_plan_sha256=ready["plan_sha256"])
    assert result["result"] == "reverted", result
    assert device.keys is not None and device.foreign_scope_changed
    assert len(device.writes) == 3
    # The restored user must pass the credential probe after the inverse write.
    assert device.proofs[-1] == (3, KEY)
