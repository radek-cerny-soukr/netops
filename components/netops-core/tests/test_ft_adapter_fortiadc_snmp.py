"""FortiADC SNMPv3 adapter, derived from the Admin lifecycle and its scoped.out fixture.

See fixtures/fortiadc_snmp/PROVENANCE.md. Use only a
loopback responder for the host's PySNMP bindings.
"""
import asyncio
from dataclasses import replace
from functools import partial
from pathlib import Path
import socket
from types import SimpleNamespace
from typing import get_protocol_members, get_type_hints

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config
from pysnmp.entity.rfc3413 import cmdrsp, context
from pysnmp.entity.rfc3413.cmdgen import GetCommandGenerator
from pysnmp.hlapi.v3arch import asyncio as hlapi
from pysnmp.hlapi.v3arch.asyncio.lcd import CommandGeneratorLcdConfigurator
from pysnmp.proto import errind
from pysnmp.proto.rfc1902 import TimeTicks
import pytest

from netops_core.api import AccessError, AuditSessionLost, PluginResources, Rejected
from netops_core.domain import Operation, Role
from netops_core.host import AdminHost, operation_context
from netops_core.plugins.ft.adapter import fortiadc_snmp as snmp
from netops_core.plugins.ft.identity.fortios import Attr, parse
from netops_core.profiles import ProfileRules, secret_value_valid

MANAGER = "192.0.2.88"
USER = "observer"
SCOPED = Path(__file__).parent / "fixtures/fortiadc_snmp/scoped.out"


@pytest.fixture
def host():
    groups = {name: SimpleNamespace(**dict.fromkeys(get_protocol_members(protocol), object()))
              for name, protocol in get_type_hints(AdminHost).items()}
    library = snmp.SnmpLibrary(
        hlapi.SnmpEngine, hlapi.UdpTransportTarget, hlapi.ContextData, hlapi.UsmUserData,
        GetCommandGenerator, CommandGeneratorLcdConfigurator, errind.unknownEngineID,
        hlapi.ObjectIdentity, hlapi.ObjectType, hlapi.USM_AUTH_HMAC192_SHA256,
        hlapi.USM_PRIV_CFB128_AES, hlapi.get_cmd, TimeTicks)
    admin = SimpleNamespace(**groups, snmp=library)

    def find_profile(platform, table, firmware):
        assert (platform, table, firmware) == ("fortiadc", snmp.TABLE, "7.6.7")
        return SimpleNamespace(attributes={
            name + "-ref": SimpleNamespace(type="secret-ref", writes=name, length=(8, 32), alphabet="letters")
            for name in snmp.SLOTS})

    admin.profiles.find_profile = find_profile
    rules = ProfileRules(alphabets={"letters": str.isalpha})
    admin.profiles.secret_value_valid = partial(secret_value_valid, rules=rules)
    services = operation_context(Operation(Role.ADMIN, "fortiadc", "snmp"), admin)
    return PluginResources("adc", services=services).services.host


def make_plan():
    changes = {"auth-pwd-ref": "AUTH", "priv-pwd-ref": "PRIV", "manager": MANAGER}
    refs = snmp.references(changes)
    assert changes == {"manager": MANAGER}
    return dict(platform="fortiadc", table=snmp.TABLE, firmware="7.6.7", device="adc", request_id="create",
                op="create", key=USER, endpoint_impact=USER, predicted={"before": None, "after": changes},
                fortiadc_snmp={"refs": refs}, commands=snmp.render_create(USER, MANAGER, refs),
                inverse=["config " + snmp.SECTION, f'delete "{USER}"', "end"])


def test_plan_and_undo_bind_only_approved_values(host):
    reads = []

    def read(entry):
        reads.append(entry)
        return "synthetic" + entry

    access = SimpleNamespace(secret_value=read)
    plan = make_plan()
    bundle = snmp.bind_bundle(access, plan, b"fixture", profiles=host.profiles)
    assert bundle is access.secret_bundle and reads == ["AUTH", "PRIV"]
    assert snmp.valid_plan(plan) and "synthetic" not in repr(plan)
    assert sum("<vault-secret:" in line for line in plan["commands"]) == 2
    assert len(bundle.resolve_all(plan["commands"])) == len(plan["commands"])
    assert not snmp.valid_plan(dict(plan, endpoint_impact=None))
    undo = dict(make_plan(), op="delete", predicted={"before": {"manager": MANAGER}, "after": None},
                commands=plan["inverse"], inverse=plan["commands"])
    snmp.bind_bundle(access, undo, b"fixture", profiles=host.profiles, previous=plan)
    assert snmp.valid_plan(undo)
    access = SimpleNamespace(secret_value=lambda entry: "rotated" + entry)
    with pytest.raises(Rejected) as refused:
        snmp.bind_bundle(access, make_plan(), b"fixture", profiles=host.profiles, previous=undo)
    assert refused.value.reason_codes == ["secret_object_changed"]
    assert not hasattr(access, "secret_bundle")


def test_refuse_duplicate_references_and_public_values(host):
    with pytest.raises(Rejected) as refused:
        snmp.references({field + "-ref": "SAME" for field in snmp.SLOTS})
    assert refused.value.reason_codes == ["secret_ref_unusable"]
    access = SimpleNamespace(secret_value=lambda entry: "synthetic" + entry)
    plan = dict(make_plan(), request_id=access.secret_value("AUTH"))
    with pytest.raises(Rejected) as refused:
        snmp.bind_bundle(access, plan, b"fixture", profiles=host.profiles)
    assert refused.value.reason_codes == ["secret_ref_unusable"]
    assert "synthetic" not in str(refused.value) and not hasattr(access, "secret_bundle")


def test_scoped_and_full_readback():
    user = parse(SCOPED.read_text()).section(snmp.SECTION).entries["user01"]
    attrs = {key: user.value(key) for key in user.attrs}
    prefix = (("config", snmp.SECTION), ("edit", "user01"))
    hosts = (*prefix, ("config", "host"))
    row = (*hosts, ("edit", "1"))
    entry = user.section("host").entries["1"]
    rows = [(hosts, "config host"), (row, "edit 1"), (row, "set ip " + entry.value("ip")),
            (row, "next"), (hosts, "end")]
    assert snmp.scoped_state("user01", attrs, rows) == {"manager": MANAGER}
    assert snmp.scoped_state("user01", attrs, rows[:-1]) is None
    assert snmp.scoped_state("user01", attrs, rows + [(prefix, "unset status")]) is None
    for name, value in snmp.DEFAULTS.items():
        user.attrs.setdefault(name, Attr((value,), 1))
    assert snmp.full_state(user) == {"manager": MANAGER}
    for address in ("invalid", MANAGER + "/24", "127.0.0.1/32"):
        entry.attrs["ip"] = Attr((address,), 1)
        assert snmp.full_state(user) is None
    assert not snmp.valid_manager("invalid")


@pytest.mark.parametrize("fail_at", [1, 2])
@pytest.mark.parametrize("error", [AuditSessionLost, AccessError, OSError])
def test_preflight_read_failure_is_not_retried(fail_at, error):
    calls = []

    def query(command):
        calls.append(command)
        if len(calls) == fail_at:
            raise error("timeout")
        return "status : enable"

    with pytest.raises(AuditSessionLost if error is AuditSessionLost else Rejected) as refused:
        snmp.require_polling_path(SimpleNamespace(query=query), SimpleNamespace(address="192.0.2.1"),
                                  {"manager": MANAGER}, cli_error=lambda text: None)
    if error is not AuditSessionLost:
        code = ("fortiadc_snmp_agent_unavailable", "fortiadc_snmp_manager_source")[fail_at - 1]
        assert refused.value.reason_codes == [code]
    assert calls == ["get system snmp sysinfo", "diagnose system ps"][:fail_at]


def test_polling_requires_the_enrolled_source():
    replies = {"get system snmp sysinfo": "status : enable",
               "diagnose system ps": f"cli writer 0 admin SSH({MANAGER})"}
    access = SimpleNamespace(credential=SimpleNamespace(login="writer"), query=replies.__getitem__)
    device = SimpleNamespace(address="192.0.2.1")
    check = partial(snmp.require_polling_path, access, device, {"manager": MANAGER},
                    cli_error=lambda text: "command fail" in text)
    assert check() == device.address
    replies["diagnose system ps"] += "\ncli writer 0 admin SSH(192.0.2.89)"
    with pytest.raises(Rejected) as refused:
        check()
    assert refused.value.reason_codes == ["fortiadc_snmp_manager_source"]
    replies["get system snmp sysinfo"] += "\ncommand fail"
    with pytest.raises(Rejected) as refused:
        check()
    assert refused.value.reason_codes == ["fortiadc_snmp_agent_unavailable"]


def test_discovery_requires_post_write_dependencies(host):
    host.snmp = replace(host.snmp, get_cmd=None)
    with pytest.raises(Rejected, match="probe is unavailable") as refused:
        snmp.require_discovery("127.0.0.1", host=host)
    assert refused.value.reason_codes == ["fortiadc_snmp_probe_failed"]


def test_probe_failure_hides_detail_and_closes_dispatcher(host):
    events = []

    class Engine:
        def close_dispatcher(self):
            events.append("close")

    class Transport:
        @staticmethod
        async def create(*args, **kwargs):
            events.append("create")
            raise OSError("private detail")

    host.snmp = replace(host.snmp, SnmpEngine=Engine, UdpTransportTarget=Transport)
    with pytest.raises(Rejected) as refused:
        snmp.require_discovery("127.0.0.1", host=host)
    assert refused.value.reason_codes == ["fortiadc_snmp_probe_failed"]
    assert "OSError" in str(refused.value) and "private detail" not in str(refused.value)
    assert events == ["create", "close"]


def test_loopback_proof_from_running_event_loop(host):
    address = "127.0.0.1"
    access = SimpleNamespace(device=SimpleNamespace(address=address), secret_value=lambda entry: "synthetic" + entry)
    plan = make_plan()
    snmp.bind_bundle(access, plan, b"fixture", profiles=host.profiles)

    async def client():
        snmp.require_discovery(address, host=host)
        snmp.prove_credentials(access, plan, host=host)
        with pytest.raises(Rejected) as refused:
            snmp.prove_credentials(access, {"key": "other"}, host=host)
        assert refused.value.reason_codes == ["secret_readback_unverified"]

    async def run():
        agent = hlapi.SnmpEngine()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listen:
            listen.bind((address, 0))

            class LocalTransport:
                @staticmethod
                async def create(target, **options):
                    assert target == (address, 161) and options == {"timeout": 2, "retries": 1}
                    return await hlapi.UdpTransportTarget.create(listen.getsockname(), timeout=0.25, retries=0)

            host.snmp = replace(host.snmp, UdpTransportTarget=LocalTransport)
            try:
                config.add_transport(agent, udp.DOMAIN_NAME, udp.UdpAsyncioTransport().open_server_mode(sock=listen))
                config.add_v3_user(agent, USER, config.USM_AUTH_HMAC192_SHA256, access.secret_value("AUTH"),
                                   config.USM_PRIV_CFB128_AES, access.secret_value("PRIV"))
                config.add_vacm_user(agent, 3, USER, "authPriv", readSubTree=(1, 3, 6, 1, 2, 1))
                cmdrsp.GetCommandResponder(agent, context.SnmpContext(agent))
                await asyncio.to_thread(asyncio.run, client())
            finally:
                agent.close_dispatcher()

    asyncio.run(run())
