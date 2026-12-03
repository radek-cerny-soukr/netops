"""GETBULK bounds with a fake wire and real SNMPv3 authPriv over loopback."""

import asyncio
from dataclasses import replace
import json
import socket
from unittest.mock import AsyncMock, Mock

import pytest
from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config
from pysnmp.entity.rfc3413 import cmdrsp, context
from pysnmp.hlapi.v3arch import asyncio as snmp
from pysnmp.smi import builder, view
from pysnmp.proto.rfc1902 import Integer32, ObjectName, OctetString
from pysnmp.proto.rfc1905 import endOfMibView

from netops_helper import engine, snmp_table
from netops_helper.auth import AuthenticationMaterialError, EgressPolicy, TargetAuth
from netops_helper.proxy import Proxy
from test_proxy import _decode_context, _tool_call
from test_snmpv3_authpriv import USM, V3_RECORD, LEGACY_RECORD, _enroll, _emitting

ROOT = "1.3.6.1.2.1.2.2"
OUTSIDE = "1.3.6.1.2.1.2.20.1"
LOOPBACK = "127.0.0.1"
PORT = 161


def _auth(port=PORT):
    return TargetAuth(alias="switch-example", host=LOOPBACK, port=22, login="reader", secret="xy",
                      host_key_fingerprint="SHA256:fixture", snmp_usm=USM,
                      egress=EgressPolicy(addresses=(LOOPBACK,), udp_ports=(port,)))


@pytest.fixture(autouse=True)
def temporary_audit(monkeypatch, tmp_path):
    from netops_core.audit import Recorder
    from netops_helper import audit

    monkeypatch.setattr(audit, "_RECORDER", Recorder(tmp_path / "operations.jsonl", "helper"))


@pytest.fixture
def wire(monkeypatch):
    dispatcher = Mock()
    exchange = AsyncMock()
    open_udp = AsyncMock(return_value=object())
    monkeypatch.setattr(snmp, "SnmpEngine", lambda: dispatcher)
    monkeypatch.setattr(snmp.UdpTransportTarget, "create", open_udp)
    monkeypatch.setattr(snmp, "bulk_cmd", exchange)
    return exchange, dispatcher, open_udp


@pytest.mark.parametrize(("changes", "field"), [
    ({"subtree": "1.3.6.1"}, "subtree"),
    ({"subtree": "IF-MIB::ifTable"}, "subtree"),
    ({"subtree": "1.3.6.1.2.1.4294967296"}, "subtree"),
    ({"subtree": "1.3.6.1.2.1"}, "subtree"),
    ({"subtree": "1.3.6.1.2.1.2.20"}, "subtree"),
    ({"subtree": "1.3.6.1.4.1.99999"}, "subtree"),
    ({"subtree": "1.3.6.1.6.3.15"}, "subtree"),
    ({"subtree": "1.3.6.1.6.3.16"}, "subtree"),
    ({"subtree": "1.3.6.1.6.3.18"}, "subtree"),
    ({"max_rows": True}, "max_rows"),
    ({"max_rows": 101}, "max_rows"),
    ({"port": 162}, "egress"),
])
def test_proxy_checks_walk_scope(tmp_path, monkeypatch, changes, field):
    _enroll(tmp_path, monkeypatch, V3_RECORD)
    proxy = Proxy()
    emitted = _emitting(proxy, monkeypatch)
    args = {"target": "device-a", "subtree": ROOT, **changes}
    refused = proxy.request(_tool_call(1, "snmp_walk", args)) is None
    assert refused
    assert emitted[-1]["error"]["data"]["field"] == field


@pytest.mark.parametrize(("subtree", "record"), [
    (ROOT, V3_RECORD), ("." + ROOT + ".1.2", V3_RECORD),
    ("1.3.6.1.2.1.31.1.1", V3_RECORD), ("1.0.8802.1.1.2.1.4.1", V3_RECORD), (ROOT, LEGACY_RECORD),
])
def test_proxy_walk_requires_an_enrolled_authpriv_record(tmp_path, monkeypatch, subtree, record):
    _enroll(tmp_path, monkeypatch, record)
    proxy = Proxy()
    emitted = _emitting(proxy, monkeypatch)
    forwarded = proxy.request(_tool_call(1, "snmp_walk", {"target": "device-a", "subtree": subtree}))
    if record is LEGACY_RECORD:
        assert forwarded is None
        assert emitted[-1]["error"]["data"]["reason"] == "legacy_snmp_community"
    else:
        assert _decode_context(forwarded)["snmp_usm"] == USM


def test_engine_refuses_missing_credentials_before_udp(wire):
    with pytest.raises(AuthenticationMaterialError):
        asyncio.run(engine.snmp_walk(replace(_auth(), snmp_usm=None), ROOT, PORT, 5))
    wire[2].assert_not_awaited()


def test_walk_engine_refuses_an_unlisted_subtree_before_udp(wire):
    with pytest.raises(ValueError, match="supported SNMP table"):
        asyncio.run(engine.snmp_walk(_auth(), "1.3.6.1.4.1.99999", PORT, 5))
    wire[2].assert_not_awaited()


def test_walk_engine_refuses_an_address_outside_egress_before_udp(wire):
    auth = replace(_auth(), egress=EgressPolicy(addresses=("192.0.2.1",), udp_ports=(PORT,)))
    with pytest.raises(ValueError, match="outside the egress allowlist"):
        asyncio.run(engine.snmp_walk(auth, ROOT, PORT, 5))
    wire[2].assert_not_awaited()


def test_walk_stops_at_numeric_prefix_and_redacts_values(wire):
    exchange, dispatcher, open_udp = wire
    exchange.return_value = (None, 0, 0, [
        (ObjectName(ROOT + ".1.1"), OctetString("public " + USM["auth_key"])),
        (ObjectName(ROOT + ".1.2"), OctetString(b"\x00" + USM["priv_key"].encode())),
        (ObjectName(ROOT + ".1.3"), OctetString("short xy secret")),
        (ObjectName(OUTSIDE), OctetString("outside the subtree")),
    ])
    result = asyncio.run(engine.snmp_walk(_auth(), "." + ROOT, PORT, 50))
    assert result["complete"] is True and result["stop_reason"] == "subtree_end"
    assert [row["oid"] for row in result["values"]] == [ROOT + f".1.{n}" for n in range(1, 4)]
    assert result["values"][0]["value"].startswith("public ")
    assert not any(key in json.dumps(result) for key in (USM["auth_key"], USM["priv_key"]))
    assert result["values"][1]["value"] == result["values"][2]["value"] == "[REDACTED]"
    open_udp.assert_awaited_once_with((LOOPBACK, PORT), timeout=2, retries=1)
    assert exchange.await_args.args[1].security_level == "authPriv"
    dispatcher.close_dispatcher.assert_called_once_with()


@pytest.mark.parametrize(("response_oid", "limit", "stop"), [
    (ROOT + ".1.1", 2, "non_increasing_oid"),
    (ROOT + ".1.2", 2, "row_limit"),
    (ROOT + ".1.0", 2, "non_increasing_oid"),
])
def test_walk_continues_from_last_oid_and_keeps_partial_data(wire, response_oid, limit, stop):
    exchange, dispatcher, _ = wire
    exchange.side_effect = [(None, 0, 0, [(ObjectName(oid), Integer32(1))])
                            for oid in (ROOT + ".1.1", response_oid)]
    result = asyncio.run(engine.snmp_walk(_auth(), ROOT, PORT, limit))
    assert result["stop_reason"] == stop and result["complete"] is False
    assert result["ok"] is (stop == "row_limit")
    assert len(result["values"]) == (2 if stop == "row_limit" else 1)
    first, second = [call.args for call in exchange.await_args_list]
    assert first[5] == 2 and second[5] == 1
    mib = view.MibViewController(builder.MibBuilder())
    assert tuple(first[6].resolve_with_mib(mib)[0].get_oid()) == tuple(map(int, ROOT.split(".")))
    assert tuple(second[6].resolve_with_mib(mib)[0].get_oid()) == tuple(map(int, (ROOT + ".1.1").split(".")))
    dispatcher.close_dispatcher.assert_called_once_with()


def test_walk_accepts_exactly_32000_bytes_then_keeps_the_complete_rows(wire):
    exchange, dispatcher, _ = wire
    oids = [ROOT + f".1.{n}" for n in range(1, 10)]
    values = ["a" * 4096] * 7
    values.append("a" * (32000 - sum(map(len, values)) - sum(map(len, oids[:8]))))
    values.append("a")
    exchange.return_value = (None, 0, 0, [
        (ObjectName(oid), OctetString(value)) for oid, value in zip(oids, values, strict=True)
    ])
    result = asyncio.run(engine.snmp_walk(_auth(), ROOT, PORT, 50))
    assert result["ok"] and not result["complete"] and result["stop_reason"] == "byte_limit"
    assert result["values"] == [{"oid": oid, "value": value} for oid, value in zip(oids[:8], values[:8], strict=True)]
    dispatcher.close_dispatcher.assert_called_once_with()


@pytest.mark.parametrize(("bindings", "stop", "complete"), [
    ([(ObjectName(ROOT), endOfMibView)], "end_of_mib", True),
    ([(ObjectName(ROOT + ".1"), OctetString("a" * 4097))], "byte_limit", False),
    ([], "unverified_response", False),
])
def test_walk_handles_terminal_and_unverified_responses(wire, bindings, stop, complete):
    exchange, dispatcher, _ = wire
    exchange.return_value = (None, 0, 0, bindings)
    result = asyncio.run(engine.snmp_walk(_auth(), ROOT, PORT, 50))
    assert result["stop_reason"] == stop and result["complete"] is complete and not result["values"]
    dispatcher.close_dispatcher.assert_called_once_with()


def test_walk_deadline_keeps_records_and_closes_dispatcher(wire, monkeypatch):
    exchange, dispatcher, _ = wire
    monkeypatch.setattr(snmp_table, "_TIMEOUT_SECONDS", 0.25)

    async def stalled(*args, **kwargs):
        if exchange.await_count == 1:
            return None, 0, 0, [(ObjectName(ROOT + ".1"), Integer32(1))]
        await asyncio.Future()

    exchange.side_effect = stalled
    result = asyncio.run(engine.snmp_walk(_auth(), ROOT, PORT, 50))
    assert result["stop_reason"] == "timeout" and not result["ok"]
    assert len(result["values"]) == 1
    dispatcher.close_dispatcher.assert_called_once_with()


def test_walk_with_loopback_v3_agent():
    async def run():
        agent = snmp.SnmpEngine()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((LOOPBACK, 0))
                port = sock.getsockname()[1]
                transport = udp.UdpAsyncioTransport().open_server_mode(sock=sock)
                config.add_transport(agent, udp.DOMAIN_NAME, transport)
                config.add_v3_user(agent, USM["user"], config.USM_AUTH_HMAC192_SHA256, USM["auth_key"],
                                   config.USM_PRIV_CFB128_AES, USM["priv_key"])
                config.add_vacm_user(agent, 3, USM["user"], "authPriv", readSubTree=(1, 3, 6, 1, 2, 1))
                mib = agent.get_mib_builder()
                scalar, scalar_instance = mib.import_symbols("SNMPv2-SMI", "MibScalar", "MibScalarInstance")
                if_index = tuple(map(int, (ROOT + ".1.1").split(".")))
                outside = tuple(map(int, OUTSIDE.split(".")))
                mib.export_symbols(
                    "__NETOPS-TEST-MIB",
                    if_index=scalar(if_index, Integer32()).setMaxAccess("read-only"),
                    outside=scalar(outside, Integer32()).setMaxAccess("read-only"),
                    **{f"index_{index}": scalar_instance(if_index, (index,), Integer32(index))
                       for index in range(1, 24)},
                    outside_instance=scalar_instance(outside, (0,), Integer32(1)),
                )
                cmdrsp.BulkCommandResponder(agent, context.SnmpContext(agent))

                result = await engine.snmp_walk(_auth(port), ROOT, port, 100)
                assert result["complete"] is True and result["stop_reason"] == "subtree_end", result
                assert result["values"] == [
                    {"oid": ROOT + f".1.1.{index}", "value": str(index)} for index in range(1, 24)
                ]
        finally:
            agent.close_dispatcher()

    asyncio.run(run())
