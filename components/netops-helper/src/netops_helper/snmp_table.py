"""Bounded numeric subtree reads using one SNMPv3 authPriv session."""

import asyncio
import re

DEFAULT_ROWS = 50
MAX_ROWS = 100
_TIMEOUT_SECONDS = 10
_MAX_VALUE_BYTES = 4096
_MAX_RESPONSE_BYTES = 32_000
_SUBTREE = re.compile(r'\.?(?:0|[1-9][0-9]{0,9})(?:\.(?:0|[1-9][0-9]{0,9})){6,41}')
_TABLES = (
    (1, 3, 6, 1, 2, 1, 2, 2),       # IF-MIB ifTable
    (1, 3, 6, 1, 2, 1, 31, 1, 1),   # IF-MIB ifXTable
    (1, 0, 8802, 1, 1, 2, 1, 4, 1), # LLDP-MIB lldpRemTable
)
_COMPLETE = frozenset(("end_of_mib", "subtree_end"))
_BOUNDED = frozenset(("row_limit", "byte_limit"))


def parse_subtree(value):
    if type(value) is not str or len(value) > 200 or not _SUBTREE.fullmatch(value):
        raise ValueError("use a numeric OID for a supported SNMP table or one of its subtrees")
    oid = tuple(map(int, value.lstrip(".").split(".")))
    if any(arc > 0xffffffff for arc in oid):
        raise ValueError("OID arcs must be at most 4294967295")
    if not any(oid[:len(table)] == table for table in _TABLES):
        raise ValueError("use a numeric OID for a supported SNMP table or one of its subtrees")
    return oid


def validate_rows(value):
    if type(value) is not int or not 1 <= value <= MAX_ROWS:
        raise ValueError(f"max_rows must be a whole number from 1 to {MAX_ROWS}")


async def walk(auth, subtree, port, max_rows, resolve_target):
    root = parse_subtree(subtree)
    validate_rows(max_rows)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    usm = auth.require_snmp_usm()
    auth.require_udp_port(port)

    values = []
    try:
        async with asyncio.timeout(_TIMEOUT_SECONDS):
            address = (await asyncio.to_thread(resolve_target, auth))[0]
            stop = await _read(address, port, usm, root, max_rows, auth.secrets, values)
    except TimeoutError:
        stop = "timeout"
    except OSError:
        stop = "transport_error"

    complete = stop in _COMPLETE
    result = {
        "vantage": "helper_host", "target": auth.alias, "ok": complete or stop in _BOUNDED,
        "subtree": ".".join(map(str, root)), "complete": complete, "stop_reason": stop, "values": values,
    }
    if not result["ok"]:
        result["error"] = "SNMP table read stopped: " + stop
    return result


async def _read(address, port, usm, root, max_rows, secrets, values):
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
        USM_AUTH_HMAC192_SHA256, USM_PRIV_CFB128_AES, UsmUserData, bulk_cmd,
    )
    from pysnmp.proto import errind, rfc1905
    from pysnmp.proto.rfc1902 import OctetString

    from .sanitize import redact_response

    engine = SnmpEngine()
    try:
        transport = await UdpTransportTarget.create((address, port), timeout=2, retries=1)
        user = UsmUserData(usm["user"], authKey=usm["auth_key"], privKey=usm["priv_key"],
                           authProtocol=USM_AUTH_HMAC192_SHA256, privProtocol=USM_PRIV_CFB128_AES)
        context = ContextData()
        cursor = root
        size = 0
        while len(values) < max_rows:
            batch = min(10, max_rows - len(values))
            indication, status, _, bindings = await bulk_cmd(
                engine, user, transport, context, 0, batch, ObjectType(ObjectIdentity(cursor)),
                lookupMib=False, ignoreNonIncreasingOid=True,
            )
            if indication or status:
                return "timeout" if isinstance(indication, errind.RequestTimedOut) else "snmp_error"
            if not bindings or len(bindings) > batch:
                return "unverified_response"
            for name, value in bindings:
                if isinstance(value, rfc1905.EndOfMibView):
                    return "end_of_mib"
                if isinstance(value, (rfc1905.NoSuchObject, rfc1905.NoSuchInstance)):
                    return "unverified_response"
                oid = tuple(name)
                if oid <= cursor:
                    return "non_increasing_oid"
                if oid[:len(root)] != root:
                    return "subtree_end"
                printable = value.prettyPrint()
                if len(printable.encode("utf-8")) > _MAX_VALUE_BYTES:
                    return "byte_limit"
                binary = isinstance(value, OctetString) and printable.startswith("0x")
                if (binary and any(secret.encode() in value.asOctets() for secret in secrets)
                        or any(len(secret.encode()) < 3 and secret in printable for secret in secrets)):
                    printable = "[REDACTED]"
                else:
                    printable = redact_response(printable, secrets)
                cell = {"oid": name.prettyPrint(), "value": printable}
                size += sum(len(field.encode("utf-8")) for field in cell.values())
                if size > _MAX_RESPONSE_BYTES:
                    return "byte_limit"
                values.append(cell)
                cursor = oid
        return "row_limit"
    except TimeoutError:
        raise
    except Exception:
        # Library errors can contain private material or arbitrary agent data.
        return "snmp_error"
    finally:
        engine.close_dispatcher()
