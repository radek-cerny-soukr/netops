"""SNMPv3 authPriv validation and bounded numeric table reads."""

import asyncio
import re
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from typing import Protocol

AUTH_PROTOCOLS = ("sha256",)
PRIV_PROTOCOLS = ("aes128",)
_USM_KEYS = frozenset({"user", "auth_protocol", "auth_key", "priv_protocol", "priv_key"})
_ERROR = "invalid SNMPv3 authPriv material"


def validate_snmp_usm(mapping: object) -> dict[str, str]:
    """Return a detached, validated USM credential without echoing input."""
    if not isinstance(mapping, Mapping) or set(mapping) != _USM_KEYS:
        raise ValueError(_ERROR)
    if (
        mapping["auth_protocol"] not in AUTH_PROTOCOLS
        or mapping["priv_protocol"] not in PRIV_PROTOCOLS
    ):
        raise ValueError(_ERROR)
    for name, minimum, maximum in (
        ("user", 1, 32), ("auth_key", 8, 4096), ("priv_key", 8, 4096),
    ):
        value = mapping[name]
        if not isinstance(value, str) or not value.isprintable():
            raise ValueError(_ERROR)
        try:
            size = len(value.encode("utf-8"))
        except UnicodeError:
            raise ValueError(_ERROR) from None
        if not minimum <= size <= maximum:
            raise ValueError(_ERROR)
    return dict(mapping)


type Oid = tuple[int, ...]


@dataclass(frozen=True, slots=True)
class Binding:
    """Numeric name and pretty-printed value, with raw bytes for OctetString."""

    oid: Oid
    printable: str = field(repr=False)
    octets: bytes | None = field(default=None, repr=False)


class Missing:
    """NoSuchObject or NoSuchInstance."""


class BulkSession(Protocol):
    async def bulk(self, cursor: Oid, batch: int) -> Sequence[Binding | None | Missing]:
        """GETBULK with zero non-repeaters, numeric OIDs and order checked by Core.

        Return None for EndOfMibView and Missing for absent objects.
        Raise TimeoutError for request timeout
        and other exceptions for library or agent errors.
        """
        ...


class SnmpAdapter(Protocol):
    def session(
        self, address: str, port: int, usm: Mapping[str, str], *, timeout: int, retries: int,
    ) -> AbstractAsyncContextManager[BulkSession]:
        """Open one SHA256/AES128 session and close its dispatcher on exit."""
        ...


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


async def walk(auth, subtree, port, max_rows, resolve_target, *,
               adapter: SnmpAdapter, redact_response: Callable):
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
            stop = await _read(address, port, usm, root, max_rows, auth.secrets, values,
                               adapter, redact_response)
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


async def _read(address, port, usm, root, max_rows, secrets, values, adapter, redact_response):
    try:
        async with adapter.session(address, port, usm, timeout=2, retries=1) as session:
            cursor = root
            size = 0
            while len(values) < max_rows:
                batch = min(10, max_rows - len(values))
                bindings = await session.bulk(cursor, batch)
                if not bindings or len(bindings) > batch:
                    return "unverified_response"
                for binding in bindings:
                    if binding is None:
                        return "end_of_mib"
                    if isinstance(binding, Missing):
                        return "unverified_response"
                    oid = binding.oid
                    if oid <= cursor:
                        return "non_increasing_oid"
                    if oid[:len(root)] != root:
                        return "subtree_end"
                    printable = binding.printable
                    if len(printable.encode("utf-8")) > _MAX_VALUE_BYTES:
                        return "byte_limit"
                    binary = binding.octets is not None and printable.startswith("0x")
                    if (binary and any(secret.encode() in binding.octets for secret in secrets)
                            or any(len(secret.encode()) < 3 and secret in printable for secret in secrets)):
                        printable = "[REDACTED]"
                    else:
                        printable = redact_response(printable, secrets)
                    cell = {"oid": ".".join(map(str, oid)), "value": printable}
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
