"""The Extreme part of the Helper read policy: slot values, reviewed commands and the log history of Switch Engine
(EXOS) and Fabric Engine.

Every function is pure. The role keeps the shared order of the checks and asks these for the Extreme part; `platform`
is the catalogue name."""

from __future__ import annotations

from collections.abc import Mapping
import re

from netops_core.port_protection import FABRIC_ENGINE_PORT
from netops_core.read.proxy_contract import canonical_decimal
from netops_core.read.query import Slot

from .query_catalog import catalog_fabric_engine, extreme

auth__ADMIN_BOUNDED_PLATFORMS = ("fabric_engine",)
inventory__CONFIG_ONLY_ADMIN_PROFILES = ("exos",)
inventory__ADMIN_BOUNDED_PLATFORMS = (*auth__ADMIN_BOUNDED_PLATFORMS, *inventory__CONFIG_ONLY_ADMIN_PROFILES)
TOKEN_PATTERNS = {
    "extreme_physical_port": re.compile(
        r"[1-9][0-9]{0,2}(?:(?::[1-9][0-9]{0,2}){1,2}|"
        r"/[1-9][0-9]{0,2})?"
    ),
}
FABRIC_INVENTORY = {
    "fabric_engine_port": "interfaces", "fabric_engine_vrf": "vrfs",
    "fabric_engine_vlan": None, "fabric_engine_mlt": None,
    "fabric_engine_account": None, "fabric_engine_syslog_host": None,
}
INTERFACE_INVENTORY = dict.fromkeys(TOKEN_PATTERNS, "interfaces")
LOG_WINDOW_KINDS = ("exos_log_source", "exos_log_severity")
LOG_INVENTORY = dict.fromkeys(LOG_WINDOW_KINDS)
DNS_NAME_PLATFORMS = frozenset({"exos"})
LOG_RANGE_QUERIES = frozenset({("exos", extreme.LOG_HISTORY)})

# EXOS permits only these reviewed show log templates, with typed source and time/severity slots.
_EXOS_LOG_COMMANDS = frozenset({
    "show log messages memory-buffer",
    "show log messages memory-buffer severity warning",
    "show log configuration",
    extreme.LOG_HISTORY_COMMAND,
})
_FABRIC_ENGINE_COMMANDS = frozenset(
    command for query in catalog_fabric_engine.QUERIES.values()
    for command in (query.command, *(query.command.removesuffix(" {" + slot + "}")
                                      for slot in query.optional_slots))
)


def validate_slot(value: str, kind: str) -> str | None:
    """The value of a Fabric Engine slot, a `ValueError` when it is not valid, None for another kind."""
    if kind in {"fabric_engine_vlan", "fabric_engine_mlt", "fabric_engine_syslog_host"}:
        maximum = {"fabric_engine_vlan": 4059, "fabric_engine_mlt": 512, "fabric_engine_syslog_host": 10}[kind]
        if len(value) <= 4 and canonical_decimal(value, 1, maximum) is not None:
            return value
        raise ValueError(f"invalid typed {kind} value")
    if kind in {"fabric_engine_port", "fabric_engine_vrf", "fabric_engine_account"}:
        pattern = {
            "fabric_engine_port": FABRIC_ENGINE_PORT,
            "fabric_engine_vrf": r"[A-Za-z0-9][A-Za-z0-9_.-]{0,15}",
            "fabric_engine_account": r"[A-Za-z0-9][A-Za-z0-9_.-]{0,19}",
        }[kind]
        if re.fullmatch(pattern, value) and value.casefold() != "all":
            return value
        raise ValueError(f"invalid typed {kind} value")
    return None


def validate_inventory(platform: str, inventory: Mapping[str, tuple[str, ...]]) -> None:
    if platform == "fabric_engine" and any(
        value.casefold() == "globalrouter" for value in inventory.get("vrfs", ())
    ):
        raise ValueError(
            "Fabric Engine refuses GlobalRouter by name; enroll named VRFs only and read the global "
            "routing table with the query without vrf"
        )


def fixed_command(platform: str, command: str) -> bool:
    """Whether the command is a whole reviewed Fabric Engine command; a `RuntimeError` for another one of the platform."""
    if platform == "fabric_engine":
        if command not in _FABRIC_ENGINE_COMMANDS:
            raise RuntimeError("Fabric Engine query is outside the reviewed ACLI templates")
        return True
    return False


def reviewed_command(platform: str, inspected: str) -> bool:
    return platform == "exos" and inspected in {
        "nslookup {name}",
        "ping count 5 vr {vr} {address}",
        "ping count 5 vr {vr} {address} from {source}",
        "traceroute vr {vr} {address}",
        "traceroute vr {vr} {address} from {source}",
    }


def reviewed_show(platform: str, inspected: str) -> bool:
    return platform == "exos" and inspected in _EXOS_LOG_COMMANDS


def log_interface_filter(platform: str, name: str, query) -> bool:
    return (platform == "exos" and name == extreme.LOG_HISTORY and query.filter_slots == {"interface"}
            and query.slots["interface"] == Slot("interfaces", "extreme_physical_port"))


def valid_log_value(value: str, kind: str) -> bool | None:
    """Whether the value is valid for a log history slot, None for another kind."""
    if kind == "exos_log_severity":
        return value in extreme.LOG_SEVERITIES
    if kind == "exos_log_source":
        return value in extreme.LOG_SOURCES
    return None


def render(platform: str, query_name: str, rendered: dict[str, str]) -> None:
    if platform == "exos" and query_name == extreme.LOG_HISTORY:
        for name in ("begin_date", "end_date"):
            year, month, day = rendered[name].split("-")
            rendered[name] = f"{month}/{day}/{year}"
