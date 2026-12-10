"""Fabric Engine (VOSS): the 1.0.17 record projection over the JSON Lines of the standard configuration snapshot.

The standard snapshot (``ssh_read`` ``snapshot`` and ``snapshot_vlan``) is one JSON record per configuration line:
typed commands and contexts with their path and arguments, ``unparsed`` lines with their text and ``comment``
lines.  The strict view keeps what the 1.0.17 projection published:

* a typed record whose command (after a leading ``no``/``default``) is one of the public command families, or
  ``enable``/``mac-offset`` directly under a management context, stays as a record;
* its path keeps port, numeric and fixed context keys; VRF, route-map, logical IS-IS, port-selector, application
  and OVSDB names become ``[redacted]``; any other context drops the record;
* its arguments are copied only for the typed forms (no-argument commands, ``vlan create``, ``vlan members``,
  numeric values, ``duplex``, interface addresses); a quoted VLAN name becomes ``[redacted]`` and every other
  argument list collapses into ``["[redacted]"]``.  Interface addresses are copied as the standard holds them
  (1.0.17 printed the same address in the normalized ``ipaddress`` form);
* every other record (``unparsed``, ``comment``, a command outside the families, a context or operand outside
  the projection, a record of another shape) is dropped and counted as unparsed.

A stream that is not JSON Lines records is refused.  The projection of a projected record (or of a stored 1.0.17
record) is the record itself.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Mapping, Sequence

from .. import markers
from ..projection import RECORD_VERBS, Decision, Refusal, drop, record
from ..tables.fabric_engine import TABLES as _GENERATED
from netops_core.port_protection import FABRIC_ENGINE_PORT

REDACTED = markers.FABRIC_REDACTED
KINDS = frozenset({"snapshot", "snapshot_vlan"})
REFUSED_NOT_RECORDS = "not-records"
DROP_UNPARSED = "unparsed"
DROP_COMMENT = "comment"
DROP_NOT_PUBLIC = "not-public"
DROP_CONTEXT = "context"
DROP_OPERAND = "operand"
DROP_SHAPE = "shape"

_RECORD_KEYS = frozenset({"arguments", "command", "kind", "line", "path"})
_PREFIXES = ("no", "default")

# The operand forms of the 1.0.17 projection; they decide what is copied, so they are part of the layer id.
_PATTERNS = {
    "port": FABRIC_ENGINE_PORT,
    "numeric_key": r"[0-9]{1,8}",
    "management_key": r"(?:i-sid )?[0-9]{1,8}",
    "operand": r"[A-Za-z0-9][A-Za-z0-9:/.,-]{0,80}",
    "vlan_create": r'[0-9]{1,4}(?: name "[^"]*")? type (?:port-mstprstp [0-9]{1,4}|spbm-bvlan|port)',
    "vlan_members": r"(?:add|remove) [0-9]{1,4} (?:[0-9/,\-]{3,80})",
}

TABLES: dict[str, Any] = {
    **_GENERATED,
    # The public commands of records: the 1.0.17 families and the management switches (checked against their
    # context below).
    RECORD_VERBS: tuple(sorted({*_GENERATED["public_verbs"], *_GENERATED["management_verbs"]})),
    "patterns": _PATTERNS,
}


class _Outside(ValueError):
    """The record is outside the projection; ``reason`` names the drop."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _fullmatch(name: str, value: str, flags: int = 0) -> bool:
    return re.fullmatch(_PATTERNS[name], value, flags) is not None


def _operand(argument: str) -> str:
    if not _fullmatch("operand", argument):
        raise _Outside(DROP_OPERAND)
    return argument


def _path(path: list[dict[str, str]]) -> list[dict[str, str]]:
    projected = []
    for context in path:
        kind, key = context["kind"], context["key"]
        if kind == "gigabitethernet" and _fullmatch("port", key):
            pass
        elif kind in TABLES["numeric_contexts"] and _fullmatch("numeric_key", key):
            pass
        elif kind == "management" and _fullmatch("management_key", key):
            pass
        elif (kind, key) in TABLES["fixed_contexts"]:
            pass
        elif kind in TABLES["redacted_contexts"]:
            # Arbitrary context names and selectors may contain private values.
            key = REDACTED
        else:
            raise _Outside(DROP_CONTEXT)
        projected.append({"kind": kind, "key": key})
    return projected


def _address(arguments: list[str]) -> bool:
    try:
        if len(arguments) == 1:
            ipaddress.ip_interface(arguments[0])
        else:
            for argument in arguments:
                ipaddress.IPv4Address(argument)
    except ValueError:
        return False
    return True


def _arguments(verb: str, arguments: list[str]) -> list[str]:
    if not arguments and verb in TABLES["no_arg_verbs"]:
        return []
    if verb == "vlan create":
        # A name redacted by an earlier projection stands for the quoted name it replaced.
        joined = " ".join('""' if part == REDACTED else part for part in arguments)
        if _fullmatch("vlan_create", joined, re.I):
            return [REDACTED if part.startswith('"') or part == REDACTED else _operand(part)
                    for part in arguments]
    if verb == "vlan members" and len(arguments) == 3 and _fullmatch("vlan_members", " ".join(arguments), re.I):
        return list(arguments)
    if verb in TABLES["numeric_verbs"] and len(arguments) == 1 and arguments[0].isdigit():
        return [_operand(arguments[0])]
    if verb == "duplex" and tuple(arguments) in TABLES["duplex_arguments"]:
        return list(arguments)
    if verb in TABLES["address_verbs"] and 1 <= len(arguments) <= 2 and _address(arguments):
        return list(arguments)
    return [REDACTED] if arguments else []


def _typed(entry: Any) -> bool:
    """True for a typed record of the standard snapshot with exactly the fields the projection publishes."""
    if not isinstance(entry, dict) or set(entry) != _RECORD_KEYS or entry["kind"] not in ("command", "context"):
        return False
    line, command, arguments, path = entry["line"], entry["command"], entry["arguments"], entry["path"]
    return (type(line) is int and isinstance(command, str) and bool(command)
            and isinstance(arguments, list) and all(isinstance(item, str) for item in arguments)
            and isinstance(path, list) and all(
                isinstance(part, dict) and set(part) == {"kind", "key"}
                and all(isinstance(value, str) for value in part.values()) for part in path))


def _no_duplicate_keys(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def project_record(entry: Mapping[str, Any]) -> dict[str, Any]:
    """The published record of one typed standard record; raises ``ValueError`` (a drop reason) when the 1.0.17
    projection left it out."""
    if not _typed(entry):
        raise _Outside(DROP_SHAPE)
    verb = entry["command"]
    prefix, _, family = verb.partition(" ")
    command = family if prefix in _PREFIXES else verb
    path = entry["path"]
    management = command in TABLES["management_verbs"] and bool(path) and path[-1]["kind"] == "management"
    if command not in TABLES["public_verbs"] and not management:
        raise _Outside(DROP_NOT_PUBLIC)
    arguments = _arguments(verb, entry["arguments"])
    if any(markers.contains_placeholder(argument) for argument in arguments):
        arguments = [REDACTED]  # a copied operand never carries a masked value
    return {"arguments": arguments, "command": verb, "kind": entry["kind"], "line": entry["line"],
            "path": _path(path)}


class FabricEngine:
    name = "fabric-engine"
    platforms = ("fabric_engine",)
    kinds = KINDS
    tables = TABLES

    def decide(self, lines: Sequence[str], kind: str, meta: Mapping[str, Any]) -> list[Decision] | Refusal:
        decisions = []
        for number, line in enumerate(lines):
            try:
                entry = json.loads(line, object_pairs_hook=_no_duplicate_keys)
            except ValueError:
                return Refusal(REFUSED_NOT_RECORDS)
            if not isinstance(entry, dict):
                return Refusal(REFUSED_NOT_RECORDS)
            if entry.get("kind") == "unparsed":
                decisions.append(drop(number, reason=DROP_UNPARSED))
                continue
            if entry.get("kind") == "comment":
                decisions.append(drop(number, reason=DROP_COMMENT))
                continue
            try:
                projected = project_record(entry)
            except _Outside as outside:
                decisions.append(drop(number, reason=outside.reason))
                continue
            changed = projected != entry
            decisions.append(record(number, number + 1, json.dumps(projected, sort_keys=True),
                                    reason="redacted" if changed else "public"))
        return decisions


GRAMMAR = FabricEngine()
