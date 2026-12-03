"""Fabric Engine time, logging and SNMP profiles."""

from __future__ import annotations

import re

from netops_core.fabric_engine_config import Snapshot

from .fabric_engine_accounts import SNMP_AUTH_PRIV, SNMP_USER, snmp_user_state
from .fabric_engine_l2 import (
    Observation, Plan, Protection, Refused, change, clean_word, config_key, decimal, exact_values, observe,
    read_output,
)
from .fabric_engine_l3 import ipv4

ADMIN_LIVE_OPERATIONS = {
    "system-name": ("update",),
}
ADMIN_PROFILES = frozenset(ADMIN_LIVE_OPERATIONS) | {"snmp-host", "ntp-server", "syslog-host"}


SYSNAME_QUERY = "show sys-info | include SysName"
SYSTEM_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,19}", re.ASCII)
SYSNAME_READBACK = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII)
SNMP_HOST_QUERY = "show snmp-server host | no-more"
SNMP_HOST_HEADERS = (
    "Target Name TDomain TAddress TMask",
    "Target Name Timeout Retry TagList Params MMS",
    "Target Name MP Model Security Name Sec Level",
)


def system_name_snapshot(config, key, operational):
    if key != "global":
        raise Refused("invalid_key")
    output = read_output(operational, "system_name_unverified")
    names = re.findall(r"(?m)^[ \t]*SysName[ \t]*:[ \t]*([^\r\n]*?)[ \t\r]*$", output)
    if len(names) != 1 or not SYSNAME_READBACK.fullmatch(names[0]):
        raise Refused("system_name_unverified")
    config_key(config)
    owned = []
    seen = set()
    for row in config.entries:
        family = row.verb.removeprefix("no ").removeprefix("default ")
        is_name = family == "snmp-server" and row.arguments[:1] == ("name",)
        selected = is_name or family == "prompt"
        owned.append(selected)
        if not selected:
            continue
        args = row.arguments[1:] if is_name else row.arguments
        if (row.path or row.verb != family or family in seen or len(args) != 1
                or args[0] not in (names[0], f'"{names[0]}"')):
            raise Refused("system_name_unverified")
        seen.add(family)
    return observe(config, owned, {"name": names[0], "explicit": "yes" if seen else "no"})


def system_name_plan(config, key, op, values, operational):
    if op != "update":
        raise Refused("unsupported_operation")
    exact_values(values, "name")
    name = clean_word(values["name"], SYSTEM_NAME)
    before = system_name_snapshot(config, key, operational)
    current = dict(before.values)
    previous = current["name"]
    if name == previous:
        raise Refused("no_change")
    inverse = (f"snmp-server name {clean_word(previous, SYSTEM_NAME)}" if current["explicit"] == "yes"
               else "default snmp-server name")
    return change("system-name", key, before, {"name": name, "explicit": "yes"},
                  (f"snmp-server name {name}",), (inverse,),
                  operational_readback=SYSNAME_QUERY, prompt_transition=(previous, name))


def snmp_host_tables(result):
    reason = "snmp_target_unverified"
    output = read_output(result, reason)
    tables = ({}, {}, {})
    section = -1
    for line in output.splitlines():
        words = line.split()
        joined = " ".join(words)
        if joined in SNMP_HOST_HEADERS:
            section += 1
            if section >= len(tables) or joined != SNMP_HOST_HEADERS[section]:
                raise Refused(reason)
            continue
        if section == -1 or not joined or re.fullmatch(r"[=*-]{3,}|Target (?:Address|Params) Configuration", joined):
            continue
        lengths = ((3, 4), (6,), (4,))
        if len(words) not in lengths[section] or words[0] in tables[section]:
            raise Refused(reason)
        tables[section][words[0]] = tuple(words[1:])
    if section != len(tables) - 1:
        raise Refused(reason)
    addresses, delivery, security = tables
    if not set(addresses) == set(delivery) == set(security):
        raise Refused(reason)
    return addresses, delivery, security


def snmp_host_snapshot(config, key, operational):
    ipv4(key)
    config_key(config)
    addresses, delivery, security = snmp_host_tables(operational)
    hits = [identifier for identifier, address in addresses.items()
            if address[0] == "ipv4" and address[1].partition(":")[0] == key]
    if len(hits) > 1:
        raise Refused("unsupported_snmp_host")
    values = None
    if hits:
        identifier = hits[0]
        model, user, level = security[identifier]
        if (addresses[identifier] != ("ipv4", key + ":162")
                or delivery[identifier] != ("1500", "3", "trapTag", identifier, "484")
                or model != "usm" or level != "authPriv"):
            raise Refused("unsupported_snmp_host")
        values = {"security-name": clean_word(user, SNMP_USER)}
    object_tokens = {key, key + ":162", *hits}
    owned = [
        row.verb in {"snmp-server", "no snmp-server", "default snmp-server"}
        and row.arguments[:1] in (("host",), ("target-address",), ("target-params",))
        and any(token.strip('"\'') in object_tokens for token in row.arguments[1:])
        for row in config.entries
    ]
    rows = [(row.path, row.verb, row.arguments) for row, selected in zip(config.entries, owned, strict=True)
            if selected]
    expected = [((), "snmp-server", ("host", key, "v3", "authPriv", values["security-name"]))] if values else []
    if rows != expected:
        raise Refused("snmp_target_unverified")
    return observe(config, owned, values)


def snmp_host_plan(config, key, op, values, impact, operational, principal):
    before = snmp_host_snapshot(config, key, operational)
    if op == "create" and before.values is None:
        exact_values(values, "security-name")
        desired = values
    elif op == "delete" and before.values is not None:
        exact_values(values)
        require_impact(impact)
        desired = dict(before.values)
    else:
        raise Refused("unsupported_operation")
    user = clean_word(desired["security-name"], SNMP_USER)
    current, _ = snmp_user_state(principal, user)
    if current != SNMP_AUTH_PRIV:
        raise Refused("snmp_principal_unverified")
    add = f"snmp-server host {key} v3 authPriv {user}"
    drop = f"no snmp-server host {key} v3 {user}"
    commands, inverse = ((add,), (drop,)) if op == "create" else ((drop,), (add,))
    return change("snmp-host", key, before, desired if op == "create" else None, commands, inverse,
                  operational_readback=SNMP_HOST_QUERY)


def flat_rows(config, family, object_type, key, *, allow_no=False):
    config_key(config)
    mask = [
        entry.verb in (family, "no " + family, "default " + family)
        and entry.arguments[:2] == (object_type, key)
        for entry in config.entries
    ]
    rows = [entry for entry, include in zip(config.entries, mask, strict=True) if include]
    verbs = (family, "no " + family) if allow_no else (family,)
    if any(entry.path or entry.verb not in verbs for entry in rows):
        raise Refused("unsupported_service_scope")
    return mask, [(entry.verb, entry.arguments[2:]) for entry in rows]


def ntp_snapshot(config, key):
    ipv4(key)
    owned, rows = flat_rows(config, "ntp", "server", key, allow_no=True)
    if not rows:
        return observe(config, owned, None)
    if rows not in ([("ntp", ())], [("ntp", ()), ("no ntp", ("enable",))]):
        raise Refused("unsupported_ntp_server")
    return observe(config, owned, {"enabled": "yes" if len(rows) == 1 else "no"})


def ntp_create(key, enabled):
    if enabled not in ("yes", "no"):
        raise Refused("invalid_value")
    add = f"ntp server {key}"
    return (add,) if enabled == "yes" else (add, f"no {add} enable")


def require_impact(confirmed):
    if confirmed is not True:
        raise Refused("endpoint_impact_required")


def ntp_plan(config, key, op, values, impact):
    before = ntp_snapshot(config, key)
    delete = f"no ntp server {key}"
    if op == "create" and before.values is None:
        exact_values(values, "enabled")
        return change("ntp-server", key, before, values, ntp_create(key, values["enabled"]), (delete,))
    if before.values is None:
        raise Refused("unsupported_operation")
    old = dict(before.values)["enabled"]
    if op == "update":
        exact_values(values, "enabled")
        enabled = values["enabled"]
        if enabled not in ("yes", "no"):
            raise Refused("invalid_value")
        if old == "yes" and enabled == "no":
            require_impact(impact)
        enable = f"ntp server {key} enable"
        disable = "no " + enable
        return change("ntp-server", key, before, values,
                      (enable if enabled == "yes" else disable,), (enable if old == "yes" else disable,))
    if op == "delete":
        exact_values(values)
        configured = {e.arguments[1] for e in config.entries
                      if e.verb == "ntp" and not e.path and len(e.arguments) >= 2 and e.arguments[0] == "server"}
        if old == "yes" or len(configured) <= 1:
            require_impact(impact)
        return change("ntp-server", key, before, None, (delete,), ntp_create(key, old))
    raise Refused("unsupported_operation")


def syslog_snapshot(config, key):
    decimal(key, 1, 10)
    owned, rows = flat_rows(config, "syslog", "host", key)
    if not rows:
        return observe(config, owned, None)
    addresses = [args[1] for _, args in rows if len(args) == 2 and args[0] == "address"]
    if len(addresses) != 1 or len(rows) != 2 or ("syslog", ()) not in rows:
        raise Refused("unsupported_syslog_host")
    return observe(config, owned, {"address": ipv4(addresses[0])})


def syslog_plan(config, key, op, values, impact):
    before = syslog_snapshot(config, key)
    host = f"syslog host {key}"
    address = host + " address "
    if op == "create" and before.values is None:
        exact_values(values, "address")
        return change("syslog-host", key, before, values, (host, address + ipv4(values["address"])), ("no " + host,))
    if before.values is None:
        raise Refused("unsupported_operation")
    old = dict(before.values)["address"]
    if op == "update":
        exact_values(values, "address")
        return change("syslog-host", key, before, values, (address + ipv4(values["address"]),), (address + old,))
    if op == "delete":
        exact_values(values)
        configured = {e.arguments[1] for e in config.entries
                      if e.verb == "syslog" and not e.path and len(e.arguments) >= 2 and e.arguments[0] == "host"}
        if len(configured) <= 1:
            require_impact(impact)
        return change("syslog-host", key, before, None, ("no " + host,), (host, address + old))
    raise Refused("unsupported_operation")


def snapshot(config: Snapshot, table: str, key: str, *, operational=None) -> Observation:
    if table == "ntp-server":
        return ntp_snapshot(config, key)
    if table == "syslog-host":
        return syslog_snapshot(config, key)
    if table == "system-name":
        return system_name_snapshot(config, key, operational)
    if table == "snmp-host":
        return snmp_host_snapshot(config, key, operational)
    raise Refused("profile_closed")


def plan(config: Snapshot, table: str, key: str, op: str, values: dict[str, str | None],
         *, protection: Protection, endpoint_impact: bool = False, operational=None, principal=None) -> Plan:
    if table not in ("ntp-server", "syslog-host", "system-name", "snmp-host"):
        raise Refused("profile_closed")
    protection.require((table, key))
    if table == "ntp-server":
        return ntp_plan(config, key, op, values, endpoint_impact)
    if table == "system-name":
        return system_name_plan(config, key, op, values, operational)
    if table == "snmp-host":
        return snmp_host_plan(config, key, op, values, endpoint_impact, operational, principal)
    return syslog_plan(config, key, op, values, endpoint_impact)
