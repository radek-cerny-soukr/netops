"""Plan reversible Fabric Engine read-only accounts and SNMPv3 principals."""

from __future__ import annotations

import re
from dataclasses import dataclass
from hashlib import sha256
from typing import ClassVar, Protocol

from netops_core import fabric_engine
from netops_core.fabric_engine_ssh import Result

from .fabric_engine_l2 import Confirmation, Protection, Refused, clean_word, exact_values, read_output

ADMIN_LIVE_OPERATIONS = {"local-account": ("create",), "snmpv3-user": ("create",)}
ADMIN_PROFILES = frozenset(ADMIN_LIVE_OPERATIONS)


class AccountReader(Protocol):
    def run(self, command: str) -> Result: ...


@dataclass(frozen=True)
class Account:
    role: str
    security_mode: str
    enabled: bool | None
    builtin: bool


@dataclass(frozen=True)
class AccountPlan:
    requires_g7: ClassVar[bool] = True
    key: str
    before: None
    after: Account
    commands: tuple[str, ...]
    inverse: tuple[str, ...]
    confirmation: Confirmation
    readback_command: str
    credential_slot: str = "password"
    credential_prompts: tuple[str, str] = ("Enter password :", "Re-enter password :")


NAME = re.compile(r"[a-z][a-z0-9_-]{0,19}", re.ASCII)
BUILTINS = frozenset({"l1", "l2", "l3", "ro", "rw", "rwa", "admin", "priv", "operator", "security", "auditor"})
ABSENT = re.compile(r"(?mi)^Username does not exi(?:st|t)[.!]?\s*$")
DELETE_QUESTION = "The specified user name will be deleted! Continue (y/n) ?"
SNMP_USER = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,19}", re.ASCII)
SNMP_USER_QUERY = "show snmp-server user | no-more"
SNMP_USER_HEADER = re.compile(r"User/Security Name\s+Engine Id\s+Protocol", re.ASCII)
SNMP_USER_ROW = re.compile(r"(?P<name>\S+)\s+0x[0-9a-f]{2}(?::[0-9a-f]{2})+\s+(?P<protocols>[A-Z0-9_, -]+)",
                           re.IGNORECASE | re.ASCII)
SNMP_USER_COUNT = re.compile(r"([0-9]+) out of ([0-9]+) Total entries displayed")
SNMP_AUTH_PRIV = "HMAC_SHA, AES PRIVACY,"


@dataclass(frozen=True)
class SnmpUserPlan:
    requires_g7: ClassVar[bool] = True
    key: str
    before: None
    after: str
    other_sha256: str
    commands: tuple[str, ...]
    inverse: tuple[str, ...]
    readback_command: str = SNMP_USER_QUERY
    credential_slots: tuple[str, ...] = ("authentication", "privacy")
    credential_prompts: tuple[tuple[str, str], ...] = (
        ("authentication", "Enter the authentication protocol password :"),
        ("authentication", "Re-enter the authentication protocol password :"),
        ("privacy", "Enter the privacy protocol password :"),
        ("privacy", "Re-enter the privacy protocol password :"),
    )

    @property
    def expected_protocols(self) -> str:
        # Older journals stored the requested security level instead of the ACLI protocol field.
        return SNMP_AUTH_PRIV if self.after == "authPriv" else self.after


def snmp_user_state(result, key):
    clean_word(key, SNMP_USER)
    reason = "snmp_user_unverified"
    output = read_output(result, reason)
    lines = [line.strip() for line in output.splitlines()]
    headers = [index for index, line in enumerate(lines) if SNMP_USER_HEADER.fullmatch(line)]
    if len(headers) != 1:
        raise Refused(reason)
    other = []
    selected = []
    count = None
    for line in lines[headers[0] + 1:]:
        if not line or re.fullmatch(r"[=*-]{3,}", line):
            continue
        if count is not None:
            raise Refused(reason)
        if summary := SNMP_USER_COUNT.fullmatch(line):
            count = summary.groups()
            continue
        row = SNMP_USER_ROW.fullmatch(line)
        if row is None:
            raise Refused(reason)
        if row["name"] == key:
            selected.append(row["protocols"].upper())
        else:
            other.append(line)
    seen = str(len(selected) + len(other))
    if len(selected) > 1 or count != (seen, seen):
        raise Refused(reason)
    return (selected[0] if selected else None, sha256("\n".join(sorted(other)).encode("ascii")).hexdigest())


def plan_snmp_user(reader: AccountReader, key: str, op: str, values: dict[str, str | None],
                   *, protection: Protection) -> SnmpUserPlan:
    clean_word(key, SNMP_USER)
    protection.require(("snmpv3-user", key))
    if op != "create":
        raise Refused("unsupported_operation")
    exact_values(values, "security-level")
    if values["security-level"] != "authPriv":
        raise Refused("invalid_value")
    before, fingerprint = snmp_user_state(reader.run(SNMP_USER_QUERY), key)
    if before is not None:
        raise Refused("account_exists")
    return SnmpUserPlan(key, None, SNMP_AUTH_PRIV, fingerprint, (f"snmp-server user {key} sha aes",),
                        (f"no snmp-server user {key}",))


def verify_snmp_user(reader: AccountReader, plan: SnmpUserPlan, *, undo=False) -> bool:
    current, fingerprint = snmp_user_state(reader.run(plan.readback_command), plan.key)
    return fingerprint == plan.other_sha256 and current == (None if undo else plan.expected_protocols)


def _read(reader, key) -> tuple[str, Account | None]:
    clean_word(key, NAME)
    query = fabric_engine.account_query(key)
    results = [reader.run(command) for command in ("show boot config flags", query)]
    if any(result.rc or not result.complete or result.refusal for result in results):
        raise Refused("account_read_unverified")
    flags, accounts = (result.stdout for result in results)
    capability = fabric_engine.capabilities(None, flags, login=key, accounts=accounts)
    if capability.security_mode == "unknown":
        raise Refused("account_read_unverified")
    output = accounts.decode("ascii", errors="replace")
    matches = re.findall(rf"(?m)^{re.escape(key)}[ \t]+\S+[ \t]+(enable|disable|NA)[ \t]+"
                         r"(default|userDefined)[ \t\r]*$", output)
    if capability.role is None and not matches and ABSENT.search(output):
        return capability.security_mode, None
    if capability.role is None or len(matches) != 1 or ABSENT.search(output):
        raise Refused("account_read_unverified")
    enabled, origin = matches[0]
    return capability.security_mode, Account(capability.role, capability.security_mode,
                                             None if enabled == "NA" else enabled == "enable",
                                             origin == "default" or key in BUILTINS)


def snapshot(reader: AccountReader, key: str) -> Account | None:
    return _read(reader, key)[1]


def plan(reader: AccountReader, key: str, op: str, values: dict[str, str | None],
         *, protection: Protection) -> AccountPlan:
    clean_word(key, NAME)
    if key in BUILTINS:
        raise Refused("protected_resource")
    protection.require(("local-account", key))
    if op != "create":
        raise Refused("unsupported_operation")
    exact_values(values, "role")
    if values["role"] != "ro":
        raise Refused("invalid_value")
    security_mode, before = _read(reader, key)
    if security_mode != "classic":
        raise Refused("unsupported_security_mode")
    if before is not None:
        raise Refused("account_exists")
    delete = f"no username {key}"
    return AccountPlan(key, None, Account("ro", "classic", enabled=True, builtin=False),
                       (f"username add {key} level ro enable",), (delete,),
                       Confirmation(delete, DELETE_QUESTION), fabric_engine.account_query(key))


def verify_state(reader: AccountReader, expected: AccountPlan, *, undo=False) -> bool:
    mode, actual = _read(reader, expected.key)
    if mode != "classic":
        raise Refused("unsupported_security_mode")
    return actual == (None if undo else expected.after)


def verify(reader: AccountReader, expected: AccountPlan, *, independent_login: bool) -> bool:
    return independent_login is True and verify_state(reader, expected)


def removal_required(reader: AccountReader, plan: AccountPlan | SnmpUserPlan) -> bool:
    """Prove the account still belongs to the approved plan, or is already absent."""
    if isinstance(plan, SnmpUserPlan):
        current, _ = snmp_user_state(reader.run(plan.readback_command), plan.key)
        if current not in (None, plan.expected_protocols):
            raise Refused("plan_changed")
    else:
        mode, current = _read(reader, plan.key)
        if mode != "classic" or current not in (None, plan.after):
            raise Refused("plan_changed")
    return current is not None
