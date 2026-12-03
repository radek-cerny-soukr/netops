"""Ruckus Unleashed local users. The built-in administrator is a separate configuration object."""
from __future__ import annotations

import hashlib
from hmac import new as new_hmac
import re

from netops_admin.errors import Rejected, SNAPSHOT_INCOMPLETE, SnapshotRejected

TABLE = "local-user"
USER_QUERY = "show user all"
ROLE_QUERY = "show role all"
USERNAME = re.compile(r"[a-z][a-z0-9]{0,31}")
WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
PASSWORD_REF = re.compile(r"RUCKUS_USER_PASSWORD_[A-Z0-9_]{1,40}")
PASSWORD_VALUE = re.compile(r"[A-Za-z0-9]{12,32}")
INVENTORY_SECTION = {"User": ("User Name", "Full Name", "Role"), "Role": ("Name",)}
FIELD = re.compile(r"^      ([^=]+?)\s*=\s*(.*?)\s*$")
PASSWORD_FIELD = re.compile(r"(?im)^([^\S\r\n]*password[^\S\r\n]*=)[^\r\n]*")
ROLE_ADMIN_HEADER = "      Unleashed Administration:"
PASSWORD_UNVERIFIED = "local user fields confirmed; the role has no SSH/CLI login to verify the password"


def redact_passwords(text: str) -> str:
    return PASSWORD_FIELD.sub(r"\1 <redacted>", text)


def inventory(text: str, kind: str) -> dict:
    """Parse the numbered entries; the measured empty reply is just the section heading."""
    lines = [row.rstrip() for row in text.splitlines() if row.strip()]
    if lines == [kind + ":"]:
        return {}
    if lines[:2] != [kind + ":", "  ID:"] or len(lines) == 2:
        unreadable(kind)
    fields = INVENTORY_SECTION[kind]
    entries, seen, ids = {}, set(), set()
    values = None
    role_admin = False
    for row in [*lines[2:], "    0:"]:
        if match := re.fullmatch(r"    ([0-9]+):", row):
            if values is not None:
                if (not set(fields) <= values.keys() or not values[fields[0]]
                        or values[fields[0]].casefold() in seen):
                    unreadable(kind)
                name = values.pop(fields[0])
                seen.add(name.casefold())
                entries[name] = values
            if match[1] in ids:
                unreadable(kind)
            ids.add(match[1])
            values = {}
            role_admin = False
        elif values is None:
            unreadable(kind)
        elif (match := FIELD.fullmatch(row)) and match[1] in fields:
            if match[1] in values:
                unreadable(kind)
            values[match[1]] = match[2]
        elif kind == "Role":
            if not row.startswith("        "):
                role_admin = row == ROLE_ADMIN_HEADER
            if role_admin and row.startswith("        Status= "):
                status = row.split("=", 1)[1].strip()
                if "admin-status" in values:
                    unreadable(kind)
                values["admin-status"] = status
        elif not (match and match[1].casefold() == "password") and row.strip() != "User:":
            unreadable(kind)
    if not entries:
        unreadable(kind)
    return entries


def password_tag(name, password, key) -> str | None:
    if not key:
        return None
    data = b"netops-ruckus-user-password|" + name.encode() + b"|" + password.encode()
    return new_hmac(key, data, hashlib.sha256).hexdigest()


def role_allows_login(role: dict) -> bool:
    status = role.get("admin-status")
    if status not in ("Allowed", "Disallowed"):
        raise Rejected(["the local user's role does not report its Unleashed administration status"])
    return status == "Allowed"


def unreadable(kind):
    raise SnapshotRejected(["the Unleashed %s listing is incomplete" % kind.lower()], SNAPSHOT_INCOMPLETE)


def entries(users: dict, entry_class) -> dict:
    result = {}
    for login, user in users.items():
        entry = entry_class(login)
        entry.attributes = {"full-name": user["Full Name"], "role": user["Role"]}
        result[login] = entry
    return result


def prechecks(management, key, op, before, after, changes, undo):
    name = management.admin_name
    if not name or key.casefold() == name.casefold():
        raise Rejected(["the built-in administrator account is protected"], reason_codes=["ruckus_admin_access_protected"])
    if op == "create" and any(key.casefold() == user.casefold() for user in management.users):
        return ["the local user already exists with a different spelling"]
    if op == "delete" and not undo:
        return ["a local user can only be removed by undoing its creation"]
    if after is not None and after["role"] not in management.roles:
        return ["the named local user role is not in the role listing"]
    if op == "update" and any(name in changes and not WORD.fullmatch(before[name]) for name in ("role", "full-name")):
        return ["the previous user field cannot be restored by the CLI profile"]
    return []


def render_create(key: str, attributes: dict) -> list:
    return ["config", "user %s" % key, "user-name %s" % key, "full-name %s" % attributes["full-name"],
            "password <vault-secret:%s>" % attributes["password-ref"], "role %s" % attributes["role"], "end", "exit"]


def render_update(key: str, assign: dict, remove: list) -> list:
    if remove:
        raise Rejected(["local user fields must be set explicitly"])
    lines = ["%s %s" % (name, assign[name]) for name in ("full-name", "role") if name in assign]
    return ["config", "user %s" % key, *lines, "end", "exit"]


def render_delete(key: str) -> list:
    return ["config", "no user %s" % key, "exit"]
