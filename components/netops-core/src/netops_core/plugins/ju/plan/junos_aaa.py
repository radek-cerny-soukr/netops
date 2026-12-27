"""Junos authentication order and reversible AAA target operations."""

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import re
from types import SimpleNamespace

from netops_core.domain import Role
from netops_core.host import current_host

from .junos_profile_leaves import Leaf, Object, refuse

ORDER = "authentication-order"
RADIUS = "radius-target"
TACACS = "tacplus-target"
TARGETS = (RADIUS, TACACS)
TABLES = (ORDER, *TARGETS)
METHODS = {RADIUS: "radius", TACACS: "tacplus"}
TOKEN = "<aaa-secret>"
REF = "secret-ref"
STATE = "junos_aaa"
AUTHORIZATION = "junos_aaa_authorization"
SECRET = re.compile(r'(?:"(\$[0-9][A-Za-z0-9]*\$[-A-Za-z0-9.$_+/=@]+)"|(\$[0-9][A-Za-z0-9]*\$[-A-Za-z0-9.$_+/=@]+))(?: +## SECRET-DATA)?')
PASSWORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+@!#%^&*:=/-]{7,63}")
METHOD = r"(?:radius|tacplus|password)"


@dataclass(frozen=True)
class AuthOrder(Object):
    def entries(self, lines):
        from .junos import Entry

        rows = [row[len("set " + self.root):].strip() for row in lines
                if row == "set " + self.root or row.startswith("set " + self.root + " ")]
        entry = Entry("system")
        methods = []
        for row in rows:
            if re.fullmatch(METHOD, row):
                methods.append(row)
            elif len(rows) == 1 and re.fullmatch(r"\[\s*" + METHOD + r"(?:\s+" + METHOD + r")*\s*\]", row):
                methods.extend(row[1:-1].split())
            else:
                entry.unsupported.append("unreadable authentication order")
                return {"system": entry}
        if len(set(methods)) != len(methods):
            entry.unsupported.append("ambiguous authentication order")
        if methods:
            entry.attributes["methods"] = " ".join(methods)
        return {"system": entry}

    def own(self, lines, key):
        return {row for row in lines if row.startswith("set " + self.root + " ")}

    def edits(self, key, before, after, *, lines=()):
        before, after = before or {}, after or {}
        commands = ["delete " + self.root] if before else []
        if after:
            commands.append(f"set {self.root} [ {after['methods']} ]")
        return commands


@dataclass(frozen=True)
class AaaTarget(Object):
    def own(self, lines, key):
        prefix = "set " + self.path(key) + " secret "
        return super().own(lines, key) | {row for row in lines if row.startswith(prefix)}

    def edits(self, key, before, after, *, lines=()):
        path = self.path(key)
        if after is None:
            return ["delete " + path] if before is not None else []
        edits = super().edits(key, before, after, lines=lines)
        return ["set " + path + " secret " + TOKEN, *edits] if before is None else edits


def make_objects(radius, tacacs):
    return {
        ORDER: AuthOrder("system authentication-order", {"methods": Leaf("methods")}, implicit=True),
        RADIUS: AaaTarget(radius.root, radius.leaves, preserve=("secret",)),
        TACACS: AaaTarget(tacacs.root, tacacs.leaves, preserve=("secret",)),
    }


def _objects():
    from .junos_management_profiles import OBJECTS

    return OBJECTS


def canon_key(key):
    try:
        if str(ipaddress.IPv4Address(key)) == key:
            return
    except ValueError:
        pass
    refuse("the AAA target needs a canonical IPv4 address")


def guard(snapshot, table, key, before, after, undo):
    objects = _objects()
    if table == ORDER:
        if after is None:
            return
        methods = after.get("methods", "").split()
        if methods and not undo and ("password" not in methods or len(set(methods)) != len(methods)):
            refuse("authentication order must include local password and each method at most once")
        for aaa, method in METHODS.items():
            if method in methods and not any(
                    verb == "set" and tail.startswith("secret ") for _, verb, _, tail in objects[aaa].rows(snapshot.lines)):
                refuse("configure a server with a shared secret before selecting " + method)
        return
    canon_key(key)
    if after is not None:
        return
    source = objects[table]
    servers = list(dict.fromkeys(owner for _, verb, owner, _ in source.rows(snapshot.lines) if verb == "set"))
    if servers[-1:] != [key]:
        refuse("only the last AAA target can be deleted while preserving target order on undo")
    methods = objects[ORDER].entries(snapshot.lines)["system"]
    objects[ORDER].guard_scope(snapshot, "system")
    if methods.unsupported:
        refuse("the authentication order could not be read")
    if len(servers) == 1 and METHODS[table] in methods.attributes.get("methods", "").split():
        refuse("the last target of an active authentication method cannot be deleted")
    if any(row.startswith("set system accounting ") and (key in row.split() or METHODS[table] in row.split())
           for row in snapshot.lines):
        refuse("the AAA target may be used for system accounting")


def capture(text, table, key):
    """Return one opaque Junos secret in memory, without exposing it through the plan."""
    root = _objects()[table].path(key)
    prefix = "set " + root + " secret "
    values = [row[len(prefix):] for row in text.splitlines() if row.startswith(prefix)]
    matched = SECRET.fullmatch(values[0]) if len(values) == 1 else None
    if not matched:
        refuse("one recoverable encrypted AAA setting is required",
               "secret_readback_unverified")
    return next(value for value in matched.groups() if value is not None)


def tag(key, plan, value):
    message = "\0".join(("junos-aaa", plan["device"], plan["table"], plan["key"], value)).encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _box(key, plan):
    AESGCM = current_host(Role.ADMIN).aesgcm

    # Separate the journal encryption key from the key used for plan fingerprints.
    cipher = AESGCM(hmac.digest(key, b"netops-junos-aaa-journal", "sha256"))
    identity = "\0".join((plan["device"], plan["table"], plan["key"], plan["request_sha256"])).encode()
    return cipher, identity


def _seal(key, plan, value):
    from os import urandom

    cipher, identity = _box(key, plan)
    nonce = urandom(12)
    return (nonce + cipher.encrypt(nonce, value.encode(), identity)).hex()


def _open(key, plan):
    InvalidTag = current_host(Role.ADMIN).invalid_tag

    try:
        cipher, identity = _box(key, plan)
        sealed = bytes.fromhex(plan[STATE]["sealed"])
        value = cipher.decrypt(sealed[:12], sealed[12:], identity).decode()
        if not SECRET.fullmatch(value):
            raise ValueError("unreadable encrypted Junos value")
        return value
    except (ValueError, KeyError, TypeError, InvalidTag):
        refuse("the saved AAA setting could not be authenticated", "secret_readback_unverified")


def bind(access, key, plan, request, before_text, original, *, applying):
    from netops_core.api import AccessError

    if plan["op"] == "delete":
        value = capture(before_text, plan["table"], plan["key"])
        if original is not None and not hmac.compare_digest(
                tag(key, plan, value), original.get(STATE, {}).get("committed_tag", "")):
            refuse("the AAA target no longer matches the original creation", "undo_identity_mismatch")
    elif original is not None:
        value = _open(key, original)
        if not hmac.compare_digest(tag(key, plan, value), original[STATE]["tag"]):
            refuse("the saved AAA setting does not match the approved deletion", "secret_readback_unverified")
    else:
        slot = request.changes.get(REF)
        if not slot:
            refuse("a new AAA target needs a secret-ref vault slot")
        from netops_core.api import Rejected

        try:
            value = access.secret_value(slot)
        except (AccessError, Rejected):
            refuse("the AAA secret vault slot is not usable", "secret_ref_unusable")
        if not isinstance(value, str) or not PASSWORD.fullmatch(value):
            refuse("the AAA vault value is not an accepted shared secret", "secret_ref_unusable")
    plan[STATE] = {"tag": tag(key, plan, value)}
    if applying:
        access.junos_aaa_secret = value
        if plan["op"] == "delete":
            plan[STATE]["sealed"] = _seal(key, plan, value)


def valid_authorization(value):
    if not isinstance(value, dict) or set(value) != {"login", "class", "permissions"}:
        return False
    words = value["permissions"]
    return (all(isinstance(value[name], str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,63}", value[name])
                for name in ("login", "class"))
            and isinstance(words, list) and bool(words)
            and all(isinstance(word, str) and re.fullmatch(r"[a-z][a-z-]*", word) for word in words)
            and words == sorted(set(words)))


def spec_for_secret(access, spec):
    from netops_core.api import AccessError
    from ..adapter.family_junos_device_access import JUNOS_ENCRYPTED_VALUE

    value = getattr(access, "junos_aaa_secret", None)
    if value is None:
        raise AccessError("the AAA setting is unavailable for this session")

    def resolve(text, _access):
        return text.removesuffix(TOKEN) + '"' + value + '"' if text.endswith(" secret " + TOKEN) else text

    def answers(typed):
        return (value,) if typed.endswith(' secret "' + value + '"') else ()

    return SimpleNamespace(**(vars(spec) | {"resolve": resolve, "answer_secrets": answers, "sensitive_errors": True,
                                           "answer_filter": lambda text: JUNOS_ENCRYPTED_VALUE.sub("<redacted>", text)}))


def public_document(document):
    """Keep the undo envelope in the private operation journal."""
    if isinstance(document, list):
        return [public_document(item) for item in document]
    if not isinstance(document, dict):
        return document
    fields = {name: public_document(value) for name, value in document.items()}
    if isinstance(fields.get(STATE), dict):
        fields[STATE].pop("sealed", None)
    return fields
