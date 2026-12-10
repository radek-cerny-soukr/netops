"""ExtremeXOS local accounts, RADIUS and TACACS+ servers (X32) and SNMPv3 users, groups and trap targets (X33).

Measured on X440-G2-12p-10G4 with 33.7.1.6-patch1-11 (2026-12-02, lab, private measurement record; the switch
answers of the check account are in tests/fixtures/exos_aaa):

- ``create account user|admin NAME PASSWORD`` is saved in module aaa as ``create account user NAME encrypted
  "$5$..."``; ``delete account NAME`` removes it without a question. A password changes only with the current one,
  ``configure account NAME password OLD NEW`` (``configure account NAME`` asks for the current password of NAME);
  ``configure account NAME encrypted "$5$..."`` sets an encrypted value as show configuration prints it. The check
  account (EXOS ``user``) cannot read ``show accounts``; the write account can.
- ``configure radius netlogin|mgmt-access primary|secondary server IP PORT client-ip IP vr VR shared-secret S`` is
  saved as two lines (``... server ...`` and ``... shared-secret encrypted "#$..."``); ``unconfigure radius SCOPE
  server primary|secondary`` removes both. ``show radius`` (check account) prints the encrypted secret.
- ``configure tacacs primary|secondary server IP PORT client-ip IP vr VR`` and ``configure tacacs INDEX shared-secret
  S`` are saved as two lines; ``unconfigure tacacs server INDEX`` removes both.
- ``configure snmpv3 add user NAME authentication sha AUTH privacy aes 128 PRIV`` is saved in module snmpMaster with
  the engine-id and the keys as ``auth-encrypted hex`` / ``privacy-encrypted hex``; ``configure snmpv3 delete user
  NAME`` removes it. Groups, MIB views, access rows, target-params and target-addr are saved as typed (names
  quoted); every ``delete`` form removes its line.

Every secret is written only from a vault reference (exos_secrets); a secret object (account, server, SNMPv3 user) is
removed only by the undo of its create, except an account, which is deleted with the vault entry of its current
password (proved by a fresh login before the write) so its timed return and its undo can recreate it.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re

from netops_admin import exos_secrets, membership
from netops_admin.errors import Rejected

ACCOUNT = "account"
RADIUS = "radius-server"
TACACS = "tacacs-server"
SNMP_USER = "snmpv3-user"
SNMP_GROUP = "snmpv3-group"
SNMP_TARGET = "snmpv3-target"
TABLES = (ACCOUNT, RADIUS, TACACS, SNMP_USER, SNMP_GROUP, SNMP_TARGET)
# an account or AAA server change is confirmed only after fresh logins (execute, exec_exos.fresh_logins)
FRESH_LOGIN_TABLES = (ACCOUNT, RADIUS, TACACS)
SECRET_TABLES = {ACCOUNT: ("password", "previous-password"), RADIUS: ("shared-secret",),
                 TACACS: ("shared-secret",), SNMP_USER: ("auth-password", "privacy-password")}
MODULES = {ACCOUNT: "aaa", RADIUS: "aaa", TACACS: "aaa", SNMP_USER: "snmpMaster", SNMP_GROUP: "snmpMaster",
           SNMP_TARGET: "snmpMaster"}
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
OID = re.compile(r"1(?:\.(?:0|[1-9][0-9]{0,9})){1,40}")
VRS = ("VR-Default", "VR-Mgmt")
DEFAULT_ACCOUNTS = ("admin", "user")
# default SNMPv3 objects ExtremeXOS keeps without printing them in show configuration
SNMP_DEFAULTS = ("admin", "initial", "v1v2c_ro", "v1v2c_rw", "v1v2cnotifygroup", "defaultuserview",
                 "defaultadminview", "defaultnotifyview", "defaultnotify")
SCOPE = "exos_aaa_scope"
IMPACT = "exos_aaa_impact_required"
UNREADABLE = "exos_aaa_readback_unreadable"
PROTECTED = "exos_account_protected"
LOGIN = "exos_account_login_failed"
DELETE_REFUSED = "secret_object_delete_refused"
PREDICTED = '"<predicted-encrypted>"'


def refuse(message, code=SCOPE):
    raise Rejected([message], reason_codes=[code])


def unreadable(table):
    refuse("The Switch Engine operational output for %s is incomplete or unsupported" % table, UNREADABLE)


def _lower(command):
    return tuple(token.casefold() for token in command.tokens)


def _radius_key(key):
    scope, _, index = key.rpartition("-")
    return scope, index


# -- the lines of the configuration ----------------------------------------------------------------------------------

def line(table, command):
    """(key, attributes or None for a line outside the profile) of a line of the table, or None."""
    tokens, lower = command.tokens, _lower(command)
    if table == ACCOUNT and lower[:2] == ("create", "account") and len(tokens) >= 4:
        if len(tokens) == 6 and lower[2] in ("admin", "user") and lower[4] == "encrypted":
            return tokens[3], {"role": lower[2]}
        return tokens[3], None
    if table == ACCOUNT and lower[:2] == ("configure", "account") and len(tokens) >= 3:
        return tokens[2], None
    if table == RADIUS and lower[:2] == ("configure", "radius") and len(tokens) >= 5 \
            and lower[2] in ("netlogin", "mgmt-access") and lower[3] in ("primary", "secondary"):
        key = "%s-%s" % (lower[2], lower[3])
        if lower[4] == "server" and len(tokens) == 11 and lower[7] == "client-ip" and lower[9] == "vr":
            return key, {"server": tokens[5], "port": tokens[6], "client-ip": tokens[8], "vr": tokens[10]}
        if lower[4:6] == ("shared-secret", "encrypted") and len(tokens) == 7:
            return key, {}
        return key, None
    if table == TACACS and lower[:2] == ("configure", "tacacs") and len(tokens) >= 4 \
            and lower[2] in ("primary", "secondary"):
        if lower[3] == "server" and len(tokens) == 10 and lower[6] == "client-ip" and lower[8] == "vr":
            return lower[2], {"server": tokens[4], "port": tokens[5], "client-ip": tokens[7], "vr": tokens[9]}
        if lower[3:5] == ("shared-secret", "encrypted") and len(tokens) == 6:
            return lower[2], {}
        return lower[2], None
    if lower[:2] != ("configure", "snmpv3") or len(tokens) < 5 or lower[2] != "add":
        return None
    if table == SNMP_USER and lower[3] == "user":
        if (len(tokens) == 18 and lower[5] == "engine-id" and lower[7:11] == ("authentication", "sha", "auth-encrypted",
                                                                              "hex")
                and lower[12:17] == ("privacy", "aes", "128", "privacy-encrypted", "hex")):
            return tokens[4], {"authentication": "sha", "privacy": "aes-128"}
        return tokens[4], None
    if table == SNMP_GROUP and lower[3] in ("group", "access", "mib-view"):
        if lower[3] == "group" and len(tokens) == 9 and lower[5] == "user" and lower[7:] == ("sec-model", "usm"):
            return tokens[4], {"user": tokens[6]}
        if (lower[3] == "access" and len(tokens) == 13 and lower[5:8] == ("sec-model", "usm", "sec-level")
                and lower[8] in ("priv", "authnopriv") and lower[9] == "read-view" and lower[11] == "notify-view"
                and tokens[10] == tokens[4] and tokens[12] == tokens[4]):
            return tokens[4], {"sec-level": lower[8]}
        if lower[3] == "mib-view" and len(tokens) == 9 and lower[5] == "subtree" and lower[7:] == ("type", "included"):
            return tokens[4], {"read-view-subtree": tokens[6]}
        return tokens[4], None
    if table == SNMP_TARGET and lower[3] in ("target-addr", "target-params"):
        if (lower[3] == "target-params" and len(tokens) == 13 and lower[5] == "user"
                and lower[7:12] == ("mp-model", "snmpv3", "sec-model", "usm", "sec-level")
                and lower[12] in ("priv", "authnopriv")):
            return tokens[4], {"user": tokens[6], "sec-level": lower[12]}
        if (lower[3] == "target-addr" and len(tokens) == 15 and lower[5] == "param" and tokens[6] == tokens[4]
                and lower[7] == "ipaddress" and lower[9] == "transport-port" and lower[11] == "vr"
                and lower[13:] == ("tag-list", "defaultnotify")):
            return tokens[4], {"address": tokens[8], "port": tokens[10], "vr": tokens[12]}
        return tokens[4], None
    return None


# the lines an object consists of (a missing part is a configuration outside the profile)
PARTS = {RADIUS: ("server", "secret"), TACACS: ("server", "secret"), SNMP_GROUP: ("group", "access", "mib-view"),
         SNMP_TARGET: ("target-params", "target-addr")}


def _part(table, command):
    lower = _lower(command)
    if table in (RADIUS, TACACS):
        return "secret" if "shared-secret" in lower else "server"
    if table in (SNMP_GROUP, SNMP_TARGET):
        return lower[3]
    return "line"


def require_module(snapshot, table):
    if MODULES[table] not in snapshot.configuration.modules:
        refuse("The Switch Engine snapshot is missing the %s module" % MODULES[table])


def entries(snapshot, table, entry_type):
    require_module(snapshot, table)
    found, parts = {}, {}
    for command in snapshot.commands:
        if command.module != MODULES[table] or command.upm_profile:
            continue
        item = line(table, command)
        if item is None:
            continue
        key, attributes = item
        entry = found.setdefault(key, entry_type(key))
        part = _part(table, command)
        if attributes is None:
            entry.unsupported.append("line %d: options outside the profile" % command.line)
            continue
        if part in parts.setdefault(key, set()):
            entry.unsupported.append("line %d: repeated %s" % (command.line, part))
        parts[key].add(part)
        entry.attributes.update(attributes)
    for key, entry in found.items():
        missing = set(PARTS.get(table, ())) - parts.get(key, set())
        if missing:
            entry.unsupported.append("missing %s" % ", ".join(sorted(missing)))
    return found


def owned(table, key, command):
    if command.module != MODULES[table] or command.upm_profile:
        return False
    item = line(table, command)
    return item is not None and item[0] == key


# measured: adding or removing an SNMPv3 group or target-params of a user makes the switch print the keys of that user
# encrypted anew (other hex, same secret); the rest of the configuration compares those values as one marker
SNMP_KEY = re.compile(r"((?:auth|privacy)-encrypted hex )\S+")


def rest_digest(table, key, commands):
    kept = "\n".join(command.text for command in commands if not owned(table, key, command))
    return hashlib.sha256(SNMP_KEY.sub(r"\1<encrypted>", kept).encode()).hexdigest()


def module_rest_digest(table, key, commands):
    """The rest of the module of a secret object (aaa: accounts, RADIUS and TACACS+ servers and their enable lines;
    snmpMaster: SNMPv3 users, groups and targets) without its own lines: an undo of its create stays the exact undo
    when another module (a VLAN, a port) changed since, and not when this module changed (live test 5320-B: an
    unrelated VLAN made the undo of a RADIUS server secret_object_delete_refused)."""
    return rest_digest(table, key, [command for command in commands if command.module == MODULES[table]])


# -- validation ------------------------------------------------------------------------------------------------------

def _address(value, name):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        refuse("%s must be an IPv4 address" % name)
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        refuse("%s must be a unicast IPv4 address" % name)


def _enabled(snapshot, words):
    return any(_lower(command) == words for command in snapshot.commands)


def _snmp_users(snapshot):
    return set(entries(snapshot, SNMP_USER, _Entry))


def snmp_user_references(snapshot, key):
    """The SNMPv3 groups and target-params of the configuration that name the user (any form of the line, also one
    outside the profile), as "snmpv3-group NAME" / "snmpv3-target NAME"."""
    found = []
    for command in snapshot.commands:
        if command.module != MODULES[SNMP_USER] or command.upm_profile:
            continue
        tokens, lower = command.tokens, _lower(command)
        if (len(tokens) >= 7 and lower[:3] == ("configure", "snmpv3", "add") and lower[3] in ("group", "target-params")
                and lower[5] == "user" and tokens[6].strip('"').casefold() == key.casefold()):
            name = "%s %s" % (SNMP_GROUP if lower[3] == "group" else SNMP_TARGET, tokens[4].strip('"'))
            if name not in found:
                found.append(name)
    return found


class _Entry:
    def __init__(self, name):
        self.name, self.attributes, self.unsupported = name, {}, []


def validate(snapshot, table, key, before, after, *, impact, undo, protected=None):
    protected = protected or {}
    if key.casefold() in {str(name).casefold() for name in protected.get(table, ())}:
        refuse("%s %s is protected" % (table, key), PROTECTED if table == ACCOUNT else SCOPE)
    if table == ACCOUNT:
        if not NAME.fullmatch(key) or key.casefold() in DEFAULT_ACCOUNTS:
            refuse("the default accounts admin and user are not managed", PROTECTED)
        if before and after and before.get("role") != after.get("role"):
            refuse("the role of an account does not change; delete and create it")
        return
    if table in (RADIUS, TACACS):
        if before is not None and after is None and not undo:
            raise Rejected(["%s %s holds a secret and is removed only by the undo of the operation that "
                            "created it"
                            % (table, key)], reason_codes=[DELETE_REFUSED])
        state = after or before
        _address(state["server"], "server")
        _address(state["client-ip"], "client-ip")
        if state["vr"] not in VRS:
            refuse("vr must be VR-Default or VR-Mgmt")
        scope = _radius_key(key)[0] if table == RADIUS else "tacacs"
        active = (_enabled(snapshot, ("enable", "radius")) or _enabled(snapshot, ("enable", "radius", scope))
                  if table == RADIUS else _enabled(snapshot, ("enable", "tacacs")))
        if active and scope != "netlogin" and not (impact or undo):
            refuse("%s authentication is enabled: a server change changes the management login; approve "
                   "endpoint_impact naming %s" % (scope, key), IMPACT)
        return
    if not NAME.fullmatch(key) or key.casefold() in SNMP_DEFAULTS or key.casefold().startswith(("default", "v1v2c")):
        refuse("Use a name that is no default SNMPv3 object of Switch Engine")
    if table == SNMP_USER:
        # a group or target-params naming the user would stay without it: named first, also for an undo (whose rest
        # of the configuration then differs from the create as well)
        users = snmp_user_references(snapshot, key) if before is not None and after is None else []
        if users:
            raise Rejected(["snmpv3-user %s is named by %s: remove them first (their undo), a removed user would "
                            "leave them without a user" % (key, ", ".join(users))], reason_codes=[DELETE_REFUSED])
        if before is not None and after is None and not undo:
            raise Rejected(["snmpv3-user %s holds a secret and is removed only by the undo of the "
                            "operation that created it" % key], reason_codes=[DELETE_REFUSED])
        return
    state = after or before
    if table == SNMP_GROUP:
        if after is not None and state["user"] not in _snmp_users(snapshot):
            refuse("SNMPv3 user %s does not exist" % state["user"])
        if not OID.fullmatch(state["read-view-subtree"]):
            refuse("read-view-subtree must be a numeric OID starting with 1")
        return
    if table == SNMP_TARGET:
        _address(state["address"], "address")
        if state["vr"] not in VRS:
            refuse("vr must be VR-Default or VR-Mgmt")
        if after is not None and state["user"] not in _snmp_users(snapshot):
            refuse("SNMPv3 user %s does not exist" % state["user"])


# -- rendering -------------------------------------------------------------------------------------------------------

def secret_words(table, text):
    """{word index: device attribute} of the words of a line that may carry a secret placeholder."""
    words = text.split(" ")
    if table == ACCOUNT and words[:2] == ["create", "account"]:
        return {4: "password"} if len(words) == 5 else {5: "password"} if len(words) == 6 else {}
    if table == ACCOUNT and words[:2] == ["configure", "account"]:
        if len(words) == 6 and words[3] == "password":
            return {4: "previous-password", 5: "password"}
        return {4: "password"} if len(words) == 5 and words[3] == "encrypted" else {}
    if table == RADIUS and words[:2] == ["configure", "radius"] and len(words) == 13 and words[11] == "shared-secret":
        return {12: "shared-secret"}
    if table == RADIUS and words[:2] == ["configure", "radius"] and len(words) == 7 and words[4:6] == [
            "shared-secret", "encrypted"]:
        return {6: "shared-secret"}
    if table == TACACS and words[:2] == ["configure", "tacacs"] and len(words) == 5 and words[3] == "shared-secret":
        return {4: "shared-secret"}
    if table == TACACS and words[:2] == ["configure", "tacacs"] and len(words) == 6 and words[3:5] == [
            "shared-secret", "encrypted"]:
        return {5: "shared-secret"}
    if table == SNMP_USER and words[:4] == ["configure", "snmpv3", "add", "user"] and len(words) == 12:
        return {7: "auth-password", 11: "privacy-password"}
    return {}


def render(table, key, before, after, refs=None, op=None):
    """Commands of a change from before to after. ``refs`` names the vault entries of the secret attributes
    ({device attribute: vault entry}); a secret is rendered as its placeholder, resolved only in the transport."""
    refs = refs or {}
    vault = {name: exos_secrets.placeholder(entry) for name, entry in refs.items()}
    if table == ACCOUNT:
        if before is None:
            return ["create account %s %s %s" % (after["role"], key, vault["password"])]
        if after is None:
            return ["delete account %s" % key]
        return ["configure account %s password %s %s" % (key, vault["previous-password"], vault["password"])]
    if table == RADIUS:
        scope, index = _radius_key(key)
        if after is None:
            return ["unconfigure radius %s server %s" % (scope, index)]
        return ["configure radius %s %s server %s %s client-ip %s vr %s shared-secret %s"
                % (scope, index, after["server"], after["port"], after["client-ip"], after["vr"],
                   vault["shared-secret"])]
    if table == TACACS:
        if after is None:
            return ["unconfigure tacacs server %s" % key]
        return ["configure tacacs %s server %s %s client-ip %s vr %s"
                % (key, after["server"], after["port"], after["client-ip"], after["vr"]),
                "configure tacacs %s shared-secret %s" % (key, vault["shared-secret"])]
    if table == SNMP_USER:
        if after is None:
            return ["configure snmpv3 delete user %s" % key]
        return ["configure snmpv3 add user %s authentication sha %s privacy aes 128 %s"
                % (key, vault["auth-password"], vault["privacy-password"])]
    if table == SNMP_GROUP:
        if after is None:
            return ["configure snmpv3 delete access %s" % key,
                    "configure snmpv3 delete group %s user %s" % (key, before["user"]),
                    "configure snmpv3 delete mib-view %s subtree %s" % (key, before["read-view-subtree"])]
        return ["configure snmpv3 add mib-view %s subtree %s type included" % (key, after["read-view-subtree"]),
                "configure snmpv3 add group %s user %s sec-model usm" % (key, after["user"]),
                "configure snmpv3 add access %s sec-model usm sec-level %s read-view %s notify-view %s"
                % (key, after["sec-level"], key, key)]
    if after is None:
        return ["configure snmpv3 delete target-addr %s" % key, "configure snmpv3 delete target-params %s" % key]
    return ["configure snmpv3 add target-params %s user %s mp-model snmpv3 sec-model usm sec-level %s"
            % (key, after["user"], after["sec-level"]),
            "configure snmpv3 add target-addr %s param %s ipaddress %s transport-port %s vr %s tag-list defaultNotify"
            % (key, key, after["address"], after["port"], after["vr"])]


# the vault references a change must name ({op: device attributes}); nothing else is accepted
REQUIRED_REFS = {ACCOUNT: {"create": {"password"}, "update": {"password", "previous-password"},
                           "delete": {"password"}},
                 RADIUS: {"create": {"shared-secret"}, "delete": set()},
                 TACACS: {"create": {"shared-secret"}, "delete": set()},
                 SNMP_USER: {"create": {"auth-password", "privacy-password"}, "delete": set()}}


def check_refs(table, op, refs):
    wanted = REQUIRED_REFS.get(table, {}).get(op)
    if wanted is None or set(refs) != wanted:
        raise Rejected(["%s %s names the vault references %s; it needs exactly %s"
                        % (table, op, ", ".join(sorted(refs)) or "none", ", ".join(sorted(wanted or ())) or "none")],
                       reason_codes=[exos_secrets.REF_UNUSABLE])
    if table == ACCOUNT and op == "update" and refs["password"] == refs["previous-password"]:
        raise Rejected(["a password rotation names two different vault entries"],
                       reason_codes=[exos_secrets.REF_UNUSABLE])


# measured: a UPM profile keeps a line up to 255 characters; the encrypted line of an SNMPv3 user is longer (about 470),
# so the removal of a user (the undo of its create) writes no secret back (as the FortiOS secret removal)
DEVICE_ATTRIBUTES = {ACCOUNT: ("password",), RADIUS: ("shared-secret",), TACACS: ("shared-secret",)}


def device_attributes(table, before, after):
    """The device attributes whose encrypted value the safeguard of the change restores: the password of an account
    a rotation or a delete replaces, the secrets of a server or SNMPv3 user its removal (the undo of its create)."""
    if before is None or (table != ACCOUNT and after is not None):
        return ()
    return DEVICE_ATTRIBUTES.get(table, ())



def safeguard_inverse(table, key, before, after):
    """The inverse of a change that replaces or removes a secret on the switch: the encrypted values of the switch,
    read in the same operation (``<device-secret:ATTRIBUTE>``), written back as show configuration prints them;
    None when the inverse needs no secret."""
    if table == SNMP_USER and before is not None and after is None:
        return []
    if not device_attributes(table, before, after):
        return None
    device = {name: exos_secrets.device_placeholder(name) for name in DEVICE_ATTRIBUTES[table]}
    if table == ACCOUNT and after is None:
        return ['create account %s %s encrypted "%s"' % (before["role"], key, device["password"])]
    if table == ACCOUNT:
        return ['configure account %s encrypted "%s"' % (key, device["password"])]
    if table == RADIUS:
        scope, index = _radius_key(key)
        return ["configure radius %s %s server %s %s client-ip %s vr %s"
                % (scope, index, before["server"], before["port"], before["client-ip"], before["vr"]),
                'configure radius %s %s shared-secret encrypted "%s"' % (scope, index, device["shared-secret"])]
    return ["configure tacacs %s server %s %s client-ip %s vr %s"
            % (key, before["server"], before["port"], before["client-ip"], before["vr"]),
            'configure tacacs %s shared-secret encrypted "%s"' % (key, device["shared-secret"])]


def device_secret(snapshot_text, table, key):
    """{device attribute: encrypted value} of the current secrets of an object in a write-account snapshot (kept in
    memory for the safeguard of this operation only)."""
    name = re.escape(key)
    if table == ACCOUNT:
        pattern = r'^create account (?:admin|user) %s encrypted "(?P<password>[^"\s]+)"\s*$' % name
    elif table == RADIUS:
        scope, index = _radius_key(key)
        pattern = r'^configure radius %s %s shared-secret encrypted "(?P<shared>[^"\s]+)"\s*$' % (scope, index)
    elif table == TACACS:
        pattern = r'^configure tacacs %s shared-secret encrypted "(?P<shared>[^"\s]+)"\s*$' % name
    else:
        return {}
    found = list(re.finditer(pattern, snapshot_text, re.MULTILINE))
    if len(found) != 1:
        refuse("the encrypted secret of %s %s cannot be read" % (table, key), UNREADABLE)
    groups = found[0].groupdict()
    names = {"password": "password", "shared": "shared-secret"}
    return {names[group]: value for group, value in groups.items()}


def undo_refs(plan):
    """{profile attribute: vault entry} the undo request of a confirmed plan names: the undo of a create deletes the
    account with the password it set, the undo of a rotation rotates back, the undo of a delete recreates the
    account from the entry the delete proved."""
    refs = (plan.get("exos_secret") or {}).get("refs") or {}
    if plan["table"] != ACCOUNT:
        return {}
    if plan["op"] == "update":
        return {"password-ref": refs["previous-password"], "previous-password-ref": refs["password"]}
    return {"password-ref": refs["password"]}


# -- the configuration after a change -------------------------------------------------------------------------------

def _saved(table, key, state):
    if table == ACCOUNT:
        return ["create account %s %s encrypted %s " % (state["role"], key, PREDICTED)]
    if table == RADIUS:
        scope, index = _radius_key(key)
        return ["configure radius %s %s server %s %s client-ip %s vr %s"
                % (scope, index, state["server"], state["port"], state["client-ip"], state["vr"]),
                "configure radius %s %s shared-secret encrypted %s" % (scope, index, PREDICTED)]
    if table == TACACS:
        return ["configure tacacs %s server %s %s client-ip %s vr %s"
                % (key, state["server"], state["port"], state["client-ip"], state["vr"]),
                "configure tacacs %s shared-secret encrypted %s" % (key, PREDICTED)]
    if table == SNMP_USER:
        return ['configure snmpv3 add user "%s" engine-id <predicted> authentication sha auth-encrypted hex '
                '<predicted> privacy aes 128 privacy-encrypted hex <predicted> ' % key]
    if table == SNMP_GROUP:
        return ['configure snmpv3 add group "%s" user "%s" sec-model usm ' % (key, state["user"]),
                'configure snmpv3 add access "%s" sec-model usm sec-level %s read-view "%s" notify-view "%s" '
                % (key, state["sec-level"], key, key),
                'configure snmpv3 add mib-view "%s" subtree %s type included ' % (key, state["read-view-subtree"])]
    return ['configure snmpv3 add target-addr "%s" param "%s" ipaddress %s transport-port %s vr "%s" tag-list '
            '"defaultNotify" ' % (key, key, state["address"], state["port"], state["vr"]),
            'configure snmpv3 add target-params "%s" user "%s" mp-model snmpv3 sec-model usm sec-level %s '
            % (key, state["user"], state["sec-level"])]


def prediction(snapshot, table, key, state):
    kept = [command for command in snapshot.commands if not owned(table, key, command)]
    lines = [] if state is None else _saved(table, key, state)
    return "\n".join(membership.modular(snapshot, kept, lines, module=MODULES[table])) + "\n"


# -- readback --------------------------------------------------------------------------------------------------------

def _read(access, table, command, *, write=False):
    from netops_admin import exos
    from netops_admin.access import AccessError
    try:
        status, text = (access.query_status(command) if write else access.check_query_status(command))
    except (AccessError, TimeoutError):
        unreadable(table)
    # measured: show radius ends with exit status 250 and a complete answer
    if status not in ((0, 250) if command.startswith("show radius") else (0,)) or exos.cli_error(text) is not None:
        unreadable(table)
    # the encrypted secret of show radius / show tacacs never leaves the read (exos_secrets.redact_values)
    return exos_secrets.redact_values(text)


def _fields(block):
    fields = {}
    for row in block.splitlines():
        name, separator, value = row.partition(":")
        if separator:
            fields[name.strip().casefold()] = value.strip()
    return fields


def _server_state(fields, table):
    address = fields.get("ip address")
    port = fields.get("server ip port")
    client = re.fullmatch(r"(\S+) \((VR-[A-Za-z]+)\)", fields.get("client address", ""))
    if not address or not port or client is None or not (fields.get("shared secret") or "").strip():
        unreadable(table)
    return {"server": address, "port": port, "client-ip": client[1], "vr": client[2]}


RADIUS_SECTION = {"netlogin": "Netlogin", "mgmt-access": "Switch Management"}


def radius_state(text, key):
    if "Netlogin RADIUS:" not in text or "Switch Management RADIUS:" not in text:
        unreadable(RADIUS)
    scope, index = _radius_key(key)
    title = "%s %s RADIUS server:" % (index.capitalize(), RADIUS_SECTION[scope])
    if title not in text:
        return None
    block = text.split(title, 1)[1]
    block = re.split(r"\n(?:Primary|Secondary) \S.* RADIUS server:|\nLegend:", block)[0]
    return _server_state(_fields(block), RADIUS)


def tacacs_state(text, key):
    match = re.search(r"^%s Server\s*:(.*)$" % key.capitalize(), text, re.MULTILINE)
    if "TACACS+ Configuration" not in text or match is None:
        unreadable(TACACS)
    if match[1].strip() == "none":
        return None
    block = text[match.end():]
    block = re.split(r"\n(?:Secondary Server|Acct Server|Primary Accounting)", block)[0]
    return _server_state(_fields(block), TACACS)


def _snmp_rows(text, name_field, key):
    rows = [_fields(block) for block in re.split(r"\n\s*\n", text) if block.strip()]
    return [row for row in rows if row.get(name_field, "").casefold() == key.casefold()]


def snmp_user_state(text, key):
    rows = _snmp_rows(text, "user name", key)
    if not rows:
        if "No entries found" in text or not text.strip():
            return None
        unreadable(SNMP_USER)
    if len(rows) != 1 or rows[0].get("row status") != "Active":
        unreadable(SNMP_USER)
    row = rows[0]
    state = {"authentication": {"HMAC-SHA": "sha"}.get(row.get("authentication")),
             "privacy": {"AES128": "aes-128"}.get(row.get("privacy"))}
    return {name: value or "other" for name, value in state.items()}


def snmp_group_state(group, access_text, view, key):
    groups, rows, views = (_snmp_rows(group, "group name", key), _snmp_rows(access_text, "group name", key),
                           _snmp_rows(view, "view name", key))
    if not (groups or rows or views):
        return None
    if len(groups) != 1 or len(rows) != 1 or len(views) != 1:
        return {"user": "other"}
    level = {"Authentication Privacy": "priv", "Authentication No-Privacy": "authnopriv"}.get(rows[0].get("security level"))
    if (groups[0].get("security model") != "USM" or rows[0].get("security model") != "USM"
            or rows[0].get("read view") != key or rows[0].get("notify view") != key or rows[0].get("write view")
            or views[0].get("view type") != "Included" or views[0].get("mask")):
        return {"user": "other"}
    return {"user": groups[0].get("security name"), "sec-level": level or "other",
            "read-view-subtree": views[0].get("mib subtree")}


def snmp_target_state(addr, params, key):
    addresses, parameters = _snmp_rows(addr, "target addr name", key), _snmp_rows(params, "target params name", key)
    if not addresses and not parameters:
        return None
    if len(addresses) != 1 or len(parameters) != 1:
        return {"address": "other"}
    address, param = addresses[0], parameters[0]
    target = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+):(\d+)", address.get("taddress", ""))
    level = {"Authentication Privacy": "priv", "Authentication No-Privacy": "authnopriv"}.get(param.get("security level"))
    if (target is None or address.get("params") != key or address.get("tag list") != "defaultNotify"
            or param.get("mp model") != "snmpv3" or param.get("security model") != "USM"):
        return {"address": "other"}
    # show snmpv3 target-addr prints no VR: the readback proves address, port, user and level
    return {"address": target[1], "port": target[2], "user": param.get("user name"), "sec-level": level or "other"}


ROLE = {"R/W": "admin", "RO": "user"}


def account_state(text, key):
    if "User Name" not in text or "LoginOK" not in text:
        unreadable(ACCOUNT)
    rows = [row.split() for row in text.splitlines()]
    found = [row for row in rows if row and row[0] == key]
    if not found:
        return None
    if len(found) != 1 or len(found[0]) != 6 or found[0][1] not in ROLE:
        unreadable(ACCOUNT)
    return {"role": ROLE[found[0][1]], "state": found[0][5].casefold()}


def management_login(table, key):
    """True for a change of the management login path: a TACACS+ server, a RADIUS server of mgmt-access."""
    return table == TACACS or (table == RADIUS and _radius_key(key)[0] == "mgmt-access")


def protected_accounts(device):
    """The accounts Admin never manages: the expected accounts of the enrollment (device accounts, managed_accounts
    excludes them) and the default accounts admin and user; folded, without duplicates, in order. Admin records their
    state in show accounts before a change of the management login path and after the write verifies that each
    account listed and enabled beforehand is still listed once and enabled."""
    names = []
    for name in tuple(getattr(device, "accounts", ()) or ()) + DEFAULT_ACCOUNTS:
        folded = str(name).casefold()
        if folded not in names:
            names.append(folded)
    return tuple(names)


def _protected_rows(access, names):
    """{name: the rows of show accounts (write account) that list it} for the protected accounts; names are compared
    without letter case."""
    text = _read(access, ACCOUNT, "show accounts", write=True)
    if "User Name" not in text or "LoginOK" not in text:
        unreadable(ACCOUNT)
    # the header line (User Name  Access LoginOK ...) starts with "User", the default account user without case
    listed = [row.split() for row in text.splitlines() if row.split() and row.split()[:2] != ["User", "Name"]]
    return {name: [row for row in listed if row[0].casefold() == str(name).casefold()] for name in names}


def _one_state(rows):
    """enabled, disabled, None (not listed) or other (listed more than once or in another form) of one account."""
    if not rows:
        return None
    if len(rows) != 1 or len(rows[0]) != 6:
        return "other"
    return rows[0][5].casefold()


def protected_accounts_before(access, names):
    """Before a change of the management login path (precheck, the same operation): the State of every protected
    account in show accounts of the write account, {name: "enabled" | "disabled" | "absent"}. An account listed more
    than once or in another form makes the list unreadable (nothing is written)."""
    states = {}
    for name, rows in _protected_rows(access, names).items():
        state = _one_state(rows)
        if state not in (None, "enabled", "disabled"):
            unreadable(ACCOUNT)
        states[name] = state or "absent"
    return states


def protected_accounts_usable(access, names, before):
    """After a change of the management login path the write account reads show accounts: every protected account
    (protected_accounts) that was listed and enabled before the change (``before``, protected_accounts_before of the
    same operation) is still listed once and enabled. An account disabled already before the change is only
    reported, as an account the switch did not list before the change. The baseline must be complete: without it (None) or without the
    state of one of the names the confirmation is refused like another failed check after the write
    (exos_account_login_failed), never checked another way. Admin holds no credential of most of them, so no new
    login is made here. Names are compared without letter case. Returns (checked, absent, disabled)."""
    if before is None:
        refuse("the protected accounts were not read before the change in this operation", LOGIN)
    missing = [name for name in names if before.get(name) not in ("enabled", "disabled", "absent")]
    if missing:
        refuse("the state before the change of account %s was not read in this operation" % missing[0], LOGIN)
    checked, absent, disabled = [], [], []
    for name, rows in _protected_rows(access, names).items():
        was = before[name]
        if was == "disabled":
            disabled.append(name)
            continue
        if was == "absent":
            # report the precheck absence without evaluating the post-change state for this name
            absent.append(name)
            continue
        if _one_state(rows) != "enabled":
            refuse("account %s is not one enabled account after the change" % name, LOGIN)
        checked.append(name)
    return checked, absent, disabled


def fresh_login(access, key, password):
    """A new SSH session of the account with the vault value: True when the switch accepts it and answers show
    switch (the proof of a written password; the value never leaves the transport)."""
    from netops_admin.access import AccessError
    try:
        status, text = access.login_query_status(key, password, "show switch")
    except (AccessError, TimeoutError, OSError):
        return False
    return status == 0 and "SysName:" in text


def check_view(table, state):
    """show snmpv3 target-addr prints no virtual router: the check account compares the rest."""
    if table == SNMP_TARGET and state is not None:
        return {name: value for name, value in state.items() if name != "vr"}
    return state


def observe(access, table, key, plan=None):
    if table == ACCOUNT:
        # the check account (EXOS user) cannot read show accounts: the write account reads the account list and a
        # fresh login of the account itself proves the password it was given
        # (the password itself is proved by fresh logins: exec_exos._account_prechecks before the write,
        # exec_exos.fresh_logins before the confirmation)
        state = account_state(_read(access, table, "show accounts", write=True), key)
        if state is None:
            return None
        return state if state.pop("state") == "enabled" else {**state, "login": "disabled"}
    if table == RADIUS:
        return radius_state(_read(access, table, "show radius"), key)
    if table == TACACS:
        return tacacs_state(_read(access, table, "show tacacs"), key)
    if table == SNMP_USER:
        return snmp_user_state(_read(access, table, "show snmpv3 user %s" % key), key)
    if table == SNMP_GROUP:
        return snmp_group_state(_read(access, table, "show snmpv3 group %s" % key),
                                _read(access, table, "show snmpv3 access %s" % key),
                                _read(access, table, "show snmpv3 mib-view %s" % key), key)
    return snmp_target_state(_read(access, table, "show snmpv3 target-addr %s" % key),
                             _read(access, table, "show snmpv3 target-params %s" % key), key)
