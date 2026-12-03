"""Reversible, isolated Fabric Engine L2 changes and the domain planner contract."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace

from netops_core.fabric_engine_config import Context, Snapshot
from netops_core.port_protection import FABRIC_ENGINE_PORT

ADMIN_LIVE_OPERATIONS = {
    "vlan": ("create", "delete"),
}
ADMIN_PROFILES = frozenset(ADMIN_LIVE_OPERATIONS) | {"interface", "mlt", "mlt-member", "vlan-membership", "lacp"}


READBACK = "show running-config | no-more"
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,15}", re.ASCII)
LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9 _.-]{0,30}[A-Za-z0-9_.-])?", re.ASCII)
PORT = re.compile(FABRIC_ENGINE_PORT, re.ASCII)
VLAN_SELECTOR = re.compile(r"[0-9]{1,4}(?:-[0-9]{1,4})?", re.ASCII)
VLAN_REFERENCE_FIELDS = frozenset({"vlan", "vlan-id", "vlanid", "c-vid", "c-vlan", "b-vid", "pvid",
                                   "primary", "secondary", "default-vlan-id"})
VLAN_REFERENCE_COMMANDS = frozenset({"default-vlan-id", "c-vid", "c-vlan", "vlan members",
                                     "vlan ports", "vlan private-vlan", "vlan spanning-tree"})
SENSITIVE_FIELD = re.compile(r"auth|community|credential|encrypt|password|passphrase|privacy|"
                             r"(?:^|-)key(?:$|-)|secret|token|^enc$", re.I | re.ASCII)
SENSITIVE_FAMILY = frozenset({"username", "password", "system", "boot config", "cli", "ssh", "telnet",
                              "web-server", "eapol", "ip vpn", "ipvpn"})


class Refused(ValueError):
    """Stable reason for an unplannable or unverifiable change."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Protection:
    """Fresh trusted topology evidence supplied by the executor, never by the edit request.

    Isolated resources have no management path, uplink, Auto-sense, dynamic
    attachment or unmanaged dependency. Unknown resources cannot be isolated.
    """

    isolated: frozenset[tuple[str, str]]
    protected: frozenset[tuple[str, str]]
    independent_management: bool

    def require(self, *resources: tuple[str, str]) -> None:
        if not self.independent_management or any(item in self.protected for item in resources):
            raise Refused("protected_resource")
        if not set(resources) <= self.isolated:
            raise Refused("isolation_unverified")


@dataclass(frozen=True)
class Observation:
    values: tuple[tuple[str, str], ...] | None
    other_sha256: str
    adjacencies: tuple[tuple[str, str, str, str], ...] | None = None
    owned: tuple[bool, ...] = field(default=(), compare=False, repr=False)


@dataclass(frozen=True)
class Confirmation:
    command: str
    question: str
    response: str = "y"


@dataclass(frozen=True)
class Plan:
    table: str
    key: str
    before: Observation
    after: Observation
    commands: tuple[str, ...]
    inverse: tuple[str, ...]
    readback_command: str = READBACK
    confirmation: Confirmation | None = None
    operational_readback: str | None = None
    prompt_transition: tuple[str, str] | None = None
    requires_g7: bool = False
    recovery_command: str | None = None
    adjacency_readback: str | None = None
    vist_readback: str | None = None
    peer_precondition: str | None = None


def config_key(config: Snapshot):
    if config.origin != "running" or (entries := config.comparison_key()) is None:
        raise Refused("configuration_incomplete")
    return entries


def observe(config: Snapshot, owned, values: dict[str, str] | None) -> Observation:
    config_key(config)
    other = [
        ([(context.kind, context.key) for context in row.path],
         row.kind, row.verb, public_arguments(row.verb, row.arguments))
        for affected, row in zip(owned, config.entries, strict=True)
        if not affected
    ]
    signature = hashlib.sha256(json.dumps(other, ensure_ascii=True).encode("ascii")).hexdigest()
    return Observation(None if values is None else tuple(sorted(values.items())), signature, owned=tuple(owned))


def public_arguments(verb, args):
    family = verb.removeprefix("no ").removeprefix("default ")
    if (family in SENSITIVE_FAMILY
            or family == "snmp-server" and (len(args) != 2 or args[0] != "name")
            or family != "lacp" and any(SENSITIVE_FIELD.search(word.strip('"\'')) for word in args)):
        return ("<redacted>",)
    return args


def change(table, key, before, values, commands, inverse, *, confirmation=None, operational_readback=None,
           prompt_transition=None, recovery_command=None, adjacency_readback=None, adjacencies_after=None,
           vist_readback=None, peer_precondition=None) -> Plan:
    after = Observation(None if values is None else tuple(sorted(values.items())), before.other_sha256,
                        adjacencies_after)
    if before.values == after.values or not commands or not inverse:
        raise Refused("no_change")
    return Plan(table, key, before, after, tuple(commands), tuple(inverse),
                confirmation=confirmation, operational_readback=operational_readback,
                prompt_transition=prompt_transition, requires_g7=prompt_transition is not None,
                recovery_command=recovery_command, adjacency_readback=adjacency_readback,
                vist_readback=vist_readback, peer_precondition=peer_precondition)


def read_output(result, reason):
    if result is None or result.rc or not result.complete or result.refusal:
        raise Refused(reason)
    return result.stdout.decode("ascii", errors="replace")


def verify(snapshot, config: Snapshot, plan: Plan, *, undo: bool = False, **readbacks) -> bool:
    expected = plan.before if undo else plan.after
    observed = snapshot(config, plan.table, plan.key, **readbacks)
    if plan.before.adjacencies is not None:
        if observed.adjacencies is None:
            return False
        if expected.adjacencies is None:
            # Activation from disabled IS-IS has no known set of prior neighbors.
            expected = replace(expected, adjacencies=observed.adjacencies)
    return observed == expected


def decimal(key: str, minimum: int, maximum: int) -> str:
    if (not isinstance(key, str) or not re.fullmatch(r"[1-9][0-9]{0,7}", key, re.ASCII)
            or not minimum <= int(key) <= maximum):
        raise Refused("invalid_key")
    return key


def clean_word(value: str, pattern=NAME) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Refused("invalid_value")
    return value


def quoted_label(value: str) -> str:
    return '"' + clean_word(value, LABEL) + '"'


def read_label(token: str) -> str:
    value = token[1:-1] if token.startswith('"') and token.endswith('"') else token
    if not LABEL.fullmatch(value):
        raise Refused("unsupported_object")
    return value


def exact_values(values, *keys: str) -> None:
    if values.keys() != set(keys):
        raise Refused("unsupported_attributes")


def object_rows(config: Snapshot, *contexts: Context):
    config_key(config)
    owned = [bool(entry.path) and entry.path[0] in contexts for entry in config.entries]
    return owned, [entry for entry, include in zip(config.entries, owned, strict=True) if include]


def checked_vlan(key, protection):
    decimal(key, 2, 4059)
    protection.require(("vlan", key), ("interface", f"vlan {key}"))


def vlan_create(key, name):
    return f"vlan create {key} name {quoted_label(name)} type port-mstprstp 0"


def standard_vlan(row, key):
    if (row.verb != "vlan create" or len(row.arguments) != 6
            or row.arguments[:2] != (key, "name") or row.arguments[3:] != ("type", "port-mstprstp", "0")):
        raise Refused("unsupported_vlan")
    return read_label(row.arguments[2])


def management_vlan_ids(config):
    """Return configured VLAN IDs and whether a context leaves its VLAN unspecified."""
    ids = set()
    unspecified = False
    for row in config.entries:
        if row.kind == "context" and row.verb == "mgmt vlan":
            if row.arguments:
                if len(row.arguments) == 1:
                    ids.add(row.arguments[0].lstrip("0") or "0")
                else:
                    unspecified = True
            else:
                unspecified = True
    return ids, unspecified


def vlan_snapshot(config, key):
    decimal(key, 2, 4059)
    owned, rows = object_rows(config, Context("vlan", key))
    if not rows:
        return observe(config, owned, None)
    if len(rows) != 1:
        raise Refused("unsupported_vlan")
    return observe(config, owned, {"name": standard_vlan(rows[0], key)})


def references_vlan(entry, target):
    if target in entry.path:
        return False
    if any(context.kind in {"management", "management-interface"} and context.key == target.key
           for context in entry.path):
        return True
    verb = entry.verb.removeprefix("no ").removeprefix("default ")
    arguments = entry.arguments
    if verb in {"vlan mlt", "mgmt vlan"}:
        index = 1 if arguments[:1] in (("add",), ("remove",)) else 0
        arguments = arguments[index:index + 1]
    elif verb not in VLAN_REFERENCE_COMMANDS:
        arguments = tuple(value for field, value in zip(arguments, arguments[1:])
                          if field.casefold() in VLAN_REFERENCE_FIELDS)
    vlan = int(target.key)
    for token in arguments:
        for interval in token.strip('"\'').split(","):
            if VLAN_SELECTOR.fullmatch(interval):
                bounds = [int(value) for value in interval.split("-")]
                if min(bounds) <= vlan <= max(bounds):
                    return True
    return False


def vlan_plan(config, key, op, values, protection):
    checked_vlan(key, protection)
    before = vlan_snapshot(config, key)
    if op == "create" and before.values is None:
        exact_values(values, "name")
        return change("vlan", key, before, values, (vlan_create(key, values["name"]),), (f"vlan delete {key}",))
    if op == "update" and before.values is not None:
        exact_values(values, "name")
        prefix = f"vlan name {key} "
        return change("vlan", key, before, values, (prefix + quoted_label(values["name"]),),
                      (prefix + quoted_label(dict(before.values)["name"]),))
    if op == "delete" and before.values is not None:
        exact_values(values)
        target = Context("vlan", key)
        management_vlans, unspecified = management_vlan_ids(config)
        if unspecified or key in management_vlans or any(references_vlan(entry, target) for entry in config.entries):
            raise Refused("resource_referenced")
        return change("vlan", key, before, None, (f"vlan delete {key}",),
                      (vlan_create(key, dict(before.values)["name"]),))
    raise Refused("unsupported_operation")


def port_query(key):
    return "show interfaces gigabitethernet state " + clean_word(key, PORT)


def isolated_port_state(result, key):
    if result is None or result.rc or not result.complete or result.refusal:
        raise Refused("port_state_unverified")
    output = result.stdout.decode("ascii", errors="replace")
    matches = re.findall(
        rf"(?m)^{re.escape(key)}[ \t]+(up|down)[ \t]+(up|down)[ \t]+"
        r"\S+[ \t]+[0-9/]{8}[ \t]+[0-9:]{8}[ \t]+(disable|enable)[ \t\r]*$", output,
    )
    if len(matches) != 1:
        raise Refused("port_state_unverified")
    admin, link, flex_uni = matches[0]
    if link != "down" or flex_uni != "disable":
        raise Refused("protected_resource")
    return admin


def port_snapshot(config, key, operational):
    clean_word(key, PORT)
    owned, rows = object_rows(config, Context("gigabitethernet", key))
    state = {}
    markers = 0
    explicit = "down"
    for row in rows:
        if row.verb == "no auto-sense" and row.arguments == ("enable",):
            continue
        if row.kind == "context" and row.path == (Context("gigabitethernet", key),):
            markers += 1
        elif row.verb == "name" and len(row.arguments) == 1 and "description" not in state:
            state["description"] = read_label(row.arguments[0])
        elif row.verb == "no shutdown" and not row.arguments and explicit == "down":
            explicit = "up"
        else:
            raise Refused("unsupported_port")
    admin = isolated_port_state(operational, key)
    if markers > 1 or explicit != admin:
        raise Refused("port_state_unverified")
    state["admin-state"] = admin
    return observe(config, [includes and entry.verb != "no auto-sense"
                            for includes, entry in zip(owned, config.entries, strict=True)], state)


def port_plan(config, key, op, values, protection, operational):
    clean_word(key, PORT)
    protection.require(("interface", key))
    before = port_snapshot(config, key, operational)
    if op != "update" or len(values) != 1:
        raise Refused("unsupported_operation")
    state = dict(before.values)
    attribute, value = next(iter(values.items()))
    if attribute == "description":
        command = "no name" if value is None else "name " + quoted_label(value)
        inverse = "no name" if attribute not in state else "name " + quoted_label(state[attribute])
    elif attribute == "admin-state" and value in ("up", "down"):
        command = "no shutdown" if value == "up" else "shutdown"
        inverse = "no shutdown" if state[attribute] == "up" else "shutdown"
    else:
        raise Refused("unsupported_attributes")
    if value is None:
        state.pop(attribute, None)
    else:
        state[attribute] = value
    enter = "interface gigabitethernet " + key
    return change("interface", key, before, state, (enter, command, "exit"), (enter, inverse, "exit"),
                  operational_readback=port_query(key))


def mlt_rows(config, key):
    decimal(key, 1, 512)
    owned, rows = object_rows(config, Context("mlt", key))
    if not rows:
        return owned, None, None
    if sum(row.verb == "mlt" and row.arguments == (key, "enable") for row in rows) != 1:
        raise Refused("unsupported_mlt")
    if sum(row.kind == "context" and row.path == (Context("mlt", key),) for row in rows) != 1:
        raise Refused("unsupported_mlt")
    members = [row for row in rows if row.verb == "mlt" and row.arguments[1:2] == ("member",)]
    if len(rows) != 2 + len(members) or len(members) > 1:
        raise Refused("unsupported_mlt")
    if members and (len(members[0].arguments) != 3 or not PORT.fullmatch(members[0].arguments[2])):
        raise Refused("unsupported_mlt_member")
    return owned, rows, members[0] if members else None


def mlt_snapshot(config, key):
    owned, rows, member = mlt_rows(config, key)
    if member is not None:
        raise Refused("resource_referenced")
    return observe(config, owned, None if rows is None else {"enabled": "yes"})


def mlt_plan(config, key, op, values, protection):
    decimal(key, 1, 512)
    protection.require(("mlt", key), ("interface", f"mlt {key}"))
    before = mlt_snapshot(config, key)
    if any(entry.verb == "vlan mlt" and key in entry.arguments[1:] for entry in config.entries):
        raise Refused("resource_referenced")
    add, drop = f"mlt {key} enable", f"no mlt {key}"
    if op == "create" and before.values is None:
        exact_values(values, "enabled")
        if values["enabled"] != "yes":
            raise Refused("invalid_value")
        return change("mlt", key, before, values, (add,), (drop,))
    if op == "delete" and before.values is not None:
        exact_values(values)
        return change("mlt", key, before, None, (drop,), (add,))
    raise Refused("unsupported_operation")


def member_key(key, minimum, maximum):
    if not isinstance(key, str) or key.count(":") != 1:
        raise Refused("invalid_key")
    bundle, port = key.split(":")
    return decimal(bundle, minimum, maximum), clean_word(port, PORT)


def mlt_member_snapshot(config, key):
    bundle, port = member_key(key, 1, 512)
    _, rows, member = mlt_rows(config, bundle)
    if rows is None or member is not None and member.arguments[-1] != port:
        raise Refused("unsupported_mlt_membership")
    return observe(config, [entry is member for entry in config.entries], None if member is None else {"member": "yes"})


def mlt_member_plan(config, key, op, values, protection, operational):
    bundle, port = member_key(key, 1, 512)
    protection.require(("mlt", bundle), ("interface", f"mlt {bundle}"), ("interface", port))
    port_snapshot(config, port, operational)
    before = mlt_member_snapshot(config, key)
    if any(entry.verb == "vlan mlt" and bundle in entry.arguments[1:] for entry in config.entries):
        raise Refused("resource_referenced")
    add, drop = f"mlt {bundle} member {port}", f"no mlt {bundle} member {port}"
    return membership_change("mlt-member", key, op, values, before, add, drop, port)


def vlan_member_snapshot(config, key):
    vlan, port = member_key(key, 2, 4059)
    _, rows = object_rows(config, Context("vlan", vlan))
    base = [row for row in rows if row.verb == "vlan create"]
    if len(base) != 1:
        raise Refused("vlan_unverified")
    standard_vlan(base[0], vlan)
    membership = [row for row in rows if row.verb == "vlan members"
                  and row.arguments == (vlan, port, "portmember")]
    if len(rows) != 1 + len(membership) or len(membership) > 1:
        raise Refused("unsupported_vlan_membership")
    return observe(config, [entry in membership for entry in config.entries], {"member": "yes"} if membership else None)


def vlan_member_plan(config, key, op, values, protection, operational):
    vlan, port = member_key(key, 2, 4059)
    checked_vlan(vlan, protection)
    protection.require(("interface", port))
    port_snapshot(config, port, operational)
    before = vlan_member_snapshot(config, key)
    add = f"vlan members add {vlan} {port} portmember"
    drop = f"vlan members remove {vlan} {port} portmember"
    return membership_change("vlan-membership", key, op, values, before, add, drop, port)


def membership_change(table, key, op, values, before, add, drop, port):
    query = port_query(port)
    if op == "create" and before.values is None:
        exact_values(values, "member")
        if values["member"] != "yes":
            raise Refused("invalid_value")
        return change(table, key, before, values, (add,), (drop,), operational_readback=query)
    if op == "delete" and before.values is not None:
        exact_values(values)
        return change(table, key, before, None, (drop,), (add,), operational_readback=query)
    raise Refused("unsupported_operation")


def lacp_snapshot(config, key, operational):
    clean_word(key, PORT)
    if isolated_port_state(operational, key) != "up":
        raise Refused("port_state_unverified")
    _, rows = object_rows(config, Context("gigabitethernet", key))
    commands = [(row.verb, row.arguments) for row in rows if row.kind == "command"]
    base = [(verb, args) for verb, args in commands
            if verb != "lacp" and (verb, args) != ("no auto-sense", ("enable",))]
    if base != [("no shutdown", ())] or sum(row.kind == "context" for row in rows) != 1:
        raise Refused("unsupported_port")
    lacp = [row for row in rows if row.verb == "lacp"]
    if not lacp:
        return observe(config, [False] * len(config.entries), {"enabled": "no"})
    if (len(lacp) != 2 or len(lacp[0].arguments) != 2 or lacp[0].arguments[0] != "key"
            or lacp[1].arguments != ("enable",)):
        raise Refused("unsupported_lacp")
    group = decimal(lacp[0].arguments[1], 1, 512)
    return observe(config, [entry in lacp for entry in config.entries], {"enabled": "yes", "key": group})


def lacp_plan(config, key, op, values, protection, operational):
    clean_word(key, PORT)
    protection.require(("interface", key))
    before = lacp_snapshot(config, key, operational)
    if op != "update":
        raise Refused("unsupported_operation")
    if values.get("enabled") == "yes" and before.values == (("enabled", "no"),):
        exact_values(values, "enabled", "key")
        group = decimal(values["key"], 1, 512)
        desired = values
    elif values.get("enabled") == "no" and before.values != (("enabled", "no"),):
        exact_values(values, "enabled")
        group = dict(before.values)["key"]
        desired = values
    else:
        raise Refused("unsupported_operation")
    # This is local port configuration on a spare link. Existing bundles and
    # aggregation groups remain outside the supported operation.
    protection.require(("lacp-key", group))
    if any(
        Context("mlt", group) in entry.path
        or (entry.verb == "lacp" and entry.path != (Context("gigabitethernet", key),)
            and any(word.casefold() == "key" and value.isdecimal() and value.lstrip("0") == group
                    for word, value in zip(entry.arguments, entry.arguments[1:])))
        for entry in config.entries
    ):
        raise Refused("resource_referenced")
    enter = "interface gigabitethernet " + key
    add = (enter, "lacp key " + group, "lacp enable", "exit")
    drop = (enter, "no lacp enable", "default lacp key", "exit")
    if desired["enabled"] == "yes":
        return change("lacp", key, before, desired, add, drop, operational_readback=port_query(key))
    return change("lacp", key, before, desired, drop, add, operational_readback=port_query(key))


def snapshot(config: Snapshot, table: str, key: str, *, operational=None) -> Observation:
    if table == "vlan":
        return vlan_snapshot(config, key)
    if table == "interface":
        return port_snapshot(config, key, operational)
    if table == "mlt":
        return mlt_snapshot(config, key)
    if table == "mlt-member":
        isolated_port_state(operational, member_key(key, 1, 512)[1])
        return mlt_member_snapshot(config, key)
    if table == "vlan-membership":
        isolated_port_state(operational, member_key(key, 2, 4059)[1])
        return vlan_member_snapshot(config, key)
    if table == "lacp":
        return lacp_snapshot(config, key, operational)
    raise Refused("unsupported_profile")


def plan(config: Snapshot, table: str, key: str, op: str, values: dict[str, str | None],
         *, protection: Protection, endpoint_impact: bool = False, operational=None) -> Plan:
    if table == "vlan":
        return vlan_plan(config, key, op, values, protection)
    if table == "interface":
        return port_plan(config, key, op, values, protection, operational)
    if table == "mlt":
        return mlt_plan(config, key, op, values, protection)
    if table == "mlt-member":
        return mlt_member_plan(config, key, op, values, protection, operational)
    if table == "vlan-membership":
        return vlan_member_plan(config, key, op, values, protection, operational)
    if table == "lacp":
        return lacp_plan(config, key, op, values, protection, operational)
    raise Refused("unsupported_profile")
