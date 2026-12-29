"""IOS XE configuration and operational readback for SNMP views and groups."""
from collections import Counter
import re

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

VIEW = "snmp-view"
GROUP = "snmpv3-group"
MODES = ("included", "excluded")
VIEWS = ("read-view", "write-view", "notify-view")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
OID = re.compile(r"(?:[A-Za-z][A-Za-z0-9_-]*|[0-9]+)(?:\.(?:[0-9]+|\*)){0,127}")
NUMERIC = re.compile(r"[0-9]")
LEVEL = "level"
DEFAULT_LEVEL = "priv"
LEVELS = ("priv", "auth", "noauth")
AGENT_DISABLED = "%SNMP agent not enabled"
GENERATED_NOTIFY = "generated-notify"
OPERATIONAL_NOTIFY = "snmp_generated_notify"
GENERATED_VIEW = re.compile(r"\*tv\.[0-9A-Fa-f]+(?:\.[0-9A-Fa-f]+)*")

GROUP_HEAD = re.compile(r"groupname:[ \t]*(\S+)[ \t]+security model:[ \t]*(\S+(?:[ \t]+\S+)?)")
GROUP_CONTEXT = re.compile(r"contextname:[ \t]*(.+?)[ \t]+storage-type:[ \t]*(\S+)")
GROUP_ACCESS = re.compile(r"readview[ \t]*:[ \t]*(.+?)[ \t]+writeview:[ \t]*(.+)")
GROUP_NOTIFY = re.compile(r"notifyview:[ \t]*(.+?)(?:[ \t]+access-list:[ \t]*(.+))?")
GROUP_STATUS = re.compile(r"row status:[ \t]*(\S+)(?:[ \t]+(?:access-list:|access:[ \t]*)[ \t]*(.+))?")
VIEW_ROW = re.compile(r"(\S+)[ \t]+(\S+)[ \t]+(\S+)[ \t]+(included|excluded)[ \t]+(\S+)[ \t]+(\S+)")
MASK = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){0,15}")


def refuse(message, code="snmp_vacm_readback_unverified"):
    return Rejected([message], reason_codes=[code])


def manages(platform, table):
    return platform == "iosxe" and table in (VIEW, GROUP)


def oid_list(value, *, undo=False):
    if undo and isinstance(value, str):
        value = value.split(" ")
    if value == []:
        return None
    if (not isinstance(value, list) or len(value) > 128
            or not all(isinstance(item, str) and len(item) <= 160 and OID.fullmatch(item) for item in value)
            or len({item.casefold() for item in value}) != len(value)):
        raise refuse("supply a nonempty list of distinct MIB subtree identifiers", "snmp_vacm_scope_unsupported")
    return " ".join(sorted(value))


def group_state(level, views):
    state = {name: view for name, view in zip(VIEWS, views, strict=True) if view is not None}
    if (notify := state.get("notify-view")) and GENERATED_VIEW.fullmatch(notify):
        state[GENERATED_NOTIFY] = state.pop("notify-view")
    if level != DEFAULT_LEVEL:
        state[LEVEL] = level
    return state


def _configured_rows(table, lines):
    header = ["snmp-server", "view" if table == VIEW else "group"]
    return [row for line in lines if (row := line.strip().split())[:2] == header and len(row) >= 3]


def check_name(table, key, lines):
    names = {row[2] for row in _configured_rows(table, lines)}
    if key not in names and any(name.casefold() == key.casefold() for name in names):
        raise refuse("the SNMP name differs only in letter case from an existing object",
                     "snmp_vacm_scope_unsupported")


def parse(table, key, lines, *, user_group=False):
    negated = ["no", "snmp-server", "view" if table == VIEW else "group", key]
    if any(line.split()[:4] == negated for line in lines):
        raise refuse("the SNMP object has negated configuration", "snmp_vacm_scope_unsupported")
    matches = [row for row in _configured_rows(table, lines) if row[2] == key]
    if not matches:
        return None
    if table == VIEW:
        if any(len(row) != 5 or not OID.fullmatch(row[3]) or row[4] not in MODES
               for row in matches) or len({row[3].casefold() for row in matches}) != len(matches):
            raise refuse("the view has an unsupported or ambiguous configuration", "snmp_vacm_scope_unsupported")
        return {mode: " ".join(sorted(oids)) for mode in MODES
                if (oids := [row[3] for row in matches if row[4] == mode])}
    row = matches[0]
    if (len(matches) != 1 or len(row) < 7 or len(row) % 2 == 0 or row[2:4] != [key, "v3"]
            or row[4] not in LEVELS):
        raise refuse("the group has an unsupported model, level or context", "snmp_vacm_scope_unsupported")
    fields = dict(zip(row[5::2], row[6::2], strict=True))
    if "read" not in fields or len(fields) != len(row[5::2]) or not NAME.fullmatch(fields["read"]):
        raise refuse("the group requires an unambiguous explicit read view", "snmp_vacm_scope_unsupported")
    if user_group:
        return group_state(row[4], (fields["read"], None, None))
    if (set(fields) - {"read", "write", "notify"} or any(
            not NAME.fullmatch(name) and not (field == "notify" and GENERATED_VIEW.fullmatch(name))
            for field, name in fields.items())):
        raise refuse("the group has unsupported or ambiguous view bindings", "snmp_vacm_scope_unsupported")
    return group_state(row[4], (fields.get(field) for field in ("read", "write", "notify")))


def _members(state):
    return {oid: mode for mode in MODES for oid in (state or {}).get(mode, "").split()}


def validate(table, snapshot, key, before, after):
    if table == VIEW:
        for state in (before, after):
            if state is not None:
                rows = [oid.casefold() for value in state.values() for oid in value.split()]
                if not rows or len(set(rows)) != len(rows):
                    raise refuse("each subtree must have exactly one mode and a view needs at least one subtree",
                                 "snmp_vacm_scope_unsupported")
    else:
        for view in {state[field] for state in (before, after) if state for field in VIEWS if field in state}:
            check_name(VIEW, view, snapshot.lines)
            if parse(VIEW, view, snapshot.lines) is None:
                raise refuse("the group requires existing explicit views in both directions",
                             "snmp_vacm_scope_unsupported")


def render(table, key, before, after):
    if table == VIEW:
        prefix = f"snmp-server view {key}"
        old, new = _members(before), _members(after)
        lines = [f"no {prefix} {oid} {old[oid]}" for oid in sorted(old.keys() - new.keys())]
        lines.extend(f"{prefix} {oid} {mode}" for oid, mode in sorted(new.items()) if old.get(oid) != mode)
    else:
        prefix = f"snmp-server group {key} v3"
        old, new = ((state or {}).get(LEVEL, DEFAULT_LEVEL) for state in (before, after))
        lines = []
        if after is not None:
            options = " ".join(f"{field.split('-')[0]} {after[field]}" for field in VIEWS if field in after)
            if GENERATED_NOTIFY in after:
                options += " notify " + after[GENERATED_NOTIFY]
            lines.append(f"{prefix} {new} {options}")
        if before is not None and (after is None or old != new):
            lines.append(f"no {prefix} {old}")
    return ["configure terminal", *lines, "end"]


def unread(text, command, *, check):
    """Which account could not read which command, for a refused or cut answer."""
    from . import cisco_port_settings as ports

    account = "check" if check else "write"
    if ports.INCOMPLETE.search(text):
        return f"the {account} account did not read {command} completely"
    return f"the device refused {command} to the {account} account"


def read(access, command, *, check):
    AccessError = current_host(Role.ADMIN).access.AccessError
    from . import cisco_port_settings as ports, ios

    query = access.check_query_status if check else access.query_status
    try:
        rc, text = query(command)
    except (AccessError, TimeoutError) as exc:
        if isinstance(exc, TimeoutError) or re.search(r"timeout|timed out|within", str(exc), re.I):
            raise refuse("an IOS XE SNMP read timed out", "snmp_vacm_read_timeout") from None
        raise refuse("an IOS XE SNMP read failed") from None
    if text.strip() == AGENT_DISABLED:
        raise refuse("the IOS XE SNMP agent is disabled", "snmp_agent_disabled")
    if rc or ports.INCOMPLETE.search(text) or ios.refused(text):
        raise refuse(unread(text, command, check=check))
    return text


def groups(text):
    """Read each row to its status field before using it as absence or dependency evidence."""
    rows = [line.strip() for line in text.splitlines() if line.strip()]
    result = []
    remaining = iter(rows)
    for line in remaining:
        header = GROUP_HEAD.fullmatch(line)
        context = GROUP_CONTEXT.fullmatch(next(remaining, ""))
        access = GROUP_ACCESS.fullmatch(next(remaining, ""))
        notify = GROUP_NOTIFY.fullmatch(next(remaining, ""))
        status = GROUP_STATUS.fullmatch(next(remaining, ""))
        if not all((header, context, access, notify, status)):
            raise refuse("the show snmp group inventory is incomplete")
        values = (access[1], access[2], notify[1])
        views = tuple(None if value == f"<no {name.replace('-', '')} specified>" else value
                      for name, value in zip(VIEWS, values, strict=True))
        result.append((header[1], header[2], context[1], context[2], status[1], bool(notify[2] or status[2]), views))
    return result


def configured_groups(text, view):
    return {fields[2] for fields in _configured_rows(GROUP, text.splitlines())
            if any(option in ("read", "write", "notify") and value == view
                   for option, value in zip(fields[4:], fields[5:]))}


def generated_notify(rows, key):
    selected = [row[-1][2] for row in rows if row[0] == key]
    if len(selected) == 1 and selected[0] and GENERATED_VIEW.fullmatch(selected[0]):
        return selected[0]


def with_notify(state, notify):
    if state is None or notify is None:
        return state
    return {**state, GENERATED_NOTIFY: notify}


def plan_notify(before, changes, observed, undo_plan):
    configured = (before or {}).get(GENERATED_NOTIFY)
    if "notify-view" in changes and (configured or observed):
        raise refuse("the group's notification view is generated by IOS XE", "snmp_group_notify_generated")
    # IOS XE can omit the generated binding from running-config. Bind it
    # independently so that rendering carries it and configuration hashes
    # still describe the actual running-config.
    current = observed if before is not None and configured is None and "notify-view" not in before else None
    if undo_plan is None:
        return current
    original = undo_plan.get(OPERATIONAL_NOTIFY)
    if undo_plan["predicted"]["after"] is None:
        return original
    if current != original:
        raise refuse("the generated notification binding changed since the original operation",
                     "undo_identity_mismatch")
    return current


def group_matches(rows, key, expected):
    selected = [row for row in rows if row[0] == key]
    if expected is None:
        return not selected
    wanted = (key, "v3 " + expected.get(LEVEL, DEFAULT_LEVEL), "<no context specified>",
              "nonvolatile", "active", False, (expected.get("read-view"), expected.get("write-view"),
                                              expected.get(GENERATED_NOTIFY, expected.get("notify-view"))))
    return selected == [wanted]


def _mask_positions(mask):
    if mask == "-":
        return ()
    if not MASK.fullmatch(mask):
        raise refuse("the SNMP view mask is unreadable")
    octets = bytes.fromhex(mask.replace(":", ""))
    return tuple(index * 8 + bit for index, octet in enumerate(octets)
                 for bit in range(8) if not octet & (128 >> bit))


def _positions_match(oid, requested, observed):
    if len(requested) != len(observed):
        return False
    if not requested or NUMERIC.match(oid):
        return requested == observed
    # In a displayed MIB name, the first label can stand for several OID
    # components. Compare the relative positions of the masked subidentifiers.
    offset = observed[0] - requested[0]
    return offset >= 0 and observed == tuple(index + offset for index in requested)


def view_matches(text, key, expected):
    rows = [VIEW_ROW.fullmatch(line.strip()) for line in text.splitlines()
            if line.split() and line.split()[0] == key]
    if any(not row or row[1] != key or (row[5], row[6]) != ("nonvolatile", "active") for row in rows):
        return False
    shown = {row[2].casefold(): (row[4], _mask_positions(row[3])) for row in rows}
    if len(shown) != len(rows):
        return False
    unresolved = Counter()
    for oid, mode in _members(expected).items():
        positions = tuple(i for i, component in enumerate(oid.split(".")) if component == "*")
        displayed_oid = oid.casefold().replace(".*", ".0")
        if displayed_oid in shown:
            displayed_mode, displayed_positions = shown.pop(displayed_oid)
            if displayed_mode != mode or not _positions_match(oid, positions, displayed_positions):
                return False
        elif NUMERIC.match(oid):
            # Scoped running supplies the exact numeric identifiers when the
            # operational output displays labels. Also check each mode and mask.
            unresolved[mode, positions] += 1
        else:
            return False
    return unresolved == Counter(shown.values())


def operational(access, table, key, expected, *, check, rows=None):
    if table == GROUP:
        if rows is None:
            rows = groups(read(access, "show snmp group", check=check))
        matches = group_matches(rows, key, expected)
    else:
        text = read(access, "show snmp view", check=check)
        matches = bool(text.strip()) and view_matches(text, key, expected)
    if not matches:
        raise refuse("SNMP operational state disagrees with the scoped running configuration")
