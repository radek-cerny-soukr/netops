"""ExtremeXOS VLAN tag changes and local-only virtual routers.

Measured on X440-G2-12p-10G4 with 33.7.1.6-patch1-11 (Advanced Edge license):

- ``configure vlan NAME tag N`` changes the 802.1Q tag in place; the VLAN keeps its name, ports, addresses and
  every other line of the configuration. Only the ``configure vlan NAME tag N`` line changes.
- The switch offers only ``create virtual-router NAME local-only``; ``configure vlan NAME vr VR`` does not exist, so a
  VLAN joins a user VR only when it is created there (``create vlan NAME vr VR``). Both are saved in module vlan as
  ``create vr "NAME" local-only`` and ``create vlan "NAME" vr VR``. ``show virtual-router`` flags such a VR ``U``
  (user) and ``L`` (local-only); the switch returns exit status 250 with a complete listing.
- The create keyword depends on the model (System Type of ``show switch``, read by every virtual-router plan), as the
  help ``create virtual-router NAME ?`` (and ``create vr NAME ?``) printed on Switch Engine 33.7.1.6-patch1-32:
  4220-12P-4X offers only ``local-only`` (no ``<cr>``), 5320-48T-8XE offers ``<cr>`` and ``type`` and no
  ``local-only`` (``create virtual-router NAME local-only`` answered ``%% Invalid input detected`` under
  ``local-only``). On a model of WITHOUT_LOCAL_ONLY Admin sends ``create virtual-router NAME`` and reads the VR line
  without an option as its own; elsewhere it sends and reads only ``local-only``. The live retest on 5320 measured
  the saved line ``create vr "NAME"`` and the flags ``--------U46`` (U: user VR). A vr-vlan plan accepts a VR saved
  with ``local-only`` or without an option as a user VR on every model (_user_vrs).
- A port joins a user VR only after it leaves every VLAN and VR-Default; Admin does not move ports between VRs.
"""

import hashlib
import re

from netops_admin import membership
from netops_admin.errors import Rejected

TAG = "vlan-tag"
VR = "virtual-router"
VR_VLAN = "vr-vlan"
TABLES = (TAG, VR, VR_VLAN)
MODULES = {TAG: "vlan", VR: "vlan", VR_VLAN: "vlan"}
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
SYSTEM_VRS = ("vr-default", "vr-mgmt", "vr-control")
FIXED_VLANS = ("default", "mgmt")
SCOPE = "exos_vlan_vr_scope"
IMPACT = "exos_vlan_vr_impact_required"
UNREADABLE = "exos_vlan_vr_readback_unreadable"


def refuse(message, code=SCOPE):
    raise Rejected([message], reason_codes=[code])


def unreadable(table):
    refuse("The Switch Engine operational output for %s is incomplete or unsupported" % table, UNREADABLE)


def _lower(command):
    return tuple(token.casefold() for token in command.tokens)


def _created_vlan(command):
    """(name, vr) of a create vlan line; vr is None without the vr option and False for other options."""
    tokens, lower = command.tokens, _lower(command)
    if lower[:2] != ("create", "vlan") or len(tokens) < 3:
        return None
    if len(tokens) == 3:
        return tokens[2], None
    if len(tokens) == 5 and lower[3] == "vr":
        return tokens[2], tokens[4]
    return tokens[2], False


# Models (System Type prefix) whose create virtual-router offers no local-only (measured help, see the module text)
WITHOUT_LOCAL_ONLY = ("5320-",)
LOCAL_ONLY = "local-only"


def vr_type(model) -> str:
    """The option of create virtual-router on this model: ``local-only``, or "" (none) on WITHOUT_LOCAL_ONLY."""
    return "" if isinstance(model, str) and model.startswith(WITHOUT_LOCAL_ONLY) else LOCAL_ONLY


def plan_type(plan) -> str:
    """The option of the VR create of a plan (its commands or inverse); ``local-only`` when it creates none."""
    for command in (*plan.get("commands", ()), *plan.get("inverse", ())):
        words = command.split() if isinstance(command, str) else []
        if words[:2] == ["create", "virtual-router"] and len(words) >= 3:
            return LOCAL_ONLY if words[3:] == [LOCAL_ONLY] else ""
    return LOCAL_ONLY


def line(table, command, vr_vlans=None, kind=LOCAL_ONLY):
    tokens, lower = command.tokens, _lower(command)
    if table == VR:
        if lower[:2] in (("create", "vr"), ("create", "virtual-router")) and len(tokens) >= 3:
            return tokens[2], ("" if lower[3:] == ((kind,) if kind else ()) else None), ""
        return None
    created = _created_vlan(command)
    if created is not None:
        name, vr = created
        if table == VR_VLAN:
            if vr is None:
                return None
            return (name, "vr", vr) if vr else (name, None, None)
        return (name, "", "") if vr is None else (name, None, None)
    if lower[:2] == ("configure", "vlan") and len(tokens) == 5 and lower[3] == "tag":
        if table == VR_VLAN and (vr_vlans is None or tokens[2].casefold() not in vr_vlans):
            return None
        return tokens[2], "tag", tokens[4]
    return None


def _vr_vlan_names(snapshot):
    return {created[0].casefold() for command in snapshot.commands
            if (created := _created_vlan(command)) is not None and created[1]}


def entries(snapshot, table, entry_type):
    if "vlan" not in snapshot.configuration.modules:
        refuse("The Switch Engine snapshot is missing the vlan module")
    vr_vlans = _vr_vlan_names(snapshot) if table == VR_VLAN else None
    kind = getattr(snapshot, "vr_type", LOCAL_ONLY)
    found = {}
    for command in snapshot.commands:
        if command.module != "vlan" or command.upm_profile:
            continue
        item = line(table, command, vr_vlans, kind)
        if item is None:
            continue
        key, attribute, value = item
        if table == TAG and key.casefold() in (vr_vlans or _vr_vlan_names(snapshot)):
            continue
        entry = found.setdefault(key, entry_type(key))
        if attribute is None:
            entry.unsupported.append("line %d: options outside the profile" % command.line)
        elif attribute == "":
            continue
        elif attribute in entry.attributes:
            entry.unsupported.append("line %d: repeated %s" % (command.line, attribute))
        else:
            entry.attributes[attribute] = value
    if table == TAG:
        # only a tagged VLAN can change its tag in place
        found = {key: entry for key, entry in found.items() if "tag" in entry.attributes or entry.unsupported}
    return found


def owned(table, key, command):
    if command.module != "vlan" or command.upm_profile:
        return False
    item = line(table, command, {key.casefold()} if table == VR_VLAN else None)
    if item is None or item[0].casefold() != key.casefold():
        return False
    return table != TAG or item[1] == "tag"


def rest_digest(table, key, commands):
    kept = "\n".join(command.text for command in commands if not owned(table, key, command))
    return hashlib.sha256(kept.encode()).hexdigest()


def _mentions(snapshot, name, *, skip):
    """Configuration lines other than the object's own lines that name it."""
    from netops_admin.exos import _named_tokens
    folded = name.casefold()
    return ["line %d" % command.line for command in snapshot.commands
            if not skip(command) and any(token.casefold() == folded for token in _named_tokens(command))]


def _management_vlans(snapshot, protected):
    names = set(FIXED_VLANS) | {str(name).casefold() for name in protected.get("vlan", ())}
    for command in snapshot.commands:
        lower = _lower(command)
        if lower[:2] == ("configure", "vlan") and len(lower) >= 4 and lower[3] in ("ipaddress", "ipv6address"):
            names.add(lower[2])
        if lower[:3] == ("enable", "dhcp", "vlan") and len(lower) == 4:
            names.add(lower[3])
    return names


def _tags(snapshot, without=None):
    tags = {}
    for command in snapshot.commands:
        lower = _lower(command)
        if lower[:2] == ("configure", "vlan") and len(lower) == 5 and lower[3] == "tag":
            if without is None or lower[2] != without.casefold():
                tags[command.tokens[4]] = command.tokens[2]
    return tags


def _user_vrs(snapshot):
    """The user VRs a VLAN of a vr-vlan plan may be created in, by the VR line the switch saved: ``create vr "NAME"
    local-only`` (4220-12P-4X, X440-G2: the only form they create) or ``create vr "NAME"`` without an option (5320-48T-8XE,
    which offers no local-only; measured readback of create virtual-router netops-tvr: the line ``create vr
    "netops-tvr"`` and the flags ``--------U46`` (U: user) of show virtual-router). A VR line with another option
    (for example a type), or the two forms for one name, stays outside."""
    found = {}
    for kind in (LOCAL_ONLY, ""):
        found.update({key.casefold(): key for key, entry in entries(_WithKind(snapshot, kind), VR, _Entry).items()
                      if not entry.unsupported})
    return found


class _WithKind:
    """The snapshot read with another VR create option (entries reads ``vr_type``)."""

    def __init__(self, snapshot, kind):
        self._snapshot, self.vr_type = snapshot, kind

    def __getattr__(self, name):
        return getattr(self._snapshot, name)


def _port_order(port):
    return [int(part) if part.isdigit() else 0 for part in str(port).split(":")]


def vlan_ports(snapshot, name):
    """Ports that carry the VLAN, tagged or untagged, from the configuration."""
    return {port for port, modes in membership.model(snapshot)[1].items()
            if any(vlan.casefold() == name.casefold() for mode in modes.values() for vlan in mode)}


def affected_ports(snapshot, ports):
    """The ports and every port of a link aggregation that one of them belongs to."""
    result = set(ports)
    for group in membership.lag_groups(snapshot):
        if group & result:
            result |= group
    return result


class _Entry:
    def __init__(self, name):
        self.name, self.attributes, self.unsupported = name, {}, []


def validate(snapshot, table, key, before, after, *, impact, undo, protected=None):
    protected = protected or {}
    if not NAME.fullmatch(key):
        refuse("The name must be a Switch Engine object name")
    guarded = {str(name).casefold() for name in protected.get("vlan", ())} | {
        str(name).casefold() for name in protected.get(table, ())}
    if key.casefold() in guarded:
        raise Rejected(["object %r is protected" % key], reason_codes=["port_protected"])
    if table == TAG:
        if key.casefold() in _management_vlans(snapshot, protected):
            refuse("The tag of Default, Mgmt, a protected VLAN or a VLAN with a switch address is not changed")
        new = after["tag"]
        if not 2 <= int(new) <= 4094:
            refuse("The VLAN tag must lie in 2-4094")
        if new in _tags(snapshot, without=key):
            refuse("Tag %s is already used by VLAN %s" % (new, _tags(snapshot, without=key)[new]))
        members = vlan_ports(snapshot, key)
        # the new tag changes the traffic of every member port, also where its membership line stays; a protected
        # port (or a port of the same link aggregation) is never retagged
        guarded = affected_ports(snapshot, members) & {str(port) for port in protected.get("ports", ())}
        if guarded:
            raise Rejected(["VLAN %s is carried by protected port %s; its tag is not changed"
                            % (key, ",".join(sorted(guarded, key=_port_order)))], reason_codes=["port_protected"])
        # tagged and untagged members stay; a tagged neighbor must carry the new tag
        if members and not (impact or undo):
            refuse("VLAN %s has member ports (%s); approve endpoint_impact naming the VLAN"
                   % (key, ",".join(sorted(members, key=_port_order))), IMPACT)
        return
    if table == VR:
        if key.casefold() in SYSTEM_VRS or key.casefold().startswith("vr-"):
            refuse("Admin manages only user local-only virtual routers, not system VRs")
        if after is None:
            used = _mentions(snapshot, key, skip=lambda command: owned(VR, key, command))
            if used:
                refuse("Virtual router %s still has VLANs, ports or other references (%s)" % (key, ", ".join(used)))
        elif snapshot.in_use(key):
            refuse("Name %s is already used in the configuration" % key)
        return
    if key.casefold() in FIXED_VLANS:
        refuse("Default and Mgmt are system VLANs")
    state = after if after is not None else before
    if state.get("vr", "").casefold() not in _user_vrs(snapshot):
        refuse("The VLAN must be created in an existing user VR (local-only, or without an option on a model that "
               "offers no local-only)")
    if after is None:
        used = _mentions(snapshot, key, skip=lambda command: owned(VR_VLAN, key, command))
        if used:
            refuse("VLAN %s still has ports, addresses or other references (%s)" % (key, ", ".join(used)))
        return
    if snapshot.in_use(key):
        refuse("Name %s is already used in the configuration" % key)
    tag = after.get("tag")
    if tag is not None and tag in _tags(snapshot):
        refuse("Tag %s is already used by VLAN %s" % (tag, _tags(snapshot)[tag]))
    from netops_admin.exos import validate_vlan_name
    validate_vlan_name(key)


def render(table, key, before, after, *, model=None):
    if table == TAG:
        return ["configure vlan %s tag %s" % (key, after["tag"])]
    if table == VR:
        if after is None:
            return ["delete virtual-router %s" % key]
        kind = vr_type(model)
        return ["create virtual-router %s%s" % (key, " " + kind if kind else "")]
    if after is None:
        return ["delete vlan %s" % key]
    lines = ["create vlan %s vr %s" % (key, after["vr"])]
    if "tag" in after:
        lines.append("configure vlan %s tag %s" % (key, after["tag"]))
    return lines


def _saved(table, key, state, kind=LOCAL_ONLY):
    if table == TAG:
        return ["configure vlan %s tag %s" % (key, state["tag"])]
    if table == VR:
        return ['create vr "%s"%s' % (key, " " + kind if kind else "")]
    lines = ['create vlan "%s" vr %s' % (key, state["vr"])]
    if "tag" in state:
        lines.append("configure vlan %s tag %s" % (key, state["tag"]))
    return lines


def prediction(snapshot, table, key, state, kind=LOCAL_ONLY):
    kept = [command for command in snapshot.commands if not owned(table, key, command)]
    lines = [] if state is None else _saved(table, key, state, kind)
    return "\n".join(membership.modular(snapshot, kept, lines, module="vlan")) + "\n"


VR_ROW = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9_-]{0,31})\s+(?P<vlans>\d+)\s+(?P<ports>\d+)\s+(?P<flags>[-A-Za-z0-9]{11,12})\s*$",
                    re.MULTILINE)
# Flags: 12 characters on ExtremeXOS (X440-G2, 33.7.1.6-patch1-11: "--------S-46"), 11 on Switch Engine (5320 and
# 4220, 33.7.1.6-patch1-32: "--------S46", the VR admin state in two columns), as in exos.VR_LIST_ROW
VR_TOTAL = re.compile(r"^Total VRs\s+:\s+(\d+)\s", re.MULTILINE)
VLAN_ROW = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9_-]{0,31})[ \t]+(?P<tag>\d{1,4})[ \t]+\S.*[ \t](?P<vr>[A-Za-z][A-Za-z0-9_-]{0,31})"
                      r"[ \t]*$", re.MULTILINE)
VLAN_TOTAL = re.compile(r"^Total number of VLAN\(s\)\s*:\s*(\d+)\s*$", re.MULTILINE)


def vr_state(text, key):
    rows = list(VR_ROW.finditer(text))
    total = VR_TOTAL.findall(text)
    if len(total) != 1 or int(total[0]) != len(rows) or not any(row["name"] == "VR-Default" for row in rows):
        unreadable(VR)
    for row in rows:
        if row["name"] == key:
            flags = row["flags"]
            # the type follows the eight protocol flags; the 11-character Switch Engine layout has no column for L
            if flags[8] != "U" or (len(flags) == 12 and flags[9] != "L"):
                unreadable(VR)
            return {}
    return None


def vlan_rows(text, table):
    rows = list(VLAN_ROW.finditer(text))
    total = VLAN_TOTAL.findall(text)
    if len(total) != 1 or int(total[0]) != len(rows) or not any(row["name"] == "Default" for row in rows):
        unreadable(table)
    return {row["name"]: row for row in rows}


def observe(access, table, key):
    from netops_admin import exos
    from netops_admin.access import AccessError
    command = "show virtual-router" if table == VR else "show vlan"
    try:
        status, text = access.check_query_status(command)
    except (AccessError, TimeoutError):
        unreadable(table)
    # measured: show virtual-router returns exit status 250 with a complete listing
    if status not in ((0, 250) if table == VR else (0,)) or exos.cli_error(text) is not None:
        unreadable(table)
    if table == VR:
        return vr_state(text, key)
    row = vlan_rows(text, table).get(key)
    if row is None:
        return None
    if table == TAG:
        return {"tag": row["tag"]}
    state = {"vr": row["vr"]}
    # an untagged VLAN shows the internal tag in the listing; its tag comes only from a tagged row
    if "tag" in _shown_tag(access, key):
        state["tag"] = row["tag"]
    return state


def _shown_tag(access, key):
    from netops_admin import exos
    from netops_admin.access import AccessError
    try:
        status, text = access.check_query_status("show vlan %s" % key)
    except (AccessError, TimeoutError):
        unreadable(VR_VLAN)
    # measured: show vlan NAME returns exit status 250 with a complete answer
    if status not in (0, 250) or exos.cli_error(text) is not None:
        unreadable(VR_VLAN)
    tagging = re.findall(r"Tagging:\s*(802\.1Q Tag (\d+)|Untagged \(Internal tag \d+\))", text)
    if len(tagging) != 1:
        unreadable(VR_VLAN)
    return {"tag": tagging[0][1]} if tagging[0][1] else {}
